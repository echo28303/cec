//! Fresh, setup-only S06 custody fixture. Reuses the genuine S01B engine,
//! original backend and two-domain protection without its owner/recovery journey.
//! Private siblings need accepted derivation, never extra service enrollment.
use crate::{
    Result, WalletError,
    native_session::{NativeWallet, SessionTimers},
    pndr_owner_setup::{CreateWallet, SetupState},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ImportedAccountApproval, ProtectedSetup, Protection},
    selected_spending::{
        self, SelectedSpendingExpected, SpendingTransferApproval, SpendingTransferBinding,
    },
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::{
        OfflineChecker,
        portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
        records::{ApprovalRecord, IntendedRecord},
    },
    wallet_w04_w05_s01b_native as base,
};
use cec_core::Id;
use cec_disclosure::account_view::{ImportExpectations, NativeContext, PinnedHelpers, Recipient};
use cec_wallet_catalog::{ImportReceipt, ImportedIdentity, ImportedOrigin};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};
use zeroize::Zeroizing;

const FLOOR: u64 = 112;
const SOURCE_PASSWORD: &[u8] = b"S01B independent fixture password";
const ORIGINAL_ARCHIVE: &str = "ce4eb734861a4057f600051e77eeb25e395a5e1d8453445338ce00cc68c36b82";

fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

fn read<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<T> {
    serde_json::from_slice(&crate::pndr_owner_setup::read(path, 1024 * 1024)?)
        .map_err(|_| WalletError::Artifact)
}

fn write<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    crate::wallet_recovery_package::files::publish_new(
        path,
        &serde_json::to_vec(value).map_err(|_| WalletError::Artifact)?,
    )
}

fn vault_id(directory: &Path) -> Result<Id> {
    cec_abci::local_custody::read_marker(directory)
        .map_err(|_| WalletError::Permissions)?
        .ok_or(WalletError::RecoveryGuarded)
}

fn env_path(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os(name).ok_or(WalletError::Request)?);
    need(path.is_absolute())?;
    Ok(path)
}

fn id_hex(raw: &str) -> Result<Id> {
    hex::decode(raw)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)
}

fn helpers(crypto: &ArchiveWorkerPin, scopes: &ArchiveWorkerPin) -> Result<PinnedHelpers> {
    PinnedHelpers::pin(&crypto.path, crypto.sha256, &scopes.path, scopes.sha256)
        .map_err(|_| WalletError::Artifact)
}

fn source_request(directory: &Path) -> CreateWallet {
    CreateWallet {
        command_id: [0x51; 16],
        directory: directory.join("account"),
        transport: TransportMode::Off,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferTrust {
    identity: ImportedIdentity,
    authority_digest: Id,
    request_id: Id,
    destination: Id,
    recipient: Id,
    origin: ImportedOrigin,
    spending_source: Option<(Id, u64, u64)>,
}
impl TransferTrust {
    fn spending(transfer: &SpendingTransferApproval) -> Self {
        Self {
            identity: transfer.expected.identity,
            authority_digest: transfer.expected.authority_digest,
            request_id: transfer.binding.request_id,
            destination: transfer.binding.destination,
            recipient: transfer.binding.recipient,
            origin: ImportedOrigin::Spending,
            spending_source: Some((
                transfer.binding.source,
                transfer.binding.source_generation,
                transfer.expected.minimum_required_until,
            )),
        }
    }
    fn transfer(&self) -> Result<SpendingTransferApproval> {
        need(self.origin == ImportedOrigin::Spending)?;
        let (source, source_generation, minimum_required_until) =
            self.spending_source.ok_or(WalletError::Artifact)?;
        Ok(SpendingTransferApproval {
            expected: SelectedSpendingExpected {
                identity: self.identity,
                authority_digest: self.authority_digest,
                minimum_required_until,
            },
            binding: SpendingTransferBinding {
                request_id: self.request_id,
                source,
                source_generation,
                recipient: self.recipient,
                destination: self.destination,
            },
        })
    }
    fn approval(&self) -> ImportedAccountApproval {
        ImportedAccountApproval {
            request_id: self.request_id,
            destination: self.destination,
            recipient: self.recipient,
            identity: self.identity,
            origin: self.origin,
            authority_digest: self.authority_digest,
        }
    }
    fn viewing(&self) -> Result<ImportExpectations> {
        need(self.origin == ImportedOrigin::Viewing && self.spending_source.is_none())?;
        let i = self.identity;
        Ok(ImportExpectations {
            owner: i.owner,
            content_digest: self.authority_digest,
            context: NativeContext {
                network: i.network,
                configuration: i.configuration,
                profile: i.profile,
                genesis: i.genesis,
            },
        })
    }
}

struct RecipientSelection {
    owner: Id,
    destination: Id,
    recipient: Recipient,
}

fn export_spending(
    directory: &Path,
    path: &Path,
    trust: Option<&Path>,
    receiver: &RecipientSelection,
    checker: &OfflineChecker,
    private_exclusions: &[&[u8]],
) -> Result<SpendingTransferApproval> {
    let opening = NativeWallet::begin_open(directory, vault_id(directory)?)?;
    let _opening = opening.lifecycle_handle();
    let (native, session) = opening.open_methods(source_current())?;
    let _lifecycle = native.lifecycle_handle();
    need(native.timers() == SessionTimers::default())?;
    let request = source_request(directory);
    let action = native.selected_spending_preview(
        &session,
        source_current(),
        &request,
        base::random(),
        receiver.destination,
        &receiver.recipient,
        path,
        FLOOR,
        checker,
    )?;
    let inventory = action.factor_inventory();
    need(
        inventory.original_roles == 8
            && inventory.same_owner_service_domains == 2
            && inventory.software_backend_credentials == 1
            && inventory.contact_recovery_pairs == 2
            && inventory.inert_public_helper_owner_endpoint_paths,
    )?;
    let expected = action.transfer_approval().clone();
    need(expected.expected.identity.owner != receiver.owner)?;
    if !private_exclusions.is_empty() {
        // Inspect the actual checked typed body while A custody is available.
        // Only its approved digest reaches B; Q/R inputs never enter B's mount.
        let source = ProtectedSetup::open(directory, vault_id(directory)?, source_current())?;
        let projection = source.capture_selected_spending(&request, checker)?;
        need(projection.authority().authority_digest() == expected.expected.authority_digest)?;
        let encoded = projection.authority().encode_authority()?;
        need(private_exclusions.iter().all(|item| {
            !item.is_empty() && !encoded.windows(item.len()).any(|window| window == *item)
        }))?;
        projection.recheck()?;
    }
    if let Some(trust) = trust {
        write(trust, &TransferTrust::spending(&expected))?;
    }
    let digest =
        native.export_selected_spending(&session, action, source_current(), &request, checker)?;
    need(digest == expected.expected.authority_digest)?;
    need(native.close()?.is_none())?;
    Ok(expected)
}

fn source_current() -> Credential<'static> {
    Credential::Password {
        slot: [0x53; 16],
        password: SOURCE_PASSWORD,
    }
}

fn destination_current(which: u8, password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: [which; 16],
        password,
    }
}
fn password_input(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let password = crate::pndr_owner_setup::read(Path::new(path), 32)?;
    need(password.len() == 32)?;
    Ok(password)
}

/// Used only by the finite controller selector. All roots, original backend
/// keys, service stores, genesis and history are newly generated for this case.
/// No retained source Catalog is opened or changed.
#[test]
#[ignore = "fresh S06 empty-filesystem setup-only controller and exact current roles required"]
fn fresh_composition_source() {
    base::isolation();
    let started = Instant::now();
    let directory = base::root().join("retained/v");
    let source_id = base::random();
    let mut source = ProtectedSetup::create(
        &directory,
        source_id,
        Protection::Password {
            slot: [0x53; 16],
            password: SOURCE_PASSWORD,
        },
        base::random(),
        base::random(),
        "S06 selected source P",
    )
    .unwrap();
    let owner = source.public_owner().unwrap();
    let fixture = base::NativeFixture::build(base::roles(), owner);
    let env = fixture.environment();
    let context = fixture.genesis.ledger().context();
    let request = CreateWallet {
        command_id: [0x51; 16],
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let binding = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: base::random(),
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let initialized = source
        .initialize(source_current(), &binding, &request, &env)
        .unwrap();
    assert_eq!(initialized.verified_height, 1);
    let selected = source
        .enroll(source_current(), &binding, &request, &env)
        .unwrap();
    let services = fixture.services(&selected);
    let history = fixture.history_service(&selected);
    let protected = selected
        .protect(
            &request,
            &env,
            fixture.settings(&selected),
            fixture.history_trust.clone(),
        )
        .unwrap();
    let settings = fixture.settings(&selected);
    let saved = selected.directory().join("saved");
    base::directory(&saved);
    let kit = saved.join("original-kit.cec");
    let card = saved.join("original-card.cec");
    assert!(
        selected
            .save_recovery(&protected, &kit, &card)
            .unwrap()
            .report
            .read_back_authenticated
    );
    assert_eq!(
        selected.protection_status(&protected).unwrap().state,
        SetupState::ReadyToReceive
    );
    // Stop the finite local services before acquiring another Catalog lease.
    // No owner actor, transaction, FENCE or restoration has been invoked.
    drop(protected);
    drop(history);
    drop(services);
    drop(selected);

    let sibling_request: Id = [0x71; 32];
    let sibling_namespace: Id = [0x72; 32];
    let (sibling, sibling_receipt) = source
        .allocate_private_sibling(
            source_current(),
            sibling_request,
            sibling_namespace,
            "S06 private sibling Q",
        )
        .unwrap();
    let source_scope = sibling_receipt.command.scope;
    assert_ne!(sibling, owner);
    assert!(
        source
            .allocate_private_sibling(
                source_current(),
                sibling_request,
                sibling_namespace,
                "S06 private sibling Q",
            )
            .unwrap()
            == (sibling, sibling_receipt)
    );
    drop(source);
    // Ordinary password reopening must retain the selected source identity.
    let reopened = ProtectedSetup::open(&directory, source_id, source_current()).unwrap();
    assert_eq!(reopened.public_owner().unwrap(), owner);
    drop(reopened);

    let mut recipients: Vec<RecipientSelection> = Vec::new();
    let credentials = base::root().join("s06-credentials");
    base::directory(&credentials);
    for (name, which) in [("b", 0x62), ("c", 0x63)] {
        let password = Zeroizing::new(base::random());
        base::write(
            &credentials.join(format!("{name}-local")),
            password.as_ref(),
        );
        base::write(
            &credentials.join(format!("{name}-backup")),
            &Zeroizing::new(base::random())[..],
        );
        let destination = base::root().join("retained").join(name);
        let id = base::random();
        let mut wallet = ProtectedSetup::create(
            &destination,
            id,
            Protection::Password {
                slot: [which; 16],
                password: password.as_ref(),
            },
            base::random(),
            base::random(),
            "S06 private destination account R",
        )
        .unwrap();
        let (own, receipt) = wallet
            .allocate_private_initial(destination_current(which, &password[..]))
            .unwrap();
        assert!(own != owner && own != sibling && recipients.iter().all(|r| r.owner != own));
        assert!(
            wallet
                .allocate_private_initial(destination_current(which, &password[..]))
                .unwrap()
                == (own, receipt.clone())
        );
        drop(wallet);
        let mut reopened =
            ProtectedSetup::open(&destination, id, destination_current(which, &password[..]))
                .unwrap();
        assert!(
            reopened
                .allocate_private_initial(destination_current(which, &password[..]))
                .unwrap()
                == (own, receipt)
        );
        recipients.push(RecipientSelection {
            owner: own,
            destination: reopened.import_destination().unwrap(),
            recipient: reopened
                .import_recipient(destination_current(which, &password[..]))
                .unwrap(),
        });
    }
    assert_ne!(recipients[0].destination, recipients[1].destination);
    assert!(recipients[0].recipient.to_string() != recipients[1].recipient.to_string());
    let carriers = base::root().join("retained/carriers");
    let trust = base::root().join("retained/trust");
    let scratch = base::root().join("s06-scratch");
    for dir in [&carriers, &trust, &scratch] {
        base::directory(dir);
    }
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: scratch,
    };
    let source_catalog = directory.join("catalog/catalog.enc");
    let source_vault = directory.join("vault-v1/CURRENT");
    let before = [
        fs::read(&source_catalog).unwrap(),
        fs::read(&source_vault).unwrap(),
    ];
    let spending = export_spending(
        &directory,
        &carriers.join("b"),
        Some(&trust.join("b")),
        &recipients[0],
        &checker,
        &[
            &sibling,
            &source_scope.wallet_id,
            &source_scope.root_ref,
            &sibling_namespace,
            b"S06 private sibling Q",
            &recipients[0].owner,
            &recipients[1].owner,
        ],
    )
    .unwrap();
    assert_eq!(spending.expected.identity.owner, owner);
    let repeated = export_spending(
        &directory,
        &carriers.join("b-repeat"),
        Some(&trust.join("b-repeat")),
        &recipients[0],
        &checker,
        &[],
    )
    .unwrap();
    assert!(
        repeated.expected == spending.expected
            && repeated.binding.request_id != spending.binding.request_id
            && fs::read(carriers.join("b-repeat")).unwrap()
                != fs::read(carriers.join("b")).unwrap()
    );
    let view_helpers = helpers(
        &fixture.roles["view_crypto"].archive(),
        &fixture.roles["view_scopes"].archive(),
    )
    .unwrap();
    let opening = NativeWallet::begin_open(&directory, source_id).unwrap();
    let _opening = opening.lifecycle_handle();
    let (native, session) = opening
        .open(source_current(), &binding, &request, &env)
        .unwrap();
    let _lifecycle = native.lifecycle_handle();
    assert!(native.timers() == SessionTimers::default());
    let view = native
        .account_view_preview(
            &session,
            &request,
            &env,
            &settings,
            &fixture.history_trust,
            &recipients[1].recipient,
            &view_helpers,
            &carriers.join("c"),
        )
        .unwrap();
    let display = native.account_view_display(&session, &view).unwrap();
    let identity = ImportedIdentity {
        owner: display.owner,
        network: display.context.network,
        configuration: display.context.configuration,
        profile: display.context.profile,
        genesis: display.context.genesis,
    };
    assert!(
        identity == spending.expected.identity
            && display.deliveries.len() == 2
            && !display.scopes.is_empty()
    );
    write(
        &trust.join("c"),
        &TransferTrust {
            identity,
            authority_digest: display.content_digest,
            request_id: base::random(),
            destination: recipients[1].destination,
            recipient: selected_spending::recipient_digest(&recipients[1].recipient),
            origin: ImportedOrigin::Viewing,
            spending_source: None,
        },
    )
    .unwrap();
    let grant = native
        .authorize_sensitive(&session, view.authorization_preview(), source_current())
        .unwrap();
    native
        .account_view_export(
            &session,
            view,
            &grant,
            &request,
            &env,
            &settings,
            &fixture.history_trust,
            &view_helpers,
        )
        .unwrap();
    assert!(native.close().unwrap().is_none());
    assert!(
        before
            == [
                fs::read(source_catalog).unwrap(),
                fs::read(source_vault).unwrap()
            ]
    );
    base::save(
        &base::root().join("retained/s06-fixture-result.json"),
        &json!({
            "schema":"cec-wallet-w04-w05-s06-setup-only-v1",
            "source_accounts":2,"source_checked_originals":1,
            "destinations":2,"destination_accounts_each":1,
            "destination_enrollments":0,"actor_started":false,
            "selected_spending_exports":2,"selected_viewing_exports":1,
            "payment_count":0,"restore_count":0,"fence_count":0,
            "signed_history_height":2,"epoch_blocks":5,"block_interval_ms":12000,
            "source_known_uncovered":1,"destination_known_uncovered_each":1,
            "later_accounts":"Unknown",
        }),
    );
    println!(
        "S06_COMPOSITION_FIXTURE_PASS source_accounts=2 destinations=2 destination_accounts=1 epoch_blocks=5 block_interval_ms=12000 actor_started=false payment_count=0 restore_count=0 elapsed_ms={}",
        started.elapsed().as_millis()
    );
}

/// The historical fixture stays read-only at its original logical location.
/// Only the original archive executable is admitted by the trusted launcher.
#[test]
#[ignore = "explicit read-only retained S01B source launcher required"]
fn retained_source_export() -> Result<()> {
    need(std::env::var("CEC_S06_RETAINED").as_deref() == Ok("1"))?;
    let output = env_path("CEC_S06_OUTPUT")?;
    let workspace = env_path("CEC_S06_SCRATCH")?;
    let role_manifest = fs::read(env_path("CEC_S01B_ROLES")?).map_err(|_| WalletError::Io)?;
    need(role_manifest.len() <= 262144)?;
    let roles: serde_json::Value =
        serde_json::from_slice(&role_manifest).map_err(|_| WalletError::Artifact)?;
    need(roles["schema"] == "cec-wallet-w04-w05-s01b-artifacts-v1")?;
    let role = &roles["roles"]["archive"];
    need(role["sha256_hex"] == ORIGINAL_ARCHIVE)?;
    let worker = PathBuf::from(role["path"].as_str().ok_or(WalletError::Artifact)?);
    need(worker.file_name().and_then(|x| x.to_str()) == Some(ORIGINAL_ARCHIVE))?;
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: worker,
            sha256: id_hex(ORIGINAL_ARCHIVE)?,
        },
        workspace,
    };
    let receiver = age::x25519::Identity::generate();
    let selected = RecipientSelection {
        owner: [0; 32],
        destination: base::random(),
        recipient: receiver.to_public(),
    };
    let directory = base::root().join("retained/v");
    let carrier = output.join("selected-spending.cec");
    let transfer = export_spending(&directory, &carrier, None, &selected, &checker, &[])?;
    let loaded = selected_spending::open_saved(&carrier, &receiver, &transfer, &checker)?;
    need(
        loaded.identity() == transfer.expected.identity && loaded.inventory().original_roles == 8,
    )?;
    let saved = crate::wallet_recovery_package::files::read(
        &carrier,
        selected_spending::MAX_SELECTED_CIPHERTEXT_BYTES,
    )?;
    let mut different_source = transfer.clone();
    different_source.binding.source[0] ^= 1;
    let wrong_recipient = age::x25519::Identity::generate();
    need(
        selected_spending::open_envelope(&saved, &receiver, &different_source, &checker).is_err()
            && selected_spending::open_envelope(&saved, &wrong_recipient, &transfer, &checker)
                .is_err(),
    )?;
    let mut changed = saved.to_vec();
    let last = changed.last_mut().ok_or(WalletError::Artifact)?;
    *last ^= 1;
    need(selected_spending::open_envelope(&changed, &receiver, &transfer, &checker).is_err())?;
    need(
        selected_spending::open_envelope(&saved[..saved.len() - 1], &receiver, &transfer, &checker)
            .is_err(),
    )?;
    let mut trailing = saved.to_vec();
    trailing.push(0);
    need(selected_spending::open_envelope(&trailing, &receiver, &transfer, &checker).is_err())?;
    selected_spending::check_changed_authority_refusals(&loaded, &checker)?;
    println!(
        "S06_RETAINED_SELECTED_SPENDING_PASS original_roles=8 same_owner_domains=2 saved_refusals=8 actor_started=false"
    );
    Ok(())
}

fn isolation() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    need(std::env::var("CEC_S06_ISOLATED").as_deref() == Ok("1"))?;
    need(
        unsafe { libc::getpid() } <= 2
            && !Path::new("/home").exists()
            && !Path::new("/run").exists(),
    )?;
    let host_pid = std::env::var("CEC_S06_HOST_PID")
        .map_err(|_| WalletError::Request)?
        .parse::<u32>()
        .map_err(|_| WalletError::Request)?;
    let host_network = std::env::var("CEC_S06_HOST_NET_NS")
        .map_err(|_| WalletError::Request)?
        .parse::<u64>()
        .map_err(|_| WalletError::Request)?;
    need(
        host_pid > 2
            && fs::metadata("/proc/self/ns/net")
                .map_err(|_| WalletError::Io)?
                .ino()
                != host_network,
    )?;
    let denied: Vec<String> =
        serde_json::from_str(&std::env::var("CEC_S06_DENIED").map_err(|_| WalletError::Request)?)
            .map_err(|_| WalletError::Request)?;
    need(!denied.is_empty() && denied.len() <= 16)?;
    for path in denied {
        need(
            path.starts_with('/') && fs::File::open(&path).is_err() && fs::read_dir(&path).is_err(),
        )?;
        for pid in [host_pid, 1] {
            let alias = format!("/proc/{pid}/root{path}");
            need(fs::File::open(&alias).is_err() && fs::read_dir(alias).is_err())?;
        }
    }
    let descriptors: Vec<_> = fs::read_dir("/proc/self/fd")
        .map_err(|_| WalletError::Io)?
        .filter_map(|entry| {
            entry
                .ok()?
                .file_name()
                .to_string_lossy()
                .parse::<i32>()
                .ok()
        })
        .collect();
    for fd in descriptors.into_iter().filter(|fd| *fd > 2) {
        need(unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1)?;
    }
    let interfaces = fs::read_to_string("/proc/net/dev").map_err(|_| WalletError::Io)?;
    need(
        interfaces
            .lines()
            .skip(2)
            .all(|line| line.split(':').next().unwrap_or("").trim() == "lo"),
    )?;
    crate::protected_worker::require_tmpfs(Path::new("/scratch"))?;
    need(
        fs::read_dir("/scratch")
            .map_err(|_| WalletError::Io)?
            .next()
            .is_none(),
    )
}

fn selected_destination() -> Result<(&'static str, u8, ImportedOrigin)> {
    match std::env::var("CEC_S06_DESTINATION").as_deref() {
        Ok("b") => Ok(("b", 0x62, ImportedOrigin::Spending)),
        Ok("c") => Ok(("c", 0x63, ImportedOrigin::Viewing)),
        _ => Err(WalletError::Request),
    }
}

fn isolated_helpers() -> Result<(OfflineChecker, PinnedHelpers)> {
    let pin = |file: &str, hash_var: &str| -> Result<ArchiveWorkerPin> {
        Ok(ArchiveWorkerPin {
            path: PathBuf::from(file),
            sha256: id_hex(&std::env::var(hash_var).map_err(|_| WalletError::Request)?)?,
        })
    };
    let checker = OfflineChecker {
        worker: pin("/check-helper", "CEC_S06_ARCHIVE_SHA256")?,
        workspace: PathBuf::from("/scratch"),
    };
    let view = helpers(
        &pin("/view-crypto", "CEC_S06_VIEW_CRYPTO_SHA256")?,
        &pin("/view-scopes", "CEC_S06_VIEW_SCOPES_SHA256")?,
    )?;
    Ok((checker, view))
}

fn backup_material(which: u8) -> Result<MethodMaterial> {
    Ok(MethodMaterial::Password {
        slot: [which + 1; 16],
        password: password_input("/inputs/password")?,
    })
}

fn backup(
    directory: &Path,
    which: u8,
    password: &[u8],
    receipt: &ImportReceipt,
    checker: &OfflineChecker,
    helpers: &PinnedHelpers,
) -> Result<()> {
    let output = Path::new("/output");
    let opening = NativeWallet::begin_open(directory, vault_id(directory)?)?;
    let _opening = opening.lifecycle_handle();
    let (native, session) = opening.open_methods(destination_current(which, &password[..]))?;
    let _lifecycle = native.lifecycle_handle();
    need(native.timers() == SessionTimers::default())?;
    let plan = PortablePlan::new(
        portable::random_package_id()?,
        vec![MethodDescriptor::password([which + 1; 16])?],
    )?;
    let destination = output.join("full.cecrp");
    let action = native.prepare_composed_recovery(
        &session,
        destination_current(which, &password[..]),
        None,
        plan,
        &destination,
        checker,
        helpers,
    )?;
    let preview = action.recovery_preview();
    let summary = preview
        .current
        .as_ref()
        .ok_or(WalletError::RecoveryGuarded)?;
    need(
        preview.accounts.is_empty()
            && preview.known_uncovered.len() == 1
            && summary.imports.len() == 1
            && summary.imports[0].receipt == *receipt
            && summary.known_uncovered_imports.is_empty(),
    )?;
    crate::wallet_recovery_package::files::publish_new(
        &output.join("plan"),
        &action.portable_plan().encode(),
    )?;
    write(
        &output.join("intended"),
        &IntendedRecord::new(action.intended_capture()),
    )?;
    write(&output.join("approval"), &ApprovalRecord::new(preview))?;
    native.export_composed_recovery(
        &session,
        action,
        destination_current(which, &password[..]),
        None,
        checker,
        helpers,
        |_, _, pending| {
            pending()?;
            Ok(vec![backup_material(which)?])
        },
    )?;
    need(native.close()?.is_none())
}

fn material_count(directory: &Path) -> Result<usize> {
    let mut files = 0;
    for entry in fs::read_dir(directory.join("imports")).map_err(|_| WalletError::Io)? {
        let entry = entry.map_err(|_| WalletError::Io)?;
        if entry.file_type().map_err(|_| WalletError::Io)?.is_file() {
            files += 1;
        }
    }
    Ok(files)
}

/// Only the chosen B or C custody is mounted at its authenticated location.
/// A and its complete financial/native fixture are absent from this namespace.
#[test]
#[ignore = "explicit S06 isolated destination child required"]
fn isolated_compose() -> Result<()> {
    isolation()?;
    let (name, which, origin) = selected_destination()?;
    let (checker, helpers) = isolated_helpers()?;
    let directory = base::root().join("retained").join(name);
    let id = vault_id(&directory)?;
    let password = password_input("/inputs/local-password")?;
    let mut wallet =
        ProtectedSetup::open(&directory, id, destination_current(which, &password[..]))?;
    let original = wallet.allocate_private_initial(destination_current(which, &password[..]))?;
    let trust: TransferTrust = read(Path::new("/inputs/trust"))?;
    let approval = trust.approval();
    need(
        approval.origin == origin
            && approval.identity.owner != original.0
            && approval.destination == wallet.import_destination()?,
    )?;
    let carrier = Path::new("/inputs/selected");
    let catalog = directory.join("catalog/catalog.enc");
    let before = fs::read(&catalog).map_err(|_| WalletError::Io)?;
    let receipt = if origin == ImportedOrigin::Spending {
        let transfer = trust.transfer()?;
        let alternate: TransferTrust = read(Path::new("/inputs/trust-repeat"))?;
        let alternate_transfer = alternate.transfer()?;
        let alternate_approval = alternate.approval();
        let alternate_carrier = Path::new("/inputs/selected-repeat");
        need(
            alternate_transfer.expected == transfer.expected
                && alternate_approval.request_id != approval.request_id,
        )?;
        let mut changed = approval.clone();
        changed.authority_digest[0] ^= 1;
        need(
            wallet
                .import_spending_saved(
                    destination_current(which, &password[..]),
                    carrier,
                    &transfer,
                    &changed,
                    &checker,
                    &helpers,
                )
                .is_err(),
        )?;
        need(fs::read(&catalog).map_err(|_| WalletError::Io)? == before)?;
        ProtectedSetup::fail_next_import_after_material_publication();
        need(matches!(
            wallet.import_spending_saved(
                destination_current(which, &password[..]),
                carrier,
                &transfer,
                &approval,
                &checker,
                &helpers
            ),
            Err(WalletError::PersistenceUncertain)
        ))?;
        need(fs::read(&catalog).map_err(|_| WalletError::Io)? == before)?;
        drop(wallet);
        wallet = ProtectedSetup::open(&directory, id, destination_current(which, &password[..]))?;
        need(
            wallet
                .reopen_imported_spending(
                    destination_current(which, &password[..]),
                    &transfer.expected,
                    &checker,
                )
                .is_err(),
        )?;
        need(
            wallet
                .import_spending_saved(
                    destination_current(which, &password[..]),
                    alternate_carrier,
                    &alternate_transfer,
                    &alternate_approval,
                    &checker,
                    &helpers,
                )
                .is_err()
                && fs::read(&catalog).map_err(|_| WalletError::Io)? == before,
        )?;
        let receipt = wallet
            .import_spending_saved(
                destination_current(which, &password[..]),
                carrier,
                &transfer,
                &approval,
                &checker,
                &helpers,
            )?
            .receipt()
            .clone();
        let stable = fs::read(&catalog).map_err(|_| WalletError::Io)?;
        let count = material_count(&directory)?;
        need(
            wallet
                .import_spending_saved(
                    destination_current(which, &password[..]),
                    carrier,
                    &transfer,
                    &approval,
                    &checker,
                    &helpers,
                )?
                .receipt()
                == &receipt,
        )?;
        drop(wallet);
        wallet = ProtectedSetup::open(&directory, id, destination_current(which, &password[..]))?;
        need(
            wallet
                .reopen_imported_spending(
                    destination_current(which, &password[..]),
                    &transfer.expected,
                    &checker,
                )?
                .receipt()
                == &receipt,
        )?;
        let mut future = transfer.expected.clone();
        future.minimum_required_until = u64::MAX;
        need(
            wallet
                .reopen_imported_spending(
                    destination_current(which, &password[..]),
                    &future,
                    &checker,
                )
                .is_err(),
        )?;
        need(
            wallet
                .import_spending_saved(
                    destination_current(which, &password[..]),
                    carrier,
                    &transfer,
                    &approval,
                    &checker,
                    &helpers,
                )?
                .receipt()
                == &receipt,
        )?;
        need(
            wallet
                .import_spending_saved(
                    destination_current(which, &password[..]),
                    alternate_carrier,
                    &alternate_transfer,
                    &alternate_approval,
                    &checker,
                    &helpers,
                )?
                .receipt()
                == &receipt,
        )?;
        // Missing material is unusable even with an authenticated receipt.
        // Exercise this on the owned fresh fixture, then put the same inode back.
        let material_path = directory.join("imports").join(format!(
            "material-{}",
            hex::encode(receipt.command.metadata.material_id)
        ));
        let held_path = material_path.with_extension("held-for-check");
        fs::rename(&material_path, &held_path).map_err(|_| WalletError::Io)?;
        let guarded = wallet
            .reopen_imported_spending(
                destination_current(which, &password[..]),
                &transfer.expected,
                &checker,
            )
            .is_err();
        fs::rename(&held_path, &material_path).map_err(|_| WalletError::Io)?;
        need(guarded)?;
        let mut changed = approval.clone();
        changed.request_id[0] ^= 1;
        need(
            wallet
                .import_spending_saved(
                    destination_current(which, &password[..]),
                    carrier,
                    &transfer,
                    &changed,
                    &checker,
                    &helpers,
                )
                .is_err(),
        )?;
        need(
            fs::read(&catalog).map_err(|_| WalletError::Io)? == stable
                && material_count(&directory)? == count,
        )?;
        receipt
    } else {
        let expected = trust.viewing()?;
        let mut changed = approval.clone();
        changed.origin = ImportedOrigin::Spending;
        need(
            wallet
                .import_viewing_saved(
                    destination_current(which, &password[..]),
                    carrier,
                    &expected,
                    &changed,
                    &checker,
                    &helpers,
                )
                .is_err(),
        )?;
        need(fs::read(&catalog).map_err(|_| WalletError::Io)? == before)?;
        let first = wallet.import_viewing_saved(
            destination_current(which, &password[..]),
            carrier,
            &expected,
            &approval,
            &checker,
            &helpers,
        )?;
        let receipt = first.receipt().clone();
        need(
            first.status() == "INACTIVE_IMPORT"
                && first.receipt().command.metadata.identity == approval.identity
                && first.delivery_inventory().len() == 2
                && !first.scope_inventory().is_empty(),
        )?;
        let stable = fs::read(&catalog).map_err(|_| WalletError::Io)?;
        let count = material_count(&directory)?;
        need(
            wallet
                .import_viewing_saved(
                    destination_current(which, &password[..]),
                    carrier,
                    &expected,
                    &approval,
                    &checker,
                    &helpers,
                )?
                .receipt()
                == &receipt,
        )?;
        drop(wallet);
        wallet = ProtectedSetup::open(&directory, id, destination_current(which, &password[..]))?;
        need(
            wallet
                .reopen_imported_viewing(
                    destination_current(which, &password[..]),
                    &expected,
                    &helpers,
                )?
                .receipt()
                == &receipt,
        )?;
        let attempt = SelectedSpendingExpected {
            identity: approval.identity,
            authority_digest: approval.authority_digest,
            minimum_required_until: 0,
        };
        need(
            wallet
                .reopen_imported_spending(
                    destination_current(which, &password[..]),
                    &attempt,
                    &checker,
                )
                .is_err(),
        )?;
        need(
            wallet
                .import_viewing_saved(
                    destination_current(which, &password[..]),
                    carrier,
                    &expected,
                    &approval,
                    &checker,
                    &helpers,
                )?
                .receipt()
                == &receipt,
        )?;
        need(
            fs::read(&catalog).map_err(|_| WalletError::Io)? == stable
                && material_count(&directory)? == count,
        )?;
        receipt
    };
    need(
        receipt.generation == original.1.generation + 1
            && receipt.command.metadata.origin == origin
            && receipt.command.metadata.identity == approval.identity,
    )?;
    need(wallet.allocate_private_initial(destination_current(which, &password[..]))? == original)?;
    drop(wallet);
    backup(&directory, which, &password, &receipt, &checker, &helpers)?;
    write(&Path::new("/output").join("receipt"), &receipt)?;
    println!(
        "S06_COMPOSE_PASS destination={name} inactive=true duplicate=true source_denied=true backup_saved=true"
    );
    Ok(())
}

/// Only the password-protected saved carrier and separately retained exact
/// trust enter this new child; all source and destination local custody is denied.
#[test]
#[ignore = "explicit S06 source-denied saved backup child required"]
fn isolated_backup_open() -> Result<()> {
    isolation()?;
    let (name, which, origin) = selected_destination()?;
    let (checker, helpers) = isolated_helpers()?;
    let plan = PortablePlan::decode(&crate::pndr_owner_setup::read(
        Path::new("/inputs/plan"),
        65536,
    )?)?;
    let intended = read::<IntendedRecord>(Path::new("/inputs/intended"))?.intended()?;
    let approval = read::<ApprovalRecord>(Path::new("/inputs/approval"))?.approval()?;
    let receipt = read::<ImportReceipt>(Path::new("/inputs/receipt"))?;
    let carrier = Path::new("/inputs/package");
    need(portable::saved_plan(carrier)?.encode() == plan.encode())?;
    let opening = NativeWallet::begin_portable_open(plan.package_id())?;
    let _lifecycle = opening.lifecycle_handle();
    need(opening.timers() == SessionTimers::default())?;
    let imported = opening.finish(|opening| {
        opening.check_pending()?;
        portable::import_file_with_imports(
            carrier,
            &plan,
            backup_material(which)?,
            &intended,
            &approval,
            &checker,
            &helpers,
        )
    })?;
    let preview = imported.summary();
    let summary = preview
        .current
        .as_ref()
        .ok_or(WalletError::RecoveryGuarded)?;
    need(
        imported.status() == "INACTIVE_IMPORT"
            && imported.later_account_count().is_none()
            && imported.captured_accounts().len() == 1
            && imported.captured_imports() == [receipt.clone()]
            && receipt.command.metadata.origin == origin
            && preview.accounts.is_empty()
            && preview.known_uncovered.len() == 1
            && summary.imports.len() == 1
            && summary.imports[0].receipt == receipt
            && preview == &approval,
    )?;
    println!(
        "S06_BACKUP_OPEN_PASS destination={name} inactive=true local_keys_denied=true derived_uncovered=1 imported=1 later_accounts=Unknown"
    );
    Ok(())
}
