//! S07's finite two-process test. Only the host transports QR images and the
//! outer saved file. Source and receiver custody live in disjoint namespaces.
use crate::{
    Result, WalletError,
    native_session::exchange_selected::{SelectedExchangeExpectation, SelectedExchangePreview},
    native_session::{
        ExchangeCheckers, ExchangePayload, ExchangePreview, ExchangeSource, LifecycleEvent,
        NativeWallet, Session, SessionTimers,
    },
    paired_exchange::{self, ExchangeKind, PairingConfirmation, PairingRequest},
    pndr_owner_setup::{self as setup, CreateWallet},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, MethodChange, ProtectedSetup, Protection},
    selected_spending::{
        self, SelectedSpendingExpected, SpendingTransferApproval, SpendingTransferBinding,
    },
    wallet_recovery_package::{OfflineChecker, files},
    wallet_w04_w05_s01b_native as base,
};
use cec_core::Id;
use cec_disclosure::account_view::PinnedHelpers;
use cec_wallet_catalog::{ImportedIdentity, ImportedOrigin, Receipt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, stdin},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const FLOOR: u64 = 112;
const RECEIVER_SLOT: u8 = 0x78;
const SOURCE_PASSWORD: &[u8] = b"S01B independent fixture password";
const PORT: &str = "/port";
const MAX_QR: usize = 704;

fn need(valid: bool) -> Result<()> {
    if valid {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

fn env(name: &str) -> Result<String> {
    std::env::var(name).map_err(|_| WalletError::Request)
}

fn wallet_id(directory: &Path) -> Result<Id> {
    cec_abci::local_custody::read_marker(directory)
        .map_err(|_| WalletError::Permissions)?
        .ok_or(WalletError::RecoveryGuarded)
}

fn port(name: &str) -> PathBuf {
    Path::new(PORT).join(name)
}

fn scan(name: &str) -> Result<String> {
    String::from_utf8(setup::read(&port(name), MAX_QR)?.to_vec()).map_err(|_| WalletError::Artifact)
}

fn save<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    files::publish_new(
        path,
        &serde_json::to_vec(value).map_err(|_| WalletError::Artifact)?,
    )
}

fn read<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<T> {
    serde_json::from_slice(&setup::read(path, 4096)?).map_err(|_| WalletError::Artifact)
}

fn current(slot: u8, password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: [slot; 16],
        password,
    }
}

fn verify_isolation(receiver: bool) -> Result<()> {
    need(
        unsafe { libc::getpid() } <= 2
            && !Path::new("/home").exists()
            && !Path::new("/run").exists(),
    )?;
    let host_pid = env("CEC_S07_HOST_PID")?
        .parse::<u32>()
        .map_err(|_| WalletError::Request)?;
    let host_net = env("CEC_S07_HOST_NET_NS")?
        .parse::<u64>()
        .map_err(|_| WalletError::Request)?;
    need(
        host_pid > 2
            && fs::metadata("/proc/self/ns/net")
                .map_err(|_| WalletError::Io)?
                .ino()
                != host_net,
    )?;
    let interfaces = fs::read_to_string("/proc/net/dev").map_err(|_| WalletError::Io)?;
    need(
        interfaces
            .lines()
            .skip(2)
            .all(|line| line.split(':').next().unwrap_or("").trim() == "lo"),
    )?;
    let descriptors: Vec<_> = fs::read_dir("/proc/self/fd")
        .map_err(|_| WalletError::Io)?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .collect();
    for fd in descriptors.into_iter().filter(|fd| *fd > 2) {
        need(unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1)?;
    }
    crate::protected_worker::require_tmpfs(Path::new("/scratch"))?;
    if receiver {
        let denied: Vec<String> =
            serde_json::from_str(&env("CEC_S07_DENIED")?).map_err(|_| WalletError::Request)?;
        need(!denied.is_empty() && denied.len() <= 16)?;
        for path in denied {
            need(path.starts_with('/'))?;
            for path in [
                path.clone(),
                format!("/proc/1/root{path}"),
                format!("/proc/{host_pid}/root{path}"),
            ] {
                need(fs::File::open(&path).is_err() && fs::read_dir(&path).is_err())?;
            }
        }
        need(!Path::new("/inputs/password").exists())?;
    }
    Ok(())
}

fn pinned_helpers() -> Result<(OfflineChecker, PinnedHelpers)> {
    let pin = |path: &str, variable: &str| -> Result<ArchiveWorkerPin> {
        let sha256 = hex::decode(env(variable)?)
            .map_err(|_| WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        Ok(ArchiveWorkerPin {
            path: PathBuf::from(path),
            sha256,
        })
    };
    let crypto = pin("/view-crypto", "CEC_S07_VIEW_CRYPTO_SHA256")?;
    let scopes = pin("/view-scopes", "CEC_S07_VIEW_SCOPES_SHA256")?;
    Ok((
        OfflineChecker {
            worker: pin("/check-helper", "CEC_S07_ARCHIVE_SHA256")?,
            workspace: PathBuf::from("/scratch"),
        },
        PinnedHelpers::pin(&crypto.path, crypto.sha256, &scopes.path, scopes.sha256)
            .map_err(|_| WalletError::Artifact)?,
    ))
}

fn check_scope(kind: ExchangeKind, scope: &ExchangePreview) -> Result<()> {
    match (kind, scope) {
        (
            ExchangeKind::SelectedSpending,
            ExchangePreview::Selected(SelectedExchangePreview::Spending { inventory, .. }),
        ) => need(
            inventory.original_roles == 8
                && inventory.same_owner_service_domains == 2
                && inventory.contact_recovery_pairs == 2,
        ),
        (
            ExchangeKind::SelectedViewing,
            ExchangePreview::Selected(SelectedExchangePreview::Viewing(view)),
        ) => need(view.deliveries.len() == 2 && view.scopes.len() == 4),
        (ExchangeKind::FullWallet, ExchangePreview::FullWallet(preview)) => need(
            preview.known_uncovered.len() == 1
                && preview
                    .current
                    .as_ref()
                    .is_some_and(|summary| summary.imports.len() == 1),
        ),
        _ => Err(WalletError::RecoveryGuarded),
    }
}

fn send<'a, 'b>(
    wallet: &NativeWallet,
    session: &Session,
    credential: impl Fn() -> Credential<'a>,
    source: impl Fn() -> ExchangeSource<'b>,
    resend: bool,
) -> Result<()> {
    let qr1 = scan("request.scan")?;
    let request = PairingRequest::from_qr(&qr1).map_err(|_| WalletError::Artifact)?;
    let destination = port("published.cec");
    let action = if resend {
        wallet.preview_exchange_resend(session, request.request_id, credential())?
    } else {
        wallet.preview_exchange_export(session, &qr1, &destination, source(), credential())?
    };
    check_scope(request.kind, &wallet.exchange_export_scope(&action)?)?;
    need(
        wallet
            .approve(session, action.authorization_preview())
            .is_err()
            && !destination.exists()
            && action.peer_request() == &request
            && wallet.exchange_export_destination(&action)? == destination,
    )?;
    if let ExchangeSource::Spending {
        request,
        checker,
        minimum_required_until,
    } = source()
    {
        let wrong_scope = ExchangeSource::Spending {
            request,
            checker,
            minimum_required_until: minimum_required_until + 1,
        };
        need(
            wallet
                .confirm_exchange_export(&action, wrong_scope, credential())
                .is_err()
                && !destination.exists(),
        )?;
    }
    let confirmation = if request.kind == ExchangeKind::FullWallet {
        wallet.confirm_exchange_export(&action, source(), credential())?
    } else {
        let grant =
            wallet.authorize_sensitive(session, action.authorization_preview(), credential())?;
        if resend {
            wallet.resend_exchange(&action, &grant, source(), credential())?
        } else {
            wallet.export_exchange(&action, &grant, source(), credential())?
        }
    };
    need(
        confirmation.kind == request.kind
            && confirmation.saved_digest
                == <Id>::from(Sha256::digest(files::read(
                    &destination,
                    paired_exchange::MAX_CARRIER_BYTES,
                )?)),
    )?;
    let name = if resend {
        "confirmation.resend.qr"
    } else {
        "confirmation.qr"
    };
    files::publish_new(&port(name), confirmation.to_qr().as_bytes())
}

fn source_peer(directory: &Path, kind: ExchangeKind, resend: bool) -> Result<()> {
    let id = wallet_id(directory)?;
    let password = if kind == ExchangeKind::FullWallet {
        setup::read(Path::new("/inputs/password"), 32)?
    } else {
        let saved = Path::new("/local-secret/password");
        if !resend {
            // The old setup-only fixture password is present in the test binary.
            // Rekey only this isolated clone, so the active source credential
            // never enters the receiver's filesystem or executable.
            let old = || current(0x53, SOURCE_PASSWORD);
            let mut custody = ProtectedSetup::open(directory, id, old())?;
            let fresh = Zeroizing::new(base::random());
            custody.change_method(
                base::random(),
                custody.generation(),
                old(),
                MethodChange::ReplacePassword {
                    slot: [0x53; 16],
                    password: fresh.as_slice(),
                },
            )?;
            drop(custody);
            need(ProtectedSetup::open(directory, id, old()).is_err())?;
            files::publish_new(saved, fresh.as_slice())?;
        }
        setup::read(saved, 32)?
    };
    need(password.len() == 32)?;
    let opening = NativeWallet::begin_open(directory, id)?;
    let (checker, helpers) = pinned_helpers()?;
    let request = CreateWallet {
        command_id: [0x51; 16],
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    match kind {
        ExchangeKind::SelectedSpending => {
            let credential = || current(0x53, &password);
            let (wallet, session) = opening.open_methods(credential())?;
            need(wallet.timers() == SessionTimers::default())?;
            send(
                &wallet,
                &session,
                credential,
                || ExchangeSource::Spending {
                    request: &request,
                    minimum_required_until: FLOOR,
                    checker: &checker,
                },
                resend,
            )?;
            need(wallet.close()?.is_none())
        }
        ExchangeKind::SelectedViewing => {
            // Reopen the original selected account from its retained signed
            // environment. Projection runs offline and starts no services.
            let credential = || current(0x53, &password);
            let roles: BTreeMap<String, base::Role> = serde_json::from_slice::<serde_json::Value>(
                &setup::read(Path::new("/source-roles"), 262144)?,
            )
            .map_err(|_| WalletError::Artifact)
            .and_then(|mut value| {
                serde_json::from_value(value["roles"].take()).map_err(|_| WalletError::Artifact)
            })?;
            let fixture = base::NativeFixture::load_existing(roles);
            need(
                fixture
                    .genesis
                    .ledger()
                    .staking()
                    .is_some_and(|staking| staking.config().epoch_blocks() == 5),
            )?;
            let env = fixture.environment();
            let custody = ProtectedSetup::open(directory, id, credential())?;
            let binding = custody.verifier_diagnostic_account_binding(&env)?;
            drop(custody);
            let (wallet, session) = opening.open(credential(), &binding, &request, &env)?;
            let settings = fixture.settings(wallet.selected(&session)?);
            send(
                &wallet,
                &session,
                credential,
                || ExchangeSource::Viewing {
                    request: &request,
                    env: &env,
                    settings: &settings,
                    history: &fixture.history_trust,
                    helpers: &helpers,
                },
                resend,
            )?;
            need(wallet.close()?.is_none())
        }
        ExchangeKind::FullWallet => {
            let credential = || current(0x62, &password);
            let (wallet, session) = opening.open_methods(credential())?;
            send(
                &wallet,
                &session,
                credential,
                || ExchangeSource::FullWallet {
                    own_original: None,
                    checker: &checker,
                    helpers: Some(&helpers),
                },
                resend,
            )?;
            need(wallet.close()?.is_none())
        }
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct ReceiverBefore {
    own: Id,
    allocation: Receipt,
    destination: Id,
    catalog: Id,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct FullReadback {
    exchange_receipt: Id,
    package_id: Id,
    inner_digest: Id,
}

fn catalog_digest(directory: &Path) -> Result<Id> {
    let bytes = fs::read(directory.join("catalog/catalog.enc")).map_err(|_| WalletError::Io)?;
    Ok(Sha256::digest(bytes).into())
}

fn material_count(directory: &Path) -> Result<usize> {
    match fs::read_dir(directory.join("imports")) {
        Ok(list) => {
            let mut count = 0;
            for entry in list {
                let entry = entry.map_err(|_| WalletError::Io)?;
                if entry.file_name().to_string_lossy().starts_with("material-")
                    && entry.file_type().map_err(|_| WalletError::Io)?.is_file()
                {
                    count += 1;
                }
            }
            Ok(count)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(_) => Err(WalletError::Io),
    }
}

fn refuse_candidates(
    wallet: &NativeWallet,
    session: &Session,
    request: &PairingRequest,
    qr2: &str,
    candidate: &Path,
) -> Result<()> {
    let confirmation = PairingConfirmation::from_qr(qr2).map_err(|_| WalletError::Artifact)?;
    let mut wrong_kind = confirmation.clone();
    wrong_kind.kind = ExchangeKind::SelectedViewing;
    let mut wrong_request = confirmation.clone();
    wrong_request.request_commitment[0] ^= 1;
    let mut wrong_expectation = confirmation.clone();
    wrong_expectation.expectation_commitment[0] ^= 1;
    for input in [
        request.to_qr(),
        "A".repeat(MAX_QR + 1),
        wrong_kind.to_qr(),
        wrong_request.to_qr(),
        wrong_expectation.to_qr(),
    ] {
        need(
            wallet
                .preview_exchange_import(session, &input, candidate)
                .is_err(),
        )?;
    }
    let bytes = files::read(candidate, paired_exchange::MAX_CARRIER_BYTES)?;
    let mut tampered = bytes.to_vec();
    let last = tampered.len().checked_sub(1).ok_or(WalletError::Artifact)?;
    tampered[last] ^= 1;
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    let substitute = paired_exchange::seal_carrier(request, [44; 32], 8, b"E", b"inner", None)
        .map_err(|_| WalletError::Artifact)?;
    for (name, replacement) in [
        ("tampered", tampered.as_slice()),
        ("truncated", &bytes[..last]),
        ("trailing", trailing.as_slice()),
        ("substitute", substitute.as_slice()),
    ] {
        let path = port(name);
        files::publish_new(&path, replacement)?;
        need(wallet.preview_exchange_import(session, qr2, &path).is_err())?;
    }

    // Even an independently scanned malformed offer cannot replace the
    // receiver's token/key. Match the file hash to exercise inner bindings.
    let mut wrong_token = request.clone();
    wrong_token.destination_token[0] ^= 1;
    let mut wrong_recipient = request.clone();
    wrong_recipient.recipient = age::x25519::Identity::generate().to_public();
    for (name, changed) in [
        ("wrong-token", wrong_token),
        ("wrong-recipient", wrong_recipient),
    ] {
        let carrier = paired_exchange::seal_carrier(&changed, [44; 32], 8, b"E", b"inner", None)
            .map_err(|_| WalletError::Artifact)?;
        let bound = PairingConfirmation::for_saved(request, [44; 32], 8, b"E", &carrier)
            .map_err(|_| WalletError::Artifact)?;
        let path = port(name);
        files::publish_new(&path, &carrier)?;
        need(
            wallet
                .preview_exchange_import(session, &bound.to_qr(), &path)
                .is_err(),
        )?;
    }
    Ok(())
}

fn lifecycle_probe<'a>(
    wallet: &NativeWallet,
    session: &Session,
    credential: impl Fn() -> Credential<'a>,
    checks: impl Fn() -> ExchangeCheckers<'a>,
) -> Result<()> {
    for phase in ["expiry", "lock"] {
        let request = wallet.create_exchange_request(
            session,
            ExchangeKind::SelectedSpending,
            credential(),
        )?;
        let expected = SelectedExchangeExpectation::Spending(SpendingTransferApproval {
            binding: SpendingTransferBinding {
                request_id: request.request_id,
                source: [1; 32],
                source_generation: 7,
                recipient: selected_spending::recipient_digest(&request.recipient),
                destination: request.destination_token,
            },
            expected: SelectedSpendingExpected {
                identity: ImportedIdentity {
                    owner: [2; 32],
                    network: [3; 32],
                    configuration: [4; 32],
                    profile: [5; 32],
                    genesis: [6; 32],
                },
                authority_digest: [7; 32],
                minimum_required_until: FLOOR,
            },
        })
        .encode()?;
        // Lifecycle probe exercises only the offered-scope stage. Nothing
        // attempts to interpret this placeholder as real spending material.
        let carrier =
            paired_exchange::seal_carrier(&request, [1; 32], 7, &expected, b"unused", None)
                .map_err(|_| WalletError::Artifact)?;
        let confirmation =
            PairingConfirmation::for_saved(&request, [1; 32], 7, &expected, &carrier)
                .map_err(|_| WalletError::Artifact)?;
        let path = port(phase);
        files::publish_new(&path, &carrier)?;
        let qr2 = confirmation.to_qr();
        let action = wallet.preview_exchange_import(session, &qr2, &path)?;
        check_scope(request.kind, wallet.exchange_import_scope(&action)?)?;
        if phase == "expiry" {
            wallet.expire_exchange_pairing();
        } else {
            need(
                wallet
                    .lifecycle_handle()
                    .notify(LifecycleEvent::ManualLock)?,
            )?;
            files::publish_new(&port("locked-request.qr"), request.to_qr().as_bytes())?;
            files::publish_new(&port("locked-confirmation.qr"), qr2.as_bytes())?;
        }
        need(
            wallet
                .preview_exchange_import(session, &qr2, &path)
                .is_err()
                && wallet
                    .confirm_exchange_import(&action, credential(), checks())
                    .is_err()
                && wallet
                    .preview_exchange_reconcile(session, request.request_id, &path, credential())
                    .is_err(),
        )?;
        if phase == "expiry" {
            wallet.cancel_exchange(session)?;
        }
    }
    Ok(())
}

fn reopen_peer(directory: &Path, full: bool) -> Result<()> {
    let password = setup::read(Path::new("/local-secret/password"), 32)?;
    let credential = || current(RECEIVER_SLOT, &password);
    let (wallet, session) =
        NativeWallet::begin_open(directory, wallet_id(directory)?)?.open_methods(credential())?;
    if full {
        need(!port("offer.cec").exists())?;
        let request =
            PairingRequest::from_qr(&scan("request.qr")?).map_err(|_| WalletError::Artifact)?;
        let action = wallet.preview_exchange_reopen(&session, request.request_id, credential())?;
        let (checker, helpers) = pinned_helpers()?;
        let checks = || ExchangeCheckers {
            checker: &checker,
            helpers: Some(&helpers),
        };
        wallet.lock_next_exchange_after_import();
        let locked = wallet.confirm_exchange_import(&action, credential(), checks())?;
        need(
            !wallet.interaction_status().active
                && wallet.exchange_result_payload(&locked).is_err()
                && read::<FullReadback>(&port("full-readback"))?.exchange_receipt
                    == locked.receipt().receipt_id,
        )?;
        need(wallet.close()?.is_none())?;
        let (wallet, session) = NativeWallet::begin_open(directory, wallet_id(directory)?)?
            .open_methods(credential())?;
        let action = wallet.preview_exchange_reopen(&session, request.request_id, credential())?;
        let result = wallet.confirm_exchange_import(&action, credential(), checks())?;
        let ExchangePayload::FullWallet(reopened) = wallet.exchange_result_payload(&result)? else {
            return Err(WalletError::RecoveryGuarded);
        };
        let before: ReceiverBefore = read(&port("receiver-before"))?;
        need(
            read::<FullReadback>(&port("full-readback"))?
                == FullReadback {
                    exchange_receipt: result.receipt().receipt_id,
                    package_id: reopened.package_id(),
                    inner_digest: reopened.ciphertext_digest(),
                }
                && catalog_digest(directory)? == before.catalog
                && material_count(directory)? == 0,
        )?;
        return need(wallet.close()?.is_none());
    } else {
        let request = PairingRequest::from_qr(&scan("locked-request.qr")?)
            .map_err(|_| WalletError::Artifact)?;
        let qr2 = scan("locked-confirmation.qr")?;
        let catalog: Id = read(&port("receiver-admitted-catalog"))?;
        need(
            wallet
                .preview_exchange_import(&session, &qr2, &port("lock"))
                .is_err()
                && wallet
                    .preview_exchange_reconcile(
                        &session,
                        request.request_id,
                        &port("lock"),
                        credential(),
                    )
                    .is_err()
                && catalog_digest(directory)? == catalog
                && material_count(directory)? == 1,
        )?;
    }
    need(wallet.close()?.is_none())
}

fn receive_peer(directory: &Path, kind: ExchangeKind, reconcile: bool) -> Result<()> {
    let password_file = Path::new("/local-secret/password");
    if !reconcile {
        files::publish_new(password_file, &Zeroizing::new(base::random())[..])?;
    }
    let password = setup::read(password_file, 32)?;
    need(password.len() == 32)?;
    let credential = || current(RECEIVER_SLOT, &password);
    let id = if reconcile {
        wallet_id(directory)?
    } else {
        base::random()
    };
    let (checker, helpers) = pinned_helpers()?;
    let checks = || ExchangeCheckers {
        checker: &checker,
        helpers: Some(&helpers),
    };
    let mut custody = if reconcile {
        ProtectedSetup::open(directory, id, credential())?
    } else {
        ProtectedSetup::create(
            directory,
            id,
            Protection::Password {
                slot: [RECEIVER_SLOT; 16],
                password: &password,
            },
            base::random(),
            base::random(),
            "S07 receiver private allocation",
        )?
    };
    let (own, allocation) = custody.allocate_private_initial(credential())?;
    let destination = custody.import_destination()?;
    let ordinary_recipient = if kind == ExchangeKind::SelectedSpending {
        Some(custody.import_recipient(credential())?)
    } else {
        None
    };
    let before = if reconcile {
        let before: ReceiverBefore = read(&port("receiver-before"))?;
        need(
            before.own == own
                && before.allocation == allocation
                && before.destination == destination,
        )?;
        before
    } else {
        need(material_count(directory)? == 0)?;
        let before = ReceiverBefore {
            own,
            allocation,
            destination,
            catalog: catalog_digest(directory)?,
        };
        save(&port("receiver-before"), &before)?;
        before
    };
    drop(custody);

    let (wallet, session) = NativeWallet::begin_open(directory, id)?.open_methods(credential())?;
    need(wallet.timers() == SessionTimers::default())?;
    let candidate = port("offer.cec");
    let result = if reconcile {
        let request =
            PairingRequest::from_qr(&scan("request.qr")?).map_err(|_| WalletError::Artifact)?;
        let expected: Id = read(&port("receiver-admitted-catalog"))?;
        need(catalog_digest(directory)? == expected && material_count(directory)? == 1)?;
        let resend = scan("confirmation.resend.scan")?;
        need(
            resend == scan("confirmation.scan")?
                && wallet
                    .preview_exchange_import(&session, &resend, &candidate)
                    .is_err()
                && wallet
                    .preview_exchange_reconcile(
                        &session,
                        request.request_id,
                        &port("tampered"),
                        credential(),
                    )
                    .is_err()
                && wallet
                    .preview_exchange_reconcile(&session, base::random(), &candidate, credential())
                    .is_err(),
        )?;
        let action = wallet.preview_exchange_reconcile(
            &session,
            request.request_id,
            &candidate,
            credential(),
        )?;
        let result = wallet.confirm_exchange_import(&action, credential(), checks())?;
        let receipt = result.receipt();
        let duplicate = wallet.preview_exchange_reconcile(
            &session,
            request.request_id,
            &candidate,
            credential(),
        )?;
        let grant = wallet.authorize_sensitive(
            &session,
            duplicate.authorization_preview(),
            credential(),
        )?;
        let repeated = wallet.import_exchange(&duplicate, &grant, credential(), checks())?;
        need(
            repeated.receipt() == receipt
                && wallet
                    .import_exchange(&duplicate, &grant, credential(), checks())
                    .is_err()
                && catalog_digest(directory)? == expected
                && material_count(directory)? == 1,
        )?;
        result
    } else {
        let request = wallet.create_exchange_request(&session, kind, credential())?;
        need(
            request.destination_token != before.destination
                && ordinary_recipient
                    .as_ref()
                    .is_none_or(|ordinary| ordinary != &request.recipient),
        )?;
        let qr1 = request.to_qr();
        let raw = qr1.as_bytes();
        for secret in [
            &before.own,
            &before.destination,
            &before.allocation.command.scope.root_ref,
        ] {
            need(
                !raw.windows(64)
                    .any(|window| window == hex::encode(secret).as_bytes()),
            )?;
        }
        files::publish_new(&port("request.qr"), raw)?;
        let mut step = [0; 3];
        stdin()
            .lock()
            .read_exact(&mut step)
            .map_err(|_| WalletError::Io)?;
        need(&step == b"go\n")?;
        let qr2 = scan("confirmation.scan")?;
        if kind == ExchangeKind::SelectedSpending {
            refuse_candidates(&wallet, &session, &request, &qr2, &candidate)?;
        }
        let action = wallet.preview_exchange_import(&session, &qr2, &candidate)?;
        check_scope(kind, wallet.exchange_import_scope(&action)?)?;
        need(
            wallet
                .approve(&session, action.authorization_preview())
                .is_err()
                && wallet
                    .authorize_sensitive(
                        &session,
                        action.authorization_preview(),
                        current(RECEIVER_SLOT, b"wrong-current"),
                    )
                    .is_err()
                && material_count(directory)? == 0
                && catalog_digest(directory)? == before.catalog,
        )?;
        if kind == ExchangeKind::SelectedSpending {
            NativeWallet::fail_next_exchange_after_import();
            need(matches!(
                wallet.confirm_exchange_import(&action, credential(), checks()),
                Err(WalletError::PersistenceUncertain)
            ))?;
            let admitted_catalog = catalog_digest(directory)?;
            need(admitted_catalog != before.catalog && material_count(directory)? == 1)?;
            save(&port("receiver-admitted-catalog"), &admitted_catalog)?;
            return need(wallet.close()?.is_none());
        }
        wallet.confirm_exchange_import(&action, credential(), checks())?
    };
    let (wallet, session, result) = if kind == ExchangeKind::SelectedViewing
        && wallet.exchange_result_payload(&result).is_err()
    {
        // A first selected import advances the custody-held Catalog floor.
        // Reauthenticate the same completed result in the new generation.
        let receipt = result.receipt().clone();
        need(wallet.close()?.is_none())?;
        let (fresh, session) =
            NativeWallet::begin_open(directory, id)?.open_methods(credential())?;
        let action = fresh.preview_exchange_reconcile(
            &session,
            receipt.request_id,
            &candidate,
            credential(),
        )?;
        let reopened = fresh.confirm_exchange_import(&action, credential(), checks())?;
        need(reopened.receipt() == &receipt)?;
        (fresh, session, reopened)
    } else {
        (wallet, session, result)
    };
    match (kind, wallet.exchange_result_payload(&result)?) {
        (ExchangeKind::SelectedSpending, ExchangePayload::Spending(spending)) => {
            let receipt = spending.receipt();
            need(
                spending.status() == "INACTIVE_IMPORT"
                    && receipt.command.metadata.origin == ImportedOrigin::Spending
                    && receipt.command.metadata.identity.owner != before.own
                    && receipt.generation == before.allocation.generation + 1
                    && material_count(directory)? == 1,
            )?;
        }
        (ExchangeKind::SelectedViewing, ExchangePayload::Viewing(viewing)) => {
            let receipt = viewing.receipt();
            need(
                viewing.status() == "INACTIVE_IMPORT"
                    && receipt.command.metadata.origin == ImportedOrigin::Viewing
                    && receipt.command.metadata.identity.owner != before.own
                    && receipt.generation == before.allocation.generation + 1
                    && viewing.delivery_inventory().len() == 2
                    && !viewing.scope_inventory().is_empty()
                    && material_count(directory)? == 1,
            )?;
        }
        (ExchangeKind::FullWallet, ExchangePayload::FullWallet(full)) => {
            let summary = full.summary();
            need(
                full.status() == "INACTIVE_IMPORT"
                    && full.captured_imports().len() == 1
                    && full.captured_imports()[0].command.metadata.origin
                        == ImportedOrigin::Spending
                    && summary.known_uncovered.len() == 1
                    && full.later_account_count().is_none()
                    && material_count(directory)? == 0
                    && catalog_digest(directory)? == before.catalog,
            )?;
            save(
                &port("full-readback"),
                &FullReadback {
                    exchange_receipt: result.receipt().receipt_id,
                    package_id: full.package_id(),
                    inner_digest: full.ciphertext_digest(),
                },
            )?;
        }
        _ => return Err(WalletError::RecoveryGuarded),
    }
    need(
        result.receipt().carrier_digest
            == <Id>::from(Sha256::digest(files::read(
                &candidate,
                paired_exchange::MAX_CARRIER_BYTES,
            )?)),
    )?;
    if reconcile {
        lifecycle_probe(&wallet, &session, credential, checks)?;
    }
    need(wallet.close()?.is_none())?;
    let mut custody = ProtectedSetup::open(directory, id, credential())?;
    need(
        custody.allocate_private_initial(credential())? == (before.own, before.allocation)
            && custody.import_destination()? == before.destination,
    )
}

#[test]
#[ignore = "explicit S07 empty-filesystem two-peer controller required"]
fn isolated_exchange_peer() -> Result<()> {
    let phase = env("CEC_S07_PHASE")?;
    let name = env("CEC_S07_KIND")?;
    let kind = match name.as_str() {
        "spend" => ExchangeKind::SelectedSpending,
        "view" => ExchangeKind::SelectedViewing,
        "full" => ExchangeKind::FullWallet,
        _ => return Err(WalletError::Request),
    };
    let directory = PathBuf::from(env("CEC_S07_WALLET")?);
    verify_isolation(matches!(
        phase.as_str(),
        "receive" | "reconcile" | "reopen-full" | "reopen-unadmitted"
    ))?;
    match phase.as_str() {
        "send" => source_peer(&directory, kind, false)?,
        "resend" => source_peer(&directory, kind, true)?,
        "receive" => receive_peer(&directory, kind, false)?,
        "reconcile" => receive_peer(&directory, kind, true)?,
        "reopen-full" => reopen_peer(&directory, true)?,
        "reopen-unadmitted" => reopen_peer(&directory, false)?,
        _ => return Err(WalletError::Request),
    }
    println!("S07_PEER_PASS phase={phase} kind={name}");
    Ok(())
}
