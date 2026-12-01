//! Independent stopped-source and destination-only readback for the installed
//! wallet backup journey. Only the desktop performs capture, verify and stage.
use super::*;
use crate::{
    native_restore_staging::{CapturedAccountView, CapturedCatalogView, RestoreOrigin},
    native_session::{CopyRecordsView, OpeningMethod, PersonalRecordsView},
    pndr_recovery_kit::ArchiveWorkerPin,
};
use cec_disclosure::account_view::PinnedHelpers;
use cec_wallet_catalog::{Account, Expectation};
use std::io::BufReader;

pub(super) fn commitment(value: &impl Serialize) -> Result<String> {
    let encoded = Zeroizing::new(serde_json::to_vec(value).map_err(refused)?);
    Ok(hex::encode(hash(&encoded)))
}

pub(super) fn source_catalog(identity: &Expectation, account: &Account) -> CapturedCatalogView {
    CapturedCatalogView {
        generation: identity.generation,
        accounts: vec![CapturedAccountView {
            row: 0,
            label: account.label.clone(),
            archived: account.archived,
            account_index: account.path.account_index,
        }],
        imported_spending: 0,
        imported_viewing: 0,
    }
}

pub(super) fn record_capture(
    result: &mut Value,
    identity: &Expectation,
    catalog: &CapturedCatalogView,
    custody: &ProtectedSetup,
) -> Result<()> {
    result["capture_binding"] = json!(hex::encode(custody.setup_audit_capture_binding(identity)?));
    result["catalog_identity_sha256"] = json!(commitment(identity)?);
    result["catalog_sha256"] = json!(commitment(catalog)?);
    let personal = crate::native_session::restored_personal_view(&custody.personal_snapshot()?);
    result["personal"] = personal_report(&personal)?;
    Ok(())
}

pub(super) fn record_copies(result: &mut Value, observed: CopyRecordsView) -> Result<()> {
    let saved = observed
        .copies
        .iter()
        .filter(|copy| copy.ciphertext_digest.is_some())
        .count();
    let verified = observed
        .copies
        .iter()
        .filter(|copy| copy.last_success.is_some())
        .count();
    require(observed.copies.iter().all(|copy| {
        copy.body_version == 3
            && copy.enrolled_methods == [OpeningMethod::Password]
            && copy.ciphertext_digest.is_some() == copy.ciphertext_len.is_some()
            && !copy.independent_survival_established
            && !copy.restored
    }))?;
    let advice = if verified > 0 {
        "Verified"
    } else if saved > 0 {
        "Saved"
    } else if observed.postponed {
        "Postponed"
    } else {
        "Unknown"
    };
    result["backup"] = json!({
        "advice": advice,
        "saved": saved,
        "verified": verified,
        "observed": observed,
    });
    Ok(())
}

pub(super) fn record_local_state(
    result: &mut Value,
    network: &NativeNetwork,
    wallet: &NativeWallet,
    session: &Session,
    route: &AccountRoute,
) -> Result<()> {
    let grants = network.local_app_grants(wallet, session, route)?;
    let grant_digests: Vec<Id> = grants.iter().map(|grant| grant.digest).collect();
    let draft = network
        .working_draft(&network.token()?, route)?
        .map(|draft| -> Result<Value> {
            Ok(json!({
                "id": hex::encode(draft.id),
                "revision": hex::encode(draft.revision),
                "parent": draft.parent.map(hex::encode),
                "fields_sha256": commitment(&draft.fields)?,
                "selected_fee": draft.selected_fee,
            }))
        })
        .transpose()?;
    result["local_state"] = json!({
        "draft": draft,
        "app_grants": grants.len(),
        "app_grants_sha256": commitment(&grant_digests)?,
        "network_selector_revision": network.selected_snapshot_revision()?,
    });
    Ok(())
}

pub(super) fn historical_receiving(
    wallet: &NativeWallet,
    session: &Session,
    network: &NativeNetwork,
    route: &AccountRoute,
    owner: Id,
    clipboard: &[u8],
) -> Result<Value> {
    let details = wallet.acquire_receiving(session, network, route)?;
    details.publish(network, wallet, session, route, |view, package| {
        use crate::{
            native_receiving::PolicySource, native_share::authenticate_retained_complete_receiving,
        };
        let policy = match view.policy_validity {
            PolicyValidity::ValidAtObservedTime => "ValidAtObservedTime",
            PolicyValidity::Expired => "Expired",
            _ => return Err(WalletError::RecoveryGuarded),
        };
        require(
            view.original_setup == OriginalSetup::Completed
                && view.original_protection_retained
                && view.policy_source == PolicySource::OriginalEnrollment
                && view.destination == owner,
        )?;
        let delivery = DeliveryContext::new(
            view.network,
            view.configuration,
            view.profile,
            view.genesis,
            DeliveryPurpose::Delivery,
            1,
            1,
        )
        .map_err(refused)?;
        let bundle = authenticate_retained_complete_receiving(
            clipboard,
            ContactPublicKey::parse(view.contact_root).map_err(refused)?,
            &delivery,
            owner,
            view.observed_at,
        )
        .map_err(refused)?;
        require(package == Some(bundle.export()) && view.bundle_id == Some(bundle.bundle_id()))?;
        Ok(json!({
            "setup": "ReadyToReceive",
            "policy": policy,
            "bundle_id": hex::encode(bundle.bundle_id()),
            "control_hash": hex::encode(hash(clipboard)),
            "issued_at": view.issued_at,
            "valid_until": view.valid_until,
            "service_availability": "NotChecked",
            "receiver_endpoint": "NotEstablished",
        }))
    })?
}

fn personal_report(personal: &PersonalRecordsView) -> Result<Value> {
    Ok(json!({
        "summary": personal.summary,
        "selected_records_sha256": commitment(&personal.records)?,
    }))
}

fn parse_digest(raw: &str) -> Result<Id> {
    let mut digest = [0; 32];
    hex::decode_to_slice(raw, &mut digest).map_err(refused)?;
    require(digest != [0; 32] && hex::encode(digest) == raw)?;
    Ok(digest)
}

fn digest(name: &str) -> Result<Id> {
    parse_digest(&env::var(name).map_err(refused)?)
}

fn context() -> Result<[Id; 4]> {
    let raw = env::var("CEC_S24_AUDIT_CONTEXT").map_err(refused)?;
    let all: Vec<Id> = raw.split(',').map(parse_digest).collect::<Result<_>>()?;
    all.try_into().map_err(refused)
}

fn selected_files(directory: &Path) -> Result<Value> {
    fn visit(directory: &Path, digest: &mut Sha256) -> Result<usize> {
        let entries = fs::read_dir(directory)
            .map_err(refused)?
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(refused)?;
        let mut entries_with_names: Vec<_> = entries
            .into_iter()
            .map(|entry| (entry.file_name(), entry.path()))
            .collect();
        entries_with_names.sort_by(|(left, _), (right, _)| left.cmp(right));
        let mut files = 0;
        for (name, path) in entries_with_names {
            let metadata = path.symlink_metadata().map_err(refused)?;
            require(metadata.is_file() || metadata.is_dir())?;
            let name = name.as_encoded_bytes();
            digest.update(name.len().to_be_bytes());
            digest.update(name);
            digest.update(metadata.mode().to_be_bytes());
            if metadata.is_dir() {
                files += visit(&path, digest)?;
            } else {
                let mut content = Sha256::new();
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&path)
                    .map_err(refused)?;
                let bytes =
                    std::io::copy(&mut BufReader::new(file), &mut content).map_err(refused)?;
                require(bytes == metadata.len())?;
                digest.update(bytes.to_be_bytes());
                digest.update(content.finalize());
                files += 1;
            }
        }
        digest.update([0; std::mem::size_of::<usize>()]);
        Ok(files)
    }

    let mut digest = Sha256::new();
    digest.update(b"CEC-GUI-S24-DESTINATION-FILES-v1\0");
    let files = visit(directory, &mut digest)?;
    Ok(json!({"count": files, "sha256": hex::encode(digest.finalize())}))
}

fn audit_staged() -> Result<()> {
    let output = path("CEC_S24_AUDIT_OUTPUT")?;
    path_check(&output)?;
    let destination = path("CEC_S24_AUDIT_DESTINATION")?;
    path_check(&destination)?;
    setup::private_directory(&destination)?;
    let scratch = path("CEC_S24_AUDIT_SCRATCH")?;
    setup::private_directory(&scratch)?;

    let archive = path("CEC_S24_AUDIT_ARCHIVE")?;
    let archive_sha256 = digest("CEC_S24_AUDIT_ARCHIVE_SHA256")?;
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: archive,
            sha256: archive_sha256,
        },
        workspace: scratch,
    };
    let helpers = PinnedHelpers::pin(
        &path("CEC_S24_AUDIT_CRYPTO")?,
        digest("CEC_S24_AUDIT_CRYPTO_SHA256")?,
        &path("CEC_S24_AUDIT_SCOPES")?,
        digest("CEC_S24_AUDIT_SCOPES_SHA256")?,
    )
    .map_err(refused)?;

    let mut password = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(1025)
        .read_to_end(&mut password)
        .map_err(refused)?;
    require(!password.is_empty() && password.len() <= 1024)?;
    let bound_context = context()?;
    let original_files = selected_files(&destination)?;
    let (opening, slot) = RestoreOpening::begin_existing(&destination)?;
    let staged = opening
        .with_context(bound_context)?
        .open_password(slot, &password, &checker, &helpers)?;
    drop(password);

    let progress = staged.progress()?;
    require(
        progress.captured_metadata_readable
            && progress.activation_pending
            && !progress.current_catalog_established
            && !progress.later_inventory_known
            && !progress.pending_obligations_established
            && progress.recovery.is_none()
            && staged.policy_generation()? == 1
            && !staged.catalog_promotion_present()?,
    )?;
    let [row] = progress.rows.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    require(
        row.origin == RestoreOrigin::Derived
            && !row.financially_usable
            && !row.shared_current_dependencies_established,
    )?;
    let catalog = staged.captured_catalog()?;
    let intended = staged.captured_intended()?;
    let inventory = intended
        .current
        .as_ref()
        .ok_or(WalletError::RecoveryGuarded)?;
    let personal = staged.personal_records()?;
    require(intended.personal.as_ref().is_some_and(|expected| {
        expected.scope == intended.catalog.scope && expected.snapshot == personal.summary
    }))?;
    let result = json!({
        "status": "PASS",
        "capture_binding": hex::encode(inventory.root_binding),
        "catalog_identity_sha256": commitment(&intended.catalog)?,
        "catalog_sha256": commitment(&catalog)?,
        "context": bound_context.map(hex::encode),
        "personal": personal_report(&personal)?,
        "policy_generation": staged.policy_generation()?,
        "progress": progress,
        "source_identity": staged.source_identity()?,
        "destination_files": original_files,
    });
    drop(staged);
    require(selected_files(&destination)? == original_files)?;
    files::publish_new(&output, &encode::<Value>(&result)?)
}

#[test]
#[ignore = "explicit isolated S24 destination-only readback using its native factor"]
fn audit_destination() {
    audit_staged()
        .unwrap_or_else(|error| panic!("S24 independent destination readback refused: {error}"));
}
