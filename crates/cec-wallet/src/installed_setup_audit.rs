//! Independent readback of one stopped ordinary Linux onboarding installation.
use super::*;
use crate::{
    installed_setup::InstalledSetup,
    native_network::{
        DraftFormat, ServicePurpose, ServiceRouteStatus, ServiceRoutes, ServiceTransport,
        local_apps,
    },
    native_share::verify_complete_receiving,
};
use cec_crypto::{
    pndr_contacts::ContactPublicKey,
    pndr_nd1::{Context as DeliveryContext, Purpose as DeliveryPurpose},
};
use serde_json::{Value, json};
use std::{env, io::Read};
use zeroize::Zeroizing;

#[path = "installed_setup_audit/s24.rs"]
mod s24;

const SLOT: [u8; 16] = *b"CECGUI-S13-PASS!";
const MAX_KIT: usize = 3 * 1024 * 1024 + OVERHEAD;

fn path(name: &str) -> Result<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .ok_or(WalletError::Request)
}

fn retained_setup(setup: &NativeSetup, custody: &ProtectedSetup) -> Result<Record> {
    let key = custody.exchange_record_key()?;
    let _lease = setup.lease(&key, false)?;
    let mut previous: Option<Record> = None;
    let mut ended = false;
    for revision in 0..MAX_REVISIONS {
        let path = setup.record_path(&key, revision);
        let selected = setup.selected_path(&key, revision);
        if !files::exists(&path)? {
            require(!files::exists(&selected)?)?;
            ended = true;
            continue;
        }
        require(!ended)?;
        let record = setup.read_record(&key, revision)?;
        let parent = previous.as_ref().map(encode).transpose()?;
        require(record.parent == parent.as_deref().map(hash))?;
        require(files::read(&selected, 32)?.as_slice() == hash(&encode(&record)?))?;
        previous = Some(record);
    }
    previous.ok_or(WalletError::RecoveryGuarded)
}

fn method_audit(cut: &str, custody: &ProtectedSetup, password: &[u8]) -> Result<Option<Value>> {
    let mode = match env::var("CEC_S14_AUDIT_METHOD") {
        Ok(mode) => mode,
        Err(env::VarError::NotPresent) if cut != "method" => return Ok(None),
        Err(error) => return Err(refused(error)),
    };
    require(matches!(cut, "complete" | "method" | "cold"))?;
    let replacement = match mode.as_str() {
        "baseline" if cut == "complete" => false,
        "replacement" => true,
        _ => return Err(WalletError::Request),
    };
    let selected = custody.setup_audit_selected_password(SLOT, replacement.then_some(password))?;
    if replacement {
        let base: u64 = env::var("CEC_S14_AUDIT_REPLACEMENT_BASE")
            .map_err(refused)?
            .parse()
            .map_err(refused)?;
        require(
            selected.base_generation == base
                && Some(selected.generation) == base.checked_add(1)
                && selected.mutation_id != [0; 32],
        )?;
        match env::var("CEC_S14_AUDIT_REPLACEMENT_ID") {
            Ok(id) => require(hex::encode(selected.mutation_id) == id)?,
            Err(env::VarError::NotPresent) => (),
            Err(error) => return Err(refused(error)),
        }
    }
    Ok(Some(json!({
        "generation": selected.generation,
        "base_generation": selected.base_generation,
        "mutation_id": hex::encode(selected.mutation_id),
        "password_slot": hex::encode(selected.password_slot),
        "slot_count": selected.slot_count,
        "current_sha256": hex::encode(selected.current_sha256),
    })))
}

fn local_apps_audit(
    network: &NativeNetwork,
    wallet: &NativeWallet,
    session: &Session,
    route: &AccountRoute,
) -> Result<Value> {
    let grants = network.local_app_grants(wallet, session, route)?;
    let mut grant_rows = Vec::with_capacity(grants.len());
    for grant in grants {
        grant_rows.push(json!({
            "label": grant.label, "fingerprint": hex::encode(grant.fingerprint),
            "scope": hex::encode(grant.scope), "generation": hex::encode(grant.generation),
            "digest": hex::encode(grant.digest), "revoked": grant.revoked,
            "permissions": {"ready": grant.permissions.ready,
                            "status": grant.permissions.read_own_draft,
                            "create": grant.permissions.create_draft},
        }));
    }
    let draft = network.working_draft(&network.token()?, route)?;
    let draft = match draft {
        None => Value::Null,
        Some(draft) => {
            let [row] = draft.fields.rows.as_slice() else {
                return Err(WalletError::RecoveryGuarded);
            };
            let source = draft.app_source.ok_or(WalletError::RecoveryGuarded)?;
            require(
                matches!(draft.format, DraftFormat::ExternalApp) && draft.selected_fee.is_none(),
            )?;
            let request = local_apps::Request::CreateDraft {
                request_id: source.request_id,
                receiver: row.input.clone(),
                asset: hex::decode(&row.payment.asset_hex)
                    .map_err(refused)?
                    .try_into()
                    .map_err(refused)?,
                atoms: row.payment.amount,
            };
            require(
                local_apps::request_digest(&request).map_err(refused)? == source.request_digest,
            )?;
            json!({
                "id": hex::encode(draft.id), "revision": hex::encode(draft.revision),
                "parent": draft.parent.map(hex::encode), "recipient": row.payment.root_hex,
                "receiver_sha256": hex::encode(hash(&row.input)), "asset": row.payment.asset_hex,
                "atoms": row.payment.amount.to_string(), "fee": draft.selected_fee,
                "source": {"label": source.label, "fingerprint": hex::encode(source.fingerprint),
                           "request_id": hex::encode(source.request_id),
                           "request_digest": hex::encode(source.request_digest),
                           "grant_generation": hex::encode(source.grant_generation),
                           "permission_revoked": source.permission_revoked},
            })
        }
    };
    Ok(json!({"grants": grant_rows, "draft": draft}))
}

fn service_route_audit(
    network: &mut NativeNetwork,
    wallet: &NativeWallet,
    session: &Session,
    account: &AccountRoute,
) -> Result<Value> {
    // Exclude all launcher or service configuration. Only the authenticated
    // stopped selector can provide a saved route identity in this audit.
    let catalog = ServiceRoutes::new(None, Vec::new())?;
    network.bind_service_routes(&catalog)?;
    let view = network.service_route(
        wallet,
        session,
        account,
        &catalog,
        ServicePurpose::PublicHistory,
    )?;
    let transport = match (view.selection, view.status, view.transport) {
        (None, ServiceRouteStatus::NoQualifiedDefault, ServiceTransport::Direct) => {
            "default-direct"
        }
        (Some(_), ServiceRouteStatus::SavedRouteUnavailable, ServiceTransport::Direct) => "direct",
        (Some(_), ServiceRouteStatus::SavedRouteUnavailable, ServiceTransport::TorRequired) => {
            "tor-required"
        }
        _ => return Err(WalletError::RecoveryGuarded),
    };
    Ok(json!({
        "transport": transport,
        "selected_route_id": view.selection.map(hex::encode),
        "protected_selector_revision": network.selected_snapshot_revision()?,
    }))
}

fn audit() -> Result<()> {
    let selected_sha = env::var("CEC_S13_AUDIT_INSTALLATION_SHA256").map_err(refused)?;
    let selected_sha: Id = hex::decode(selected_sha)
        .map_err(refused)?
        .try_into()
        .map_err(refused)?;
    let installation = InstalledSetup::load(&path("CEC_S13_AUDIT_INSTALLATION")?, selected_sha)?;
    let output = path("CEC_S13_AUDIT_OUTPUT")?;
    let cut = env::var("CEC_S13_AUDIT_CUT").map_err(refused)?;
    let locator = installation
        .installation_directory()
        .join("onboarding-intent");
    let destination = installation.owner_directory();
    let env = installation.environment();
    let context = AccountContext::from_setup(&env);
    let mut result = json!({
        "status":"PASS", "cut":cut,
        "installation_sha256":hex::encode(selected_sha),
        "context": {
            "network":hex::encode(context.network), "configuration":hex::encode(context.configuration),
            "profile":hex::encode(context.profile), "genesis":hex::encode(context.genesis),
        },
        "signed_installation_history_height":10,
        "signed_installation_history_committed_payments":0,
    });
    path_check(&output)?;
    if cut == "empty" {
        require(!files::exists(destination)? && !files::exists(&locator)?)?;
        require(
            fs::read_dir(installation.installation_directory())
                .map_err(refused)?
                .next()
                .is_none(),
        )?;
        result["protected_owner_roots"] = json!(0);
        result["derived_accounts"] = json!(0);
        return files::publish_new(&output, &encode(&result)?);
    }
    require(matches!(
        cut.as_str(),
        "root"
            | "allocated"
            | "enrolled"
            | "complete"
            | "method"
            | "cold"
            | "apps-baseline"
            | "apps-observe"
            | "s17-route"
            | "s24-source"
    ))?;
    let app_audit = matches!(cut.as_str(), "apps-baseline" | "apps-observe" | "s17-route");
    let backup_audit = cut == "s24-source";
    let mut password = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(1025)
        .read_to_end(&mut password)
        .map_err(refused)?;
    require(!password.is_empty() && password.len() <= 1024)?;
    let current = || Credential::Password {
        slot: SLOT,
        password: &password,
    };
    let mut setup =
        NativeSetup::open_password_create(&locator, destination, SLOT, context, selected_sha)?;
    require(setup.create_attempted()?)?;
    let vault = setup.intent.vault;
    let custody = ProtectedSetup::open(destination, vault, current())?;
    let owner = setup.public_owner(&custody)?;
    let method_security = method_audit(&cut, &custody, &password)?;
    let anchor = custody.onboarding_anchor()?;
    let original = setup.intent.digest()?;
    let record = if anchor == Some(original) {
        Some(retained_setup(&setup, &custody)?)
    } else {
        // The owner can commit just before the setup reference is anchored.
        // A stopped root-only cut can authenticate it without repairing it.
        require(anchor.is_none() && cut == "root")?;
        None
    };
    let scope = custody.recovery_scope()?;
    let census = custody.retained_recovery_facts()?;
    require(census.imports.is_empty())?;
    result["protected_owner_roots"] = json!(1);
    result["derived_accounts"] = json!(census.accounts.len());
    result["setup_id"] = json!(hex::encode(setup.intent.id));
    result["setup_intent_digest"] = json!(hex::encode(original));
    result["vault_id"] = json!(hex::encode(vault));
    result["catalog_scope"] = json!(hex::encode(scope.authority_binding()));
    result["nam_owner"] = json!(hex::encode(owner));
    result["setup_stage"] = record
        .as_ref()
        .map_or(json!("RootCommitted"), |record| json!(record.stage));
    let (command_id, backend_id) = setup.created_route_ids()?;
    result["native_create_command"] = json!(hex::encode(command_id));
    result["native_backend_id"] = json!(hex::encode(backend_id));
    if cut == "root" && census.accounts.is_empty() {
        require(
            record
                .as_ref()
                .is_none_or(|record| record.allocation.is_none()),
        )?;
        require(!files::exists(&destination.join("catalog"))?)?;
        return files::publish_new(&output, &encode(&result)?);
    }
    let record = record.ok_or(WalletError::RecoveryGuarded)?;
    let has_method_audit = method_security.is_some();
    if let Some(method_security) = method_security {
        result["method_security"] = method_security;
    }
    if has_method_audit || app_audit || backup_audit {
        result["setup_record_sha256"] = json!(hex::encode(hash(&encode(&record)?)));
    }
    if app_audit || backup_audit {
        let password = custody.setup_audit_selected_password(SLOT, None)?;
        result["protected_current_sha256"] = json!(hex::encode(password.current_sha256));
    }
    let [(account, receipt)] = census.accounts.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    let digest = hash(&serde_json::to_vec(receipt).map_err(refused)?);
    require(
        census.derived_owners.as_slice() == [(account.path, owner)]
            && receipt.path == account.path
            && account.path.account_index == 0
            && receipt.command.request_id == setup.intent.allocation.unwrap()
            && receipt.command.scope == scope
            && record.allocation == Some(digest)
            && record.owner == Some(owner),
    )?;
    result["allocation_command"] = json!(hex::encode(receipt.command.request_id));
    result["allocation_receipt"] = json!(hex::encode(digest));
    result["allocation_index"] = json!(account.path.account_index);
    result["catalog_generation"] = json!(
        census
            .identity
            .as_ref()
            .ok_or(WalletError::Artifact)?
            .generation
    );
    if matches!(cut.as_str(), "root" | "allocated") {
        require(!files::exists(&destination.join("account"))?)?;
        return files::publish_new(&output, &encode(&result)?);
    }

    let binding = installation.account_binding(backend_id);
    let request = setup::CreateWallet {
        command_id,
        directory: destination.join("account"),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    let expected = if cut == "enrolled" {
        Stage::Enrolled
    } else {
        Stage::Receiving
    };
    require(record.stage == expected && !record.pending && !record.paused)?;
    if expected == Stage::Receiving {
        require(custody.setup_audit_local_views_initialized()?)?;
    }
    require(
        census
            .contexts
            .as_slice()
            .first()
            .is_some_and(|(path, tuple, _)| {
                *path == account.path
                    && *tuple
                        == [
                            context.network,
                            context.configuration,
                            context.profile,
                            context.genesis,
                        ]
            }),
    )?;
    setup.record = Some(record);
    setup.check_context(&request, &env, owner)?;
    if cut == "method" {
        return files::publish_new(&output, &encode(&result)?);
    }
    let route = AccountRoute::authenticate(&custody, &binding)?;
    if backup_audit {
        let identity = census.identity.as_ref().ok_or(WalletError::Artifact)?;
        let catalog = s24::source_catalog(identity, account);
        s24::record_capture(&mut result, identity, &catalog, &custody)?;
        result["retained_obligations_sha256"] = json!(s24::commitment(&census.obligations)?);
    }
    drop(custody);
    let (mut wallet, session) =
        NativeWallet::begin_open(destination, vault)?.open(current(), &binding, &request, &env)?;
    if cut == "enrolled" {
        let selected = wallet.selected(&session)?;
        require(selected.public_owner()? == owner)?;
        let original_hash = hash(&selected.original()?.0);
        let admission = [selected_sha, owner, original_hash].concat();
        result["enrolled_identity_sha256"] = json!(hex::encode(original_hash));
        result["provider_admission_request_sha256"] = json!(hex::encode(hash(&admission)));
        require(wallet.close()?.is_none())?;
        return files::publish_new(&output, &encode(&result)?);
    }
    let copies = wallet.open_copy_records(&session, current())?;
    let observed = wallet.copy_list(&session, &copies)?;
    if backup_audit {
        s24::record_copies(&mut result, observed)?;
    } else {
        require(
            observed.postponed
                && observed.copies.is_empty()
                && observed.pending_operation.is_none(),
        )?;
        result["backup"] = json!({"advice":"Postponed","saved":0,"verified":0});
    }
    let configuration = NetworkConfiguration::new_isolated(
        context.network,
        "Isolated CEC network".to_owned(),
        context,
    )?;
    let mut network =
        NativeNetwork::open_saved(destination, vault, current(), configuration, None)?;
    network.attach_native(&wallet, &session)?;
    let selected = wallet.selected(&session)?;
    if !backup_audit {
        installation.existing_protection(&wallet, &session)?;
    }
    if has_method_audit || app_audit || backup_audit {
        result["enrolled_identity_sha256"] = json!(hex::encode(hash(&selected.original()?.0)));
        result["saved_recovery_binding"] = json!(hex::encode(selected.saved_recovery_binding()?));
    }
    if app_audit {
        result["local_apps"] = local_apps_audit(&network, &wallet, &session, &route)?;
    }
    if cut == "s17-route" {
        result["service_route"] = service_route_audit(&mut network, &wallet, &session, &route)?;
    }
    if cut == "apps-baseline" {
        let receiver = path("CEC_S15_AUDIT_RECEIVER")?;
        path_check(&receiver)?;
        let details = wallet.acquire_receiving(&session, &network, &route)?;
        let (data, package) = details.publish(&network, &wallet, &session, &route, |view, package| {
            let package = package.ok_or(WalletError::RecoveryGuarded)?;
            require(view.original_setup == OriginalSetup::Completed
                && view.original_protection_retained
                && view.policy_validity == PolicyValidity::ValidAtObservedTime
                && view.destination == owner)?;
            let binding = json!({
                "recipient": hex::encode(view.contact_root), "bundle_id": view.bundle_id.map(hex::encode),
                "sha256": hex::encode(hash(package)), "issued_at": view.issued_at,
                "valid_until": view.valid_until, "observed_at": view.observed_at,
            });
            Ok::<_, WalletError>((binding, package.to_vec()))
        })??;
        files::publish_new(&receiver, &package)?;
        result["receiving"] = data;
    } else if backup_audit {
        // The stopped source has no provider route. The owning historical
        // receiving check authenticates the original protection and kit/card.
        let clipboard = files::read(
            &path("CEC_S13_AUDIT_CLIPBOARD")?,
            crate::native_share::MAX_COMPLETE_BYTES,
        )?;
        result["receiving"] =
            s24::historical_receiving(&wallet, &session, &network, &route, owner, &clipboard)?;
        s24::record_local_state(&mut result, &network, &wallet, &session, &route)?;
    } else if !app_audit {
        let details = wallet.acquire_receiving(&session, &network, &route)?;
        let clipboard = files::read(
            &path("CEC_S13_AUDIT_CLIPBOARD")?,
            crate::native_share::MAX_COMPLETE_BYTES,
        )?;
        result["receiving"] = details.publish(
        &network,
        &wallet,
        &session,
        &route,
        |view, package| -> Result<Value> {
            require(
                view.original_setup == OriginalSetup::Completed
                    && view.original_protection_retained
                    && view.policy_validity == PolicyValidity::ValidAtObservedTime
                    && view.destination == owner,
            )?;
            let delivery = DeliveryContext::new(
                context.network,
                context.configuration,
                context.profile,
                context.genesis,
                DeliveryPurpose::Delivery,
                1,
                1,
            )
            .map_err(refused)?;
            let verified = verify_complete_receiving(
                &clipboard,
                ContactPublicKey::parse(view.contact_root).map_err(refused)?,
                &delivery,
                owner,
                view.observed_at,
            )
            .map_err(refused)?;
            let bundle = verified.receiving();
            require(package == Some(bundle.export()) && view.bundle_id == Some(bundle.bundle_id()))?;
            Ok(json!({
                "setup":"ReadyToReceive", "policy":"ValidAtObservedTime",
                "bundle_id":hex::encode(bundle.bundle_id()), "control_hash":hex::encode(hash(&clipboard)),
                "service_availability":"NotChecked", "receiver_endpoint":"NotEstablished",
            }))
        },
    )??;
    }
    let saved = request.directory.join("saved");
    let kit = files::read(&saved.join("kit.cec"), MAX_KIT)?;
    let card = files::read(&saved.join("card.cec"), 233 + OVERHEAD)?;
    result["saved_original"] = json!({"kit_sha256":hex::encode(hash(&kit)), "card_sha256":hex::encode(hash(&card)), "semantic_readback":true});
    let lease = selected.setup_lease()?;
    let mut store = selected.open_guarded_financial_store()?;
    let audited = crate::wallet_store::pndr_recovery::selected_financial_data(&mut store)?;
    let reservations = store.inspection_locks()?.len();
    let runtime_records = store.runtime_page(None, 1)?.len();
    let data = store.metadata()?;
    require(
        data.operation_count == 0
            && data.intent_count == 0
            && data.receipt_count == 0
            && data.public_scan_count == 0
            && data.active_ordinary == 0
            && reservations == 0
            && runtime_records == 0,
    )?;
    result["private_financial_census"] = json!({
        "selection":hex::encode(audited.head), "generation":audited.generation,
        "operations":data.operation_count, "payment_intents":data.intent_count,
        "receipts":data.receipt_count, "reservations":reservations, "runtime_records":runtime_records,
        "ephemeral_approvals":"UNKNOWN_OUTSIDE_DESKTOP_EVIDENCE",
        "ephemeral_proof_and_dispatch":"UNKNOWN_OUTSIDE_DESKTOP_EVIDENCE",
    });
    drop(store);
    drop(lease);
    require(wallet.close()?.is_none())?;
    files::publish_new(&output, &encode::<Value>(&result)?)
}

#[test]
#[ignore = "explicit isolated S13 readback with trusted installation and separately supplied native password"]
fn audit_original() {
    audit().unwrap_or_else(|error| panic!("S13 independent readback refused: {error}"));
}
