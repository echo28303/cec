//! Independent readback of one stopped ordinary Linux onboarding installation.
use super::*;
use crate::{installed_setup::InstalledSetup, native_share::verify_complete_receiving};
use cec_crypto::{
    pndr_contacts::ContactPublicKey,
    pndr_nd1::{Context as DeliveryContext, Purpose as DeliveryPurpose},
};
use serde_json::{Value, json};
use std::{env, io::Read};
use zeroize::Zeroizing;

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
        "root" | "allocated" | "enrolled" | "complete" | "method" | "cold"
    ))?;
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
        result["setup_record_sha256"] = json!(hex::encode(hash(&encode(&record)?)));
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
    require(
        observed.postponed && observed.copies.is_empty() && observed.pending_operation.is_none(),
    )?;
    result["backup"] = json!({"advice":"Postponed","saved":0,"verified":0});
    let configuration = NetworkConfiguration::new_isolated(
        context.network,
        "Isolated CEC network".to_owned(),
        context,
    )?;
    let mut network =
        NativeNetwork::open_saved(destination, vault, current(), configuration, None)?;
    network.attach_native(&wallet, &session)?;
    let selected = wallet.selected(&session)?;
    installation.existing_protection(&wallet, &session)?;
    if has_method_audit {
        result["enrolled_identity_sha256"] = json!(hex::encode(hash(&selected.original()?.0)));
        result["saved_recovery_binding"] = json!(hex::encode(selected.saved_recovery_binding()?));
    }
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
