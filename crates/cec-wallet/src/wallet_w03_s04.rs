//! Service-free retained S03 selection through the S04 owner API. This test has
//! no controller, provider, financial open, or source-write operation.
use super::*;
use crate::{
    account_view,
    dpos_genesis::w03_fixture,
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_disclosure::account_view::{PinnedHelpers, Preview, Recipient};
use cec_wallet_catalog::BackendReference;
use std::str::FromStr;

const RETAINED: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s03/r2";
const OUTPUT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec/.local/w03-s04";

fn binding(run: &Run, index: usize) -> AccountBinding {
    let c = run.genesis.ledger().context();
    AccountBinding {
        context: AccountContext {
            network: c.network,
            configuration: c.config,
            profile: c.profile,
            genesis: run.genesis.ledger().genesis_hash(),
        },
        backend: BackendReference {
            opaque_id: [0x91 + index as u8; 32],
            version: 1,
            genesis: run.genesis.ledger().genesis_hash(),
            configuration: c.config,
            profile: c.profile,
        },
    }
}
fn preview_record(p: &Preview) -> Value {
    json!({"schema":"cec-account-view-independent-expectations-v1",
        "owner":hex::encode(p.owner),"network":hex::encode(p.context.network),
        "configuration":hex::encode(p.context.configuration),"profile":hex::encode(p.context.profile),
        "genesis":hex::encode(p.context.genesis),"content_digest":hex::encode(p.content_digest),
        "recipient_commitment":hex::encode(p.recipient_commitment),"limitations":p.limitations(),"field_classes":p.disclosed_field_classes(),
        "deliveries":p.deliveries.iter().map(|d|json!({"role":d.role,"generation":d.generation,"contact_root":hex::encode(d.contact_root)})).collect::<Vec<_>>(),
        "scopes":p.scopes.iter().map(|s|json!({"role":s.role,"domain":s.domain,"generation":s.generation,"max_events":s.max_events,
            "service":hex::encode(s.service),"namespace":hex::encode(s.namespace),"catalog":hex::encode(s.catalog),
            "read_digest":hex::encode(s.read_digest),"discover_digest":hex::encode(s.discover_digest),
            "object_right":s.object_right,"capacity_version":s.capacity_version,"object_grant":hex::encode(s.object_grant),
            "max_object":s.max_object,"max_bytes":s.max_bytes,"max_objects":s.max_objects,
            "discover_right":s.discover_right,"discover_grant":hex::encode(s.discover_grant),"max_page":s.max_page})).collect::<Vec<_>>()})
}
fn run_export() -> Check {
    need(
        selected_root()? == Path::new(RETAINED),
        "S04_EXACT_RETAINED_ROOT",
    )?;
    let config_path = PathBuf::from(std::env::var_os("CEC_W03_S04_INPUT").ok_or("S04_INPUT")?);
    let config: Value = ck(
        serde_json::from_slice(&read(&config_path, 16384)?),
        "S04_INPUT",
    )?;
    let output = PathBuf::from(config["output_root"].as_str().ok_or("S04_OUTPUT")?);
    need(output.starts_with(OUTPUT), "S04_OUTPUT_SCOPE")?;
    ck(setup::private_directory(&output), "S04_OUTPUT_PRIVATE")?;
    let helper_pin = |name: &str| -> Check<PinnedFile> {
        ck(
            serde_json::from_value(config[name].clone()),
            "S04_HELPER_PIN",
        )
    };
    let crypto = helper_pin("crypto")?;
    let scopes = helper_pin("scopes")?;
    let helpers = ck(
        PinnedHelpers::pin(
            &crypto.path,
            hash(&crypto.sha256_hex)?,
            &scopes.path,
            hash(&scopes.sha256_hex)?,
        ),
        "S04_PIN_HELPERS",
    )?;
    let recipient_path = PathBuf::from(config["recipient"].as_str().ok_or("S04_RECIPIENT")?);
    let recipient_raw = read(&recipient_path, 256)?;
    let recipient = ck(
        Recipient::from_str(ck(std::str::from_utf8(&recipient_raw), "S04_RECIPIENT")?.trim_end()),
        "S04_RECIPIENT",
    )?;
    // Public genesis loading uses the retained authenticated initialization, not
    // a chain launch or financial database. No live-run deadline is consulted.
    let run = Run::load()?;
    let history_helper = run.input_helper();
    let history = run.root.join("history");
    let archive = run.role("archive")?;
    let env = SetupEnvironment {
        genesis: run.genesis.clone(),
        history_helper: &history_helper,
        engine_genesis: &run.engine,
        history_blocks: &history,
        original_height: 1,
        archive_worker: ArchiveWorkerPin {
            path: archive.path,
            sha256: hash(&archive.sha256_hex)?,
        },
    };
    let settings: ServiceSettings = ck(
        serde_json::from_value(run.settings_value(0, false, true)?),
        "S04_SETTINGS",
    )?;
    let request = run.request(0);
    let selected = binding(&run, 0);
    let trust = run.owner(0).join("history-trust");
    w03_fixture::with_selected(&run.root, 0, false, |catalog, account| {
        let preview = ck(
            account_view::preview(
                account, catalog, &selected, &request, &env, &settings, &trust, &recipient,
                &helpers,
            ),
            "S04_OWNER_PREVIEW",
        )?;
        need(
            preview.deliveries.len() == 2
                && preview.deliveries.iter().all(|d| d.generation == 1)
                && preview.scopes.len() == 4,
            "S04_ORIGINAL_INVENTORY",
        )?;
        let card: Value = ck(
            serde_json::from_slice(&read(&run.owner(0).join("recovery-card.json"), 4096)?),
            "S04_RETAINED_CONTACT_ROOTS",
        )?;
        need(
            card["receive_root"] == hex::encode(preview.deliveries[0].contact_root)
                && card["change_root"] == hex::encode(preview.deliveries[1].contact_root),
            "S04_INDEPENDENT_CONTACT_ROOTS",
        )?;
        for wrong in 0..3 {
            let mut bad_binding = binding(&run, 0);
            let mut bad_request = run.request(0);
            match wrong {
                0 => bad_binding.context.genesis[0] ^= 1,
                1 => bad_binding.backend.opaque_id[0] ^= 1,
                _ => bad_request.command_id[0] ^= 1,
            }
            need(
                account_view::preview(
                    account,
                    catalog,
                    &bad_binding,
                    &bad_request,
                    &env,
                    &settings,
                    &trust,
                    &recipient,
                    &helpers,
                )
                .is_err(),
                "S04_SELECTION_REFUSAL",
            )?;
        }
        // A different supplied root still authenticates the allocation metadata,
        // but must fail the exact selected financial-leaf setup binding.
        let private = ck(
            setup::read(&run.root.join("fixture-input"), 160),
            "S04_PRIVATE_SELECTION",
        )?;
        let mut wrong_seed = zeroize::Zeroizing::new(
            <[u8; 32]>::try_from(&private[..32]).map_err(|_| "S04_PRIVATE_SELECTION")?,
        );
        wrong_seed[0] ^= 1;
        let root = cec_wallet_keys::RootSecret::from_bytes(*wrong_seed);
        let original = ck(catalog.lookup_request([0x61; 32]), "S04_ALLOCATION")?
            .ok_or("S04_ALLOCATION")?
            .clone();
        let wrong = ck(
            crate::wallet_accounts::AllocatedAccount::authenticate(
                catalog,
                &root,
                original.command.scope,
                &original,
                original.path,
            ),
            "S04_WRONG_ROOT_SELECTION",
        )?;
        need(
            account_view::preview(
                &wrong, catalog, &selected, &request, &env, &settings, &trust, &recipient, &helpers,
            )
            .is_err(),
            "S04_WRONG_ROOT_REFUSAL",
        )?;
        let mut stale = preview.clone();
        stale.content_digest[0] ^= 1;
        let refusal = output.join("refused.cecav");
        need(
            account_view::export(
                account, catalog, &selected, &request, &env, &settings, &trust, &recipient, &stale,
                &helpers, &refusal,
            )
            .is_err(),
            "S04_STALE_APPROVAL",
        )?;
        let wrong_recipient = age::x25519::Identity::generate().to_public();
        need(
            account_view::export(
                account,
                catalog,
                &selected,
                &request,
                &env,
                &settings,
                &trust,
                &wrong_recipient,
                &preview,
                &helpers,
                &refusal,
            )
            .is_err()
                && !refusal.exists(),
            "S04_RECIPIENT_APPROVAL",
        )?;
        // This is the independent approved expectation channel, separate from
        // the untrusted package and containing no recipient identity or seed.
        save(&output.join("approved.json"), &preview_record(&preview))?;
        for name in ["account.cecav", "same-content.cecav"] {
            ck(
                account_view::export(
                    account,
                    catalog,
                    &selected,
                    &request,
                    &env,
                    &settings,
                    &trust,
                    &recipient,
                    &preview,
                    &helpers,
                    &output.join(name),
                ),
                "S04_PROTECTED_EXPORT",
            )?;
        }
        let saved = read(&output.join("account.cecav"), 65536)?;
        need(
            saved != read(&output.join("same-content.cecav"), 65536)?,
            "S04_RANDOMIZED_SAME_CONTENT",
        )?;
        need(
            account_view::export(
                account,
                catalog,
                &selected,
                &request,
                &env,
                &settings,
                &trust,
                &recipient,
                &preview,
                &helpers,
                &output.join("account.cecav"),
            )
            .is_err()
                && saved == read(&output.join("account.cecav"), 65536)?,
            "S04_EXCLUSIVE_RETAINED_OUTPUT",
        )?;
        Ok(())
    })?;
    w03_fixture::with_selected(&run.root, 1, false, |catalog, other| {
        need(
            account_view::preview(
                other, catalog, &selected, &request, &env, &settings, &trust, &recipient, &helpers,
            )
            .is_err(),
            "S04_WRONG_SELECTED_ACCOUNT",
        )
    })?;
    save(
        &output.join("owner-result.json"),
        &json!({"status":"PASS","source":"retained-S03-r2","delivery_generations":[1,1],"signed_scope_records":4,
        "wrong_context_backend_request_root_account_refused":true,"stale_preview_and_recipient_refused":true,"same_content_reencrypted":true,"exclusive_output_preserved":true,"financial_open":false,"provider_access":false}),
    )
}

#[test]
#[ignore = "explicit retained S03 r2 offline export; requires independently prepared recipient and helper pins"]
fn retained_owner_export() {
    if let Err(class) = run_export() {
        panic!("{class}")
    }
}
