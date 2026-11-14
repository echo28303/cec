//! Fresh S08 r2 funded-recovery fixture; failed pre-service r1 remains retained.
//! Reuses native owner operations and actual genesis inputs.
//! Core fixture data schedules work; protected sole-owner state owns authority.
use super::*;
use crate::swap_owner::Command as Swap;
#[path = "swaps_s08_c2_native.rs"]
mod c2;
#[path = "swaps_s08_c2r_native.rs"]
mod c2r;
#[path = "swaps_s08_operational_native.rs"]
mod operational;

// The guest mints this context after validating the execution request. No
// incoming Stop frame supplies an owner, endpoint, pathname or new authority.
pub(super) fn validate_actor_stop_context(owner: usize) -> Check {
    if let Some(context) = ck(crate::runtime_ipc::OwnerStopContext::from_env(), "S08_OWNER_STOP_CONTEXT")? {
        need(context.owner == owner
            && std::env::var("CEC_SWAPS_S08_PHASE").as_deref() == Ok(context.phase.as_str()),
            "S08_OWNER_STOP_ACTIVE_OWNER_PHASE")?;
        if context.phase == "snapshot" && owner != 1 {
            let expected = if owner == 0 { "native-onward-received" } else { "final-carol" };
            need(std::env::var("CEC_SWAPS_S08_LABEL").as_deref() == Ok(expected),
                "S08_OWNER_STOP_SELECTED_SNAPSHOT")?;
        }
    }
    Ok(())
}
pub(super) fn bind_actor_stop_context(root: &Path, owner: usize) -> Check {
    validate_actor_stop_context(owner)?;
    if let Some(context) = ck(crate::runtime_ipc::OwnerStopContext::from_env(), "S08_OWNER_STOP_CONTEXT")? {
        ck(context.bind(root), "S08_OWNER_STOP_BIND_SESSION_ENDPOINT")?;
    }
    Ok(())
}

impl Run {
    pub(super) fn s08_receive_only_actor_config(&self, owner: usize, config: &mut Value) -> Check {
        let phase = std::env::var("CEC_SWAPS_S08_PHASE").map_err(|_| "S08_PHASE")?;
        if phase == "snapshot" {
            config["receive_only"] = json!(true);
        }
        if std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION").is_none() {
            return Ok(());
        }
        let selected = ck(
            cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
            "S08_RECEIVE_ONLY_SELECTED_PATHS",
        )?;
        if !matches!(
            selected.ordinal,
            15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
        ) {
            return Ok(());
        }
        // NS8 admits only the exact Bob Abort; snapshots are completed history.
        need(
            !matches!(selected.ordinal, 19 | 20 | 21 | 22 | 23 | 24) || phase == "command",
            "S08_NS8_EXTERNAL_COMMAND_ONLY",
        )?;
        // All NS4/NS5/NS6/NS7/NS8 actors are receiving-only, including the optional missing
        // Bob accounting observation. The original Claim is a DATA binding.
        config["receive_only"] = json!(true);
        if phase == "command" {
            let path = PathBuf::from(
                std::env::var_os("CEC_SWAPS_S08_REQUEST").ok_or("S08_NS4_READ_ONLY_REQUEST")?,
            );
            need(
                owner == 1 && path == self.root.join("requests/final-external-bob.json"),
                "S08_NS4_FIXED_ABORT_REQUEST",
            )?;
            let request: Value = ck(
                serde_json::from_slice(&read(&path, 65536)?),
                "S08_NS4_ABORT_REQUEST",
            )?;
            let trade = self
                .genesis
                .operational_extension()
                .ok_or("S08_NS4_ORIGINAL_CONTEXT")?
                .original_claim()
                .trade;
            need(
                ns4_read_only_abort_request(&request, trade),
                "S08_NS4_EXACT_ABORT_OBSERVATION",
            )?;
            config["receive_only_external_abort_trade_hex"] = json!(hex::encode(trade));
            if matches!(selected.ordinal, 21 | 22 | 23 | 24) {
                // Opening owns the actual protected base. Public Abort discovers
                // H/H+1 independently and must not request a private advance.
                config["history_target"] = Value::Null;
            }
        } else {
            let label = std::env::var("CEC_SWAPS_S08_LABEL").map_err(|_| "S08_NS4_SNAPSHOT_LABEL")?;
            need(phase == "snapshot" && matches!((owner, label.as_str()),
                (0, "native-onward-received") | (2, "final-carol")), "S08_NS4_RECEIVING_ACTOR_ONLY")?;
        }
        Ok(())
    }
}
fn ns8_runtime_phase_allowed(phase: &str) -> bool {
    matches!(phase, "validate-profile" | "owner-stop" | "command")
}
#[test]
fn ns8_external_only_route_refuses_receiving_and_financial_phases() {
    for phase in ["validate-profile", "owner-stop", "command"] {
        assert!(ns8_runtime_phase_allowed(phase));
    }
    for phase in ["snapshot", "identity", "setup", "monitor", "continue", "transfer", "fund", "claim", "refund"] {
        assert!(!ns8_runtime_phase_allowed(phase));
    }
}
fn ns4_read_only_abort_request(request: &Value, trade: Id) -> bool {
    request["schema"] == "cec-swaps-s08-command-v1"
        && request["owner"] == 1 && request["label"] == "final-external-bob"
        && request["original_label"].is_null()
        && request["drop_native_ack"] == false
        && request["operation"] == json!({"op":"external", "trade_id_hex":hex::encode(trade),
            "operation":{"operation":"abort"}})
}
#[test]
fn ns4_abort_observation_cannot_select_another_trade_or_effect() {
    let mut request = json!({"schema":"cec-swaps-s08-command-v1","owner":1,"label":"final-external-bob",
        "original_label":null,"drop_native_ack":false,
        "operation":{"op":"external","trade_id_hex":"11".repeat(32),"operation":{"operation":"abort"}}});
    assert!(ns4_read_only_abort_request(&request, [0x11;32]));
    assert!(!ns4_read_only_abort_request(&request, [0x22;32]));
    for operation in ["observe", "sign", "broadcast", "rbf", "refund", "continue", "confirm", "reserve", "transfer", "supply", "fund", "claim"] {
        request["operation"]["operation"]["operation"] = json!(operation);
        assert!(!ns4_read_only_abort_request(&request, [0x11;32]));
    }
    request["operation"]["operation"]["operation"] = json!("abort");
    request["owner"] = json!(0);
    assert!(!ns4_read_only_abort_request(&request, [0x11;32]));
}

fn identity(root: &Path) -> Check {
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s08-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S08_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

impl Run {
    fn s08_trade_requests(&self, target: u64) -> Check {
        use cec_swap_btc::{
            bitcoin::{self, hashes::Hash as _},
            nam::SelectedLocalPolicy,
        };
        use cec_swap_core::nam_terms::*;
        use ed25519_dalek::SigningKey;
        need(
            self.swaps_s08_journey() && self.root.join("setup-result.json").is_file(),
            "S08_ORIGINAL_PROTECTED_SETUP",
        )?;
        let output = self.root.join("trade.json");
        need(!output.exists(), "S08_ORIGINAL_TERMS_ALREADY_SIGNED")?;
        let input: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/terms.json"), 16384)?),
            "S08_TERMS_SELECTION",
        )?;
        let core: Value = ck(
            serde_json::from_slice(&read(&self.root.join("core/setup.json"), 131072)?),
            "S08_INDEPENDENT_CORE_PREFLIGHT",
        )?;
        need(
            core["schema"] == "cec-swaps-s07-core-preflight-v1"
                && core["mocktime_used"] == false
                && core["trade_transactions"] == 0,
            "S08_REAL_PREFLIGHT_WITHOUT_TRADE",
        )?;
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
            "S08_OWNERS",
        )?;
        let carol = hash(owners["carol"].as_str().ok_or("S08_CAROL")?)?;
        let bob = hash(owners["bob"].as_str().ok_or("S08_BOB")?)?;
        let mut state = self.published(2, &self.config(2, target, false)?)?;
        let native = ck(
            crate::swap_owner::native_context(&state.view),
            "S08_ACTUAL_NATIVE_CONTEXT",
        )?;
        let asset = hash(input["asset_hex"].as_str().ok_or("S08_ASSET")?)?;
        let amount = input["principal_atoms"].as_u64().ok_or("S08_AMOUNT")?;
        let fee = input["fee"].as_u64().ok_or("S08_FEE")?;
        need(
            asset == cec_nam::note::NATIVE && amount == 40 && fee == 1,
            "S08_SELECTED_40_CEC_AND_SEPARATE_FEE",
        )?;
        drop(state);
        let genesis_inputs = self.s06_genesis_inputs(target)?;
        let now = u64::from_be_bytes(
            read(&self.root.join("clock"), 8)?
                .try_into()
                .map_err(|_| "S08_CLOCK")?,
        );
        let timing: Timing = ck(
            serde_json::from_value(input["timing"].clone()),
            "S08_PROSPECTIVE_TIMING",
        )?;
        let mut n_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut e_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut secret = zeroize::Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut *n_seed);
        OsRng.fill_bytes(&mut *e_seed);
        OsRng.fill_bytes(&mut *secret);
        OsRng.fill_bytes(&mut nonce);
        let n = SigningKey::from_bytes(&n_seed);
        let e = SigningKey::from_bytes(&e_seed);
        let external_atoms = input["external_atoms"]
            .as_str()
            .ok_or("S08_EXTERNAL_AMOUNT")?
            .parse::<u128>()
            .map_err(|_| "S08_EXTERNAL_U128")?;
        let external_fee = input["external_fee_ceiling"]
            .as_str()
            .ok_or("S08_EXTERNAL_FEE")?
            .parse::<u128>()
            .map_err(|_| "S08_EXTERNAL_FEE_U128")?;
        let mut selected = core["policy"].clone();
        selected["escrow"] = json!({"hash":<[u8;32]>::from(Sha256::digest(&*secret)),
            "claim_key":core["actors"]["carol"]["pubkey"],
            "refund_key":core["actors"]["bob"]["pubkey"],
            "expiry":u32::try_from(timing.external_refund).map_err(|_| "S08_CLTV_RANGE")?});
        let policy: SelectedLocalPolicy =
            ck(serde_json::from_value(selected), "S08_SELECTED_CORE_POLICY")?;
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
            .block_hash()
            .to_byte_array();
        // The independently provisioned actor/policy selection precedes each
        // owner's approval and never comes from an incoming signed offer.
        for (owner, actor) in [(2, "carol"), (1, "bob")] {
            let source: PinnedFile = ck(
                serde_json::from_value(core["actors"][actor]["signer_key"].clone()),
                "S08_PREFLIGHT_KEY_PIN",
            )?;
            let key_path = self.owner(owner).join("swap-external-key");
            need(!key_path.exists(), "S08_OWNER_SIGNER_ONCE")?;
            let key = ck(source.private_bytes(32), "S08_PREFLIGHT_KEY_BYTES")?;
            need(key.len() == 32, "S08_SIGNER_LENGTH")?;
            ck(setup::write_new(&key_path, &key), "S08_RETAIN_OWNER_SIGNER")?;
            let selection = json!({"backend":"bitcoin","policy":policy,
                "signer_key":pin(&key_path)?});
            let path = self.owner(owner).join("swap-external-selection.json");
            need(!path.exists(), "S08_OWNER_SELECTION_ONCE")?;
            save(&path, &selection)?;
        }
        let terms = Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: native,
            native_asset: asset,
            native_atoms: amount,
            external: External::Bitcoin {
                genesis,
                script_template: ck(policy.script_template(), "S08_CANONICAL_COMPLETE_SCRIPT")?,
            },
            external_atoms,
            external_minimum: external_atoms,
            native_identity: n.verifying_key().to_bytes(),
            external_identity: e.verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: bob,
                native_refund: carol,
                external_claim: ExternalDestination::BitcoinScript(
                    ck(policy.claim_script(), "S08_CAROL_PAYOUT")?.into_bytes(),
                ),
                external_refund: ExternalDestination::BitcoinScript(
                    ck(policy.refund_script(), "S08_BOB_PAYOUT")?.into_bytes(),
                ),
            },
            fees: Fees {
                native_funding: NativeFee {
                    ceiling: fee,
                    payer: Role::NativeContributor,
                },
                native_claim: NativeFee {
                    ceiling: fee,
                    payer: Role::ExternalContributor,
                },
                native_refund: NativeFee {
                    ceiling: fee,
                    payer: Role::NativeContributor,
                },
                external_funding: ExternalFee {
                    ceiling: external_fee,
                    payer: Role::ExternalContributor,
                },
                external_claim: ExternalFee {
                    ceiling: external_fee,
                    payer: Role::NativeContributor,
                },
                external_refund: ExternalFee {
                    ceiling: external_fee,
                    payer: Role::ExternalContributor,
                },
                external_withdrawal: ExternalFee {
                    ceiling: 0,
                    payer: Role::NativeContributor,
                },
            },
            timing,
            hashlock: Sha256::digest(&*secret).into(),
            nonce,
            execution_policy: policy.execution_digest(),
            finality_policy: policy.finality_digest(),
            asset_behavior_policy: SelectedLocalPolicy::asset_behavior_digest(),
        };
        ck(policy.check(&terms), "S08_MATCH_ACTUAL_SELECTED_POLICY")?;
        need(
            external_atoms == 1_000_000 && external_fee == 10_000,
            "S08_EXACT_BTC_PRINCIPAL_AND_CEILINGS",
        )?;
        // Both independently retained approval selections precede negotiation.
        let ne = ck(
            ExpectedTerms::new(
                &terms,
                Role::NativeContributor,
                n.verifying_key().to_bytes(),
            ),
            "S08_CAROL_EXPECTED",
        )?;
        let ee = ck(
            ExpectedTerms::new(
                &terms,
                Role::ExternalContributor,
                e.verifying_key().to_bytes(),
            ),
            "S08_BOB_EXPECTED",
        )?;
        let signed = ck(
            ck(
                SignedOffer::create(terms.clone(), &n, &ne, now),
                "S08_CAROL_OFFER",
            )?
            .countersign(&e, &ee, now),
            "S08_BOB_ACCEPT",
        )?;
        let agreement_b64 = cec_api::encode(&ck(signed.canonical(), "S08_CANONICAL_TERMS")?);
        for (owner, actor, expected) in [(2, "carol", ne), (1, "bob", ee)] {
            save(
                &self
                    .root
                    .join("requests")
                    .join(format!("approve-{actor}.json")),
                &json!({"schema":"cec-swaps-s08-command-v1","label":format!("approve-{actor}"),"owner":owner,
                    "operation":Swap::Approve {agreement_b64:agreement_b64.clone(),expected_b64:cec_api::encode(&expected.encode_private()),
                        role:expected.role(),identity_hex:hex::encode(expected.identity())},"drop_native_ack":false}),
            )?;
        }
        // Carol's original secret stays in Carol's private owner directory. Bob
        // learns it only through the external adapter's verified public witness.
        ck(
            setup::write_new(&self.owner(2).join("swap-secret"), &*secret),
            "S08_CAROL_SECRET",
        )?;
        save(
            &output,
            &json!({"schema":"cec-swaps-s08-selected-trade-v1","terms":terms,
            "terms_digest":hex::encode(ck(terms.digest(),"S08_DIGEST")?),"genesis_principal_and_fee_verified":true,"genesis_inputs":genesis_inputs}),
        )
    }
}

fn journal_inventory(path: &Path) -> Check<(u64, u64)> {
    let mut rows = 0;
    let mut bytes = 0;
    for entry in std::fs::read_dir(path).map_err(|_| "S08_METRIC_JOURNAL")? {
        let entry = entry.map_err(|_| "S08_METRIC_ENTRY")?;
        let kind = entry.file_type().map_err(|_| "S08_METRIC_TYPE")?;
        need(!kind.is_symlink(), "S08_METRIC_NO_SYMLINK")?;
        if kind.is_dir() {
            let (n, b) = journal_inventory(&entry.path())?;
            rows += n;
            bytes += b;
        } else {
            rows += 1;
            bytes += entry.metadata().map_err(|_| "S08_METRIC_METADATA")?.len();
        }
    }
    Ok((rows, bytes))
}

fn checker(run: &Run) -> Check<crate::swap_recovery::OfflineChecker> {
    let base = run.root.join("recovery-checks");
    new_dir(&base)?;
    let archive = run.role("archive")?;
    Ok(crate::swap_recovery::OfflineChecker {
        worker: crate::pndr_recovery_kit::ArchiveWorkerPin {
            path: archive.path,
            sha256: hash(&archive.sha256_hex)?,
        },
        workspace: base,
    })
}

fn intended(run: &Run) -> Check<crate::swap_recovery::IntendedCapture> {
    use crate::{pndr_recovery_kit::ExpectedKitAccount, swap_recovery::*};
    let value: Value = ck(
        serde_json::from_slice(&read(
            &run.root.join("recovery-inputs/intended.json"),
            65536,
        )?),
        "S08_INDEPENDENT_CAPTURE_SELECTION",
    )?;
    let inputs: CaptureInputs = ck(
        serde_json::from_value(value["inputs"].clone()),
        "S08_INDEPENDENT_INPUTS",
    )?;
    let trust = ck(
        parse_card(&ck(
            serde_json::to_vec(&value["card"]),
            "S08_CARD_ENCODING",
        )?),
        "S08_INDEPENDENT_ORIGINAL_TRUST",
    )?;
    let native = NativeExpectation::Original {
        trust,
        expected: ExpectedKitAccount {
            owner: inputs.owner,
            network: inputs.native_context.network,
            config: inputs.native_context.configuration,
            profile: inputs.native_context.nam.proof,
            genesis: inputs.native_context.nam.genesis,
            association: hash(value["association"].as_str().ok_or("S08_ASSOCIATION")?)?,
        },
        kit_digest: hash(value["kit_digest"].as_str().ok_or("S08_KIT_DIGEST")?)?,
        card_digest: hash(value["card_digest"].as_str().ok_or("S08_CARD_DIGEST")?)?,
        checkpoint: hash(
            value["native_checkpoint"]
                .as_str()
                .ok_or("S08_NATIVE_CHECKPOINT")?,
        )?,
    };
    Ok(IntendedCapture {
        inputs,
        selection_digest: hash(
            value["selection_digest"]
                .as_str()
                .ok_or("S08_SELECTION_DIGEST")?,
        )?,
        journal: ck(
            serde_json::from_value(value["journal"].clone()),
            "S08_SELECTED_JOURNAL_FLOOR",
        )?,
        native,
    })
}

fn private_source_denial(run: &Run) -> Check<Value> {
    let names = [
        "w/q",
        "w/r",
        "saved-recovery",
        "core/actors",
        "history",
        "history-service",
        "identities.json",
        "provider-plan",
        "trade.json",
        "setup-result.json",
        "original-note-selection.json",
        "requests/external-claim-sign.json",
        "results/external-claim-sign.json",
    ];
    let mut paths = 0;
    let mut descriptors = 0;
    let processes = ck(std::fs::read_dir("/proc"), "S08_LOSS_PROCESS_VIEW")?
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
        })
        .map(|e| e.path())
        .collect::<Vec<_>>();
    for name in names {
        let path = run.root.join(name);
        need(
            std::fs::File::open(&path).is_err(),
            "S08_ORIGINAL_PRIVATE_SOURCE_VISIBLE",
        )?;
        paths += 1;
        for process in &processes {
            let alias = process.join("root").join(
                path.strip_prefix("/")
                    .map_err(|_| "S08_ABSOLUTE_LOSS_SOURCE")?,
            );
            need(
                std::fs::File::open(alias).is_err(),
                "S08_PRIVATE_PROCESS_ROOT_ALIAS_VISIBLE",
            )?;
            paths += 1;
        }
    }
    for process in &processes {
        let Ok(entries) = std::fs::read_dir(process.join("fd")) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                need(
                    !names.iter().any(|name| {
                        target == run.root.join(name) || target.starts_with(run.root.join(name))
                    }),
                    "S08_ORIGINAL_PRIVATE_DESCRIPTOR_VISIBLE",
                )?;
                descriptors += 1;
            }
        }
    }
    Ok(
        json!({"status":"PASS","direct_and_process_root_probes":paths,"descriptor_probes":descriptors,
        "original_bob_and_carol_private_sources_denied":true,"original_driver_sidecars_denied":true,"inherited_original_descriptors_denied":true}),
    )
}

fn import_package(run: &Run) -> Check<crate::swap_recovery::InactivePackage> {
    use crate::swap_recovery::*;
    let identity_raw =
        zeroize::Zeroizing::new(read(&run.root.join("recovery-inputs/opening-key"), 4096)?);
    let identity: Identity = ck(std::str::from_utf8(&identity_raw), "S08_OPENING_UTF8")?
        .parse()
        .map_err(|_| "S08_OPENING_IDENTITY")?;
    let receipt: Receipt = ck(
        serde_json::from_slice(&read(
            &run.root.join("recovery-inputs/latest-receipt.json"),
            16384,
        )?),
        "S08_SEPARATE_LATEST_RECEIPT",
    )?;
    let start = Instant::now();
    let package = ck(
        import_file(
            &run.root.join("recovery-inputs/checkpoint.enc"),
            &identity,
            &intended(run)?,
            &receipt,
            &checker(run)?,
        ),
        "S08_PRODUCTION_INACTIVE_IMPORT",
    )?;
    let observation = (0..64)
        .map(|n| {
            run.root
                .join("s08-import")
                .join(format!("inactive-check-{n}.json"))
        })
        .find(|p| !p.exists())
        .ok_or("S08_IMPORT_CHECK_BOUND")?;
    save(
        &observation,
        &json!({"status":"PASS","elapsed_seconds":start.elapsed().as_secs_f64(),
        "package_preview":package.summary(),"financial_actor_started":false,"provider_calls":0,"fence":false,"signed_or_dispatched":false}),
    )?;
    Ok(package)
}

impl Run {
    fn s08_core_loss_preflight(&self) -> Check {
        use cec_swap_btc::{
            nam::{LocalNamAdapter, SelectedLocalPolicy},
            rpc::CoreRpc,
        };
        let selected: SelectedLocalPolicy = ck(
            serde_json::from_slice(&read(&self.root.join("core-preflight-policy.json"), 32768)?),
            "S08_INDEPENDENT_SERVICE_POLICY",
        )?;
        let rpc = CoreRpc {
            bitcoin_cli: selected.bitcoin_cli.clone(),
            datadir: selected.datadir.clone(),
            port: selected.port,
        };
        ck(
            LocalNamAdapter::verify_selected_service(&rpc, &selected),
            "S08_REAL_CORE_PROC_CONFIG_RPC_PROVENANCE",
        )?;
        let forbidden = [
            "w/q",
            "w/r",
            "saved-recovery",
            "core/actors",
            "history",
            "history-service",
            "identities.json",
            "provider-plan",
            "requests/native-fund.json",
        ];
        let mut probes = 0;
        for name in forbidden {
            let path = self.root.join(name);
            need(
                std::fs::File::open(&path).is_err(),
                "S08_ORIGINAL_PRIVATE_SOURCE_VISIBLE",
            )?;
            probes += 1;
            for entry in ck(std::fs::read_dir("/proc"), "S08_PRIVATE_PROCESS_VIEW")?.flatten() {
                if !entry
                    .file_name()
                    .to_string_lossy()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                {
                    continue;
                }
                let alias = entry
                    .path()
                    .join("root")
                    .join(path.strip_prefix("/").map_err(|_| "S08_ABSOLUTE_PROBE")?);
                need(
                    std::fs::File::open(alias).is_err(),
                    "S08_PROCESS_ROOT_PRIVATE_ALIAS_VISIBLE",
                )?;
                probes += 1;
            }
        }
        save(
            &self.root.join("core-loss-preflight.json"),
            &json!({"status":"PASS","real_core_process_and_configuration_verified":true,
            "original_bob_and_carol_private_sources_denied":true,"process_root_aliases_denied":true,"probes":probes,
            "native_fund_exists":false,"core_trade_transactions":0}),
        )
    }
    fn s08_capture(&self, target: u64) -> Check {
        use crate::swap_recovery::*;
        use age::secrecy::ExposeSecret;
        let root = self.root.join("recovery-inputs");
        new_dir(&root)?;
        need(
            !root.join("checkpoint.enc").exists(),
            "S08_ONE_ORIGINAL_CAPTURE",
        )?;
        let trade_id =
            hash(&std::env::var("CEC_SWAPS_S08_TRADE").map_err(|_| "S08_CAPTURE_TRADE")?)?;
        let mut state = self.published(1, &self.config(1, target, true)?)?;
        let trade = ck(
            state.wallet.store.swap_trade(&trade_id),
            "S08_ORIGINAL_FUNDED_TRADE",
        )?;
        let snapshot = ck(
            state.wallet.store.capture_swap_recovery_state(&trade_id),
            "S08_ORIGINAL_NATIVE_SNAPSHOT",
        )?;
        need(
            snapshot.monitor.is_some() && snapshot.commands.is_empty(),
            "S08_MONITOR_ENROLLED_BEFORE_NATIVE_CLAIM",
        )?;
        let head = ck(
            state.wallet.store.joint_head(),
            "S08_PROTECTED_CAPTURE_HEAD",
        )?;
        need(
            head.requires_publication_archive(),
            "S08_REAL_PROVIDER_PROTECTED_PRIVATE_COMMIT",
        )?;
        let protected_generation = ck(head.generation(), "S08_PROTECTED_GENERATION")?;
        let protected_selection = ck(head.selection_hash(), "S08_PROTECTED_SELECTION")?;
        let protected_manifest = ck(head.private_manifest_hash(), "S08_PROTECTED_MANIFEST")?;
        let history = &snapshot.external;
        let (journal, _) = ck(
            cec_swap_core::store::EncryptedJournal::open(&history.directory, &history.keyring),
            "S08_EXCLUSIVE_EXTERNAL_JOURNAL",
        )?;
        let inputs = CaptureInputs {
            backend: Backend::Bitcoin,
            owner: trade.owner,
            trade: trade.id,
            role: trade.role,
            identity: trade.identity,
            signed_terms: ck(
                cec_api::decode(&trade.agreement, 32768),
                "S08_ORIGINAL_SIGNED_TERMS",
            )?,
            expected_terms: ck(
                cec_api::decode(&trade.expected, 256),
                "S08_ORIGINAL_INDEPENDENT_TERMS",
            )?,
            native_context: trade.native.clone(),
        };
        let owner = self.owner(1);
        let card_raw = read(&owner.join("recovery-card.json"), 4096)?;
        let card: Value = ck(serde_json::from_slice(&card_raw), "S08_ORIGINAL_CARD")?;
        let mut association = Sha256::new();
        association.update(b"CEC-S08-original-setup-association-v1\0");
        for name in ["setup-command", "identity-ready", "original"] {
            association.update(read(&owner.join(name), 65536)?);
        }
        let selected = json!({"inputs":inputs,"selection_digest":pin(&history.selection_path)?.sha256_hex,
            "journal":ck(journal.capture_complete(),"S08_COMPLETE_JOURNAL")?.checkpoint().map_err(|_|"S08_JOURNAL_CHECKPOINT")?,
            "native_checkpoint":hex::encode(ck(snapshot.checkpoint_identity(),"S08_NATIVE_CHECKPOINT")?),
            "kit_digest":pin(&owner.join("original-kit"))?.sha256_hex,"card_digest":hex::encode(Sha256::digest(&card_raw)),
            "card":card,"association":hex::encode(association.finalize())});
        // This selection is retained independently before encrypted publication;
        // import never obtains its expected floor or account from package data.
        save(&root.join("intended.json"), &selected)?;
        let original_selection: crate::swap_owner::BitcoinSelection = ck(
            serde_json::from_slice(&read(&history.selection_path, 32768)?),
            "S08_INDEPENDENT_ORIGINAL_SERVICE_SELECTION",
        )?;
        let relocated_signer = self.root.join("restored/bob/restored/swap-external-key");
        save(
            &root.join("runtime-selection.json"),
            &json!({"backend":"bitcoin","policy":original_selection.policy,
            "signer_key":{"path":relocated_signer,"sha256_hex":original_selection.signer_key.sha256_hex}}),
        )?;
        let policy = ck(
            serde_json::to_vec(
                &snapshot
                    .monitor
                    .as_ref()
                    .ok_or("S08_INSTALLED_MONITOR_REQUIRED")?
                    .policy,
            ),
            "S08_INSTALLED_MONITOR_POLICY_ENCODING",
        )?;
        ck(
            setup::write_new(&root.join("monitor-policy.json"), &policy),
            "S08_INSTALLED_MONITOR_POLICY",
        )?;
        let selected = intended(self)?;
        let identity = Identity::generate();
        let recipient = identity.to_public();
        ck(
            setup::write_new(
                &root.join("opening-key"),
                identity.to_string().expose_secret().as_bytes(),
            ),
            "S08_SEPARATE_OPENING_FACTOR",
        )?;
        let start = Instant::now();
        let mut guard = ck(
            CaptureGuard::acquire(
                &mut state.wallet.store,
                trade_id,
                &owner,
                &journal,
                &history.selection_path,
                &history.signer_key_path,
            ),
            "S08_REAL_OWNER_EXTERNAL_WRITE_EXCLUSION",
        )?;
        let encoding_started = Instant::now();
        let captured = ck(
            capture(inputs, &selected, &recipient, &mut guard, &checker(self)?),
            "S08_PRODUCTION_CAPTURE",
        )?;
        let capture_encoding_seconds = encoding_started.elapsed().as_secs_f64();
        let saved_file_started = Instant::now();
        let saved = ck(
            export_saved(
                &captured,
                captured.preview(),
                &recipient,
                &identity,
                &selected,
                &checker(self)?,
                &root.join("checkpoint.enc"),
                &mut guard,
            ),
            "S08_ACTUAL_FILE_EOF_AND_SOURCE_RECHECK",
        )?;
        let saved_file_publication_and_check_seconds = saved_file_started.elapsed().as_secs_f64();
        save(&root.join("latest-receipt.json"), saved.receipt())?;
        save(
            &self.root.join("package-capture.json"),
            &json!({"status":"PASS","elapsed_seconds":start.elapsed().as_secs_f64(),
            "capture_encoding_seconds":capture_encoding_seconds,"saved_file_publication_and_check_seconds":saved_file_publication_and_check_seconds,
            "receipt":saved.receipt(),"ciphertext_bytes":std::fs::metadata(root.join("checkpoint.enc")).map_err(|_|"S08_CAPTURE_METADATA")?.len(),
            "both_funded_before_public_preimage":true,"native_claim_present":false,"owner_and_external_writer_excluded":true,
            "provider_protected_private_generation":protected_generation,"provider_protected_selection_hex":hex::encode(protected_selection),
            "provider_protected_manifest_hex":hex::encode(protected_manifest),"full_private_archive_required":true}),
        )
    }
}

impl Run {
    fn s08_monitor_unenrolled(&self, target: u64) -> Check {
        let trade =
            hash(&std::env::var("CEC_SWAPS_S08_TRADE").map_err(|_| "S08_UNENROLLED_TRADE")?)?;
        let mut state = self.published(1, &self.config(1, target, true)?)?;
        let snapshot = ck(
            state.wallet.store.capture_swap_recovery_state(&trade),
            "S08_UNENROLLED_ORIGINAL_FUNDED_SNAPSHOT",
        )?;
        need(
            snapshot.monitor.is_none() && snapshot.commands.is_empty(),
            "S08_NO_EXISTING_MONITOR_OR_NATIVE_CLAIM",
        )?;
        save(
            &self.root.join("monitor-unenrolled.json"),
            &json!({"status":"PASS","trade_id_hex":hex::encode(trade),
            "existing_monitor":false,"existing_native_commands":0,"native_checkpoint_hex":hex::encode(ck(snapshot.checkpoint_identity(),"S08_UNENROLLED_CHECKPOINT")?),
            "new_financial_proof_or_signing":false}),
        )
    }
    fn s08_monitor_policy(&self, target: u64) -> Check {
        use cec_swap_core::nam_terms::SignedTerms;
        let input: Value = ck(
            serde_json::from_slice(&read(&self.root.join("monitor-enroll-input.json"), 4096)?),
            "S08_MONITOR_INDEPENDENT_SELECTION",
        )?;
        let trade_id = hash(input["trade"].as_str().ok_or("S08_MONITOR_TRADE")?)?;
        let mut state = self.published(1, &self.config(1, target, true)?)?;
        let trade = ck(
            state.wallet.store.swap_trade(&trade_id),
            "S08_MONITOR_ORIGINAL_TRADE",
        )?;
        let signed = ck(
            SignedTerms::from_canonical(&ck(
                cec_api::decode(&trade.agreement, 32768),
                "S08_TERMS_BYTES",
            )?),
            "S08_SIGNED_TERMS",
        )?;
        let command: [u8; 16] = ck(
            hex::decode(input["command"].as_str().ok_or("S08_MONITOR_COMMAND")?),
            "S08_MONITOR_COMMAND",
        )?
        .try_into()
        .map_err(|_| "S08_MONITOR_COMMAND")?;
        let policy = crate::swap_monitor::Policy {
            trade: trade.id,
            approval: trade.approval,
            owner: trade.owner,
            role: trade.role,
            native: trade.native,
            terms: ck(signed.offer.terms.digest(), "S08_TERMS_DIGEST")?,
            backend: signed.offer.terms.external.clone(),
            beneficiary: trade.owner,
            command,
            fee: 1,
            bounds: crate::swap_monitor::Bounds {
                start_unix: input["start_unix"].as_u64().ok_or("S08_MONITOR_START")?,
                deadline_unix: input["deadline_unix"].as_u64().ok_or("S08_MONITOR_END")?,
                max_height: 4095,
                max_ticks: 64,
                poll_seconds: 2,
                max_backoff_seconds: 10,
            },
        };
        need(policy.valid(), "S08_BOUNDED_MONITOR_POLICY")?;
        save(&self.root.join("monitor-policy.json"), &policy)
    }
    fn s08_activate(&self) -> Check {
        use crate::swap_recovery::NativeExpectation;
        use crate::swap_recovery_activation::{ExternalActivation, activate_native};
        let package = import_package(self)?;
        let selected = intended(self)?;
        let NativeExpectation::Original { trust, .. } = selected.native else {
            return Err("S08_ORIGINAL_NATIVE_KIT_REQUIRED".into());
        };
        let role = |name| -> Check<_> {
            let role = self.role(name)?;
            Ok(crate::pndr_recovery_kit::ArchiveWorkerPin {
                path: role.path,
                sha256: hash(&role.sha256_hex)?,
            })
        };
        let workspace = self.root.join("recovery-checks/package-activation");
        let deadline = fees::phase_deadline()?;
        let request = crate::pndr_owner_restore::OwnerRestoreRequest {
            kit: crate::pndr_recovery_kit::KitCheckRequest {
                trust,
                factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
                kit: self.root.join("s08-import/native/bob-original-kit"),
                worker: role("archive")?,
                workspace,
            },
            destination: self.root.join("restored/bob"),
            coordinator: self.root.join("q/c.sock"),
            archive_verifier: role("verifier")?,
            envelope_worker: role("envelope")?,
            provider_worker: role("provider")?,
            history_helper: role("helper")?,
            engine_genesis: self.engine.clone(),
            clock: self.root.join("clock"),
            archive_codec: crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1,
            timeout_seconds: deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1),
        };
        let external_owner = request.destination.join("restored");
        let parent = external_owner.join("swap-external");
        let trade = hex::encode(package.summary().trade);
        let runtime = ExternalActivation {
            selection: read(
                &self.root.join("recovery-inputs/runtime-selection.json"),
                32768,
            )?,
            selection_path: external_owner.join("swap-external-selection.json"),
            signer_path: external_owner.join("swap-external-key"),
            directory: parent.join(&trade),
            keyring: parent.join(format!("{trade}-keyring")),
        };
        let start = Instant::now();
        let report = ck(
            activate_native(&package, request, runtime, true),
            "S08_PRODUCTION_NATIVE_FENCE_REJOIN_AND_EXTERNAL_RELOCATION",
        )?;
        need(report.disk_reopened, "S08_REPLACEMENT_DISK_REOPENED")?;
        let row = json!({"status":"ORIGINAL_KIT_RESTORED","indexed_wallet":report.indexed_wallet,"keyring":report.keyring,
            "public_pages":report.public_pages,"history_cache":report.history_cache,"writer_context":report.writer_context,
            "verified_height":report.verified_height,"writer_generation":report.writer_generation,"available_received":report.available_received,
            "disk_reopened":report.disk_reopened,"history_policy":report.history_policy});
        save(&self.root.join("restored/bob/owner-paths.json"), &row)?;
        save(
            &self.root.join("package-activation.json"),
            &json!({"status":"PASS","elapsed_seconds":start.elapsed().as_secs_f64(),
            "disk_reopened":true,"genuine_successor_fence":true,"original_native_checkpoint":hex::encode(package.summary().native_checkpoint),
            "original_external_checkpoint":package.summary().journal,"restored_owner":self.root.join("restored/bob"),
            "source_wallet_used":false,"production_snapshot_rejoin":true}),
        )
    }
    fn s08_monitor_tick(&self, target: u64) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let selected = intended(self)?;
        let trade = hex::encode(selected.inputs.trade);
        let (deadline, ready) =
            native_ready_handoff()?.ok_or("S08_MONITOR_NATIVE_READY_REQUIRED")?;
        let start = Instant::now();
        let socket = self.root.join("owner-1.sock");
        let label = self.unused_label("s08-restored-monitor")?;
        let outcome=self.actor_until_with_recovery(1,target,true,&label,Some(deadline),Some(ready),None,None,|client,actor| {
            let useful_start=Instant::now();
            let provider_before=cec_abci::pndr_call_metrics::snapshot();
            let bitcoin_before=cec_swap_btc::rpc::metrics_snapshot();
            let journal=self.root.join("restored/bob/restored/swap-external").join(&trade);
            let journal_before=journal_inventory(&journal)?;
            let request=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::MonitorTick{trade_id_hex:trade.clone()}}),"S08_RETAIN_ORIGINAL_MONITOR_TICK")?;
            let first=ck(client.deliver_once(&request),"S08_REAL_RESTORED_MONITOR_TICK")?;
            // deliver_once already retained the exact first reply. A refused
            // observation cannot make progress through status-only polling;
            // return through the normal owner stop/report path for diagnosis.
            // Accepted original work keeps the existing checkpoint query flow.
            need(first.status!=ResponseStatus::Deferred,"S08_MONITOR_TICK_DEFERRED")?;
            need(first.status!=ResponseStatus::Unknown,"S08_MONITOR_TICK_OUTCOME_UNKNOWN")?;
            need(!matches!(first.status,ResponseStatus::Refused|ResponseStatus::Stopped),"S08_MONITOR_TICK_NOT_REFUSED")?;
            need(first.swap.as_ref().is_some_and(|swap|swap["monitor"]["issued"]==true),
                "S08_MONITOR_TICK_DID_NOT_ISSUE")?;
            if std::env::var_os("CEC_SWAPS_S08_C1_PREPROOF_CORRECTION").is_some() {
                let swap=first.swap.as_ref().ok_or("S08_C1_PREPROOF_ORIGINAL_STATUS")?;
                let monitor=&swap["monitor"];
                let activation: Value=ck(serde_json::from_slice(&read(&self.root.join("c1-monitor-activation.json"),65536)?),"S08_C1_ACTIVATED_ORIGINAL_GRANT")?;
                need(monitor["successor"]==activation["grant"]
                    && monitor["original_workflow_exists"]==true
                    && monitor["original_request_exists"]==true
                    && monitor["original_outbox_tx_hex"].is_null()
                    && monitor["escrow_winner_hex"].is_null()
                    && swap["proof_dispatched"]==false
                    && swap["transaction_id_hex"].is_null(),"S08_C1_EXACT_UNDISPATCHED_ORIGINAL")?;
                // The monitor already admitted this exact operation. Resume its
                // retained preproof intent through ordinary Continue; never
                // reconstruct an uncertain proof or bypass outbox release.
                let command=monitor["command_id"].as_str().ok_or("S08_C1_ORIGINAL_CONTINUE_COMMAND")?.to_owned();
                let retained=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::Continue{command_id:command.clone()}}),"S08_C1_RETAIN_ORIGINAL_PREPROOF_CONTINUE")?;
                let resumed=ck(client.deliver_once(&retained),"S08_C1_CONTINUE_UNDISPATCHED_ORIGINAL")?;
                need(!matches!(resumed.status,ResponseStatus::Deferred|ResponseStatus::Unknown|ResponseStatus::Refused|ResponseStatus::Stopped)
                    && resumed.command_id.as_deref()==Some(command.as_str()),"S08_C1_NORMAL_ORIGINAL_CONTINUE_ACCEPTED")?;
                save(&self.root.join("c1-original-preproof-continuation.json"),&json!({"status":"PASS",
                    "before":first,"continue_response":resumed,"new_claim_command":false,
                    "controller_injected_preimage":false,"ordinary_continue_gates":true}))?;
            }
            let mut calls=0u64;
            let mut status_response_bytes=0u64;
            loop {
                need(Instant::now()<deadline&&!actor.is_finished(),"S08_ORIGINAL_MONITOR_PARENT")?;
                let response=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::Swap{operation:Swap::MonitorStatus{trade_id_hex:trade.clone()}}),"S08_MONITOR_STATUS_ORIGINAL_QUERY")?;
                calls+=1;
                status_response_bytes+=serde_json::to_vec(&response).map_err(|_|"S08_MONITOR_STATUS_METRIC")?.len() as u64;
                let mut checkpointed=false;
                if let Some(tx)=response.swap.as_ref().and_then(|v|v["transaction_id_hex"].as_str()) {
                    let address=ck(self.manifest["validators"][1]["api_address"].as_str().ok_or("S08_NATIVE_API")?.parse(),"S08_NATIVE_API")?;
                    if let Ok(Ok(row))=cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.to_owned()},65536,Duration::from_secs(3)).map(|r|r.into_result()) {
                        if matches!(row["status"].as_str(),Some("UNKNOWN"|"PENDING_UNKNOWN"))&&!row["last_error"].is_null(){return Err("S08_COLLECTOR_ERROR_ORIGINAL_OUTCOME_UNCERTAIN".into())}
                        checkpointed=row["status"]=="CHECKPOINTED";
                    }
                }
                if checkpointed {
                    let swap=response.swap.as_ref().ok_or("S08_MONITOR_RESULT")?;
                    let tx=swap["transaction_id_hex"].as_str().ok_or("S08_MONITOR_ORIGINAL_TX")?;
                    let monitor=&swap["monitor"];
                    need(monitor["issued"]==true,"S08_ONE_ENROLLED_PROTECTIVE_CLAIM")?;
                    // A duplicate genuine tick in this same owner is a query of
                    // the same command; it cannot select another native proof.
                    let again=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::Swap{operation:Swap::MonitorTick{trade_id_hex:trade.clone()}}),"S08_DUPLICATE_TICK_ORIGINAL_QUERY")?;
                    let after=again.swap.as_ref().ok_or("S08_DUPLICATE_TICK_STATUS")?;
                    need(after["native_command_hex"]==swap["native_command_hex"]&&after["transaction_id_hex"]==swap["transaction_id_hex"],"S08_REPEATED_TICK_SAME_ORIGINAL")?;
                    let provider_calls=cec_abci::pndr_call_metrics::snapshot().delta_since(provider_before);
                    let bitcoin_rpc=cec_swap_btc::rpc::metrics_snapshot().delta_since(bitcoin_before);
                    let journal_after=journal_inventory(&journal)?;
                    return save(&self.root.join("monitor-completion.json"),&json!({"status":"PASS","elapsed_seconds":start.elapsed().as_secs_f64(),
                        "resident_useful_work_seconds":useful_start.elapsed().as_secs_f64(),
                        "measurement_boundary":"first resident tick through original native checkpoint and duplicate tick; excludes owner startup, status IPC and direct native-status HTTP from network totals",
                        "owner_coordinator_and_discovery_calls":provider_calls,"bitcoin_cli_rpc":bitcoin_rpc,
                        "journal_files_before":journal_before.0,"journal_files_after":journal_after.0,
                        "journal_bytes_before":journal_before.1,"journal_bytes_after":journal_after.1,
                        "journal_growth_bytes":journal_after.1 as i128-journal_before.1 as i128,
                        "tick_calls":2,"status_calls":calls,"status_response_bytes":status_response_bytes,
                        "response_bytes":serde_json::to_vec(&response).map_err(|_|"S08_MONITOR_METRICS")?.len(),
                        "transaction_id_hex":tx,"monitor":monitor,"duplicate_tick_same_original":true,
                        "public_preimage_from_adapter":true,"controller_injected_preimage":false}));
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        outcome?;
        let policy: crate::swap_monitor::Policy = ck(
            serde_json::from_slice(&read(
                &self.root.join("recovery-inputs/monitor-policy.json"),
                16384,
            )?),
            "S08_RETAINED_MONITOR_POLICY",
        )?;
        self.swaps_command_capture(
            1,
            target,
            "native-claim",
            &hex::encode(policy.command),
            None,
        )
    }

    fn s08_c1_supplement(&self) -> Check<(Value, [u8; 32])> {
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_C1_SUPPLEMENT")
                .ok_or("S08_C1_EXPLICIT_SUPPLEMENT_REQUIRED")?,
        );
        need(
            self.swaps_s08_journey()
                && path == self.root.join("s08-c1-started.json")
                && !std::fs::symlink_metadata(&path)
                    .map_err(|_| "S08_C1_SUPPLEMENT_METADATA")?
                    .file_type()
                    .is_symlink(),
            "S08_C1_EXACT_SUPPLEMENT",
        )?;
        let bytes = read(&path, 65536)?;
        let supplement: Value = ck(serde_json::from_slice(&bytes), "S08_C1_SUPPLEMENT")?;
        let number = |key: &str| supplement[key].as_u64().ok_or("S08_C1_CLOCK_FIELD");
        let start = number("start_unix")?;
        let action = number("action_deadline_unix")?;
        let end = number("deadline_unix")?;
        let start_ns = number("started_monotonic_ns")?;
        let action_ns = number("action_deadline_monotonic_ns")?;
        let end_ns = number("deadline_monotonic_ns")?;
        need(
            supplement["schema"] == "cec-swaps-s08-c1-local-supplement-v1"
                && action > start
                && action.checked_sub(start).is_some_and(|n| n <= 6600)
                && end.checked_sub(start).is_some_and(|n| n <= 7200)
                && end.checked_sub(action).is_some_and(|n| n >= 600)
                && action_ns > start_ns
                && action_ns
                    .checked_sub(start_ns)
                    .is_some_and(|n| n <= 6_600_000_000_000)
                && end_ns
                    .checked_sub(start_ns)
                    .is_some_and(|n| n <= 7_200_000_000_000)
                && end_ns
                    .checked_sub(action_ns)
                    .is_some_and(|n| n >= 600_000_000_000)
                && supplement["original_parent_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &self.root.join("controller-parent.json"),
                        4096,
                    )?)),
            "S08_C1_FINITE_ORIGINAL_PARENT_BINDING",
        )?;
        Ok((supplement, Sha256::digest(&bytes).into()))
    }

    fn s08_c1_monitor(&self, target: u64, activate: bool) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let (supplement, supplement_digest) = self.s08_c1_supplement()?;
        let expected = &supplement["expected"];
        let trade = expected["trade_id_hex"]
            .as_str()
            .ok_or("S08_C1_TRADE")?
            .to_owned();
        let policy: crate::swap_monitor::Policy = ck(
            serde_json::from_slice(&read(
                &self.root.join("recovery-inputs/monitor-policy.json"),
                16384,
            )?),
            "S08_C1_ORIGINAL_POLICY",
        )?;
        need(
            hex::encode(policy.trade) == trade
                && policy.fee == 1
                && policy.bounds.max_ticks == 64
                && policy.bounds.max_height == 4095
                && hex::encode(policy.digest().map_err(|_| "S08_C1_POLICY_DIGEST")?)
                    == expected["original_policy_digest_hex"],
            "S08_C1_CAPTURED_POLICY_UNCHANGED",
        )?;
        let socket = self.root.join("owner-1.sock");
        let label = self.unused_label(if activate {
            if std::env::var_os("CEC_SWAPS_S08_C1_EXECUTION_CORRECTION").is_some() {
                "s08-c1-monitor-activate-execution-correction"
            } else {
                "s08-c1-monitor-activate"
            }
        } else {
            "s08-c1-monitor-reconcile"
        })?;
        let start = Instant::now();
        let deadline = fees::phase_deadline()?;
        let report = self.actor_until_with_recovery(1, target, true, &label, Some(deadline), None, None, None, |client, _actor| {
            let before = ck(crate::runtime_ipc::call(&socket, TypedRuntimeCommand::Swap {
                operation: Swap::MonitorStatus { trade_id_hex: trade.clone() },
            }), "S08_C1_CURRENT_ORIGINAL_STATUS")?;
            need(before.status == ResponseStatus::Observed, "S08_C1_AUTHENTICATED_STATUS")?;
            let monitor = &before.swap.as_ref().ok_or("S08_C1_MONITOR_STATUS")?["monitor"];
            need(
                monitor["policy_digest_hex"] == expected["original_policy_digest_hex"]
                    && monitor["command_id"] == expected["command_id_hex"]
                    && monitor["native_command_hex"] == expected["native_command_hex"]
                    && monitor["escrow_hex"] == expected["escrow_hex"]
                    && monitor["consumption_hex"] == expected["consumption_hex"]
                    && monitor["original_ticks"] == 3 && monitor["max_ticks"] == 64
                    && monitor["max_height"] == 4095
                    && monitor["original_deadline_unix"] == policy.bounds.deadline_unix,
                "S08_C1_CURRENT_ORIGINAL_BINDINGS",
            )?;
            let first_activation = self.root.join("c1-monitor-activation.json");
            if first_activation.exists() {
                let prior: Value = ck(serde_json::from_slice(&read(&first_activation, 65536)?), "S08_C1_PRIOR_ACTIVATION")?;
                need(!monitor["successor"].is_null() && prior["grant"] == monitor["successor"],
                    "S08_C1_MISSING_OR_ROLLED_BACK_SUCCESSOR")?;
            }
            if !activate {
                let preproof=std::env::var_os("CEC_SWAPS_S08_C1_PREPROOF_CORRECTION").is_some();
                if preproof {
                    let swap=before.swap.as_ref().ok_or("S08_C1_PREPROOF_RECONCILIATION")?;
                    need(first_activation.exists() && monitor["issued"]==true
                        && monitor["original_workflow_exists"]==true && monitor["original_request_exists"]==true
                        && monitor["original_outbox_tx_hex"].is_null() && monitor["escrow_winner_hex"].is_null()
                        && swap["proof_dispatched"]==false && swap["transaction_id_hex"].is_null(),
                        "S08_C1_FRESH_UNDISPATCHED_ORIGINAL_RECONCILIATION")?;
                }
                return Ok(json!({"schema":"cec-swaps-s08-c1-monitor-reconciliation-v1", "status":"PASS",
                    "supplement_sha256":hex::encode(supplement_digest), "monitor":monitor,
                    "grant_active_same_original":preproof,
                    "original_status":before, "financial_command_issued":false}));
            }
            let grant = if !monitor["successor"].is_null() {
                ck(serde_json::from_value::<crate::swap_monitor::SuccessorGrant>(monitor["successor"].clone()),
                    "S08_C1_EXACT_EXISTING_GRANT")?
            } else {
                let fee_nullifier = expected["original_bob_fee_nullifier_hex"].as_str().ok_or("S08_C1_ORIGINAL_FEE")?;
                let candidates = monitor["successor_fee_notes"].as_array().ok_or("S08_C1_CURRENT_FEE_NOTES")?;
                let selected: Vec<_> = candidates.iter().filter(|note| note["nullifier_hex"] == fee_nullifier).collect();
                need(selected.len() == 1 && selected[0]["amount"] == 30,
                    "S08_C1_ORIGINAL_THIRTY_FEE_NOTE")?;
                let grant = json!({
                    "original_policy_digest":hash(monitor["policy_digest_hex"].as_str().ok_or("S08_C1_POLICY")?)?,
                    "original_progress_digest":hash(monitor["original_progress_digest_hex"].as_str().ok_or("S08_C1_PROGRESS")?)?,
                    "native_command":hash(monitor["native_command_hex"].as_str().ok_or("S08_C1_COMMAND")?)?,
                    "escrow":hash(monitor["escrow_hex"].as_str().ok_or("S08_C1_C")?)?,
                    "consumption":hash(monitor["consumption_hex"].as_str().ok_or("S08_C1_N")?)?,
                    "fee_note":hash(selected[0]["commitment_hex"].as_str().ok_or("S08_C1_FEE_COMMITMENT")?)?,
                    "fee_nullifier":hash(fee_nullifier)?, "authority":monitor["successor_authority"],
                    "supplement":supplement_digest, "boot_id":supplement["boot_id"],
                    "started_monotonic_ns":supplement["started_monotonic_ns"],
                    "action_deadline_monotonic_ns":supplement["action_deadline_monotonic_ns"],
                    "bounds":{"start_unix":supplement["start_unix"], "deadline_unix":supplement["action_deadline_unix"],
                        "max_height":policy.bounds.max_height, "max_ticks":policy.bounds.max_ticks,
                        "poll_seconds":policy.bounds.poll_seconds, "max_backoff_seconds":policy.bounds.max_backoff_seconds}});
                ck(serde_json::from_value::<crate::swap_monitor::SuccessorGrant>(grant), "S08_C1_CURRENT_AUTHORITY_GRANT")?
            };
            need(grant.valid() && grant.supplement == supplement_digest && grant.local_remaining().is_some(),
                "S08_C1_LIVE_SELECTED_GRANT")?;
            let retained = ck(client.retain(TypedRuntimeCommand::Swap {
                operation: Swap::MonitorSucceed { trade_id_hex:trade.clone(), grant:grant.clone() },
            }), "S08_C1_RETAIN_SUCCESSOR_ACTIVATION")?;
            let after = ck(client.deliver_once(&retained), "S08_C1_ACTIVATE_FROM_RESTORED_OWNER")?;
            let value = ck(serde_json::to_value(&grant), "S08_C1_GRANT_VALUE")?;
            need(after.status == ResponseStatus::Observed
                && after.swap.as_ref().is_some_and(|swap| swap["monitor"]["successor"] == value
                    && swap["monitor"]["original_ticks"] == 3
                    && swap["monitor"]["policy_digest_hex"] == expected["original_policy_digest_hex"]),
                "S08_C1_DURABLE_SUCCESSOR_ACTIVATED")?;
            Ok(json!({"schema":"cec-swaps-s08-c1-monitor-activation-v1", "status":"PASS",
                "supplement_sha256":hex::encode(supplement_digest), "grant":value,
                "original_status":before, "activated_status":after,
                "exact_idempotent_replay":!monitor["successor"].is_null(), "financial_command_issued":false}))
        })?;
        let mut report = report;
        report["elapsed_seconds"] = json!(start.elapsed().as_secs_f64());
        report["normal_owner_stop"] = json!(true);
        let initial = self.root.join(if activate {
            "c1-monitor-activation.json"
        } else {
            "c1-monitor-reconciliation.json"
        });
        let output = if initial.exists() {
            self.root.join(format!("c1-{label}.json"))
        } else {
            initial
        };
        need(!output.exists(), "S08_C1_PRESERVE_ORIGINAL_REPORT")?;
        save(&output, &report)
    }
}
impl Run {
    fn s08_monitor_idle(&self, target: u64) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let trade = std::env::var("CEC_SWAPS_S08_TRADE").map_err(|_| "S08_IDLE_TRADE")?;
        hash(&trade)?;
        let deadline = fees::phase_deadline()?;
        let socket = self.root.join("owner-1.sock");
        let journal = self.owner(1).join("swap-external").join(&trade);
        let label = self.unused_label("s08-monitor-idle")?;
        self.actor_until_with_recovery(1,target,true,&label,Some(deadline),None,None,None,|_,actor| {
            let mut observations=Vec::new();
            for ordinal in 0..2 {
                need(Instant::now()<deadline&&!actor.is_finished(),"S08_IDLE_ORIGINAL_PARENT")?;
                if ordinal>0{std::thread::sleep(Duration::from_secs(2));}
                let before=journal_inventory(&journal)?;let start=Instant::now();
                let provider_before=cec_abci::pndr_call_metrics::snapshot();
                let bitcoin_before=cec_swap_btc::rpc::metrics_snapshot();
                let response=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::Swap{operation:Swap::MonitorTick{trade_id_hex:trade.clone()}}),"S08_IDLE_REAL_MONITOR_TICK")?;
                let elapsed=start.elapsed().as_secs_f64();
                let provider_calls=cec_abci::pndr_call_metrics::snapshot().delta_since(provider_before);
                let bitcoin_rpc=cec_swap_btc::rpc::metrics_snapshot().delta_since(bitcoin_before);
                let after=journal_inventory(&journal)?;
                let swap=response.swap.as_ref().ok_or("S08_IDLE_STATUS")?;
                need(response.status==ResponseStatus::Observed&&swap["monitor"]["issued"]==false&&swap["transaction_id_hex"].is_null(),"S08_IDLE_NO_PUBLIC_PREIMAGE_NO_CLAIM")?;
                observations.push(json!({"ordinal":ordinal,"elapsed_seconds":elapsed,"response_bytes":serde_json::to_vec(&response).map_err(|_|"S08_IDLE_RESPONSE_BYTES")?.len(),
                    "journal_files_before":before.0,"journal_files_after":after.0,"journal_bytes_before":before.1,"journal_bytes_after":after.1,
                    "journal_growth_bytes":after.1 as i128-before.1 as i128,"monitor":swap["monitor"],
                    "measurement_boundary":"one resident MonitorTick; excludes owner startup and status IPC from network totals",
                    "owner_coordinator_and_discovery_calls":provider_calls,"bitcoin_cli_rpc":bitcoin_rpc}));
            }
            save(&self.root.join("monitor-idle-metrics.json"),&json!({"status":"PASS","resident_owner":true,"same_core_tip":true,
                "new_financial_effects":0,"ticks":observations}))
        })
    }
}

#[test]
#[ignore = "exact S08 controller, matching artifacts and actual native/Bitcoin Core services required"]
fn native_swaps_s08_phase() {
    let result = (|| -> Check {
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S08_ROOT").ok_or("S08_ROOT")?);
        need(
            cec_core::pndr_swaps_s08_binding::is_fixture_root(&root),
            "S08_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S08_PHASE").map_err(|_| "S08_PHASE")?;
        if std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION").is_some() {
            let selected = ck(
                cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
                "S08_FINITE_RUNTIME_SELECTION",
            )?;
            need(
                !matches!(selected.ordinal, 19 | 20 | 21 | 22 | 23 | 24)
                    || ns8_runtime_phase_allowed(&phase),
                "S08_NS8_EXTERNAL_ONLY_PHASE",
            )?;
        }
        if phase == "owner-stop" {
            // Called only by the selected guest executor. Keep the exact root,
            // pinned socket/path and SO_PEERCRED checks; no wallet is opened
            // and expired financial authority is neither refreshed nor used.
            let reply = ck(
                ck(crate::runtime_ipc::OwnerStopContext::from_env(), "S08_OWNER_STOP_CONTEXT")?
                    .ok_or("S08_OWNER_STOP_SESSION_REQUIRED")?
                    .stop(&root),
                "S08_OWNER_STOP_IPC",
            )?;
            return need(
                reply.status == ResponseStatus::Stopped,
                "S08_OWNER_STOP_NOT_TERMINAL",
            );
        }
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.swaps_s08_journey()
                && run.genesis.ledger().descriptor().swaps_s08_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S08_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 5,
            "S08_ACTUAL_PROFILE_AND_FIVE_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S08_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S08_HEIGHT")?;
        if phase.starts_with("recovery-") {
            return run.recovery_phase(&phase, target);
        }
        match phase.as_str() {
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "trade-requests" => run.s08_trade_requests(target),
            "core-loss-preflight" => run.s08_core_loss_preflight(),
            "package-capture" => run.s08_capture(target),
            "monitor-policy" => run.s08_monitor_policy(target),
            "monitor-unenrolled" => run.s08_monitor_unenrolled(target),
            "monitor-tick" => run.s08_monitor_tick(target),
            "monitor-successor-activate" => run.s08_c1_monitor(target, true),
            "monitor-successor-reconcile" => run.s08_c1_monitor(target, false),
            "retained-completion-continue" => run.retained_completion_continue(target),
            "protected-claim-continue" => run.protected_claim_continue(target),
            "operational-extension-continue" => run.operational_extension_continue(target),
            "completion-authorize" => run.c2_authorize(target),
            "completion-continue" => run.c2_continue(target),
            "startup-reissue-unit2-consumption-reconcile" => {
                run.unit2_consumption_reconcile(target)
            }
            "unit3-recovery-preflight" | "unit4-recovery-preflight" => {
                run.unit3_recovery_preflight(target)
            }
            "unit3-recovery-continue" | "unit4-recovery-continue" => {
                run.unit3_recovery_continue(target)
            }
            "startup-reissue-preflight" => run.c2r_startup_reissue_preflight(target),
            "startup-reissue-continue" => run.c2r_startup_reissue_continue(target),
            "c2r-recovery-preflight" => run.c2r_recovery_preflight(target),
            "c2r-recovery-continue" => run.c2r_recovery_continue(target),
            "c2r-consumption-reconcile" => run.c2r_consumption_reconcile(target),
            "monitor-idle" => run.s08_monitor_idle(target),
            "package-activate" => run.s08_activate(),
            "package-import" => {
                save(
                    &root.join("s08-import/source-denial.json"),
                    &private_source_denial(&run)?,
                )?;
                let package = import_package(&run)?;
                crate::swap_recovery_activation::materialize_native_originals(
                    &package,
                    &root.join("s08-import/native/bob-original-kit"),
                    &root.join("s08-import/native/bob-original-card.json"),
                )
                .map_err(|_| "S08_AUTHENTICATED_ORIGINAL_MATERIALIZATION".to_owned())
            }
            "command" => run.swaps_command(target),
            "snapshot" => run.swaps_snapshot(target),
            "transfer" => run.swaps_transfer(target),
            _ => Err("S08_UNKNOWN_PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S08_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S08_PHASE_FAILED");
    println!("SWAPS_S08_PHASE_PASS");
}

// Offline retained-input diagnosis only. The caller supplies a read-only,
// endpoint-masked namespace; this never enters the owner runtime or wallet.
#[test]
#[ignore = "requires isolated retained immutable inputs"]
fn diag4_original_configuration() {
    assert_eq!(std::env::var("CEC_DIAG4_OFFLINE").as_deref(), Ok("1"));
    // This test executable is deliberately not adopted by the retained selection.
    // Authenticate immutable inputs with the production loaders; never bypass
    // Run::load's actual-SDK guard or claim current runtime adoption.
    let root = selected_root().unwrap();
    let raw: Value = serde_json::from_slice(
        &read(
            &root.join("s08-native-onward-received-owner-0-config.json"),
            65536,
        )
        .unwrap(),
    )
    .unwrap();
    let config: OwnerRuntimeConfig = serde_json::from_value(raw.clone()).unwrap();
    let selected =
        crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime()
            .unwrap()
            .unwrap();
    let obs6 = std::env::var("CEC_SWAPS_S08_OBS6_PREFLIGHT").as_deref() == Ok("1");
    assert_eq!(
        obs6,
        selected.paths.ordinal == 24,
        "OBS6_EXACT_SELECTED_SLOT"
    );
    let obs5 = std::env::var("CEC_SWAPS_S08_OBS5_PREFLIGHT").as_deref() == Ok("1");
    assert_eq!(
        obs5,
        selected.paths.ordinal == 23,
        "OBS5_EXACT_SELECTED_SLOT"
    );
    let obs3 = std::env::var("CEC_SWAPS_S08_OBS3_PREFLIGHT").as_deref() == Ok("1");
    assert_eq!(
        obs3,
        selected.paths.ordinal == 22,
        "OBS3_EXACT_SELECTED_SLOT"
    );
    let obs2 = std::env::var("CEC_SWAPS_S08_OBS2_PREFLIGHT").as_deref() == Ok("1");
    assert_eq!(obs2, selected.paths.ordinal == 21, "OBS2_EXACT_SELECTED_SLOT");
    let ns8_r1 = std::env::var("CEC_SWAPS_S08_NS8_R1_PREFLIGHT").as_deref() == Ok("1");
    assert_eq!(ns8_r1, selected.paths.ordinal == 20, "NS8_R1_EXACT_SELECTED_SLOT");
    let ns8 = std::env::var("CEC_SWAPS_S08_NS8_PREFLIGHT").as_deref() == Ok("1");
    assert_eq!(ns8, selected.paths.ordinal == 19, "NS8_EXACT_SELECTED_SLOT");
    let ns7 = std::env::var("CEC_SWAPS_S08_NS7_PREFLIGHT").as_deref() == Ok("1");
    let ns6 = std::env::var("CEC_SWAPS_S08_NS6_PREFLIGHT").as_deref() == Ok("1");
    assert_eq!(ns7, selected.paths.ordinal == 18, "NS7_EXACT_SELECTED_SLOT");
    assert_eq!(ns6, selected.paths.ordinal == 17, "NS6_EXACT_SELECTED_SLOT");
    if ns6 || ns7 || ns8 || ns8_r1 || obs2 || obs3 || obs5 || obs6 {
        assert!(std::env::var_os("CEC_DIAG4_BASELINE").is_none());
    }
    let profile = cec_abci::cli::NamProfileFiles::load(&config.profile_directory).unwrap();
    let crate::pndr_owner_runtime::ReleaseSettings::Local { authorization, .. } = &config.release
    else {
        panic!("DIAG4_LOCAL");
    };
    let genesis = ApplicationGenesis::load_swaps_s08_local_with_cancel(
        &config.history_helper.worker().unwrap().path,
        &config.engine_genesis.path,
        hash(&config.engine_genesis.sha256_hex).unwrap(),
        hash(&config.expected.config_hex).unwrap(),
        profile.artifacts(),
        profile.trust(),
        &authorization.private_bytes(262144).unwrap(),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(90),
    )
    .unwrap()
    .with_operational_extension(selected.permit.clone())
    .unwrap();
    let roles: Value =
        serde_json::from_slice(&read(&selected.roles_path(), 262144).unwrap()).unwrap();
    let native = root.join("native");
    let mut input: Value =
        serde_json::from_slice(&read(&root.join("runtime.json"), 65536).unwrap()).unwrap();
    select_current_discovery_input(&root, &native, &mut input, &roles).unwrap();
    let manifest =
        serde_json::from_slice(&read(&native.join("manifest.json"), 262144).unwrap()).unwrap();
    let run = Run {
        engine: config.engine_genesis.path.clone(),
        root,
        genesis: Arc::new(genesis),
        roles,
        input,
        manifest,
        native,
    };
    let owner = std::env::var("CEC_SWAPS_S08_OWNER")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert!(matches!(owner, 0 | 1 | 2));
    assert!(
        !(ns8 || ns8_r1 || obs2 || obs3 || obs5 || obs6) || owner == 1,
        "NS8_BOB_ONLY_COMPOSITION"
    );
    let target = raw["history_target"].as_u64().unwrap();
    let mut candidate = run.config(owner, target, owner == 1).unwrap();
    run.s08_receive_only_actor_config(owner, &mut candidate)
        .unwrap();
    if owner == 0 {
        if ns6 || ns7 || ns8 || ns8_r1 || obs2 || obs3 || obs5 || obs6 {
            // New selected workers may differ; original owner/context and
            // service inputs still match the immutable DIAG4 capture.
            assert_eq!(candidate["expected"], raw["expected"], "NS6_ORIGINAL_CONTEXT");
            assert_eq!(candidate["services"], raw["services"], "NS6_ORIGINAL_SERVICES");
        } else {
            assert!(candidate == raw, "DIAG4_EXACT_CAPTURE_BUILDER");
        }
    }
    let check = |value: Value| {
        let config: OwnerRuntimeConfig = serde_json::from_value(value).unwrap();
        crate::pndr_owner_runtime::preflight_receiving_configuration(
            &config,
            run.genesis.clone(),
            run.supplemental_verifier().unwrap(),
        )
    };
    let before = cec_abci::pndr_call_metrics::snapshot();
    let result = if owner == 0 && !ns6 {
        crate::pndr_owner_runtime::preflight_receiving_configuration(
            &config,
            run.genesis.clone(),
            run.supplemental_verifier().unwrap(),
        )
    } else {
        check(candidate.clone())
    };
    if std::env::var_os("CEC_DIAG4_BASELINE").is_none() {
        assert!(result.is_ok(), "DIAG4_CORRECTED_COMPOSITION");
        let output = PathBuf::from(std::env::var_os("CEC_DIAG4_OUTPUT").unwrap());
        save(
            &output.join(format!("owner-{owner}-candidate.json")),
            &candidate,
        )
        .unwrap();
        if ns6 || ns7 || ns8 || ns8_r1 || obs2 || obs3 || obs5 || obs6 {
            // Reuse unchanged DIAG4 refusals; this route exercises only the
            // three newly selected positive compositions, without authority.
            let delta = cec_abci::pndr_call_metrics::snapshot().delta_since(before);
            assert_eq!(delta.coordinator_calls, 0, "NS6_NO_PROVIDER_IPC");
            assert_eq!(delta.discovery_worker_calls, 0, "NS6_NO_DISCOVERY_WORKER");
            if obs6 {
                eprintln!("OBS6_COMPOSITION owner={owner} composed_ok=true");
            } else if obs5 {
                eprintln!("OBS5_COMPOSITION owner={owner} composed_ok=true");
            } else if obs3 {
                eprintln!("OBS3_COMPOSITION owner={owner} composed_ok=true");
            } else if obs2 {
                eprintln!("OBS2_COMPOSITION owner={owner} composed_ok=true");
            } else if ns8_r1 {
                eprintln!("NS8_R1_COMPOSITION owner={owner} composed_ok=true");
            } else if ns8 {
                eprintln!("NS8_COMPOSITION owner={owner} composed_ok=true");
            } else if ns7 {
                eprintln!("NS7_COMPOSITION owner={owner} composed_ok=true");
            } else {
                eprintln!("NS6_COMPOSITION owner={owner} composed_ok=true");
            }
            return;
        }
        for (name, changed) in [
            ("outgoing", {
                let mut v = candidate.clone();
                v["receive_only"] = json!(false);
                v
            }),
            ("recovery_continuation", {
                let mut v = candidate.clone();
                v["swap_claim_continuation"] = v["engine_genesis"].clone();
                v
            }),
            ("crossed_context", {
                let mut v = candidate.clone();
                v["expected"]["network_hex"] = json!("00".repeat(32));
                v
            }),
            ("missing_escrow", {
                let mut v = candidate.clone();
                v["escrow_worker"] = Value::Null;
                v
            }),
            ("crossed_worker", {
                let mut v = candidate.clone();
                v["contact_history_worker"]["sha256_hex"] = json!("00".repeat(32));
                v
            }),
            ("crossed_owner", {
                let mut v = candidate.clone();
                let other = run
                    .config(if owner == 0 { 2 } else { 0 }, target, false)
                    .unwrap();
                v["services"]["receive_enrollment"] =
                    other["services"]["receive_enrollment"].clone();
                v
            }),
        ] {
            assert!(check(changed).is_err(), "DIAG4_REFUSAL_{name}");
            eprintln!("DIAG4_REFUSAL owner={owner} case={name} status=PASS");
        }
        assert!(
            crate::pndr_owner_runtime::preflight_receiving_configuration(
                &serde_json::from_value(candidate.clone()).unwrap(),
                run.genesis.clone(),
                None
            )
            .is_err()
        );
        if owner == 1 {
            let mut missing_abort = candidate.clone();
            missing_abort["receive_only_external_abort_trade_hex"] = Value::Null;
            assert!(
                check(missing_abort).is_err(),
                "DIAG4_BOB_EXACT_ABORT_REQUIRED"
            );
        }
        let mut missing = candidate.clone();
        missing["services"]
            .as_object_mut()
            .unwrap()
            .remove("original");
        assert!(serde_json::from_value::<OwnerRuntimeConfig>(missing).is_err());
        eprintln!("DIAG4_REFUSAL owner={owner} case=missing_original_or_supplemental status=PASS");
    }
    let delta = cec_abci::pndr_call_metrics::snapshot().delta_since(before);
    assert_eq!(delta.coordinator_calls, 0, "DIAG4_NO_PROVIDER_IPC");
    assert_eq!(delta.discovery_worker_calls, 0, "DIAG4_NO_DISCOVERY_WORKER");
    eprintln!(
        "DIAG4_COMPOSITION owner={owner} composed_ok={}",
        result.is_ok()
    );
    if std::env::var("CEC_DIAG4_BASELINE").as_deref() == Ok("1") {
        assert!(matches!(
            result,
            Err(crate::pndr_owner_runtime::Error::Configuration)
        ));
    } else {
        assert!(result.is_ok(), "DIAG4_CORRECTED_COMPOSITION");
    }
}
