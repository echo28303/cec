//! Narrow S04 adapter: existing owner/store/services and genuine native history.
//! It supplies fixture requests and scheduling, never a funding/finality verdict.
use super::*;
use crate::{runtime_ipc::TypedRuntimeCommand, swap_owner::Command as Swap};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    label: String,
    owner: usize,
    operation: Swap,
    drop_native_ack: bool,
    #[serde(default)]
    original_label: Option<String>,
}
fn label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 80 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Shared by the original harness and disposable connected reply tests. The
/// controller's consumed dispatch still owns admission; this never retries.
fn observe_and_save_current_abort(
    client: &RuntimeClient,
    retained: &crate::runtime_client::RetainedCommand,
    trade: &str,
    request_hash: &str,
    output: &Path,
    deadline: Instant,
) -> Check {
    observe_and_save_current_abort_with_persistence(
        client,
        retained,
        trade,
        request_hash,
        output,
        deadline,
        |path, value| save(path, value),
    )
}

// The shared harness uses durable save; disposable fixtures inject a failure
// after publication to verify that collection also requires phase completion.
fn observe_and_save_current_abort_with_persistence(
    client: &RuntimeClient,
    retained: &crate::runtime_client::RetainedCommand,
    trade: &str,
    request_hash: &str,
    output: &Path,
    deadline: Instant,
    persist_result: impl FnOnce(&Path, &Value) -> Check,
) -> Check {
    let diagnostic = output
        .parent()
        .and_then(Path::parent)
        .ok_or("S08_REPLY_OUTPUT_PARENT")?
        .join("s08-abort-reply-diagnostic.json");
    need(
        !output.exists() && !diagnostic.exists(),
        "S08_REPLY_ATTEMPT_OUTPUT_OCCUPIED",
    )?;
    need(Instant::now() < deadline, "S04_ORIGINAL_COMMAND_PARENT")?;
    let started = Instant::now();
    let mut received = None;
    let response = client.reobserve_retained_swap_abort_until(retained, trade, deadline, |reply| {
        received = Some(json!({"status":reply.status,"error_code":reply.error_code}));
    });
    // Preserve the actual closed status/error or client failure before any
    // assertion discards it. No wallet payload or arbitrary error is exported.
    save(
        &diagnostic,
        &json!({
            "schema":"cec-swaps-s08-abort-reply-diagnostic-v1",
            "request_sha256":request_hash,"local_request_id":retained.local_request_id(),
            "command_request_sha256":retained.request_sha256_hex(),
            "received":received,"client_error":response.as_ref().err().map(ToString::to_string),
            "elapsed_us":started.elapsed().as_micros(),"parent_expired":Instant::now()>=deadline,
            "scope":"CURRENT_ATTEMPT_DIAGNOSTIC_NOT_SUCCESS_OR_AUTHORITY"
        }),
    )?;
    let response = ck(response, "S04_QUERY_ORIGINAL_AFTER_UNKNOWN")?;
    need(Instant::now() < deadline, "S04_ORIGINAL_COMMAND_PARENT")?;
    need(
        !matches!(
            response.status,
            ResponseStatus::Unknown | ResponseStatus::Accepted
        ),
        "S08_ORIGINAL_ABORT_OBSERVATION_PENDING",
    )?;
    let result = json!({"schema":"cec-swaps-s08-command-result-v1", "request_sha256":request_hash,
        "local_request_id":retained.local_request_id(),"command_request_sha256":retained.request_sha256_hex(),
        "response":response,
        "observation_scope":"CURRENT_READ_OF_RETAINED_ORIGINAL_ABORT_REQUEST_ORIGINAL_REPLY_REMAINS_UNKNOWN"});
    persist_result(output, &result)?;
    need(
        read(output, 262144)? == ck(serde_json::to_vec(&result), "PRIVATE_ENCODING")?,
        "S08_REPLY_RESULT_READBACK",
    )?;
    need(Instant::now() < deadline, "S04_ORIGINAL_COMMAND_PARENT")
}

#[path = "swaps_s08_reply_component.rs"]
mod reply_component;

#[test]
#[ignore = "explicit disposable REPLY1 directory and phase required"]
fn reply1_connected_abort_fixture() {
    reply_component::connected_fixture();
}
fn payment_checkpointed(tx: &str, row: &Value) -> Check<bool> {
    // Inclusion remains authoritative when a prior collector error is retained.
    if row["status"] == "CHECKPOINTED" {
        return Ok(true);
    }
    // S04's availability relay does not finish a failed collector's receipt.
    // Retained partial signatures remain uncertain; stop this journey without
    // treating their presence as ongoing collection or permitting a resend.
    if matches!(row["status"].as_str(), Some("UNKNOWN" | "PENDING_UNKNOWN"))
        && !row["last_error"].is_null()
    {
        return Err(format!(
            "S04_COLLECTOR_ERROR_OUTCOME_UNCERTAIN {}",
            json!({"transaction":tx,"status":row["status"],"last_error":row["last_error"]})
        ));
    }
    Ok(false)
}
#[test]
fn collector_error_retains_uncertainty_and_checkpoint_dominates_stale_error() {
    let tx = "12".repeat(32);
    assert!(!payment_checkpointed(&tx, &json!({"status":"UNKNOWN","last_error":null})).unwrap());
    for status in ["PENDING_UNKNOWN", "FINAL_NOT_YET_SPENDABLE"] {
        assert!(!payment_checkpointed(&tx, &json!({"status":status,"last_error":null})).unwrap());
    }
    assert!(
        !payment_checkpointed(
            &tx,
            &json!({"status":"FINAL_NOT_YET_SPENDABLE","last_error":"UNAVAILABLE"})
        )
        .unwrap()
    );
    for status in ["UNKNOWN", "PENDING_UNKNOWN"] {
        let error = payment_checkpointed(&tx, &json!({"status":status,"last_error":"UNAVAILABLE"}))
            .unwrap_err();
        assert!(
            error.contains(&tx)
                && error.contains(status)
                && error.contains("UNAVAILABLE")
                && error.contains("OUTCOME_UNCERTAIN")
        );
    }
    assert!(
        payment_checkpointed(
            &tx,
            &json!({"status":"CHECKPOINTED","last_error":"NOT_READY"})
        )
        .unwrap()
    );
}
fn original_guarded(response: &crate::runtime_ipc::RuntimeResponse, command: &str) -> bool {
    use crate::pndr_api::{FinancialState, Freshness, ProtectionState, Response};
    matches!(&response.contact_payment, Some(Response::Operation { operation })
        if operation.command_id.as_deref() == Some(command)
            && operation.freshness == Freshness::Guarded
            && operation.protection == ProtectionState::NeedsAttention
            && operation.financial != FinancialState::VerifiedFinal)
}
#[test]
fn original_guarded_wait_distinguishes_progress_finality_and_other_commands() {
    use crate::pndr_api as api;
    let id = "11".repeat(16);
    let mut operation = api::ActivityItem {
        original_request_sha256_hex: None,
        activity_id: format!("outgoing:{id}"),
        direction: api::ActivityDirection::Outgoing,
        supply: None,
        contribution: None,
        reserve_only: false,
        command_id: Some(id.clone()),
        sender_identity: api::SenderIdentity::Unverified,
        transaction_id_hex: Some("22".repeat(32)),
        legs: vec![],
        fee: Some(1),
        request_id: None,
        financial: api::FinancialState::OutcomeUncertain,
        delivery: api::DeliveryState::Unknown,
        protection: api::ProtectionState::Protected,
        initial_protection: api::InitialProtection::Established,
        display: api::DisplayState::CheckingPayment,
        freshness: api::Freshness::Current,
        verified_height: 1,
    };
    let response = |operation| {
        let mut reply = crate::runtime_ipc::RuntimeResponse::new(ResponseStatus::Observed);
        reply.contact_payment = Some(api::Response::Operation { operation });
        reply
    };
    assert!(!original_guarded(&response(operation.clone()), &id));
    operation.protection = api::ProtectionState::NeedsAttention;
    assert!(!original_guarded(&response(operation.clone()), &id));
    operation.freshness = api::Freshness::Guarded;
    assert!(original_guarded(&response(operation.clone()), &id));
    assert!(!original_guarded(
        &response(operation.clone()),
        &"33".repeat(16)
    ));
    operation.financial = api::FinancialState::VerifiedFinal;
    assert!(!original_guarded(&response(operation), &id));
    let mut busy = crate::runtime_ipc::RuntimeResponse::new(ResponseStatus::Deferred);
    busy.error_code = Some(crate::runtime_ipc::ResponseCode::TransportBusy);
    assert!(!original_guarded(&busy, &id));
}
fn identity(root: &Path) -> Check {
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s04-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S04_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}
fn ready() -> Check<(Instant, NativeReadyHook)> {
    let phase = fees::phase_deadline()?;
    let (deadline, hook) = native_ready_handoff()?.ok_or("S04_NATIVE_READY_REQUIRED")?;
    need(deadline <= phase, "S04_ORIGINAL_PARENT")?;
    Ok((deadline, hook))
}
impl Run {
    fn s04_trade_requests(&self, target: u64) -> Check {
        use cec_swap_core::nam_terms::*;
        use ed25519_dalek::SigningKey;
        need(
            self.root.join("recovery-kit-check.json").is_file()
                && !self.root.join("original-owner-offline.json").exists(),
            "S04_KIT_CHECK_BEFORE_AGREEMENT",
        )?;
        let name = std::env::var("CEC_SWAPS_S04_LABEL").map_err(|_| "S04_TRADE_LABEL")?;
        need(
            matches!(name.as_str(), "claim" | "refund"),
            "S04_SELECTED_TWO_TRADES",
        )?;
        let path = self
            .root
            .join("requests")
            .join(format!("{name}-terms.json"));
        let input: Value = ck(
            serde_json::from_slice(&read(&path, 16384)?),
            "S04_TRADE_TERMS_INPUT",
        )?;
        let amount = input["principal_atoms"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("S04_PRINCIPAL")?;
        let asset = hash(input["asset_hex"].as_str().ok_or("S04_ASSET")?)?;
        let fee = input["fee"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("S04_POSITIVE_FEE")?;
        let delay = input["refund_delay_seconds"]
            .as_u64()
            .filter(|n| (600..=7200).contains(n))
            .ok_or("S04_FINITE_REFUND_POLICY")?;
        need(
            (name == "claim" && asset == cec_nam::note::NATIVE)
                || (name == "refund" && asset != cec_nam::note::NATIVE && asset[31] != 0),
            "S04_SELECTED_ASSET",
        )?;
        let output = self.root.join(format!("trade-{name}.json"));
        need(!output.exists(), "S04_AGREEMENT_ALREADY_RETAINED")?;
        let state = self.published(0, &self.config(0, target, false)?)?;
        let native = ck(
            crate::swap_owner::native_context(&state.view),
            "S04_AUTHENTICATED_TERMS_CONTEXT",
        )?;
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
            "S04_OWNERS",
        )?;
        let alice = hash(owners["alice"].as_str().ok_or("S04_ALICE")?)?;
        let bob = hash(owners["bob"].as_str().ok_or("S04_BOB")?)?;
        let now = u64::from_be_bytes(
            read(&self.root.join("clock"), 8)?
                .try_into()
                .map_err(|_| "S04_CLOCK")?,
        );
        let mut n_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut e_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut preimage = zeroize::Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut *n_seed);
        OsRng.fill_bytes(&mut *e_seed);
        OsRng.fill_bytes(&mut *preimage);
        OsRng.fill_bytes(&mut nonce);
        let n = SigningKey::from_bytes(&n_seed);
        let e = SigningKey::from_bytes(&e_seed);
        let t = Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: native,
            native_asset: asset,
            native_atoms: amount,
            external: External::Bitcoin {
                genesis: [9; 32],
                script_template: [10; 32],
            },
            external_atoms: 100000,
            external_minimum: 100000,
            native_identity: n.verifying_key().to_bytes(),
            external_identity: e.verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: alice,
                native_refund: bob,
                external_claim: ExternalDestination::BitcoinScript(vec![0, 20, 13]),
                external_refund: ExternalDestination::BitcoinScript(vec![0, 20, 14]),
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
                    ceiling: 0,
                    payer: Role::ExternalContributor,
                },
                external_claim: ExternalFee {
                    ceiling: 0,
                    payer: Role::NativeContributor,
                },
                external_refund: ExternalFee {
                    ceiling: 0,
                    payer: Role::ExternalContributor,
                },
                external_withdrawal: ExternalFee {
                    ceiling: 0,
                    payer: Role::NativeContributor,
                },
            },
            timing: Timing {
                quote_expiry: now + delay - 510,
                last_new_exposure: now + delay - 480,
                native_refund: now + delay,
                external_refund: now + delay - 300,
                native_clock_lag: 10,
                external_clock_lag: 10,
                clock_uncertainty: 2,
                max_observation_age: 20,
                external_resolution: 30,
                secret_observation: 40,
                native_claim: 50,
                native_recovery: 60,
                external_claim: 70,
                safety_margin: 80,
            },
            hashlock: Sha256::digest(&*preimage).into(),
            nonce,
            execution_policy: [17; 32],
            finality_policy: [18; 32],
            asset_behavior_policy: [19; 32],
        };
        // Separate local expectations precede negotiation. The packet itself
        // cannot create either owner's independent retained approval.
        let ne = ck(
            ExpectedTerms::new(&t, Role::NativeContributor, n.verifying_key().to_bytes()),
            "S04_BOB_EXPECTATION",
        )?;
        let ee = ck(
            ExpectedTerms::new(&t, Role::ExternalContributor, e.verifying_key().to_bytes()),
            "S04_ALICE_EXPECTATION",
        )?;
        let agreement = ck(
            ck(
                SignedOffer::create(t.clone(), &n, &ne, now),
                "S04_BOB_OFFER",
            )?
            .countersign(&e, &ee, now),
            "S04_ALICE_ACCEPT",
        )?;
        let agreement_b64 = cec_api::encode(&ck(agreement.canonical(), "S04_CANONICAL_AGREEMENT")?);
        for (owner, actor, expected) in [(1, "bob", ne), (0, "alice", ee)] {
            let request = json!({"schema":"cec-swaps-s04-command-v1","label":format!("{name}-approve-{actor}"),"owner":owner,
                "operation":Swap::Approve {agreement_b64:agreement_b64.clone(),expected_b64:cec_api::encode(&expected.encode_private()),
                    role:expected.role(),identity_hex:hex::encode(expected.identity())},"drop_native_ack":false});
            save(
                &self
                    .root
                    .join("requests")
                    .join(format!("{name}-approve-{actor}.json")),
                &request,
            )?;
        }
        if name == "claim" {
            ck(
                setup::write_new(&self.root.join("claim-secret"), &*preimage),
                "S04_RETAIN_CLAIM_SECRET",
            )?;
        }
        save(
            &output,
            &json!({"schema":"cec-swaps-s04-selected-trade-v1","case":name,
            "terms_digest":hex::encode(ck(t.digest(), "S04_TERMS_DIGEST")?),"native_asset":hex::encode(asset),
            "principal_atoms":amount,"fee":fee,"refund_after":t.timing.native_refund,
            "kit_checked_before_agreement":true,"external_execution":"DISABLED"}),
        )
    }
    fn swaps_slice(&self) -> &'static str {
        if self.swaps_s18_journey() {
            "s18"
        } else if self.swaps_s09_journey() {
            "s09"
        } else if self.swaps_s08_journey() {
            "s08"
        } else if self.swaps_s07_journey() {
            "s07"
        } else if self.swaps_s06_journey() {
            "s06"
        } else if self.s05_journey() {
            "s05"
        } else {
            "s04"
        }
    }
    fn swaps_env(&self, suffix: &str) -> String {
        format!(
            "CEC_SWAPS_{}_{}",
            self.swaps_slice().to_ascii_uppercase(),
            suffix
        )
    }
    pub(super) fn swaps_command(&self, target: u64) -> Check {
        let path = PathBuf::from(std::env::var_os(self.swaps_env("REQUEST")).ok_or("S04_REQUEST")?);
        let raw = read(&path, 65536)?;
        let request: Request = ck(serde_json::from_slice(&raw), "S04_REQUEST_CODEC")?;
        need(
            request.schema == format!("cec-swaps-{}-command-v1", self.swaps_slice())
                && request.owner < 3
                && label(&request.label)
                && request.operation.valid()
                && path
                    == self
                        .root
                        .join("requests")
                        .join(format!("{}.json", request.label)),
            "S04_REQUEST_SCOPE",
        )?;
        need(
            self.root != Path::new(cec_core::pndr_swaps_s04_binding::PREFLIGHT_ROOT)
                || matches!(&request.operation, Swap::Status { .. }),
            "S04_PREFLIGHT_READONLY_SWAP_COMMAND",
        )?;
        let request_hash = hex::encode(Sha256::digest(&raw));
        let output = self
            .root
            .join("results")
            .join(format!("{}.json", request.label));
        if output.exists() {
            let old: Value = ck(
                serde_json::from_slice(&read(&output, 262144)?),
                "S04_RETAINED_RESULT",
            )?;
            return need(
                old["request_sha256"] == request_hash,
                "S04_RETAINED_RESULT_IDENTITY",
            );
        }
        let financial_id = match &request.operation {
            Swap::Fund { command_id, .. }
            | Swap::ProtectiveClaim { command_id, .. }
            | Swap::Claim { command_id, .. }
            | Swap::Refund { command_id, .. }
            | Swap::Continue { command_id } => Some(command_id.clone()),
            _ => None,
        };
        let is_financial = matches!(
            &request.operation,
            Swap::Fund { .. }
                | Swap::Claim { .. }
                | Swap::ProtectiveClaim { .. }
                | Swap::Refund { .. }
                | Swap::Continue { .. }
        );
        need(
            matches!(&request.operation, Swap::Status { .. })
                || ((self.s05_journey()
                    || self.swaps_s06_journey()
                    || self.swaps_s07_journey()
                    || self.swaps_s09_journey()
                    || self.swaps_s08_journey())
                    && self.root.join("setup-result.json").is_file())
                || (self.swaps_s08_journey()
                    && self.restored_bob_selected()
                    && read(&self.root.join("restored/bob/restore-complete"), 64)?
                        == b"CEC-S26-RESTORED-REOPENED\n")
                || self.root.join("recovery-kit-check.json").is_file(),
            "S04_ORIGINAL_KIT_BEFORE_SWAPS",
        )?;
        need(
            !request.drop_native_ack || matches!(&request.operation, Swap::Claim { .. }),
            "S04_ONE_CLAIM_ACK_CUT",
        )?;
        let cut_path = self.root.join("claim-lost-ack.json");
        need(
            !request.drop_native_ack || !cut_path.exists(),
            "S04_ACK_CUT_ALREADY_RECORDED_QUERY_ORIGINAL",
        )?;
        let deadline = fees::phase_deadline()?;
        let (deadline, native_ready) = if is_financial {
            let (end, hook) = ready()?;
            (end.min(deadline), Some(hook))
        } else {
            (deadline, None)
        };
        let cut = Arc::new(AtomicBool::new(false));
        let native_response: Option<NativeResponseHook> = if request.drop_native_ack {
            let cut = cut.clone();
            let cut_path = cut_path.clone();
            let request_hash = request_hash.clone();
            Some(Arc::new(move |reply| {
                // The maintained hook is invoked only after the actual native
                // HTTP exchange, before the owner consumes that acknowledgement.
                save(&cut_path, &json!({"schema":"cec-swaps-s04-lost-native-ack-v1",
                    "request_sha256":request_hash,"native_reply":reply,"acknowledgement_delivered_to_owner":false}))
                    .map_err(|_| cec_api::Code::Unavailable)?;
                cut.store(true, Ordering::Release);
                Err(cec_api::Code::Unavailable)
            }))
        } else {
            None
        };
        let continuation = request.original_label.is_some();
        let original_name = request.original_label.as_deref().unwrap_or(&request.label);
        need(label(original_name), "S04_ORIGINAL_LABEL")?;
        let retained_path = self
            .root
            .join("requests")
            .join(format!("{original_name}.retained"));
        let operation = if let Some(original) = &request.original_label {
            let original: Request = ck(
                serde_json::from_slice(&read(
                    &self.root.join("requests").join(format!("{original}.json")),
                    65536,
                )?),
                "S04_ORIGINAL_APPROVAL",
            )?;
            let id = match &original.operation {
                Swap::Fund { command_id, .. }
                | Swap::ProtectiveClaim { command_id, .. }
                | Swap::Claim { command_id, .. }
                | Swap::Refund { command_id, .. } => command_id,
                _ => return Err("S04_CONTINUATION_ORIGINAL_FINANCIAL_COMMAND".into()),
            };
            need(
                original.owner == request.owner
                    && matches!(&request.operation,Swap::Continue{command_id} if command_id==id)
                    && retained_path.is_file(),
                "S04_CONTINUATION_EXACT_ORIGINAL",
            )?;
            original.operation
        } else {
            need(
                !matches!(&request.operation, Swap::Continue { .. }),
                "S04_CONTINUATION_REQUIRES_ORIGINAL_REQUEST",
            )?;
            request.operation
        };
        // Escrow discovery opens the original role-1 receive namespace. Other
        // Swap commands keep the sender/change configuration for their outbox.
        let change = !matches!(&operation, Swap::ImportEscrow { .. });
        let abort_reobservation_trade = if self.swaps_s08_journey()
            && self.root == Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT)
            && request.owner == 1
            && request.label == "final-external-bob"
            && !request.drop_native_ack
            && request.original_label.is_none()
        {
            self.genesis.operational_extension().and_then(|extension| {
                let expected = hex::encode(extension.original_claim().trade);
                matches!(&operation, Swap::External {
                    trade_id_hex,
                    operation: crate::swap_owner::ExternalCommand::Abort,
                } if trade_id_hex == &expected)
                .then_some(expected)
            })
        } else {
            None
        };
        let command = TypedRuntimeCommand::Swap { operation };
        let mut native_observation = None;
        let outcome = self.actor_until_with_recovery(request.owner, target, change,
            &self.unused_label(&format!("{}-{}", self.swaps_slice(), request.label))?, Some(deadline), native_ready,
            None, native_response, |client, actor| {
                let retained_before = retained_path.exists();
                let retained = if retained_before {
                    let id = String::from_utf8(read(&retained_path, 64)?).map_err(|_| "S04_RETAINED_ID")?;
                    ck(client.load(&id), "S04_RETAINED_COMMAND")?
                } else {
                    let retained = ck(client.retain(command.clone()), "S04_RETAIN")?;
                    ck(setup::write_new(&retained_path, retained.local_request_id().as_bytes()), "S04_RETAIN_ID")?;
                    retained
                };
                let stored: Value = ck(serde_json::from_slice(&read(&ck(client.request_file(&retained), "S04_RETAINED_PATH")?, 262144)?), "S04_RETAINED_REQUEST")?;
                need(stored["request"]["command"] == ck(serde_json::to_value(&command), "S04_TYPED_COMMAND")?, "S04_EXACT_ORIGINAL_REQUEST")?;
                let receipt = ck(client.receipt_file(&retained), "S04_RECEIPT_PATH")?;
                // Reopen and status are query-only. A separate explicit Continue
                // operation must name the original command to reconcile effects.
                let current_abort_observation = retained_before && abort_reobservation_trade.is_some();
                if current_abort_observation {
                    return observe_and_save_current_abort(client, &retained,
                        abort_reobservation_trade.as_deref().unwrap(), &request_hash, &output, deadline);
                }
                let response = if continuation {
                    client.continue_original_swap(&retained)
                } else if receipt.exists() || retained_before {
                    client.query_original(&retained)
                } else { client.deliver_once(&retained) };
                let mut response = ck(response, "S04_QUERY_ORIGINAL_AFTER_UNKNOWN")?;
                let mut swap = response.swap.clone();
                loop {
                    if request.drop_native_ack && cut.load(Ordering::Acquire) {
                        return save(&output, &json!({"schema":format!("cec-swaps-{}-command-result-v1", self.swaps_slice()),"request_sha256":request_hash,
                            "local_request_id":retained.local_request_id(),"command_request_sha256":retained.request_sha256_hex(),
                            "status":"ACKNOWLEDGEMENT_DROPPED","response":response}));
                    }
                    need(Instant::now() < deadline, "S04_ORIGINAL_COMMAND_PARENT")?;
                    let mut completed = !is_financial && !matches!(response.status, ResponseStatus::Unknown | ResponseStatus::Accepted);
                    if is_financial {
                        if original_guarded(&response, retained.command_id().ok_or("S04_ORIGINAL_COMMAND_ID")?) {
                            response.status = ResponseStatus::Deferred;
                            response.error_code = Some(crate::runtime_ipc::ResponseCode::AuthorityGuarded);
                            completed = true;
                        } else if matches!(response.status, ResponseStatus::Refused | ResponseStatus::Stopped)
                            || response.status == ResponseStatus::Deferred
                                && response.error_code != Some(crate::runtime_ipc::ResponseCode::TransportBusy) {
                            completed = true;
                        } else if !request.drop_native_ack {
                            let tx = response.swap.as_ref().and_then(|s|s["transaction_id_hex"].as_str()).map(str::to_owned)
                                .or_else(|| match &response.contact_payment {Some(Response::Operation{operation})=>operation.transaction_id_hex.clone(),_=>None});
                            if let Some(tx) = tx {
                                let address = ck(self.manifest["validators"][request.owner]["api_address"].as_str().ok_or("S04_SUBMISSION_API")?.parse(), "S04_SUBMISSION_API")?;
                                if let Ok(Ok(row)) = cec_api::http::post_blocking(address, &cec_api::Request::GetPaymentStatus {tx_id_hex:tx.clone()}, 65536, Duration::from_secs(3)).map(|r|r.into_result()) {
                                    native_observation = Some(json!({"transaction":tx,"status":row["status"],"last_error":row["last_error"]}));
                                    completed = payment_checkpointed(&tx, &row)?;
                                }
                                if completed {
                                    let meta = swap.get_or_insert_with(||json!({}));
                                    meta["transaction_id_hex"] = json!(tx);
                                }
                            }
                        }
                    }
                    if completed {
                        if response.swap.is_none() {response.swap=swap.clone();}
                        let result = json!({"schema":format!("cec-swaps-{}-command-result-v1", self.swaps_slice()),"request_sha256":request_hash,
                            "local_request_id":retained.local_request_id(),"command_request_sha256":retained.request_sha256_hex(),"response":response});
                        return save(&output, &result);
                    }
                    need(!actor.is_finished(), "S04_ORIGINAL_COMMAND_PARENT")?;
                    std::thread::sleep(Duration::from_millis(100));
                    // An explicit authorized reopening may observe the same
                    // retained Abort once. This actor never reissues after an
                    // unknown first delivery or unknown current observation.
                    need(abort_reobservation_trade.is_none(), "S08_ORIGINAL_ABORT_OBSERVATION_PENDING")?;
                    let queried = client.query_original(&retained);
                    // The deliberate post-HTTP cut can stop the actor while
                    // this read-only query is in flight. Preserve its actual
                    // cut and prior response before propagating a socket error.
                    if request.drop_native_ack && cut.load(Ordering::Acquire) {
                        continue;
                    }
                    response = ck(queried, "S04_QUERY_ORIGINAL")?;
                }
            });
        let capture = if let Some(id) = financial_id {
            self.swaps_command_capture(
                request.owner,
                target,
                &request.label,
                &id,
                native_observation.as_ref(),
            )
        } else {
            Ok(())
        };
        if let Err(error) = outcome {
            if let Err(capture_error) = capture {
                eprintln!("S04_FINANCIAL_CAPTURE_FAIL class={capture_error}");
            }
            Err(error)
        } else {
            capture
        }
    }
    pub(super) fn swaps_command_capture(
        &self,
        owner: usize,
        target: u64,
        name: &str,
        id: &str,
        native_observation: Option<&Value>,
    ) -> Check {
        let command: [u8; 16] = ck(hex::decode(id), "S04_CAPTURE_COMMAND")?
            .try_into()
            .map_err(|_| "S04_CAPTURE_COMMAND")?;
        let mut state = self.published(owner, &self.config(owner, target, true)?)?;
        let operation = ck(
            state.wallet.store.pndr_workflow_operation(&command),
            "S04_CAPTURE_OPERATION",
        )?
        .ok_or("S04_CAPTURE_OPERATION")?;
        let approval = operation.swap().ok_or("S04_CAPTURE_SWAP")?;
        let outbox = ck(
            state.wallet.store.pndr_outbox(&operation.native_command),
            "S04_CAPTURE_OUTBOX",
        )?
        .ok_or("S04_CAPTURE_OUTBOX")?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&outbox.bytes),
            "S04_CAPTURE_CANDIDATE",
        )?;
        let intent = ck(
            state.wallet.store.intent_data(&operation.native_command),
            "S04_CAPTURE_INTENT",
        )?;
        // The original-device fixture joins its genesis-note sidecar. After
        // S08 loss that driver file is intentionally absent; retained native
        // intent/outbox/frame checks below and independent replay remain.
        if (self.swaps_s06_journey() || self.swaps_s08_journey() || self.swaps_s07_journey())
            && !(self.swaps_s08_journey() && self.restored_bob_selected())
        {
            let selection: Value = ck(
                serde_json::from_slice(&read(&self.root.join("trade.json"), 32768)?),
                "S06_ORIGINAL_INPUT_SELECTION",
            )?;
            let original = &selection["genesis_inputs"];
            let nf = |name: &str, index: usize| -> Check<Id> {
                hash(
                    original[name][index]["nullifier"]
                        .as_str()
                        .ok_or("S06_ORIGINAL_INPUT")?,
                )
            };
            let request = ck(
                state
                    .wallet
                    .store
                    .pndr_send_request(&operation.native_command),
                "S06_RETAINED_SWAP_REQUEST",
            )?
            .ok_or("S06_RETAINED_SWAP_REQUEST")?;
            let plan = request.swap.as_ref().ok_or("S06_RETAINED_SWAP_PLAN")?;
            need(approval.fee == 1 && plan.fee == 1, "S06_EXACT_NATIVE_FEE")?;
            match approval.branch {
                1 => {
                    let principal = nf("carol", 1)?;
                    let mut expected = vec![nf("carol", 0)?, principal];
                    expected.sort();
                    need(
                        owner == 2
                            && intent.inputs == expected
                            && plan
                                .principal_input
                                .and_then(|i| intent.inputs.get(i as usize))
                                .copied()
                                == Some(principal)
                            && plan.principal_change.is_none(),
                        "S06_DISTINCT_ORIGINAL_FUND_INPUTS",
                    )?;
                }
                2 => need(
                    owner == 1 && intent.inputs == vec![nf("bob", 0)?],
                    "S06_ORIGINAL_BOB_CLAIM_FEE_INPUT",
                )?,
                _ => return Err("S06_UNSELECTED_NATIVE_FINANCIAL_EFFECT".into()),
            }
        }
        if self.swaps_s09_journey() {
            let selected: Value = ck(
                serde_json::from_slice(&read(&self.root.join("trade.json"), 32768)?),
                "S09_TRADE_INPUTS",
            )?;
            let bootstrap: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join("results/bootstrap-inputs.json"),
                    32768,
                )?),
                "S09_BOOTSTRAP_INPUTS",
            )?;
            let nf = |v: &Value| -> Check<Id> {
                hash(
                    v["nullifier"]
                        .as_str()
                        .ok_or("S09_ACTUAL_INPUT_NULLIFIER")?,
                )
            };
            need(approval.fee == 1, "S09_EXACT_NATIVE_FEE")?;
            match approval.branch {
                1 => {
                    let principal = nf(&selected["genesis_inputs"]["carol"][1])?;
                    let mut expected = vec![principal, nf(&bootstrap["carol_change"])?];
                    expected.sort();
                    need(
                        owner == 2 && intent.inputs == expected && {
                            let request = ck(
                                state
                                    .wallet
                                    .store
                                    .pndr_send_request(&operation.native_command),
                                "S09_FUND_REQUEST",
                            )?
                            .ok_or("S09_FUND_REQUEST")?;
                            let plan = request.swap.as_ref().ok_or("S09_FUND_PLAN")?;
                            plan.principal_input
                                .and_then(|i| intent.inputs.get(i as usize))
                                .copied()
                                == Some(principal)
                                && plan.principal_change.is_none()
                                && plan.fee == 1
                        },
                        "S09_FUND_ORIGINAL40_AND_BOOTSTRAP27",
                    )?;
                }
                2 => need(
                    owner == 1 && intent.inputs == vec![nf(&bootstrap["bob_received"])?],
                    "S09_CLAIM_ACTUAL_RECEIVED2_FEE_INPUT",
                )?,
                _ => return Err("S09_UNSELECTED_NATIVE_FINANCIAL_EFFECT".into()),
            }
        }
        let mut frames = Vec::new();
        for output in 0..outbox.outputs.len() {
            for (purpose, name) in [
                (cec_crypto::pndr_nd1::Purpose::Delivery, "delivery"),
                (cec_crypto::pndr_nd1::Purpose::Recovery, "recovery"),
            ] {
                if let Some(frame) = ck(
                    state
                        .wallet
                        .store
                        .pndr_frame(&operation.native_command, output, purpose),
                    "S04_CAPTURE_FRAME",
                )? {
                    frames.push(json!({"index":output,"purpose":name,"sha256":hex::encode(Sha256::digest(&frame))}));
                }
            }
        }
        let locks = intent.inputs.iter().map(|nf| Ok(json!({"nullifier":hex::encode(nf),"locked":ck(state.wallet.store.lock_data(nf),"S04_CAPTURE_LOCK")?.is_some()}))).collect::<Check<Vec<_>>>()?;
        save(
            &self
                .swap_result_directory(owner)
                .join(format!("{name}-financial.json")),
            &json!({
            "command_id":id,"native_command":hex::encode(operation.native_command),"trade_id":hex::encode(approval.trade),
            "branch":approval.branch,"fee":approval.fee,"transaction":hex::encode(outbox.tx),
            "candidate_sha256":hex::encode(Sha256::digest(&outbox.bytes)),"proof_sha256":hex::encode(Sha256::digest(&candidate.proof)),
            "frames":frames,"inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"locks":locks,
            "native_observation":native_observation,"collector_error_grants_no_retry_or_release":true,
            "proof_dispatched":ck(state.wallet.pndr_owner_proof_dispatched(operation.native_command),"S04_CAPTURE_DISPATCH")?,
            "possibly_exposed":if approval.branch==2 {ck(state.wallet.store.swap_exposed(&operation.native_command),"S04_CAPTURE_EXPOSURE")?}else{false}}),
        )
    }
    pub(super) fn swaps_transfer(&self, target: u64) -> Check {
        let path = PathBuf::from(
            std::env::var_os(self.swaps_env("REQUEST")).ok_or("S04_TRANSFER_REQUEST")?,
        );
        let input: Value = ck(
            serde_json::from_slice(&read(&path, 16384)?),
            "S04_TRANSFER_CODEC",
        )?;
        let name = input["label"].as_str().ok_or("S04_TRANSFER_LABEL")?;
        let sender = input["owner"].as_u64().ok_or("S04_TRANSFER_OWNER")? as usize;
        let recipient = input["recipient"]
            .as_u64()
            .ok_or("S04_TRANSFER_RECIPIENT")? as usize;
        let amount = input["amount"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("S04_TRANSFER_AMOUNT")?;
        let fee = input["fee"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("S04_TRANSFER_POSITIVE_FEE")?;
        let asset = input["asset_hex"].as_str().ok_or("S04_TRANSFER_ASSET")?;
        let asset_id = hash(asset)?;
        let required = input["required_input"].as_str().map(hash).transpose()?;
        need(
            input["schema"] == format!("cec-swaps-{}-transfer-v1", self.swaps_slice())
                && sender < 3
                && recipient < 3
                && sender != recipient
                && label(name)
                && path == self.root.join("requests").join(format!("{name}.json")),
            "S04_TRANSFER_SCOPE",
        )?;
        let output = self.root.join("results").join(format!("{name}.json"));
        if output.exists()
            && self
                .root
                .join("results")
                .join(format!("{name}-inputs.json"))
                .exists()
        {
            return Ok(());
        }
        if self.swaps_s06_journey() || self.swaps_s08_journey() || self.swaps_s07_journey() {
            need(
                sender == 1
                    && recipient == 0
                    && asset_id == cec_nam::note::NATIVE
                    && amount == 39
                    && fee == 1
                    && required.is_some(),
                "S06_ONLY_ORIGINAL_CEC_PAYOUT_ONWARD",
            )?;
        }
        let deadline = fees::phase_deadline()?;
        let approval = self
            .root
            .join("requests")
            .join(format!("{name}-approval.json"));
        let approval_preexisting = approval.exists();
        if let Some(required) = required {
            if !approval_preexisting {
                // Ensure any valid selection MUST include the original payout,
                // before authorizing an ordinary command. Other CEC fee notes
                // remain separate when the original payout is a native token.
                let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
                let notes = ck(owner.wallet.store.nam_notes(None, 128), "S04_PAYOUT_NOTES")?;
                let mut other = 0u128;
                let mut found = false;
                for note in notes {
                    if owner
                        .wallet
                        .pndr_eligible(&mut owner.view, note.nullifier)
                        .is_err()
                    {
                        continue;
                    }
                    let opening = ck(note.opening(), "S04_PAYOUT_OPENING")?;
                    if opening.asset != asset_id {
                        continue;
                    }
                    if note.nullifier == required {
                        need(
                            !(self.swaps_s06_journey()
                                || self.swaps_s08_journey()
                                || self.swaps_s07_journey())
                                || opening.amount == 40,
                            "S06_EXACT_40_PAYOUT",
                        )?;
                        found = true;
                    } else {
                        other = other
                            .checked_add(u128::from(opening.amount))
                            .ok_or("S04_PAYOUT_ACCOUNTING")?;
                    }
                }
                let debit = u128::from(amount)
                    + if asset_id == cec_nam::note::NATIVE {
                        u128::from(fee)
                    } else {
                        0
                    };
                need(
                    found && other < debit,
                    "S04_EXACT_PAYOUT_MUST_BE_REQUIRED_BY_SELECTION",
                )?;
            }
        }
        let (ready_deadline, hook) = ready()?;
        let deadline = deadline.min(ready_deadline);
        let legs = vec![api::PaymentLeg {
            root_hex: self.card(recipient, false)?.0,
            asset_hex: asset.into(),
            amount,
        }];
        let transfer_recovery = self.original_transfer_recovery_selected();
        self.actor_until(sender, target, true, &self.unused_label(&format!("{}-{name}", self.swaps_slice()))?, Some(deadline), Some(hook), |client, actor| {
            let mut publication_started = None;
            let action = (|| -> Check {
            let reconciliation_started = Instant::now();
            let mut reconciliation_decision = "UNRESOLVED";
            let mut reconciliation_response = "NONE";
            let reconciled = (|| -> Check<_> {
            let retained = if approval.exists() {
                let saved: Value = ck(serde_json::from_slice(&read(&approval, 16384)?), "S04_TRANSFER_APPROVAL")?;
                let retained = ck(client.load(saved["local_request_id"].as_str().ok_or("S04_TRANSFER_RETAINED")?), "S04_TRANSFER_LOAD")?;
                need(saved["command"].as_str() == retained.command_id()
                    && saved["request_sha256"].as_str() == Some(retained.request_sha256_hex()),
                    "S04_TRANSFER_ORIGINAL_APPROVAL")?;
                retained
            } else {
                let request = Command::Quote {legs:legs.clone(), fee, memo:"Exact original native swap payout".into(), request_id:None};
                let response = ck(client.contact_payment(request.clone()), "S04_TRANSFER_QUOTE")?;
                need(response.valid_for(&request), "S04_TRANSFER_WHOLE_QUOTE")?;
                let Response::Quote { quote } = response else {return Err("S04_TRANSFER_QUOTE_RESPONSE".into())};
                let id = ck(client.new_contact_command_id(), "S04_TRANSFER_ID")?;
                let retained = ck(client.retain_contact_confirmation(id.clone(), quote), "S04_TRANSFER_RETAIN")?;
                save(&approval, &json!({"command":id,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex()}))?;
                retained
            };
            let receipt = ck(client.receipt_file(&retained), "S04_TRANSFER_RECEIPT")?;
            // Reopening never grants permission to repeat Confirm or create a
            // replacement quote. Observe this retained command before Continue.
            if approval_preexisting && !receipt.exists() {
                // Observe if possible, but missing attempt evidence never
                // authorizes Confirm, a new quote, or another proof.
                let _ = client.query_original(&retained);
                return Err("S04_TRANSFER_ORIGINAL_RECEIPT_MISSING_UNKNOWN".into());
            }
            let reply = if receipt.exists() {
                // Read existing client DATA only. Continue below never
                // redelivers Confirm or reconstructs its quote. The ordinary
                // backend, with recovery=None, owns the fresh dispatch/outbox
                // guard and refuses marked work whose proof output is absent.
                let original = ck(client.validate_original_contact_attempt(&retained),
                    "S04_TRANSFER_ORIGINAL_ATTEMPT")?;
                need(matches!(&original, Command::Confirm { command_id, quote }
                    if Some(command_id.as_str()) == retained.command_id()
                        && quote.payments() == legs && quote.fee == fee),
                    "S04_TRANSFER_ORIGINAL_TERMS")?;
                let observed = loop {
                    need(!actor.is_finished() && Instant::now()<deadline,"S04_TRANSFER_QUERY_PARENT")?;
                    let response=match client.query_original(&retained) {
                        Ok(response)=>response,
                        Err(ClientError::UnknownQueryOriginal) if transfer_recovery=>{
                            std::thread::sleep(Duration::from_millis(200));
                            continue;
                        }
                        Err(_)=>return Err("S04_TRANSFER_QUERY_BEFORE_CONTINUE".into()),
                    };
                    if matches!(response.status,ResponseStatus::Refused|ResponseStatus::Stopped) {
                        return Err("S04_TRANSFER_ORIGINAL_REFUSED".into());
                    }
                    if matches!(response.status,ResponseStatus::Accepted|ResponseStatus::Observed) {
                        if let Some(Response::Operation{operation})=&response.contact_payment {
                            need(operation.command_id.as_deref()==retained.command_id()
                                && operation.legs==legs && operation.fee==Some(fee)
                                && (operation.freshness!=api::Freshness::Guarded || transfer_recovery),
                                "S04_TRANSFER_QUERY_EXACT_CURRENT_ORIGINAL")?;
                            break response;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(100));
                };
                let already_checkpointed = if let Some(Response::Operation{operation})=&observed.contact_payment {
                    if let Some(tx)=&operation.transaction_id_hex {
                        let address=ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("S04_TRANSFER_API")?.parse(),"S04_TRANSFER_API")?;
                        match cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.clone()},65536,Duration::from_secs(3)).map(|reply|reply.into_result()) {
                            Ok(Ok(row))=>payment_checkpointed(tx,&row)?,
                            _=>false,
                        }
                    } else {false}
                } else {false};
                if already_checkpointed {
                    reconciliation_decision = "REUSE_CHECKPOINT";
                    Ok(observed)
                } else {
                    reconciliation_decision = "CONTINUE_RETAINED";
                    let candidate_known=matches!(&observed.contact_payment,
                        Some(Response::Operation{operation}) if operation.transaction_id_hex.is_some());
                    if transfer_recovery && !candidate_known {
                        // The actor is serving this exact original query. The
                        // backend binds fresh authority/head and consumes only
                        // inside its immediately following matching Continue.
                        let request=self.original_transfer_recovery_request(&retained)?;
                        ck(actor.attach_contact_transfer_recovery(request),"S08_TRANSFER_ATTACH_RECOVERY")?;
                        reconciliation_decision = "CONTINUE_ORIGINAL_RECOVERY";
                    }
                    publication_started = Some(Instant::now());
                    client.continue_original_contact_payment(&retained)
                }
            } else {client.deliver_once(&retained)};
            reconciliation_response = match &reply {
                Ok(reply) => match reply.status {
                    ResponseStatus::Accepted => "ACCEPTED",
                    ResponseStatus::Observed => "OBSERVED",
                    ResponseStatus::Refused => "REFUSED",
                    ResponseStatus::Stopped => "STOPPED",
                    _ => "OTHER_RESPONSE",
                },
                Err(ClientError::UnknownQueryOriginal) => "UNKNOWN",
                Err(ClientError::Deferred) => "DEFERRED",
                Err(ClientError::RuntimeRefused) => "RUNTIME_REFUSED",
                Err(_) => "CLIENT_ERROR",
            };
            match reply {
                Ok(reply) => need(!matches!(reply.status, ResponseStatus::Refused | ResponseStatus::Stopped), "S04_TRANSFER_ADMISSION")?,
                Err(ClientError::UnknownQueryOriginal | ClientError::Deferred | ClientError::RuntimeRefused) => (),
                Err(_) => return Err("S04_TRANSFER_ADMISSION".into()),
            }
            Ok(retained)
            })();
            if transfer_recovery {
                eprintln!("S08_TIMING stage=ORIGINAL_COMMAND_RECONCILIATION owner={sender} elapsed_ms={} ok={} decision={} response={} scope=ready_actor_exact_original_query_through_continue_reply",
                    reconciliation_started.elapsed().as_millis(), reconciled.is_ok(), reconciliation_decision, reconciliation_response);
            }
            let retained = reconciled?;
            loop {
                need(!actor.is_finished() && Instant::now() < deadline, "S04_TRANSFER_ORIGINAL_PARENT")?;
                let reply = match client.query_original(&retained) {
                    Ok(reply)=>reply,
                    Err(ClientError::UnknownQueryOriginal) if transfer_recovery=>{
                        std::thread::sleep(Duration::from_secs(2));
                        continue;
                    }
                    Err(_)=>return Err("S04_TRANSFER_QUERY_ORIGINAL".into()),
                };
                if let Some(Response::Operation { operation }) = reply.contact_payment {
                    need(operation.legs == legs && operation.fee == Some(fee), "S04_TRANSFER_EXACT_TERMS")?;
                    if let Some(tx) = operation.transaction_id_hex {
                        let address = ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("S04_TRANSFER_API")?.parse(), "S04_TRANSFER_API")?;
                        if let Ok(Ok(row)) = cec_api::http::post_blocking(address, &cec_api::Request::GetPaymentStatus {tx_id_hex:tx.clone()}, 65536, Duration::from_secs(3)).map(|reply|reply.into_result()) {
                          if payment_checkpointed(&tx, &row)? {
                            save(&output, &json!({"schema":format!("cec-swaps-{}-transfer-result-v1", self.swaps_slice()),"transaction":tx,"command":retained.command_id(),
                                "asset_hex":asset,"amount":amount,"fee":fee,"required_input":required.map(hex::encode)}))?;
                            return Ok(());
                          }
                        }
                    }
                }
                std::thread::sleep(if transfer_recovery { Duration::from_secs(2) } else { Duration::from_millis(100) });
            }
            })();
            if transfer_recovery {
                if let Some(started) = publication_started {
                    eprintln!("S08_TIMING stage=PROOF_PROTECTION_PUBLICATION owner={sender} elapsed_ms={} ok={} scope=continue_through_original_confirmation_includes_archive_protection_publication_and_polling",
                        started.elapsed().as_millis(), action.is_ok());
                }
            }
            action
        })?;
        let saved: Value = ck(
            serde_json::from_slice(&read(&approval, 16384)?),
            "S04_TRANSFER_APPROVAL",
        )?;
        let command: [u8; 16] = ck(
            hex::decode(saved["command"].as_str().ok_or("S04_TRANSFER_ID")?),
            "S04_TRANSFER_ID",
        )?
        .try_into()
        .map_err(|_| "S04_TRANSFER_ID")?;
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "S04_TRANSFER_OPERATION",
        )?
        .ok_or("S04_TRANSFER_OPERATION")?;
        need(
            operation.delivery().payments() == legs && operation.delivery().fee == fee,
            "S04_TRANSFER_RETAINED_TERMS",
        )?;
        let intent = ck(
            owner.wallet.store.intent_data(&operation.native_command),
            "S04_TRANSFER_INPUTS",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "S04_TRANSFER_EXACT_OUTBOX",
        )?
        .ok_or("S04_TRANSFER_EXACT_OUTBOX")?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&outbox.bytes),
            "S04_TRANSFER_CANDIDATE",
        )?;
        need(
            candidate
                .body
                .nullifiers
                .iter()
                .map(|nf| nf.bytes())
                .collect::<Vec<_>>()
                == intent.inputs
                && ck(candidate.identity(), "S04_TRANSFER_CANDIDATE_ID")? == outbox.tx,
            "S04_TRANSFER_CANDIDATE_INPUT_BINDING",
        )?;
        need(
            required.is_none_or(|nf| intent.inputs.contains(&nf)),
            "S04_ORIGINAL_PAYOUT_NULLIFIER_CONSUMED",
        )?;
        if self.swaps_s06_journey() || self.swaps_s08_journey() || self.swaps_s07_journey() {
            need(
                required.is_some_and(|nf| intent.inputs == vec![nf]),
                "S06_ORIGINAL_PAYOUT_SOLE_INPUT",
            )?;
        }
        save(
            &self
                .root
                .join("results")
                .join(format!("{name}-inputs.json")),
            &json!({"inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"required_input":required.map(hex::encode),
                "transaction":hex::encode(outbox.tx),"candidate_sha256":hex::encode(Sha256::digest(&outbox.bytes))}),
        )
    }
    pub(super) fn swaps_snapshot(&self, target: u64) -> Check {
        let selected = std::env::var(self.swaps_env("OWNER"))
            .map_err(|_| "S04_OWNER")?
            .parse::<usize>()
            .map_err(|_| "S04_OWNER")?;
        let name = std::env::var(self.swaps_env("LABEL")).map_err(|_| "S04_LABEL")?;
        need(selected < 3 && label(&name), "S04_SNAPSHOT_SCOPE")?;
        let actor_label = format!("{}-{name}-owner-{selected}", self.swaps_slice());
        let snapshot_label = format!("{}-{name}-reopened-owner-{selected}", self.swaps_slice());
        let retained_path = self.root.join(format!("{snapshot_label}-snapshot.json"));
        let mut state = if self.s18_restored_selected() && selected == 1 {
            // The managed recovered resident completed intake before stopping.
            // Reuse its authenticated destination store; no original source
            // owner or second discovery path is opened after device loss.
            let mut state = self.published(selected, &self.config(selected, target, false)?)?;
            self.snapshot_with_owner(selected, target, &snapshot_label, &mut state)?;
            state
        } else if self.swaps_s08_journey() && retained_path.exists() {
            let retained: Value = ck(
                serde_json::from_slice(&read(&retained_path, 1 << 20)?),
                "S08_PARTIAL_SNAPSHOT_DATA",
            )?;
            let state = self.published(selected, &self.config(selected, target, false)?)?;
            need(
                retained["height"] == target
                    && retained["owner"] == NAMES[selected]
                    && state.view.height() == target
                    && retained["state_hash"] == hex::encode(state.view.state_hash())
                    && retained["tree_root"] == hex::encode(state.view.root())
                    && retained["tree_size"] == state.view.tree_size(),
                "S08_PARTIAL_SNAPSHOT_EXACT_AUTHENTICATED_CUT",
            )?;
            state
        } else if self.s05_journey()
            || self.swaps_s06_journey()
            || self.swaps_s08_journey()
            || self.swaps_s07_journey()
            || self.swaps_s09_journey()
            || self.swaps_s18_journey()
        {
            // Stop the intake actor, then reuse one freshly reopened owner for
            // both the exact-height snapshot and the closure/history audits.
            self.observe_actor(selected, target, &actor_label)?;
            let mut state = self.published(selected, &self.config(selected, target, false)?)?;
            self.snapshot_with_owner(selected, target, &snapshot_label, &mut state)?;
            state
        } else {
            self.observe_named(selected, target, &actor_label, &snapshot_label)?;
            self.published(selected, &self.config(selected, target, false)?)?
        };
        let actual = ck(
            crate::swap_owner::native_context(&state.view),
            "S04_SNAPSHOT_NATIVE_CONTEXT",
        )?;
        ck(
            state.wallet.store.audit_swap_owner(),
            "S04_SNAPSHOT_TRADE_CLOSURE",
        )?;
        ck(
            state.wallet.store.audit_swap_native_context(&actual),
            "S04_SNAPSHOT_TRADE_CONTEXT",
        )?;
        ck(
            crate::wallet_store::pndr_recovery::audit_swap_native_history(
                &mut state.wallet.store,
                &mut state.view,
                self.genesis.ledger().descriptor(),
            ),
            "S04_SNAPSHOT_NATIVE_ESCROW_HISTORY",
        )?;
        let ids = ck(
            state.wallet.store.swap_trade_ids(),
            "S04_SNAPSHOT_TRADE_IDS",
        )?;
        save(
            &self
                .swap_result_directory(selected)
                .join(format!("state-{name}-{selected}.json")),
            &json!({"height":state.view.height(),"consensus_time":state.view.consensus_time(),
                "native_context":actual,"disk_reopened":true,
                "restored":self.restored_bob_selected() && selected==1,
                "trade_ids":ids.iter().map(hex::encode).collect::<Vec<_>>(),"trade_closure_audited":true}),
        )
    }
}

#[test]
#[ignore = "exact fresh S04 controller, original services and signed native history required"]
fn native_swaps_s04_phase() {
    let result = (|| -> Check {
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S04_ROOT").ok_or("S04_ROOT")?);
        need(
            cec_core::pndr_swaps_s04_binding::is_fixture_root(&root),
            "S04_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S04_PHASE").map_err(|_| "S04_PHASE")?;
        if root == Path::new(cec_core::pndr_swaps_s04_binding::PREFLIGHT_ROOT) {
            need(
                matches!(
                    phase.as_str(),
                    "identity"
                        | "validate-profile"
                        | "create"
                        | "protect"
                        | "contacts"
                        | "command"
                        | "snapshot"
                        | "recovery-authority-preflight"
                        | "recovery-save-kit"
                        | "recovery-save-stale-header"
                        | "recovery-kit-check"
                ),
                "S04_PREFLIGHT_SETUP_PHASES_ONLY",
            )?;
        }
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(run.s04_journey(), "S04_ADMITTED_PROFILE")?;
        if phase == "validate-profile" {
            // The shared loader authenticates compiled proof material, retained
            // genesis and the S04 permit without opening any owner or service.
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S04_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S04_HEIGHT")?;
        if phase.starts_with("recovery-") {
            return run.recovery_phase(&phase, target);
        }
        match phase.as_str() {
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "trade-requests" => run.s04_trade_requests(target),
            "command" => run.swaps_command(target),
            "command-capture" => {
                let path = PathBuf::from(
                    std::env::var_os("CEC_SWAPS_S04_REQUEST").ok_or("S04_CAPTURE_REQUEST")?,
                );
                let request: Request = ck(
                    serde_json::from_slice(&read(&path, 65536)?),
                    "S04_CAPTURE_REQUEST_CODEC",
                )?;
                need(
                    request.schema == "cec-swaps-s04-command-v1"
                        && label(&request.label)
                        && request.owner < 3
                        && path
                            == root
                                .join("requests")
                                .join(format!("{}.json", request.label)),
                    "S04_CAPTURE_EXACT_REQUEST",
                )?;
                let id = match &request.operation {
                    Swap::Fund { command_id, .. }
                    | Swap::Claim { command_id, .. }
                    | Swap::Refund { command_id, .. } => command_id,
                    _ => return Err("S04_CAPTURE_FINANCIAL_REQUEST".into()),
                };
                run.swaps_command_capture(request.owner, target, &request.label, id, None)
            }
            "snapshot" => run.swaps_snapshot(target),
            "transfer" => run.swaps_transfer(target),
            _ => Err("S04_UNKNOWN_PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S04_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S04_PHASE_FAILED");
    println!("SWAPS_S04_PHASE_PASS");
}
