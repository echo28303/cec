//! Exact retained C1 completion fixture. It schedules existing owner commands;
//! authenticated wallet/journal state supplies knowledge and financial authority.
use super::*;

/// Pair actual local wall/monotonic time. The provider clock remains an
/// independently checked source for current service/policy eligibility.
pub(super) fn retained_inner_clock_now() -> Check<(u64, u64)> {
    let unix = ck(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH),
        "S08_INNER_SYSTEM_CLOCK",
    )?
    .as_secs();
    let mut mono: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) } == 0
            && mono.tv_sec >= 0
            && mono.tv_nsec >= 0,
        "S08_INNER_MONOTONIC_CLOCK",
    )?;
    let ns = ck(
        u64::try_from(mono.tv_sec as u128 * 1_000_000_000 + mono.tv_nsec as u128),
        "S08_INNER_CLOCK_SIZE",
    )?;
    Ok((ns, unix))
}

fn pending_original_query(
    response: &crate::runtime_ipc::RuntimeResponse,
    command: &str,
    queried: bool,
) -> bool {
    use crate::runtime_ipc::ResponseCode;
    queried
        && matches!(
            (response.status, response.error_code),
            (ResponseStatus::Deferred, Some(ResponseCode::TransportBusy))
                | (ResponseStatus::Unknown, Some(ResponseCode::QueryCommand))
        )
        && response.command_id.as_deref() == Some(command)
        && response.payload.is_none()
        && response.received_spendability.is_none()
        && response.swap.is_none()
        && response.contact_payment.is_none()
        && response.staking.is_none()
        && response.disclosure_preview.is_none()
        && response.disclosure_export.is_none()
        && response.control_preview.is_none()
        && response.control_job.is_none()
        && response.snapshot_preview.is_none()
        && response.snapshot_job.is_none()
}

/// An effect whose reply expires is uncertainty, never an acknowledgement.
/// Only this exact empty envelope can enter retained query-only observation.
fn retained_continue_uncertain(
    response: &crate::runtime_ipc::RuntimeResponse,
    command: &str,
) -> bool {
    response.schema == crate::runtime_ipc::SCHEMA
        && response.status == ResponseStatus::Unknown
        && response.error_code == Some(crate::runtime_ipc::ResponseCode::QueryCommand)
        && response.private_control_delivery.is_none()
        && pending_original_query(response, command, true)
}

/// A real original-operation query precedes any restarted ordinary Continue.
/// true means the unchanged unprotected pending outbox may reach its normal
/// backend guards; false means finality is observed without another command.
fn retained_operation_query(
    response: &crate::runtime_ipc::RuntimeResponse,
    command: &str,
    transaction: &str,
    protected: bool,
) -> Check<bool> {
    need(
        response.schema == crate::runtime_ipc::SCHEMA
            && response.status == ResponseStatus::Observed
            && response.error_code.is_none()
            && response.command_id.as_deref() == Some(command)
            && response.payload.is_none()
            && response.received_spendability.is_none()
            && response.swap.is_none()
            && response.staking.is_none()
            && response.disclosure_preview.is_none()
            && response.disclosure_export.is_none()
            && response.control_preview.is_none()
            && response.control_job.is_none()
            && response.snapshot_preview.is_none()
            && response.snapshot_job.is_none()
            && response.private_control_delivery.is_none(),
        "S08_RETAINED_EXACT_OPERATION_QUERY",
    )?;
    let Some(Response::Operation { operation }) = &response.contact_payment else {
        return Err("S08_RETAINED_ORIGINAL_OPERATION_REQUIRED".into());
    };
    need(
        operation.valid()
            && operation.command_id.as_deref() == Some(command)
            && operation.transaction_id_hex.as_deref() == Some(transaction)
            && operation.freshness != api::Freshness::Guarded,
        "S08_RETAINED_QUERY_SAME_CANDIDATE_UNGUARDED",
    )?;
    if operation.financial == api::FinancialState::VerifiedFinal {
        return Ok(false);
    }
    let (initial, protection) = if protected {
        (
            api::InitialProtection::Established,
            api::ProtectionState::Protected,
        )
    } else {
        (
            api::InitialProtection::NotEstablished,
            api::ProtectionState::NotEstablished,
        )
    };
    need(
        operation.financial == api::FinancialState::OutcomeUncertain
            && operation.initial_protection == initial
            && operation.protection == protection,
        "S08_RETAINED_QUERY_EXACT_PENDING_STAGE",
    )?;
    Ok(true)
}

pub(super) fn retained_candidate_ready(query: &Value, protected: bool) -> bool {
    let query = if query["schema"] == "cec-swaps-s08-operational-extension-query-v1" {
        &query["observation"]
    } else {
        query
    };
    [
        "source_bound",
        "candidate_identity_verified",
        "intent_is_proved",
        "pending",
        "original_fee_lock_valid",
        "proof_dispatched",
        "signed_stage_verified",
        "saved_policies_valid",
        "request_digest_matches",
        "intent_digest_matches",
        "same_original_inputs",
        "same_original_escrow",
        "no_new_proof_recovery",
    ]
    .iter()
    .all(|key| query[*key] == true)
        && query["applied"].is_null()
        && query["escrow_winner_hex"].is_null()
        && query["original_fee_spent_by_hex"].is_null()
        && query["initial_protection"] == protected
        && (!protected || query["selected_candidate_matches"] == true)
        && query["retained_frames"]
            .as_u64()
            .is_some_and(|n| n > 0 && Some(n) == query["retained_outputs"].as_u64())
}

#[test]
fn s08_retained_candidate_gate_refuses_proof_or_release_fallback() {
    let mut query = json!({"source_bound":true,"candidate_identity_verified":true,"intent_is_proved":true,"pending":true,"original_fee_lock_valid":true,"proof_dispatched":true,"signed_stage_verified":true,"saved_policies_valid":true,"request_digest_matches":true,"intent_digest_matches":true,"same_original_inputs":true,"same_original_escrow":true,"no_new_proof_recovery":true,"initial_protection":false,"retained_frames":2,"retained_outputs":2});
    assert!(retained_candidate_ready(&query, false));
    for field in [
        "intent_is_proved",
        "pending",
        "candidate_identity_verified",
        "original_fee_lock_valid",
        "signed_stage_verified",
    ] {
        let mut bad = query.clone();
        bad[field] = json!(false);
        assert!(!retained_candidate_ready(&bad, false));
    }
    query["initial_protection"] = json!(true);
    assert!(!retained_candidate_ready(&query, false));
    assert!(!retained_candidate_ready(&query, true));
    query["selected_candidate_matches"] = json!(true);
    assert!(retained_candidate_ready(&query, true));
    query["initial_protection"] = json!(false);
    query["applied"] = json!([1, 0]);
    assert!(!retained_candidate_ready(&query, false));
    query["applied"] = Value::Null;
    query["retained_frames"] = json!(1);
    assert!(!retained_candidate_ready(&query, false));
}

#[test]
fn s08_c2_original_read_timeout_never_authorizes_continue_or_crossed_data() {
    use crate::runtime_ipc::{ResponseCode, RuntimeResponse};
    let command = "42".repeat(16);
    for (status, code) in [
        (ResponseStatus::Unknown, ResponseCode::QueryCommand),
        (ResponseStatus::Deferred, ResponseCode::TransportBusy),
    ] {
        let mut response = RuntimeResponse::new(status);
        response.command_id = Some(command.clone());
        response.error_code = Some(code);
        assert!(pending_original_query(&response, &command, true));
        assert_eq!(
            retained_continue_uncertain(&response, &command),
            status == ResponseStatus::Unknown
        );
        assert!(!retained_continue_uncertain(&response, &"43".repeat(16)));
        assert!(!pending_original_query(&response, &command, false));
        assert!(!pending_original_query(&response, &"43".repeat(16), true));
        response.swap = Some(json!({"proof_dispatched":false}));
        assert!(!pending_original_query(&response, &command, true));
        assert!(!retained_continue_uncertain(&response, &command));
        response.swap = None;
        response.status = ResponseStatus::Refused;
        assert!(!pending_original_query(&response, &command, true));
        response.status = status;
        response.error_code = Some(ResponseCode::AuthorityGuarded);
        assert!(!pending_original_query(&response, &command, true));
        assert!(!retained_continue_uncertain(&response, &command));
    }
    let transaction = "44".repeat(32);
    let item = api::ActivityItem {
        original_request_sha256_hex: None,
        activity_id: format!("outgoing:{command}"),
        direction: api::ActivityDirection::Outgoing,
        command_id: Some(command.clone()),
        sender_identity: api::SenderIdentity::Unverified,
        transaction_id_hex: Some(transaction.clone()),
        legs: vec![api::PaymentLeg {
            root_hex: "45".repeat(32),
            asset_hex: "46".repeat(32),
            amount: 40,
        }],
        supply: None,
        contribution: None,
        reserve_only: false,
        fee: Some(1),
        request_id: None,
        financial: api::FinancialState::OutcomeUncertain,
        delivery: api::DeliveryState::NotDispatched,
        protection: api::ProtectionState::NotEstablished,
        initial_protection: api::InitialProtection::NotEstablished,
        display: api::DisplayState::CheckingPayment,
        freshness: api::Freshness::Cached,
        verified_height: 1,
    };
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.command_id = Some(command.clone());
    response.contact_payment = Some(Response::Operation {
        operation: item.clone(),
    });
    assert_eq!(
        retained_operation_query(&response, &command, &transaction, false).unwrap(),
        true
    );
    assert!(retained_operation_query(&response, &command, &transaction, true).is_err());
    for fault in 0..4 {
        let mut crossed = response.clone();
        let Some(Response::Operation { operation }) = crossed.contact_payment.as_mut() else {
            unreachable!()
        };
        match fault {
            0 => operation.transaction_id_hex = Some("47".repeat(32)),
            1 => operation.command_id = Some("48".repeat(16)),
            2 => operation.freshness = api::Freshness::Guarded,
            _ => {
                operation.initial_protection = api::InitialProtection::Established;
                operation.protection = api::ProtectionState::Protected;
            }
        }
        assert!(retained_operation_query(&crossed, &command, &transaction, false).is_err());
    }
    let Some(Response::Operation { operation }) = response.contact_payment.as_mut() else {
        unreachable!()
    };
    operation.initial_protection = api::InitialProtection::Established;
    operation.protection = api::ProtectionState::Protected;
    operation.delivery = api::DeliveryState::Protected;
    assert!(retained_operation_query(&response, &command, &transaction, true).unwrap());
    let Some(Response::Operation { operation }) = response.contact_payment.as_mut() else {
        unreachable!()
    };
    operation.financial = api::FinancialState::VerifiedFinal;
    operation.display = api::DisplayState::Sent;
    assert_eq!(
        retained_operation_query(&response, &command, &transaction, false).unwrap(),
        false
    );
}

impl Run {
    fn c2_context(&self) -> Check<(Value, Id, Id)> {
        need(self.swaps_s08_journey(), "S08_C2_EXACT_RUNTIME")?;
        let selected = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_C2_SELECTION").ok_or("S08_C2_SELECTION_REQUIRED")?,
        );
        let supplement = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_C2_SUPPLEMENT").ok_or("S08_C2_SUPPLEMENT_REQUIRED")?,
        );
        need(
            selected == self.root.join("s08-c2-selection.json")
                && supplement == self.root.join("s08-c2-started.json"),
            "S08_C2_EXACT_RECORD_PATHS",
        )?;
        let selected_raw = read(&selected, 1 << 20)?;
        let raw = read(&supplement, 65536)?;
        let value: Value = ck(serde_json::from_slice(&raw), "S08_C2_SUPPLEMENT_CODEC")?;
        let selection_digest: Id = Sha256::digest(selected_raw).into();
        need(
            value["schema"] == "cec-swaps-s08-c2-local-supplement-v1"
                && value["selection_sha256"] == hex::encode(selection_digest)
                && value["expected"]["trade_id_hex"] == hex::encode(intended(self)?.inputs.trade)
                && value["original_ticks"] == 3
                && value["effective_ticks"] == 4,
            "S08_C2_BOUND_ORIGINAL_CONTEXT",
        )?;
        Ok((value, Sha256::digest(raw).into(), selection_digest))
    }

    pub(super) fn c2_original_status(
        &self,
        response: &crate::runtime_ipc::RuntimeResponse,
        supplement: &Value,
    ) -> Check {
        let expected = &supplement["expected"];
        let swap = response
            .swap
            .as_ref()
            .ok_or("S08_C2_ORIGINAL_SWAP_STATUS")?;
        let monitor = &swap["monitor"];
        let prior: Value = ck(
            serde_json::from_slice(&read(&self.root.join("c1-monitor-activation.json"), 65536)?),
            "S08_C2_C1_GRANT",
        )?;
        need(
            response.status == ResponseStatus::Observed
                && monitor["successor"] == prior["grant"]
                && monitor["command_id"] == expected["command_id_hex"]
                && monitor["native_command_hex"] == expected["native_command_hex"]
                && monitor["policy_digest_hex"] == expected["original_policy_digest_hex"]
                && monitor["escrow_hex"] == expected["escrow_hex"]
                && monitor["consumption_hex"] == expected["consumption_hex"]
                && monitor["original_ticks"] == 3
                && monitor["ticks"] == 4
                && monitor["issued"] == true
                && monitor["max_ticks"] == 64
                && monitor["max_height"] == 4095
                && monitor["original_workflow_exists"] == true
                && monitor["original_request_exists"] == true,
            "S08_C2_SAME_ADMITTED_ORIGINAL_AND_C1_PROGRESS",
        )
    }

    fn retained_candidate_query(&self, target: u64) -> Check<(Value, String)> {
        use crate::pndr_owner_backend::claim_continuation::{
            S08_HANDOVER_QUERY, S08_PROTECTED_QUERY, S08_READINESS_QUERY, S08_RELEASE_QUERY,
        };
        use crate::wallet_store::{CurrentState, IntentState};
        let protected = std::env::var_os(PROTECTED_CLAIM_ENV).is_some();
        let readiness = protected_readiness_selected(&self.root);
        let release = protected_release_selected(&self.root);
        let handover = protected_handover_selected(&self.root);
        let handover_time = protected_handover_time_selected(&self.root);
        let time_startup = protected_handover_time_startup_selected(&self.root);
        let execution = protected_release_execution_selected(&self.root);
        if execution || handover {
            use crate::pndr_owner_backend::claim_continuation::{
                S08_HANDOVER_PIN, S08_HANDOVER_QUERY, S08_HANDOVER_TIME_PIN,
                S08_HANDOVER_TIME_QUERY, S08_RELEASE_PIN, S08_RELEASE_QUERY,
            };
            let (query, pin) = if handover_time {
                (S08_HANDOVER_TIME_QUERY, S08_HANDOVER_TIME_PIN)
            } else if handover {
                (S08_HANDOVER_QUERY, S08_HANDOVER_PIN)
            } else {
                (S08_RELEASE_QUERY, S08_RELEASE_PIN)
            };
            for path in [
                self.root.join(query),
                self.owner(1).join(pin),
                self.owner(1)
                    .join(if handover_time { S08_HANDOVER_PIN } else { pin })
                    .with_extension("used"),
            ] {
                need(
                    matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    "S08_RELEASE_EXECUTION_UNUSED_FILES_REQUIRED",
                )?;
            }
        }
        let new_time =
            protected || std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").is_some();
        let (selected, selection_digest, supplement, supplement_digest) = if protected {
            swaps_s08_protected_claim_context(&self.root)?
        } else if new_time {
            swaps_s08_retained_completion_context(&self.root)?
        } else {
            let (raw, selected) = swaps_s08_unit4_postproof_selection(&self.root)?;
            let (supplement, digest, _) = self.c2r_context()?;
            (selected, Sha256::digest(raw).into(), supplement, digest)
        };
        let expected = &supplement["expected"];
        let native = hash(
            expected["native_command_hex"]
                .as_str()
                .ok_or("S08_RETAINED_NATIVE")?,
        )?;
        let trade = hash(
            expected["trade_id_hex"]
                .as_str()
                .ok_or("S08_RETAINED_TRADE")?,
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(
                    expected["command_id_hex"]
                        .as_str()
                        .ok_or("S08_RETAINED_COMMAND")?,
                ),
                "S08_RETAINED_COMMAND_HEX",
            )?
            .try_into(),
            "S08_RETAINED_COMMAND_SIZE",
        )?;
        let fee = hash(
            expected["original_bob_fee_nullifier_hex"]
                .as_str()
                .ok_or("S08_RETAINED_FEE")?,
        )?;
        let config = self.config(1, target, true)?;
        let mut owner = self.published(1, &config)?;
        let services = self.services(&config)?;
        if owner.view.height() < target {
            ck(
                services.advance_history(
                    &mut owner.wallet,
                    &mut owner.view,
                    target,
                    fees::phase_deadline()?,
                ),
                "S08_RETAINED_QUERY_HISTORY",
            )?;
        }
        let data = ck(
            owner
                .wallet
                .store
                .pndr_retained_swap_reconciliation_data(command, native, trade, fee),
            "S08_RETAINED_RECONCILIATION_DATA",
        )?;
        let crate::wallet_store::pndr_workflow_store::RetainedSwapReconciliationData {
            child,
            state,
            retained: selected_retained,
            protected: selected_protected,
            readiness: selected_readiness,
            release: selected_release,
            handover: selected_handover,
            operational_completion: _,
            operational_effect_lease: _,
            operational_effect_lease_run3: _,
            operational_effect_lease_run4: _,
            operational_effect_lease_run5: _,
            operational_further_leases: _,
            operation,
            request,
            intent,
            trade: saved_trade,
            outbox,
            intent_state,
            current_state,
            fee_lock: lock,
            initial_protection: initial,
            proof_dispatched,
            frames,
            binding_digests: digests,
        } = data;
        if time_startup {
            need(
                selected_handover
                    .as_ref()
                    .is_some_and(|row| row.unused_time_predecessor.is_none()),
                "S08_TIME_STARTUP_UNUSED_AMENDMENT_REQUIRED",
            )?;
        }
        let grant = &child.consumed.grant;
        let consumed_digest = hex::encode(ck(grant.digest(), "S08_RETAINED_GRANT_DIGEST")?);
        need(
            grant.base.binding.command == command
                && grant.base.binding.native_command == native
                && grant.trade == trade
                && consumed_digest == selected["expected_consumed_grant_digest_hex"]
                && (new_time
                    || (grant.completion.supplement == supplement_digest
                        && grant.completion.local_remaining().is_some()))
                && ck(serde_json::to_value(&state), "S08_RETAINED_MODE")?["mode"] == "enabled",
            "S08_RETAINED_ACTUAL_CURRENT_UNIT4",
        )?;
        let predecessor = if protected {
            let row = selected_retained.ok_or("S08_PROTECTED_PREVIOUS_TIME_REQUIRED")?;
            need(
                hex::encode(row.completion.supplement) == selected["previous_clock_sha256"],
                "S08_PROTECTED_PREVIOUS_TIME_MATCH",
            )?;
            Some(row)
        } else {
            None
        };
        let previous_protected = if readiness {
            let row = selected_protected.ok_or("S08_READINESS_PREVIOUS_PROTECTED_TIME_REQUIRED")?;
            need(
                hex::encode(row.completion.supplement)
                    == selected["previous_protected_clock_sha256"],
                "S08_READINESS_PREVIOUS_PROTECTED_TIME_MATCH",
            )?;
            Some(row)
        } else {
            None
        };
        if execution {
            need(
                selected_release.is_none(),
                "S08_RELEASE_EXECUTION_UNUSED_SLOT_REQUIRED",
            )?;
        }
        let previous_readiness = if release {
            let row = selected_readiness.ok_or("S08_RELEASE_PREVIOUS_READINESS_TIME_REQUIRED")?;
            need(
                hex::encode(row.completion.supplement)
                    == selected["previous_protected_clock_sha256"],
                "S08_RELEASE_PREVIOUS_READINESS_TIME_MATCH",
            )?;
            Some(row)
        } else {
            None
        };
        let previous_release = if handover {
            let row = selected_release.ok_or("S08_HANDOVER_PREVIOUS_RELEASE_REQUIRED")?;
            need(
                hex::encode(row.completion.supplement) == selected["previous_release_clock_sha256"],
                "S08_HANDOVER_PREVIOUS_RELEASE_MATCH",
            )?;
            Some(row)
        } else {
            None
        };
        let previous_handover = if handover_time {
            let row = selected_handover.ok_or("S08_UNUSED_HANDOVER_TIME_BASE_REQUIRED")?;
            let base = row
                .unused_time_predecessor
                .as_deref()
                .unwrap_or(&row)
                .clone();
            need(
                base.unused_time_predecessor.is_none()
                    && hex::encode(base.completion.supplement)
                        == selected["previous_handover_clock_sha256"],
                "S08_UNUSED_HANDOVER_TIME_BASE_MATCH",
            )?;
            Some(base)
        } else {
            None
        };
        let previous = predecessor
            .as_ref()
            .map_or(&grant.completion, |row| &row.completion);
        let previous = previous_protected
            .as_ref()
            .map_or(previous, |row| &row.completion);
        let previous = previous_readiness
            .as_ref()
            .map_or(previous, |row| &row.completion);
        let previous = previous_release
            .as_ref()
            .map_or(previous, |row| &row.completion);
        let previous = previous_handover
            .as_ref()
            .map_or(previous, |row| &row.completion);
        let mut completion = previous.clone();
        if new_time {
            completion.supplement = supplement_digest;
            completion.boot_id = supplement["boot_id"]
                .as_str()
                .ok_or("S08_RETAINED_NEW_BOOT")?
                .to_owned();
            completion.started_monotonic_ns = supplement["started_monotonic_ns"]
                .as_u64()
                .ok_or("S08_RETAINED_NEW_START")?;
            completion.action_deadline_monotonic_ns = supplement["action_deadline_monotonic_ns"]
                .as_u64()
                .ok_or("S08_RETAINED_NEW_END")?;
            completion.bounds.start_unix = supplement["start_unix"]
                .as_u64()
                .ok_or("S08_RETAINED_NEW_START_UNIX")?;
            completion.bounds.deadline_unix = supplement["action_deadline_unix"]
                .as_u64()
                .ok_or("S08_RETAINED_NEW_END_UNIX")?;
            if handover_time {
                let (mono, unix) = retained_inner_clock_now()?;
                ck(crate::pndr_owner_backend::claim_continuation::stamp_unused_handover_inner_clock(&mut completion, &supplement, mono, unix), "S08_INNER_CONTAINED_INTERVAL")?;
            }
            ck(
                completion.check_retained_successor(previous),
                "S08_RETAINED_SAME_PROVED_ORIGINAL_NEW_TIME",
            )?;
        }
        need(
            completion.local_remaining().is_some(),
            "S08_RETAINED_CURRENT_TIME_REQUIRED",
        )?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&outbox.bytes),
            "S08_RETAINED_CANDIDATE",
        )?;
        let candidate_id = ck(candidate.identity(), "S08_RETAINED_CANDIDATE_ID")?;
        let proved = matches!(intent_state,Some(IntentState::Proved{tx}) if tx==outbox.tx);
        let pending = current_state.is_some_and(|row| row.state == CurrentState::Pending);
        let applied = ck(owner.view.applied(&outbox.tx), "S08_RETAINED_APPLIED")?;
        let winner = ck(
            owner.view.spend(&saved_trade.consumption),
            "S08_RETAINED_CN",
        )?;
        let fee_spent = ck(owner.view.spend(&fee), "S08_RETAINED_FEE_SPEND")?;
        let now = ck(services.trusted_now(), "S08_RETAINED_TRUSTED_TIME")?;
        let policies = owner
            .wallet
            .pndr_check_saved_creation(&request, now)
            .is_ok();
        let signed_stage =
            services.observe_retained_signed_stage(&mut owner.wallet, &mut owner.view, &operation);
        let mut report = json!({"schema":"cec-swaps-s08-retained-candidate-reconciliation-v1","source_bound":true,
            "selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),
            "original_command_id":hex::encode(command),"native_command_hex":hex::encode(native),"trade_id_hex":hex::encode(trade),
            "consumed_grant_digest_hex":consumed_digest,"consumed_record":child.consumed,"active_unit4_state":state,
            "transaction_id_hex":hex::encode(outbox.tx),"candidate_sha256":hex::encode(Sha256::digest(&outbox.bytes)),
            "candidate_bytes":outbox.bytes.len(),"candidate_identity_verified":candidate_id==outbox.tx&&outbox.command==native,
            "intent_is_proved":proved,"pending":pending,"applied":applied,"escrow_winner_hex":winner.map(hex::encode),"original_fee_spent_by_hex":fee_spent.map(hex::encode),
            "original_fee_lock_valid":lock.is_some_and(|l|l.original==outbox.tx),"initial_protection":initial,
            "proof_dispatched":proof_dispatched,"retained_frames":frames.as_ref().map(Vec::len),"retained_outputs":outbox.outputs.len()});
        let checks = json!({"signed_stage_verified":signed_stage.is_ok_and(|value| value == protected),"saved_policies_valid":policies,
            "request_digest_matches":digests.0==grant.completion.request_digest,"intent_digest_matches":digests.1==grant.completion.intent_digest,
            "same_original_inputs":intent.inputs==vec![fee]&&operation.native_command==native&&operation.command==command,
            "same_original_escrow":hex::encode(saved_trade.escrow)==expected["escrow_hex"]&&hex::encode(saved_trade.consumption)==expected["consumption_hex"],
            "current_height":owner.view.height(),"owner_actor_started":false,"financial_command_issued":false,
            "proof_jobs_started":0,"network_jobs_started":0,"normal_owner_stop":true,"no_new_proof_recovery":true});
        report
            .as_object_mut()
            .ok_or("S08_RETAINED_QUERY_OBJECT")?
            .extend(
                checks
                    .as_object()
                    .ok_or("S08_RETAINED_QUERY_CHECKS")?
                    .clone(),
            );
        let extra = json!({"original_selection_sha256":selected["original_selection_sha256"],
            "time_owner_decision_sha256":selected["time_owner_decision_sha256"],"financial_owner_decision_sha256":selected["financial_owner_decision_sha256"],
            "outbox_present":true,
            "proof_sha256":hex::encode(Sha256::digest(&candidate.proof)),"checked_height":owner.view.height(),"verified_at_unix":now,
            "saved_policy_lifetimes":{"valid":policies,"sender_until_unix":request.sender_until,"recipient_until_unix":request.legs.iter().map(|leg|leg.recipient.until).collect::<Vec<_>>(),"verified_at_unix":now},
            "service_horizon_unix":services.config.required_until});
        report
            .as_object_mut()
            .ok_or("S08_RETAINED_QUERY_OBJECT")?
            .extend(
                extra
                    .as_object()
                    .ok_or("S08_RETAINED_QUERY_EXTRAS")?
                    .clone(),
            );
        report["completion_authority"] =
            ck(serde_json::to_value(&completion), "S08_RETAINED_TIME_GRANT")?;
        if protected {
            let frozen = &selected["context"]["candidate_identity"];
            report["selected_candidate_matches"] =
                json!(["transaction_id_hex", "candidate_sha256", "proof_sha256",]
                    .iter()
                    .all(|field| frozen[*field].is_string() && frozen[*field] == report[*field]));
        }
        if new_time && retained_candidate_ready(&report, protected) {
            // The genuine signed-stage check above observes no protection or
            // bootstrap effect. Service/policy and view guards are fresh again
            // before this fixed time row is selected; no proof is reconstructed.
            let capacity = ck(
                services.preflight_full_workflow(
                    &mut owner.wallet,
                    native,
                    services.send_publication_bound(),
                ),
                "S08_RETAINED_TIME_SERVICES",
            )?;
            need(
                capacity.service_credit_authorization_verified,
                "S08_RETAINED_TIME_SERVICES_REQUIRED",
            )?;
            ck(
                owner.wallet.refresh_view(&mut owner.view),
                "S08_RETAINED_TIME_CURRENT_VIEW",
            )?;
            ck(
                owner.wallet.pndr_check_saved_creation(
                    &request,
                    ck(services.trusted_now(), "S08_RETAINED_TIME_POLICY_TIME")?,
                ),
                "S08_RETAINED_TIME_CURRENT_POLICIES",
            )?;
            if handover_time {
                let (mono, unix) = retained_inner_clock_now()?;
                ck(crate::pndr_owner_backend::claim_continuation::stamp_unused_handover_inner_clock(&mut completion, &supplement, mono, unix), "S08_INNER_CONTAINED_INTERVAL")?;
                ck(
                    completion.check_retained_successor(previous),
                    "S08_INNER_ACTUAL_PREDECESSOR",
                )?;
                report["completion_authority"] = ck(
                    serde_json::to_value(&completion),
                    "S08_INNER_ACTUAL_INSTALLED_GRANT",
                )?;
            }
            if let Some(previous) = previous_handover {
                report["previous_handover_completion_digest_hex"] = json!(hex::encode(ck(
                    previous.digest(),
                    "S08_UNUSED_HANDOVER_TIME_BASE_DIGEST"
                )?));
                let row = crate::wallet_store::pndr_workflow_store::ProtectedHandoverCompletion {
                    native_command: native,
                    previous_release_completion_digest: previous.previous_release_completion_digest,
                    completion,
                    unused_time_predecessor: Some(Box::new(previous)),
                };
                ck(
                    owner
                        .wallet
                        .store
                        .retain_swap_unused_handover_time_amendment(row, &mut owner.view),
                    "S08_UNUSED_HANDOVER_INSTALL_TIME_AMENDMENT",
                )?;
                report["protected_time_installed"] = json!(true);
            } else if let Some(previous) = previous_release {
                let row = crate::wallet_store::pndr_workflow_store::ProtectedHandoverCompletion {
                    native_command: native,
                    previous_release_completion_digest: ck(
                        previous.digest(),
                        "S08_HANDOVER_PREVIOUS_DIGEST",
                    )?,
                    completion,
                    unused_time_predecessor: None,
                };
                ck(
                    owner
                        .wallet
                        .store
                        .retain_swap_protected_handover_completion(row, &mut owner.view),
                    "S08_HANDOVER_INSTALL_FIXED_TIME",
                )?;
                report["protected_time_installed"] = json!(true);
            } else if let Some(previous) = previous_readiness {
                let row = crate::wallet_store::pndr_workflow_store::ProtectedReleaseCompletion {
                    native_command: native,
                    previous_readiness_completion_digest: ck(
                        previous.digest(),
                        "S08_RELEASE_PREVIOUS_DIGEST",
                    )?,
                    completion,
                };
                ck(
                    owner
                        .wallet
                        .store
                        .retain_swap_protected_release_completion(row, &mut owner.view),
                    "S08_RELEASE_INSTALL_FIXED_TIME",
                )?;
                report["protected_time_installed"] = json!(true);
            } else if let Some(previous) = previous_protected {
                let row = crate::wallet_store::pndr_workflow_store::ProtectedReadinessCompletion {
                    native_command: native,
                    previous_protected_completion_digest: ck(
                        previous.digest(),
                        "S08_READINESS_PREVIOUS_DIGEST",
                    )?,
                    completion,
                };
                ck(
                    owner
                        .wallet
                        .store
                        .retain_swap_protected_readiness_completion(row, &mut owner.view),
                    "S08_READINESS_INSTALL_FIXED_TIME",
                )?;
                report["protected_time_installed"] = json!(true);
            } else if let Some(previous) = predecessor {
                let row = crate::wallet_store::pndr_workflow_store::ProtectedCandidateCompletion {
                    native_command: native,
                    previous_retained_completion_digest: ck(
                        previous.digest(),
                        "S08_PROTECTED_PREVIOUS_DIGEST",
                    )?,
                    completion,
                };
                ck(
                    owner
                        .wallet
                        .store
                        .retain_swap_protected_candidate_completion(row, &mut owner.view),
                    "S08_PROTECTED_INSTALL_FIXED_TIME",
                )?;
                report["protected_time_installed"] = json!(true);
            } else {
                let row = crate::wallet_store::pndr_workflow_store::RetainedCandidateCompletion {
                    command,
                    native_command: native,
                    trade,
                    consumed_unit4_grant_digest: ck(grant.digest(), "S08_RETAINED_TIME_CONSUMED")?,
                    transaction: outbox.tx,
                    candidate_sha256: Sha256::digest(&outbox.bytes).into(),
                    proof_sha256: Sha256::digest(&candidate.proof).into(),
                    completion,
                };
                ck(
                    owner
                        .wallet
                        .store
                        .retain_swap_retained_candidate_completion(row.clone(), &mut owner.view),
                    "S08_RETAINED_INSTALL_FIXED_TIME",
                )?;
                report["retained_completion"] =
                    ck(serde_json::to_value(&row), "S08_RETAINED_FIXED_TIME_ROW")?;
            }
            report["retained_time_installed"] = json!(true);
            report["service_credit_authorization_verified"] = json!(true);
        }
        drop(owner);
        let name = if protected {
            report["schema"] = json!("cec-swaps-s08-protected-claim-query-v1");
            if time_startup {
                report["handover_time_startup_execution"] = json!(true);
            }
            if handover_time {
                report["handover_time_amendment"] = json!(true);
            }
            if handover {
                report["handover_successor"] = json!(true);
                report["release_successor"] = json!(false);
                report["release_execution_successor"] = json!(false);
                report["readiness_correction"] = json!(false);
            }
            if execution {
                report["release_execution_successor"] = json!(true);
            }
            if release {
                report["release_successor"] = json!(true);
                report["readiness_correction"] = json!(false);
            }
            if readiness {
                report["readiness_correction"] = json!(true);
            }
            report["time_owner_decision_sha256"] = supplement["time_owner_decision_sha256"].clone();
            report["status"] = json!(if retained_candidate_ready(&report, true)
                && report["protected_time_installed"] == true
            {
                "PASS"
            } else {
                "REFUSED"
            });
            if handover_time {
                crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_TIME_QUERY
            } else if handover {
                S08_HANDOVER_QUERY
            } else if release {
                S08_RELEASE_QUERY
            } else if readiness {
                S08_READINESS_QUERY
            } else {
                S08_PROTECTED_QUERY
            }
            .to_owned()
        } else {
            format!(
                "{}.json",
                self.unused_label("retained-candidate-reconciliation")?
            )
        };
        save(&self.root.join(&name), &report)?;
        need(
            retained_candidate_ready(&report, protected),
            "S08_RETAINED_ORIGINAL_SIGNED_STAGE_REQUIRED",
        )?;
        Ok((report, name))
    }

    pub(super) fn retained_completion_continue(&self, target: u64) -> Check {
        // Query and pin the actual retained candidate once, before the actor
        // may receive ordinary Continue. Startup and RetainedReady perform
        // their own fresh current checks; no recovery permit is constructed.
        let (mut report, name) = self.retained_candidate_query(target)?;
        let raw = read(&self.root.join(&name), 1 << 20)?;
        report["schema"] = json!("cec-swaps-s08-retained-completion-preflight-v1");
        report["status"] = json!("PASS");
        report["query_file"] = json!(name);
        report["query_sha256"] = json!(hex::encode(Sha256::digest(raw)));
        save(
            &self.root.join(format!(
                "{}.json",
                self.unused_label("retained-completion-preflight")?
            )),
            &report,
        )?;
        self.c2_continue_mode(target, None, Some(report))
    }

    pub(super) fn protected_claim_continue(&self, target: u64) -> Check {
        use crate::pndr_owner_backend::claim_continuation::{
            S08_HANDOVER_PIN, S08_PROTECTED_PIN, S08_PROTECTED_PIN_SCHEMA, S08_READINESS_PIN,
            S08_RELEASE_PIN,
        };
        need(
            std::env::var_os(PROTECTED_CLAIM_ENV).is_some(),
            "S08_PROTECTED_PHASE_SELECTION",
        )?;
        let (report, name) = self.retained_candidate_query(target)?;
        need(report["status"] == "PASS", "S08_PROTECTED_QUERY_REQUIRED")?;
        let pin_file = if protected_handover_time_selected(&self.root) {
            crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_TIME_PIN
        } else if protected_handover_selected(&self.root) {
            S08_HANDOVER_PIN
        } else if protected_release_selected(&self.root) {
            S08_RELEASE_PIN
        } else if protected_readiness_selected(&self.root) {
            S08_READINESS_PIN
        } else {
            S08_PROTECTED_PIN
        };
        let clock = protected_claim_clock_file(&self.root)?;
        save(
            &self.owner(1).join(pin_file),
            &json!({
                "schema": S08_PROTECTED_PIN_SCHEMA,
                "clock": pin(&self.root.join(clock))?,
                "query": pin(&self.root.join(name))?,
            }),
        )?;
        self.c2_continue_mode(target, None, Some(report))
    }

    pub(super) fn c2_authorize(&self, target: u64) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let (supplement, supplement_digest, selection_digest) = self.c2_context()?;
        let trade = supplement["expected"]["trade_id_hex"]
            .as_str()
            .ok_or("S08_C2_TRADE")?
            .to_owned();
        let label = self.unused_label("s08-c2-completion-authorize")?;
        let socket = self.root.join("owner-1.sock");
        let start = Instant::now();
        let result=self.actor_until_with_recovery(1,target,true,&label,Some(fees::phase_deadline()?),None,None,None,|client,_actor| {
            let before=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::Swap{operation:Swap::MonitorStatus{trade_id_hex:trade.clone()}}),"S08_C2_FRESH_ORIGINAL_RECONCILIATION")?;
            self.c2_original_status(&before,&supplement)?;
            save(&self.root.join(format!("{label}-before.json")),&before)?;
            let old=before.swap.as_ref().ok_or("S08_C2_BEFORE")?;
            need(old["proof_dispatched"]==false && old["transaction_id_hex"].is_null()
                && old["monitor"]["original_outbox_tx_hex"].is_null() && old["monitor"]["escrow_winner_hex"].is_null(),
                "S08_C2_EXISTING_PROOF_OR_OUTBOX_REQUIRES_ORIGINAL_QUERY")?;
            // Fresh status has already reopened/audited any retained fact.
            // Re-observe only the legacy request lacking that association;
            // source outage or reorg cannot erase authenticated knowledge.
            let observed=if old["monitor"]["public_preimage_eligibility"]["classification"]=="verified_public" {
                before.clone()
            } else {
                let retained=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::MonitorPublicKnowledge{trade_id_hex:trade.clone()}}),"S08_C2_RETAIN_PUBLIC_KNOWLEDGE")?;
                ck(client.deliver_once(&retained),"S08_C2_AUTHENTICATED_PUBLIC_KNOWLEDGE")?
            };
            save(&self.root.join(format!("{label}-knowledge.json")),&observed)?;
            self.c2_original_status(&observed,&supplement)?;
            let monitor=&observed.swap.as_ref().ok_or("S08_C2_KNOWLEDGE_STATUS")?["monitor"];
            let eligibility=&monitor["public_preimage_eligibility"];
            need(eligibility["classification"]=="verified_public" && eligibility["new_disclosure"]==false
                && eligibility["reveal_boundary_permits"]==true
                && eligibility["trade_id_hex"]==supplement["expected"]["trade_id_hex"]
                && eligibility["native_command_hex"]==supplement["expected"]["native_command_hex"]
                && eligibility["condition_hex"]==supplement["expected"]["condition_hex"]
                && eligibility["escrow_hex"]==supplement["expected"]["escrow_hex"]
                && eligibility["consumption_hex"]==supplement["expected"]["consumption_hex"]
                && monitor["saved_policy_lifetimes"]["valid"]==true && monitor["reservations_valid"]==true,
                "S08_C2_CHECKED_PUBLIC_FACT_AND_POLICIES")?;
            let digest=|name:&str|->Check<Id>{hash(monitor[name].as_str().ok_or("S08_C2_BINDING_DIGEST")?)};
            let policy:crate::swap_monitor::Policy=ck(serde_json::from_slice(&read(&self.root.join("recovery-inputs/monitor-policy.json"),16384)?),"S08_C2_ORIGINAL_POLICY")?;
            let grant=if !monitor["completion"].is_null(){
                ck(serde_json::from_value::<crate::swap_monitor::CompletionGrant>(monitor["completion"].clone()),"S08_C2_EXISTING_AUTHORITY")?
            }else{
                ck(serde_json::from_value::<crate::swap_monitor::CompletionGrant>(json!({
                    "c1_progress_digest":digest("c1_progress_digest_hex")?,"c1_grant_digest":digest("c1_grant_digest_hex")?,
                    "request_digest":digest("request_digest_hex")?,"intent_digest":digest("intent_digest_hex")?,
                    "public_preimage_digest":hash(eligibility["fact_digest_hex"].as_str().ok_or("S08_C2_FACT_DIGEST")?)?,
                    "authority":monitor["successor_authority"],"supplement":supplement_digest,"boot_id":supplement["boot_id"],
                    "started_monotonic_ns":supplement["started_monotonic_ns"],"action_deadline_monotonic_ns":supplement["action_deadline_monotonic_ns"],
                    "bounds":{"start_unix":supplement["start_unix"],"deadline_unix":supplement["action_deadline_unix"],
                        "max_height":policy.bounds.max_height,"max_ticks":policy.bounds.max_ticks,
                        "poll_seconds":policy.bounds.poll_seconds,"max_backoff_seconds":policy.bounds.max_backoff_seconds}})),"S08_C2_CURRENT_COMPLETION_GRANT")?
            };
            need(grant.valid() && grant.supplement==supplement_digest && grant.local_remaining().is_some(),"S08_C2_LIVE_COMPLETION_AUTHORITY")?;
            let retained=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::MonitorComplete{trade_id_hex:trade.clone(),grant:grant.clone()}}),"S08_C2_RETAIN_COMPLETION_AUTHORITY")?;
            let after=ck(client.deliver_once(&retained),"S08_C2_ACTUAL_COMPLETION_AUTHORITY")?;
            save(&self.root.join(format!("{label}-after.json")),&after)?;
            self.c2_original_status(&after,&supplement)?;
            let final_monitor=&after.swap.as_ref().ok_or("S08_C2_AUTHORIZED_STATUS")?["monitor"];
            let grant_value=ck(serde_json::to_value(&grant),"S08_C2_GRANT_VALUE")?;
            need(final_monitor["completion"]==grant_value
                && final_monitor["service_authority"]["service_credit_authorization_verified"]==true,
                "S08_C2_DURABLE_AUTHORITY_AND_FRESH_SERVICES")?;
            Ok(json!({"schema":"cec-swaps-s08-c2-completion-authorization-v1","status":"PASS","source_bound":true,
                "selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),
                "monitor":final_monitor,"checked_status":after,
                "saved_policy_lifetimes":final_monitor["saved_policy_lifetimes"],"reservations_valid":final_monitor["reservations_valid"],
                "service_authority":final_monitor["service_authority"],
                "service_horizon_unix":final_monitor["service_authority"]["required_until_unix"],
                "checked_height":target,"completion_authority":grant_value,"financial_command_issued":false}))
        })?;
        let mut report = result;
        report["normal_owner_stop"] = json!(true);
        report["elapsed_seconds"] = json!(start.elapsed().as_secs_f64());
        let path = if self.root.join("c2-completion-authorization.json").exists() {
            self.root
                .join(format!("c2-completion-authorization-{label}.json"))
        } else {
            self.root.join("c2-completion-authorization.json")
        };
        save(&path, &report)
    }

    pub(super) fn c2_continue(&self, target: u64) -> Check {
        self.c2_continue_with_recovery(target, None)
    }

    pub(super) fn c2_continue_with_recovery(
        &self,
        target: u64,
        recovery: Option<crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest>,
    ) -> Check {
        self.c2_continue_mode(target, recovery, None)
    }

    pub(super) fn c2_continue_mode(
        &self,
        target: u64,
        recovery: Option<crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest>,
        retained_candidate: Option<Value>,
    ) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let retained = retained_candidate.is_some();
        let operational = retained_candidate
            .as_ref()
            .is_some_and(|query| query["schema"] == "cec-swaps-s08-operational-extension-query-v1");
        let protected = operational || std::env::var_os(PROTECTED_CLAIM_ENV).is_some();
        let operational_selection = if operational {
            Some(ck(crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime(),
                "S08_OPERATIONAL_CONTINUE_SELECTION")?.ok_or("S08_OPERATIONAL_CONTINUE_SELECTION_REQUIRED")?)
        } else {
            None
        };
        need(
            !retained || recovery.is_none(),
            "S08_RETAINED_NO_RECOVERY_PARAMETER",
        )?;
        let recovering = recovery.is_some();
        let startup_reissued = matches!(recovery.as_ref(),Some(
            crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest::SwapClaimStartupReissue { .. }));
        let unit4_reissued=matches!(recovery.as_ref(),Some(crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest::SwapClaimUnit4Reissue{..}));
        let unknown_reissued = matches!(recovery.as_ref(),Some(crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest::SwapClaimUnknownReissue { .. }));
        let recovered_grant = match recovery.as_ref() {
            Some(crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest::SwapClaim(grant))
            | Some(crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest::SwapClaimStartupReissue { grant, .. })
            | Some(crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest::SwapClaimUnknownReissue { grant, .. })
            | Some(crate::wallet_store::pndr_workflow_store::OwnerProofRecoveryRequest::SwapClaimUnit4Reissue { grant, .. }) => Some(grant.clone()),
            Some(_) => return Err("S08_C2_ONLY_EXACT_SWAP_CLAIM_RECOVERY".into()),
            None => None,
        };
        let (supplement, supplement_digest, _) =
            if let Some(selected) = operational_selection.as_ref() {
                let clock = selected
                    .clock
                    .as_ref()
                    .ok_or("S08_OPERATIONAL_CONTINUE_CLOCK")?;
                ck(
                    clock.check_live(&selected.permit),
                    "S08_OPERATIONAL_CONTINUE_LIVE",
                )?;
                let raw = clock.canonical_bytes().to_vec();
                (
                    ck(serde_json::from_slice(&raw), "S08_OPERATIONAL_CLOCK_JSON")?,
                    <Id>::from(Sha256::digest(&raw)),
                    ck(
                        selected.selection_digest(),
                        "S08_OPERATIONAL_SELECTION_DIGEST",
                    )?,
                )
            } else if protected {
                let (_, selection, current, supplement) =
                    swaps_s08_protected_claim_context(&self.root)?;
                (current, supplement, selection)
            } else if recovering || retained {
                self.c2r_context()?
            } else {
                self.c2_context()?
            };
        let trade = if let Some(selected) = operational_selection.as_ref() {
            hex::encode(selected.permit.original_claim().trade)
        } else {
            supplement["expected"]["trade_id_hex"]
                .as_str()
                .ok_or("S08_C2_TRADE")?
                .to_owned()
        };
        let command = if let Some(selected) = operational_selection.as_ref() {
            hex::encode(selected.permit.original_claim().command)
        } else {
            supplement["expected"]["command_id_hex"]
                .as_str()
                .ok_or("S08_C2_COMMAND")?
                .to_owned()
        };
        let (deadline, ready) = native_ready_handoff()?.ok_or("S08_C2_NATIVE_READY_REQUIRED")?;
        let label = self.unused_label(if operational {
            "s08-operational-original-continue"
        } else if protected {
            "s08-protected-original-continue"
        } else if retained {
            "s08-retained-original-continue"
        } else if recovering {
            "s08-c2r-original-continue"
        } else {
            "s08-c2-original-continue"
        })?;
        let socket = self.root.join("owner-1.sock");
        let start = Instant::now();
        self.actor_until_with_recovery(1,target,true,&label,Some(deadline),Some(ready),recovery,None,|client,actor| {
            // Successful typed recovery startup owns the same current wallet,
            // roots, original locks, policies and services checked at atomic
            // consumption. Do not put a redundant slow status RPC between that
            // one-use RAM permit and the exact original Continue.
            let (mut response,completion,monitor,mut transaction)=if let Some(query)=retained_candidate.as_ref(){
                need(retained_candidate_ready(query,protected),"S08_RETAINED_PRECHECK_REQUIRED")?;
                let completion:crate::swap_monitor::CompletionGrant=ck(serde_json::from_value(query["completion_authority"].clone()),"S08_RETAINED_COMPLETION")?;
                need(completion.supplement==supplement_digest&&completion.local_remaining().is_some(),"S08_RETAINED_SAME_CURRENT_COMPLETION")?;
                if std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").is_some(){need(query["retained_time_installed"]==true,"S08_RETAINED_INSTALLED_TIME_REQUIRED")?;}
                let transaction=query["transaction_id_hex"].as_str().ok_or("S08_RETAINED_TX")?.to_owned();
                let mut before=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::ContactPayment{
                    operation:api::Command::Query{command_id:command.clone()}}),"S08_RETAINED_QUERY_ORIGINAL_BEFORE_CONTINUE")?;
                save(&self.root.join(format!("{label}-operation-before.json")),&before)?;
                while before.schema==crate::runtime_ipc::SCHEMA&&before.private_control_delivery.is_none()&&pending_original_query(&before,&command,true) {
                    need(Instant::now()<deadline&&!actor.is_finished(),"S08_RETAINED_QUERY_PARENT")?;
                    std::thread::sleep(Duration::from_secs(1));
                    before=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::ContactPayment{
                        operation:api::Command::Query{command_id:command.clone()}}),"S08_RETAINED_QUERY_ORIGINAL_BEFORE_CONTINUE")?;
                }
                save(&self.root.join(format!("{label}-operation-reconciled.json")),&before)?;
                let response=if retained_operation_query(&before,&command,&transaction,protected)? {
                    // Time-amendment prephase6300 includes query/open already completed here.
                    // Its late4700 covers the fully priced future4595; no DATA savings credit.
                    // Original RELEASE/HANDOVER keep their independently selected late4200 bound.
                    let outer_remaining = deadline.saturating_duration_since(Instant::now());
                    let remaining = if operational || protected_handover_time_selected(&self.root) {
                        outer_remaining.min(completion.local_remaining().ok_or("S08_RETAINED_INNER_EXPIRED")?)
                            .min(Duration::from_secs(completion.bounds.deadline_unix.saturating_sub(ck(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH),"S08_RETAINED_WALL_CLOCK")?.as_secs())))
                    } else { outer_remaining };
                    need(remaining >= Duration::from_secs(if operational || protected_handover_time_selected(&self.root) { 4700 } else if protected_handover_selected(&self.root) || protected_release_selected(&self.root) { 4200 } else if protected { 3000 } else { 2500 }),
                        "S08_RETAINED_FULL_TAIL_HEADROOM")?;
                    let request=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::Continue{command_id:command.clone()}}),"S08_RETAINED_RETAIN_ORDINARY_CONTINUE")?;
                    let response=ck(client.deliver_once(&request),"S08_RETAINED_ORDINARY_CONTINUE")?;
                    save(&self.root.join(format!("{label}-continue.json")),&response)?;
                    if retained_continue_uncertain(&response,&command) {
                        save(&self.root.join(format!("{label}-continue-uncertainty.json")),&json!({"schema":"cec-swaps-s08-retained-continue-uncertainty-v1",
                            "original_command_id":command,"transaction_id_hex":transaction,"outcome":"UNKNOWN","accepted_not_inferred":true,"continue_redelivered":false,"next_action":"query_exact_original"}))?;
                        let observed=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::ContactPayment{
                            operation:api::Command::Query{command_id:command.clone()}}),"S08_RETAINED_QUERY_AFTER_UNKNOWN_CONTINUE")?;
                        save(&self.root.join(format!("{label}-after-unknown-query.json")),&observed)?;
                        observed
                    }else{
                        need(matches!(response.status,ResponseStatus::Accepted|ResponseStatus::Observed)&&response.error_code.is_none()
                            &&response.schema==crate::runtime_ipc::SCHEMA&&response.command_id.as_deref()==Some(command.as_str())
                            &&response.swap.as_ref().is_some_and(|s|s["transaction_id_hex"]==transaction.as_str()
                                &&s["native_command_hex"]==query["native_command_hex"]&&s["trade_id_hex"]==query["trade_id_hex"]&&s["branch"]==2),
                            "S08_RETAINED_ORDINARY_CONTINUE_REQUIRED")?;
                        response
                    }
                }else{before};
                (response,completion,query.clone(),Some(transaction))
            }else if let Some(grant)=recovered_grant.as_ref(){
                need(grant.base.binding.command.iter().copied().eq(ck(hex::decode(&command),"S08_C2_RECOVERY_COMMAND")?)
                    && grant.base.binding.native_command==hash(supplement["expected"]["native_command_hex"].as_str().ok_or("S08_C2_RECOVERY_NATIVE")?)?
                    && grant.trade==hash(&trade)? && grant.completion.supplement==supplement_digest
                    && grant.completion.local_remaining().is_some(),"S08_C2_EXACT_TYPED_RECOVERY_STARTUP")?;
                let startup=json!({"schema":"cec-swaps-s08-c2r-guarded-startup-v1",
                    "grant_digest_hex":hex::encode(ck(grant.digest(),"S08_C2_RECOVERY_GRANT_DIGEST")?),
                    "original_command_id":command,"native_command_hex":hex::encode(grant.base.binding.native_command),"time_owner_decision_sha256":supplement["time_owner_decision_sha256"],
                    "runtime_start_returned":true,"financial_command_issued_before_startup":false,
                    "boundary":"typed recovery startup completed its current guards and atomic consumption before exact original Continue"});
                save(&self.root.join(format!("{label}-startup.json")),&startup)?;
                let retained=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::Continue{command_id:command.clone()}}),"S08_C2_RETAIN_EXACT_ORIGINAL_CONTINUE")?;
                let response=ck(client.deliver_once(&retained),"S08_C2_CONTINUE_EXACT_ORIGINAL")?;
                save(&self.root.join(format!("{label}-continue.json")),&response)?;
                need(matches!(response.status,ResponseStatus::Accepted|ResponseStatus::Observed)
                    && response.error_code.is_none(),"S08_C2_ORIGINAL_CONTINUE_REFUSED_OR_UNCERTAIN")?;
                (response,grant.completion.clone(),startup,None)
            }else{
            let first=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::Swap{operation:Swap::MonitorStatus{trade_id_hex:trade.clone()}}),"S08_C2_RECONCILE_BEFORE_CONTINUE")?;
            save(&self.root.join(format!("{label}-before.json")),&first)?;
            self.c2_original_status(&first,&supplement)?;
            let swap=first.swap.as_ref().ok_or("S08_C2_ORIGINAL_STATUS")?;let monitor=&swap["monitor"];
            let completion:crate::swap_monitor::CompletionGrant=ck(serde_json::from_value(monitor[if recovering {"recovery_completion"}else{"completion"}].clone()),"S08_C2_INSTALLED_COMPLETION")?;
            need(completion.supplement==supplement_digest && completion.local_remaining().is_some()
                && monitor["public_preimage_eligibility"]["classification"]=="verified_public"
                && monitor["public_preimage_eligibility"]["fact_digest_hex"]==hex::encode(completion.public_preimage_digest),
                "S08_C2_MATCHING_COMPLETION_AND_PUBLIC_FACT")?;
            let mut response=first.clone();
            if monitor["original_outbox_tx_hex"].is_null(){
                need(swap["proof_dispatched"]==recovering && swap["transaction_id_hex"].is_null()
                    && monitor["escrow_winner_hex"].is_null() && monitor[if recovering {"recovery_reservations_valid"}else{"reservations_valid"}]==true
                    && monitor["saved_policy_lifetimes"]["valid"]==true,"S08_C2_EXACT_UNDISPATCHED_ORIGINAL_ONLY")?;
                let retained=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::Continue{command_id:command.clone()}}),"S08_C2_RETAIN_EXACT_ORIGINAL_CONTINUE")?;
                response=ck(client.deliver_once(&retained),"S08_C2_CONTINUE_EXACT_ORIGINAL")?;
                save(&self.root.join(format!("{label}-continue.json")),&response)?;
                need(matches!(response.status,ResponseStatus::Accepted|ResponseStatus::Observed)
                    && response.error_code.is_none(),"S08_C2_ORIGINAL_CONTINUE_REFUSED_OR_UNCERTAIN")?;
            }
            (response,completion,monitor.clone(),swap["transaction_id_hex"].as_str().map(str::to_owned))
            };
            let mut calls=0u64;
            let mut queried=retained;
            let mut progress=Instant::now();
            let mut last_projection=None;
            let mut unchanged_diagnostic=false;
            loop {
                need(Instant::now()<deadline&&!actor.is_finished(),"S08_C2_ORIGINAL_COMPLETION_PARENT")?;
                if progress.elapsed()>=Duration::from_secs(900) {
                    if retained {
                        if !unchanged_diagnostic {
                            save(&self.root.join(format!("{label}-unchanged-projection.json")),&json!({"schema":"cec-swaps-s08-retained-progress-diagnostic-v1","unchanged_projection_seconds":progress.elapsed().as_secs(),"status_calls":calls,"absolute_deadline_unchanged":true,"diagnosis_required":true,"financial_command_repeated":false}))?;
                            unchanged_diagnostic=true;
                        }
                    } else { return Err("S08_C2_ORIGINAL_NO_PROGRESS_DIAGNOSIS".into()); }
                }
                // Only an exact observational query may report the already
                // owned job busy or time out behind synchronous preparation.
                // Neither response repeats Continue or grants another effect.
                let busy=pending_original_query(&response,&command,queried)
                    &&(!retained||(response.schema==crate::runtime_ipc::SCHEMA&&response.private_control_delivery.is_none()));
                let guarded=matches!(&response.contact_payment,Some(Response::Operation{operation})
                    if operation.command_id.as_deref()==Some(command.as_str())
                        && operation.freshness==api::Freshness::Guarded
                        && (retained||operation.protection==api::ProtectionState::NeedsAttention));
                if !busy && (!matches!(response.status,ResponseStatus::Accepted|ResponseStatus::Observed)
                    || response.error_code.is_some() || guarded) {
                    save(&self.root.join(format!("{label}-refusal.json")),&response)?;
                    return Err("S08_C2_ORIGINAL_COMPLETION_REFUSED_OR_UNCERTAIN".into());
                }
                if let Some(Response::Operation{operation})=&response.contact_payment {
                    need(operation.command_id.as_deref()==Some(command.as_str()),"S08_C2_QUERY_SAME_ORIGINAL_OPERATION")?;
                    let projection=(operation.financial,operation.delivery,operation.protection,operation.initial_protection);
                    if last_projection!=Some(projection){last_projection=Some(projection);progress=Instant::now();}
                }
                let observed=response.swap.as_ref().and_then(|s|s["transaction_id_hex"].as_str()).map(str::to_owned)
                    .or_else(||match &response.contact_payment{Some(Response::Operation{operation})=>operation.transaction_id_hex.clone(),_=>None});
                if let Some(tx)=observed {
                    need(transaction.as_ref().is_none_or(|old|old==&tx),"S08_C2_ORIGINAL_TRANSACTION_UNCHANGED")?;
                    if transaction.is_none(){progress=Instant::now();}
                    transaction=Some(tx);
                }
                if let Some(tx)=&transaction {
                    let address=ck(self.manifest["validators"][1]["api_address"].as_str().ok_or("S08_C2_API")?.parse(),"S08_C2_API")?;
                    if let Ok(Ok(row))=cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.clone()},65536,Duration::from_secs(3)).map(|v|v.into_result()) {
                        if matches!(row["status"].as_str(),Some("UNKNOWN"|"PENDING_UNKNOWN"))&&!row["last_error"].is_null(){return Err("S08_C2_COLLECTOR_ERROR_ORIGINAL_OUTCOME_UNCERTAIN".into())}
                        if row["status"]=="CHECKPOINTED" {
                            let output=self.root.join("monitor-completion.json");
                            if output.exists(){let old:Value=ck(serde_json::from_slice(&read(&output,1<<20)?),"S08_C2_PREVIOUS_COMPLETION")?;need(old["transaction_id_hex"]==tx.as_str()&&old["same_original_continue"]==true,"S08_C2_SAME_PREVIOUS_COMPLETION")?;return Ok(())}
                            return save(&output,&json!({"status":"PASS","elapsed_seconds":start.elapsed().as_secs_f64(),
                                "transaction_id_hex":tx,"same_original_continue":true,"initial_monitor_admission_repeated":false,
                                "recovered_marked_original":recovering||retained,
                                "ordinary_retained_outbox_continue":retained,"no_new_proof_recovery":retained,
                                "protected_original_continue":protected,
                                "operational_original_continue":operational,
                                "startup_reissued_original":startup_reissued,"unknown_reissued_original":unknown_reissued,"unit4_reissued_original":unit4_reissued,
                                "controller_injected_preimage":false,"public_preimage_from_adapter":true,
                                "time_owner_decision_sha256":if operational{json!(cec_core::pndr_swaps_s08_extension::DECISION_SHA256)}else{supplement["time_owner_decision_sha256"].clone()},"completion_authority":completion,"original_monitor":if recovering{Value::Null}else{monitor.clone()},
                                "recovery_startup":if recovering{monitor.clone()}else{Value::Null},"original_command_id":command,
                                "status_calls":calls,"measurement_boundary":"recovered owner startup and exact-original Continue through native checkpoint; proof/protection stages retained separately"}));
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
                response=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::ContactPayment{
                    operation:api::Command::Query{command_id:command.clone()}}),"S08_C2_QUERY_EXACT_ORIGINAL")?;calls+=1;queried=true;
            }
        })?;
        if retained {
            let report: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("{label}-actor.json")),
                    1 << 20,
                )?),
                "S08_RETAINED_ACTUAL_ACTOR_REPORT",
            )?;
            need(
                report["proof_jobs_started"] == 0 && report["worker_failures"] == 0,
                "S08_RETAINED_NO_NEW_PROOF_WORKER",
            )?;
        }
        self.swaps_command_capture(1, target, "native-claim", &command, None)?;
        if let Some(candidate) = retained_candidate.as_ref() {
            let financial: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join("results/native-claim-financial.json"),
                    1 << 20,
                )?),
                "S08_RETAINED_FINAL_FINANCIAL_CAPTURE",
            )?;
            need(
                financial["transaction"] == candidate["transaction_id_hex"]
                    && financial["candidate_sha256"] == candidate["candidate_sha256"]
                    && financial["proof_sha256"] == candidate["proof_sha256"],
                "S08_RETAINED_FINAL_CANDIDATE_UNCHANGED",
            )?;
            save(
                &self.root.join(format!("{label}-candidate-after.json")),
                &json!({"same_candidate":true,"transaction_id_hex":financial["transaction"],"candidate_sha256":financial["candidate_sha256"],"proof_sha256":financial["proof_sha256"],"no_new_proof_recovery":true,"actual_actor_proof_jobs_started":0}),
            )?;
        }
        Ok(())
    }
}
