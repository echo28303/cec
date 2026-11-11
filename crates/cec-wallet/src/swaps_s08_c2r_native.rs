//! One explicitly authorized recovery of the retained marked Claim. The original
//! dispatch, financial identity and every earlier grant remain retained.
use super::*;

impl Run {
    pub(super) fn unit2_consumption_reconcile(&self, target: u64) -> Check {
        use crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed;
        let (selected, selection_digest, supplement, supplement_digest) =
            swaps_s08_unit2_query_context(&self.root)?;
        need(
            std::env::var("CEC_SWAPS_S08_PHASE").as_deref()
                == Ok("startup-reissue-unit2-consumption-reconcile"),
            "S08_UNIT2_QUERY_PHASE_ONLY",
        )?;
        let expected = &selected["context"]["expected"];
        let native = hash(
            expected["native_command_hex"]
                .as_str()
                .ok_or("S08_UNIT2_NATIVE")?,
        )?;
        let trade = hash(expected["trade_id_hex"].as_str().ok_or("S08_UNIT2_TRADE")?)?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(
                    expected["command_id_hex"]
                        .as_str()
                        .ok_or("S08_UNIT2_COMMAND")?,
                ),
                "S08_UNIT2_COMMAND_HEX",
            )?
            .try_into(),
            "S08_UNIT2_COMMAND_LENGTH",
        )?;
        let fee_nf = hash(
            expected["original_bob_fee_nullifier_hex"]
                .as_str()
                .ok_or("S08_UNIT2_FEE")?,
        )?;
        let query_file = selected["context"]["predecessor_query_file"]
            .as_str()
            .ok_or("S08_UNIT2_PREDECESSOR_QUERY_FILE")?;
        need(
            query_file.starts_with("c2r-consumption-reconciliation")
                && query_file.ends_with("-before.json")
                && query_file.len() <= 160
                && query_file.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                }),
            "S08_UNIT2_PREDECESSOR_QUERY_SAFE_BASENAME",
        )?;
        let old_raw = read(&self.root.join(query_file), 1 << 20)?;
        need(
            selected["context"]["query_report_sha256"] == hex::encode(Sha256::digest(&old_raw)),
            "S08_UNIT2_RETAINED_PREDECESSOR_QUERY_BYTES",
        )?;
        let old_query: Value = ck(
            serde_json::from_slice(&old_raw),
            "S08_UNIT2_PREDECESSOR_QUERY_DATA",
        )?;
        let old_consumed: SwapClaimRecoveryConsumed = ck(
            serde_json::from_value(old_query["consumed_record"].clone()),
            "S08_UNIT2_PREDECESSOR_CONSUMPTION_DATA",
        )?;
        let old_sha: Id = Sha256::digest(ck(
            serde_json::to_vec(&old_consumed),
            "S08_UNIT2_PREDECESSOR_CODEC",
        )?)
        .into();
        need(
            old_query["schema"] == "cec-swaps-s08-c2r-consumption-reconciliation-v1"
                && old_query["source_bound"] == true
                && old_query["status"] == "PASS"
                && old_query["original_command_id"] == expected["command_id_hex"]
                && old_query["native_command_hex"] == expected["native_command_hex"]
                && old_query["trade_id_hex"] == expected["trade_id_hex"]
                && old_query["consumed_record"]["proof_timeout_seconds"] == 1800
                && old_query["consumed_record"]["attempt_timeout_seconds"] == 7200
                && old_query["consumed_record_sha256"] == hex::encode(old_sha)
                && selected["context"]["predecessor_consumption_sha256"] == hex::encode(old_sha)
                && hex::encode(old_sha)
                    == "6f879b11a688f2a978c017ebeb18b1ef2cedae1de5bafe381bf76d153cbfaa6a",
            "S08_UNIT2_AUTHENTICATED_ORIGINAL_CONSUMPTION_DATA",
        )?;
        let config = self.config(1, target, true)?;
        let started = Instant::now();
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
                "S08_UNIT2_CURRENT_SIGNED_HISTORY",
            )?;
        }
        // One child read authenticates its original row internally. Do not
        // repeat that provider-backed predecessor/effective traversal here.
        let (child, state) = ck(
            owner.wallet.store.pndr_swap_claim_recovery_reissue(&native),
            "S08_UNIT2_AUTHENTICATED_ACTIVE_CHILD",
        )?
        .ok_or("S08_UNIT2_ACTIVE_CHILD_REQUIRED")?;
        let consumed = &child.consumed;
        need(
            child.predecessor == old_consumed.grant
                && consumed.grant.trade == trade
                && consumed.grant.base.binding.command == command
                && consumed.grant.base.binding.native_command == native
                && consumed.grant.completion.supplement
                    == hash(
                        selected["predecessor_supplement_sha256"]
                            .as_str()
                            .ok_or("S08_UNIT2_UNIT1_CLOCK_DIGEST")?,
                    )?,
            "S08_UNIT2_SAME_ORIGINAL_AND_ACTUAL_UNIT1_CHILD",
        )?;
        let child_sha: Id = Sha256::digest(ck(
            serde_json::to_vec(&child),
            "S08_UNIT2_ACTIVE_CHILD_CODEC",
        )?)
        .into();
        let consumed_sha: Id = Sha256::digest(ck(
            serde_json::to_vec(consumed),
            "S08_UNIT2_ACTIVE_CONSUMPTION_CODEC",
        )?)
        .into();
        // A signed outbox may now exist. Refusal to reconstruct unsigned
        // preparation is an observation, never release or replacement authority.
        let (private_preparation_matches_consumed, preparation_status) = match owner
            .wallet
            .store
            .pndr_swap_claim_recovery_binding(command, native)
        {
            Ok(binding) => (
                Some(binding.preparation == consumed.grant.base.binding.preparation),
                "CHECKED",
            ),
            Err(_) => (None, "REFUSED"),
        };
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&native),
            "S08_UNIT2_ACTUAL_OUTBOX",
        )?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "S08_UNIT2_ORIGINAL_INTENT",
        )?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "S08_UNIT2_ORIGINAL_REQUEST",
        )?
        .ok_or("S08_UNIT2_ORIGINAL_REQUEST_REQUIRED")?;
        let retained_trade = ck(
            owner.wallet.store.swap_trade(&trade),
            "S08_UNIT2_ORIGINAL_TRADE",
        )?;
        need(
            retained_trade.id == trade
                && retained_trade.escrow
                    == hash(expected["escrow_hex"].as_str().ok_or("S08_UNIT2_ESCROW")?)?
                && retained_trade.consumption
                    == hash(
                        expected["consumption_hex"]
                            .as_str()
                            .ok_or("S08_UNIT2_CONSUMPTION")?,
                    )?
                && intent.inputs == vec![fee_nf],
            "S08_UNIT2_EXACT_RETAINED_MONEY_IDENTITIES",
        )?;
        let now = ck(services.trusted_now(), "S08_UNIT2_TRUSTED_OBSERVATION_TIME")?;
        let policies_valid = owner
            .wallet
            .pndr_check_saved_creation(&request, now)
            .is_ok();
        let plan = request
            .swap
            .as_ref()
            .ok_or("S08_UNIT2_ORIGINAL_SWAP_REQUEST")?;
        let reservations_valid = owner
            .wallet
            .store
            .check_swap_reservation(&intent, plan)
            .is_ok();
        let winner = ck(
            owner.view.spend(&retained_trade.consumption),
            "S08_UNIT2_ACTUAL_ESCROW_WINNER",
        )?;
        let fee_spent = ck(owner.view.spend(&fee_nf), "S08_UNIT2_ACTUAL_FEE_SPEND")?;
        let fee_lock = ck(
            owner.wallet.store.lock_data(&fee_nf),
            "S08_UNIT2_ACTUAL_FEE_LOCK",
        )?;
        let witnesses_valid = owner
            .wallet
            .pndr_rebuild_nam_inputs(&mut owner.view, &intent)
            .is_ok();
        let digests = ck(
            owner.wallet.store.swap_claim_binding_digests(&native),
            "S08_UNIT2_ORIGINAL_BINDING_DIGESTS",
        )?
        .ok_or("S08_UNIT2_ORIGINAL_BINDINGS_REQUIRED")?;
        let mut report = json!({"schema":"cec-swaps-s08-unit2-consumption-reconciliation-v1","status":"PASS","scope":"QUERY_ONLY","allowance_unit":2,
            "source_bound":true,"selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),
            "original_command_id":hex::encode(command),"native_command_hex":hex::encode(native),"trade_id_hex":hex::encode(trade),
            "active_child":child,"active_child_sha256":hex::encode(child_sha),"consumed_record":consumed,"consumed_record_sha256":hex::encode(consumed_sha),
            "consumed_grant_digest_hex":hex::encode(ck(consumed.grant.digest(),"S08_UNIT2_ACTIVE_GRANT_DIGEST")?),
            "predecessor_original_consumption_sha256":hex::encode(old_sha),"predecessor_supplement_sha256":selected["predecessor_supplement_sha256"],
            "current_mode":state,"current_height":owner.view.height(),"current_consensus_time":owner.view.consensus_time(),
            "request_digest_hex":hex::encode(digests.0),"intent_digest_hex":hex::encode(digests.1),
            "retained_preparation_digest_hex":hex::encode(consumed.grant.base.binding.preparation),
            "private_preparation_matches_consumed":private_preparation_matches_consumed,"private_preparation_check":preparation_status,
            "saved_policy_lifetimes":{"sender_until_unix":request.sender_until,"recipient_until_unix":request.legs.iter().map(|leg|leg.recipient.until).collect::<Vec<_>>(),"verified_at_unix":now,"valid":policies_valid,"check":if policies_valid{"CHECKED"}else{"REFUSED"}}});
        let observations = json!({
            "original_outbox_tx_hex":outbox.as_ref().map(|o|hex::encode(o.tx)),"transaction_id_hex":outbox.as_ref().map(|o|hex::encode(o.tx)),
            "escrow_winner_hex":winner.map(hex::encode),"original_fee_spent_by_hex":fee_spent.map(hex::encode),
            "original_fee_lock_present":fee_lock.is_some(),"original_fee_lock_valid":fee_lock.is_some_and(|lock|lock.original==native),
            "original_reservations_valid":reservations_valid,"accepted_root_and_input_witnesses_valid":witnesses_valid,
            "current_input_witness_check":if witnesses_valid{"CHECKED"}else{"REFUSED"},
            "proof_dispatched":ck(owner.wallet.pndr_owner_proof_dispatched(native),"S08_UNIT2_ACTUAL_DISPATCH_MARKER")?,
            "possibly_exposed":ck(owner.wallet.store.swap_exposed(&native),"S08_UNIT2_ACTUAL_EXPOSURE")?,
            "native_ticket_state":"NOT_EXPOSED_BY_EXISTING_API","prior_financial_outcome":"UNKNOWN","prior_actor_report":"UNKNOWN",
            "owner_actor_started":false,"financial_command_issued":false,"proof_jobs_started":0,"network_jobs_started":0,
            "worker_job_counts_scope":"THIS_QUERY_ONLY_NO_OWNER_ACTOR","normal_owner_stop":true,
            "elapsed_seconds":started.elapsed().as_secs_f64(),"current_query_deadline_monotonic_ns":supplement["action_deadline_monotonic_ns"]});
        report
            .as_object_mut()
            .ok_or("S08_UNIT2_REPORT_OBJECT")?
            .extend(
                observations
                    .as_object()
                    .ok_or("S08_UNIT2_OBSERVATIONS_OBJECT")?
                    .clone(),
            );
        drop(owner);
        let label = self.unused_label("unit2-consumption-reconciliation")?;
        save(&self.root.join(format!("{label}.json")), &report)
    }

    pub(super) fn c2r_consumption_reconcile(&self, target: u64) -> Check {
        let (supplement, supplement_digest, selection_digest) = self.c2r_context()?;
        let expected = &supplement["expected"];
        let native = hash(
            expected["native_command_hex"]
                .as_str()
                .ok_or("S08_C2R_QUERY_NATIVE")?,
        )?;
        let trade = hash(
            expected["trade_id_hex"]
                .as_str()
                .ok_or("S08_C2R_QUERY_TRADE")?,
        )?;
        let fee_nf = hash(
            expected["original_bob_fee_nullifier_hex"]
                .as_str()
                .ok_or("S08_C2R_QUERY_FEE")?,
        )?;
        let config = self.config(1, target, true)?;
        let started = Instant::now();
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
                "S08_C2R_QUERY_CURRENT_HISTORY",
            )?;
        }
        let (consumed, state) = ck(
            owner.wallet.store.pndr_swap_claim_recovery(&native),
            "S08_C2R_QUERY_CONSUMED_RECORD",
        )?
        .ok_or("S08_C2R_QUERY_CONSUMPTION_REQUIRED")?;
        need(
            consumed.grant.trade == trade
                && consumed.grant.base.binding.native_command == native
                && consumed.grant.completion.supplement == supplement_digest,
            "S08_C2R_QUERY_EXACT_CONSUMPTION",
        )?;
        let consumed_sha: Id = Sha256::digest(ck(
            serde_json::to_vec(&consumed),
            "S08_C2R_QUERY_CONSUMPTION_CODEC",
        )?)
        .into();
        let prepared = ck(
            owner
                .wallet
                .store
                .pndr_swap_claim_recovery_binding(consumed.grant.base.binding.command, native),
            "S08_C2R_QUERY_UNSIGNED_PREPARATION",
        )?;
        need(
            prepared.preparation == consumed.grant.base.binding.preparation,
            "S08_C2R_QUERY_SAME_RETAINED_PREPARATION",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&native),
            "S08_C2R_QUERY_OUTBOX",
        )?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "S08_C2R_QUERY_ORIGINAL_INTENT",
        )?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "S08_C2R_QUERY_REQUEST",
        )?
        .ok_or("S08_C2R_QUERY_REQUEST_REQUIRED")?;
        let now = ck(services.trusted_now(), "S08_C2R_QUERY_TRUSTED_CLOCK")?;
        let policies_valid = owner
            .wallet
            .pndr_check_saved_creation(&request, now)
            .is_ok();
        let plan = request.swap.as_ref().ok_or("S08_C2R_QUERY_SWAP_REQUIRED")?;
        let retained_trade = ck(
            owner.wallet.store.check_swap_reservation(&intent, plan),
            "S08_C2R_QUERY_ORIGINAL_RESERVATION",
        )?;
        let winner = ck(
            owner.view.spend(&retained_trade.consumption),
            "S08_C2R_QUERY_WINNER",
        )?;
        let fee_spent = ck(owner.view.spend(&fee_nf), "S08_C2R_QUERY_FEE_SPEND")?;
        let fee_lock = ck(
            owner.wallet.store.lock_data(&fee_nf),
            "S08_C2R_QUERY_FEE_LOCK",
        )?;
        need(
            retained_trade.id == trade
                && intent.inputs == vec![fee_nf]
                && outbox.is_none()
                && winner.is_none()
                && fee_spent.is_none()
                && fee_lock.is_some_and(|lock| lock.original == native),
            "S08_C2R_QUERY_UNCHANGED_UNSIGNED_ORIGINAL",
        )?;
        drop(ck(
            owner
                .wallet
                .pndr_rebuild_nam_inputs(&mut owner.view, &intent),
            "S08_C2R_QUERY_AUTHENTICATED_INPUT_WITNESSES",
        )?);
        let digests = ck(
            owner.wallet.store.swap_claim_binding_digests(&native),
            "S08_C2R_QUERY_BINDING_DIGESTS",
        )?
        .ok_or("S08_C2R_QUERY_BINDING_REQUIRED")?;
        let failed_actor = "c2r-status-failed-actor.json";
        let actor_raw = read(&self.root.join(failed_actor), 16384)?;
        let actor: Value = ck(
            serde_json::from_slice(&actor_raw),
            "S08_C2R_QUERY_FAILED_ACTOR",
        )?;
        need(
            actor["outcome"] == "stopped"
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 0,
            "S08_C2R_QUERY_ZERO_WORKER_STOP",
        )?;
        let report = json!({"schema":"cec-swaps-s08-c2r-consumption-reconciliation-v1","status":"PASS",
            "source_bound":true,"selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),
            "original_command_id":hex::encode(consumed.grant.base.binding.command),"native_command_hex":hex::encode(native),"trade_id_hex":hex::encode(trade),
            "consumed_record":consumed,"consumed_record_sha256":hex::encode(consumed_sha),
            "consumed_grant_digest_hex":hex::encode(ck(consumed.grant.digest(),"S08_C2R_QUERY_GRANT_DIGEST")?),
            "current_mode":state,"current_height":owner.view.height(),
            "request_digest_hex":hex::encode(digests.0),"intent_digest_hex":hex::encode(digests.1),
            "retained_preparation_digest_hex":hex::encode(prepared.preparation),"unsigned_preparation_checked":true,
            "saved_policy_lifetimes":{"sender_until_unix":request.sender_until,
                "recipient_until_unix":request.legs.iter().map(|leg|leg.recipient.until).collect::<Vec<_>>(),
                "verified_at_unix":now,"valid":policies_valid},
            "original_outbox_tx_hex":outbox.as_ref().map(|o|hex::encode(o.tx)),"transaction_id_hex":Value::Null,
            "escrow_winner_hex":winner.map(hex::encode),"original_fee_spent_by_hex":fee_spent.map(hex::encode),
            "proof_dispatched":ck(owner.wallet.pndr_owner_proof_dispatched(native),"S08_C2R_QUERY_DISPATCH")?,
            "possibly_exposed":ck(owner.wallet.store.swap_exposed(&native),"S08_C2R_QUERY_EXPOSURE")?,
            "original_fee_lock_valid":true,"accepted_root_and_input_witnesses_valid":true,
            "failed_actor_file":failed_actor,"failed_actor_sha256":hex::encode(Sha256::digest(actor_raw)),
            "failed_actor":actor,"owner_actor_started":false,"financial_command_issued":false,
            "proof_jobs_started":0,"network_jobs_started":0,"normal_owner_stop":true,
            "elapsed_seconds":started.elapsed().as_secs_f64()});
        drop(owner);
        let label = self.unused_label("c2r-consumption-reconciliation")?;
        save(&self.root.join(format!("{label}-before.json")), &report)
    }

    fn unit4_predecessor(
        &self,
        owner: &mut Owner,
        selected: &Value,
    ) -> Check<(
        crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed,
        Value,
    )> {
        let native = hash(
            selected["context"]["expected"]["native_command_hex"]
                .as_str()
                .ok_or("S08_UNIT4_NATIVE")?,
        )?;
        need(
            ck(
                owner
                    .wallet
                    .store
                    .pndr_swap_claim_recovery_unit4_reissue(&native),
                "S08_UNIT4_CHILD_QUERY",
            )?
            .is_none(),
            "S08_UNIT4_ALREADY_CONSUMED_QUERY_ORIGINAL_NO_REMINT",
        )?;
        let (child, state) = ck(
            owner
                .wallet
                .store
                .pndr_swap_claim_recovery_unknown_reissue(&native),
            "S08_UNIT4_ACTUAL_UNIT3_CHILD",
        )?
        .ok_or("S08_UNIT4_UNIT3_CHILD_REQUIRED")?;
        need(
            hex::encode(ck(
                child.consumed.grant.digest(),
                "S08_UNIT4_ACTUAL_UNIT3_GRANT_DIGEST",
            )?) == selected["predecessor_grant_digest_hex"]
                && hex::encode(child.consumed.grant.completion.supplement)
                    == selected["predecessor_supplement_sha256"]
                && ck(serde_json::to_value(state), "S08_UNIT4_PREDECESSOR_MODE")?["mode"]
                    == "enabled",
            "S08_UNIT4_EXACT_ACTUAL_UNIT3_CONSUMED",
        )?;
        let consumed = child.consumed.clone();
        let projection = json!({"active_child_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&child),"S08_UNIT4_CHILD_CODEC")?)),
            "active_child":child,"consumed_record_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&consumed),"S08_UNIT4_CONSUMED_CODEC")?)),
            "consumed_record":consumed,"consumed_grant_digest_hex":selected["predecessor_grant_digest_hex"]});
        Ok((consumed, projection))
    }

    fn unit4_reconcile_before_capability(
        &self,
        target: u64,
        selected: &Value,
        supplement: &Value,
        selection_digest: Id,
        supplement_digest: Id,
    ) -> Check<(
        crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed,
        String,
        Value,
    )> {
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
                "S08_UNIT4_QUERY_CURRENT_HISTORY",
            )?;
        }
        let (predecessor, mut query) = self.unit4_predecessor(&mut owner, selected)?;
        let expected = &selected["context"]["expected"];
        let native = predecessor.grant.base.binding.native_command;
        let command = predecessor.grant.base.binding.command;
        let trade = predecessor.grant.trade;
        need(
            hex::encode(command) == expected["command_id_hex"]
                && hex::encode(native) == expected["native_command_hex"]
                && hex::encode(trade) == expected["trade_id_hex"],
            "S08_UNIT4_QUERY_SAME_ORIGINAL",
        )?;
        let fee = hash(
            expected["original_bob_fee_nullifier_hex"]
                .as_str()
                .ok_or("S08_UNIT4_FEE")?,
        )?;
        let intent = ck(
            owner.wallet.store.intent_data(&native),
            "S08_UNIT4_QUERY_INTENT",
        )?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "S08_UNIT4_QUERY_REQUEST",
        )?
        .ok_or("S08_UNIT4_QUERY_REQUEST_REQUIRED")?;
        let saved = ck(
            owner.wallet.store.swap_trade(&trade),
            "S08_UNIT4_QUERY_TRADE",
        )?;
        need(
            intent.inputs == vec![fee]
                && hex::encode(saved.escrow) == expected["escrow_hex"]
                && hex::encode(saved.consumption) == expected["consumption_hex"],
            "S08_UNIT4_QUERY_ORIGINAL_INPUTS",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&native),
            "S08_UNIT4_QUERY_OUTBOX",
        )?;
        let winner = ck(owner.view.spend(&saved.consumption), "S08_UNIT4_QUERY_CN")?;
        let fee_spent = ck(owner.view.spend(&fee), "S08_UNIT4_QUERY_FEE_SPEND")?;
        let lock = ck(
            owner.wallet.store.lock_data(&fee),
            "S08_UNIT4_QUERY_FEE_LOCK",
        )?;
        let binding = owner
            .wallet
            .store
            .pndr_swap_claim_recovery_binding(command, native);
        let preparation = binding
            .as_ref()
            .ok()
            .map(|b| b.preparation == predecessor.grant.base.binding.preparation);
        let now = ck(services.trusted_now(), "S08_UNIT4_QUERY_TRUSTED_TIME")?;
        let policies = owner
            .wallet
            .pndr_check_saved_creation(&request, now)
            .is_ok();
        let plan = request
            .swap
            .as_ref()
            .ok_or("S08_UNIT4_QUERY_SWAP_REQUEST")?;
        let reservations = owner
            .wallet
            .store
            .check_swap_reservation(&intent, plan)
            .is_ok();
        let witnesses = owner
            .wallet
            .pndr_rebuild_nam_inputs(&mut owner.view, &intent)
            .is_ok();
        let observations = json!({"schema":"cec-swaps-s08-unit4-consumption-reconciliation-v1","status":"PASS","source_bound":true,
            "selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),"time_owner_decision_sha256":selected["time_owner_decision_sha256"],
            "original_command_id":hex::encode(command),"native_command_hex":hex::encode(native),"trade_id_hex":hex::encode(trade),
            "original_outbox_tx_hex":outbox.as_ref().map(|o|hex::encode(o.tx)),"transaction_id_hex":outbox.as_ref().map(|o|hex::encode(o.tx)),
            "escrow_winner_hex":winner.map(hex::encode),"original_fee_spent_by_hex":fee_spent.map(hex::encode),
            "original_fee_lock_valid":lock.is_some_and(|l|l.original==native),"private_preparation_matches_consumed":preparation,
            "original_reservations_valid":reservations,"accepted_root_and_input_witnesses_valid":witnesses,
            "saved_policy_lifetimes":{"valid":policies,"sender_until_unix":request.sender_until,"recipient_until_unix":request.legs.iter().map(|leg|leg.recipient.until).collect::<Vec<_>>(),"verified_at_unix":now},
            "native_ticket_state":"NOT_EXPOSED_BY_EXISTING_API","prior_financial_outcome":"UNKNOWN","owner_actor_started":false,
            "financial_command_issued":false,"normal_owner_stop":true,"proof_jobs_started":0,"network_jobs_started":0,
            "current_height":owner.view.height(),"current_query_deadline_monotonic_ns":supplement["action_deadline_monotonic_ns"]});
        query
            .as_object_mut()
            .ok_or("S08_UNIT4_QUERY_OBJECT")?
            .extend(
                observations
                    .as_object()
                    .ok_or("S08_UNIT4_OBSERVATIONS")?
                    .clone(),
            );
        drop(owner);
        let name = format!(
            "{}.json",
            self.unused_label("unit4-consumption-reconciliation")?
        );
        save(&self.root.join(&name), &query)?;
        need(
            outbox.is_none()
                && winner.is_none()
                && fee_spent.is_none()
                && preparation == Some(true)
                && policies
                && reservations
                && witnesses
                && query["original_fee_lock_valid"] == true,
            "S08_UNIT4_QUERY_ORIGINAL_UNCERTAIN_OR_SPENT_NO_NEW_CAPABILITY",
        )?;
        Ok((predecessor, name, query))
    }

    fn unit3_predecessor(
        &self,
        owner: &mut Owner,
        selected: &Value,
    ) -> Check<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed> {
        if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some()
            || std::env::var_os("CEC_SWAPS_S08_UNIT4_SELECTION").is_some()
        {
            return Ok(self.unit4_predecessor(owner, selected)?.0);
        }
        let native = hash(
            selected["context"]["expected"]["native_command_hex"]
                .as_str()
                .ok_or("S08_UNIT3_NATIVE")?,
        )?;
        need(
            ck(
                owner
                    .wallet
                    .store
                    .pndr_swap_claim_recovery_unknown_reissue(&native),
                "S08_UNIT3_FINAL_CHILD_QUERY",
            )?
            .is_none(),
            "S08_UNIT3_ALREADY_CONSUMED_QUERY_ORIGINAL_NO_REMINT",
        )?;
        let (child, state) = ck(
            owner.wallet.store.pndr_swap_claim_recovery_reissue(&native),
            "S08_UNIT3_ACTUAL_FIRST_CHILD",
        )?
        .ok_or("S08_UNIT3_FIRST_CHILD_REQUIRED")?;
        let raw = read(
            &self.root.join("unit2-consumption-reconciliation.json"),
            1 << 20,
        )?;
        let query: Value = ck(serde_json::from_slice(&raw), "S08_UNIT3_UNIT2_QUERY")?;
        let child_sha: Id = Sha256::digest(ck(
            serde_json::to_vec(&child),
            "S08_UNIT3_FIRST_CHILD_CODEC",
        )?)
        .into();
        let consumed_sha: Id = Sha256::digest(ck(
            serde_json::to_vec(&child.consumed),
            "S08_UNIT3_CONSUMED_CODEC",
        )?)
        .into();
        need(
            selected["query_report_sha256"] == hex::encode(Sha256::digest(raw))
                && selected["context"]["active_child_sha256"] == hex::encode(child_sha)
                && selected["context"]["consumed_record_sha256"] == hex::encode(consumed_sha)
                && ck(serde_json::to_value(&child), "S08_UNIT3_FIRST_CHILD_VALUE")?
                    == query["active_child"]
                && ck(
                    serde_json::to_value(&child.consumed),
                    "S08_UNIT3_CONSUMED_VALUE",
                )? == query["consumed_record"]
                && selected["context"]["consumed_grant_digest_hex"]
                    == hex::encode(ck(
                        child.consumed.grant.digest(),
                        "S08_UNIT3_FIRST_CHILD_GRANT_DIGEST",
                    )?)
                && ck(serde_json::to_value(state), "S08_UNIT3_PREDECESSOR_MODE")?["mode"]
                    == "enabled",
            "S08_UNIT3_ACTUAL_UNIT1_CHILD_AND_UNKNOWN_QUERY_UNCHANGED",
        )?;
        Ok(child.consumed)
    }

    pub(super) fn unit3_recovery_preflight(&self, target: u64) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let unit4 = std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some()
            || std::env::var_os("CEC_SWAPS_S08_UNIT4_SELECTION").is_some();
        let (_, mut selected) = if unit4 {
            swaps_s08_current_unit4_selection(&self.root)?
        } else {
            swaps_s08_unit3_selection(&self.root)?
        };
        let (supplement, supplement_digest, selection_digest) = self.c2r_context()?;
        let config = self.config(1, target, true)?;
        let mut query_report_file = None;
        let predecessor = if unit4 {
            let (predecessor, name, query) = self.unit4_reconcile_before_capability(
                target,
                &selected,
                &supplement,
                selection_digest,
                supplement_digest,
            )?;
            selected["query_report_sha256"] = json!(hex::encode(Sha256::digest(read(
                &self.root.join(&name),
                1 << 20
            )?)));
            for key in [
                "active_child_sha256",
                "consumed_record_sha256",
                "consumed_grant_digest_hex",
            ] {
                selected["context"][key] = query[key].clone();
            }
            query_report_file = Some(name);
            predecessor
        } else {
            let query_file = selected["context"]["predecessor_query_file"]
                .as_str()
                .ok_or("S08_UNIT3_QUERY_FILE")?;
            let query: Value = ck(
                serde_json::from_slice(&read(&self.root.join(query_file), 1 << 20)?),
                "S08_UNIT3_SELECTED_QUERY",
            )?;
            let predecessor: crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed =
                ck(
                    serde_json::from_value(query["consumed_record"].clone()),
                    "S08_UNIT3_SELECTED_PREDECESSOR",
                )?;
            predecessor
        };
        // The actor checks actual predecessor completion first; the one stopped
        // reopen below joins the exact immutable row and absence of a child.
        let trade = supplement["expected"]["trade_id_hex"]
            .as_str()
            .ok_or("S08_UNIT3_TRADE")?
            .to_owned();
        let label = self.unused_label(if unit4 {
            "s08-unit4-recovery-preflight"
        } else {
            "s08-unit3-recovery-preflight"
        })?;
        // The retained predecessor supplies a proposal, never fresh permission.
        // MonitorRecoveryCheck joins its exact bindings to current state and
        // performs the full reservation, policy and service checks below.
        let prior = predecessor.grant.prior_completion_digest;
        let mut completion = predecessor.grant.completion.clone();
        completion.supplement = supplement_digest;
        completion.boot_id = supplement["boot_id"]
            .as_str()
            .ok_or("S08_UNIT3_BOOT")?
            .to_owned();
        completion.started_monotonic_ns = supplement["started_monotonic_ns"]
            .as_u64()
            .ok_or("S08_UNIT3_START")?;
        completion.action_deadline_monotonic_ns = supplement["action_deadline_monotonic_ns"]
            .as_u64()
            .ok_or("S08_UNIT3_ACTION_DEADLINE")?;
        completion.bounds.start_unix = supplement["start_unix"]
            .as_u64()
            .ok_or("S08_UNIT3_START_UNIX")?;
        completion.bounds.deadline_unix = supplement["action_deadline_unix"]
            .as_u64()
            .ok_or("S08_UNIT3_ACTION_UNIX")?;
        need(completion.valid(), "S08_UNIT3_PROSPECTIVE_COMPLETION")?;
        let started = Instant::now();
        let mut report = self.actor_until_with_recovery(1,target,true,&label,Some(fees::phase_deadline()?),None,None,None,|client,_actor| {
            let request = ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::MonitorRecoveryCheck{trade_id_hex:trade.clone(),completion:completion.clone(),prior_completion_digest:prior}}),"S08_UNIT3_RETAIN_CHECK")?;
            let checked = ck(client.deliver_once(&request),"S08_UNIT3_ACTUAL_CURRENT_GUARDS")?;
            save(&self.root.join(format!("{label}-after.json")),&checked)?;
            self.c2_original_status(&checked,&supplement)?;
            let swap = checked.swap.as_ref().ok_or("S08_UNIT3_CHECKED_STATUS")?;
            let monitor = &swap["monitor"];
            need(swap["proof_dispatched"] == true && swap["transaction_id_hex"].is_null()
                && monitor["original_outbox_tx_hex"].is_null() && monitor["escrow_winner_hex"].is_null()
                && monitor["claim_recovery_consumed"] == true,
                "S08_UNIT3_RETAINS_CONSUMED_PREDECESSOR_WITHOUT_OUTBOX")?;
            let original: crate::swap_monitor::CompletionGrant = ck(serde_json::from_value(monitor["completion"].clone()),"S08_UNIT3_ORIGINAL_COMPLETION")?;
            need(ck(original.digest(),"S08_UNIT3_ORIGINAL_COMPLETION_DIGEST")? == prior,
                "S08_UNIT3_SAME_ORIGINAL_COMPLETION")?;
            let eligibility = &monitor["public_preimage_eligibility"];
            need(eligibility["classification"] == "verified_public" && eligibility["new_disclosure"] == false
                && eligibility["condition_hex"] == supplement["expected"]["condition_hex"]
                && monitor["saved_policy_lifetimes"]["valid"] == true,"S08_UNIT3_RETAINED_PUBLIC_KNOWLEDGE_AND_POLICIES")?;
            need(monitor["recovery_completion"] == ck(serde_json::to_value(&completion),"S08_UNIT3_COMPLETION_VALUE")?
                && monitor["recovery_reservations_valid"] == true && monitor["saved_policy_lifetimes"]["valid"] == true
                && monitor["service_authority"]["service_credit_authorization_verified"] == true,
                "S08_UNIT3_CURRENT_RESERVATIONS_POLICIES_SERVICES")?;
            Ok(json!({"schema":if unit4{"cec-swaps-s08-unit4-recovery-preflight-v1"}else{"cec-swaps-s08-unit3-recovery-preflight-v1"},"query_report_file":query_report_file,"status":"PASS","source_bound":true,
                "selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),"time_owner_decision_sha256":selected["time_owner_decision_sha256"],
                "monitor":monitor,"checked_status":checked,"completion_authority":completion,
                "prior_completion_digest_hex":hex::encode(prior),"recovery_binding":monitor["proof_recovery_binding"],
                "predecessor_consumption_sha256":selected["context"]["consumed_record_sha256"],"query_report_sha256":selected["query_report_sha256"],
                "owner_decision_sha256":selected["owner_decision_sha256"],"predecessor_grant_digest_hex":selected["context"]["consumed_grant_digest_hex"],
                "recovery_reservations_valid":monitor["recovery_reservations_valid"],"saved_policy_lifetimes":monitor["saved_policy_lifetimes"],
                "service_authority":monitor["service_authority"],"service_horizon_unix":monitor["service_authority"]["required_until_unix"],
                "checked_height":target,"financial_command_issued":false,"proof_recovery_consumed":false,
                "prior_financial_outcome":"UNKNOWN","unknown_reissued_original":true,"unknown_evidence_sha256":selected["unknown_evidence_sha256"],
                "active_child_sha256":selected["context"]["active_child_sha256"],"consumed_record_sha256":selected["context"]["consumed_record_sha256"],
                "consumed_grant_digest_hex":selected["context"]["consumed_grant_digest_hex"]}))
        })?;
        let actor_path = self.root.join(format!("{label}-actor.json"));
        let actor_raw = read(&actor_path, 16384)?;
        let actor: Value = ck(
            serde_json::from_slice(&actor_raw),
            "S08_UNIT3_PREFLIGHT_STOP",
        )?;
        need(
            actor["outcome"] == "stopped"
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 0,
            "S08_UNIT3_NORMAL_ZERO_JOB_STOP",
        )?;
        // The metadata actor may project a prospective completion, but it must
        // leave both the original consumption and absence of a child unchanged.
        let mut owner = self.published(1, &config)?;
        need(
            self.unit3_predecessor(&mut owner, &selected)? == predecessor,
            "S08_UNIT3_METADATA_DID_NOT_CONSUME",
        )?;
        drop(owner);
        report["normal_owner_stop"] = json!(true);
        report["proof_jobs_started"] = json!(0);
        report["network_jobs_started"] = json!(0);
        report["elapsed_seconds"] = json!(started.elapsed().as_secs_f64());
        report["actor_report_file"] = json!(format!("{label}-actor.json"));
        report["actor_report_sha256"] = json!(hex::encode(Sha256::digest(actor_raw)));
        let prefix = if unit4 {
            "unit4-recovery-preflight"
        } else {
            "unit3-recovery-preflight"
        };
        let out = if self.root.join(format!("{prefix}.json")).exists() {
            format!("{prefix}-{label}.json")
        } else {
            format!("{prefix}.json")
        };
        save(&self.root.join(out), &report)
    }

    pub(super) fn unit3_recovery_continue(&self, target: u64) -> Check {
        use crate::wallet_store::pndr_workflow_store::{
            OwnerAuthorizedProofRecovery, OwnerProofRecoveryRequest, SwapClaimRecoveryGrant,
        };
        let unit4 = std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some()
            || std::env::var_os("CEC_SWAPS_S08_UNIT4_SELECTION").is_some();
        let (_, mut selected) = if unit4 {
            swaps_s08_current_unit4_selection(&self.root)?
        } else {
            swaps_s08_unit3_selection(&self.root)?
        };
        let (supplement, supplement_digest, selection_digest) = self.c2r_context()?;
        let path = ck(
            std::fs::read_dir(&self.root),
            "S08_UNIT3_PREFLIGHT_DIRECTORY",
        )?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with(if unit4 {
                    "unit4-recovery-preflight"
                } else {
                    "unit3-recovery-preflight"
                }) && n.ends_with(".json")
            })
        })
        .max_by_key(|path| path.metadata().and_then(|m| m.modified()).ok())
        .ok_or("S08_UNIT3_PREFLIGHT_REQUIRED")?;
        let raw = read(&path, 1 << 20)?;
        let report: Value = ck(serde_json::from_slice(&raw), "S08_UNIT3_PREFLIGHT_CODEC")?;
        if unit4 {
            let name = report["query_report_file"]
                .as_str()
                .ok_or("S08_UNIT4_FRESH_QUERY_FILE")?;
            need(
                name.len() <= 160
                    && name.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || byte == b'-'
                            || byte == b'.'
                    })
                    && name.starts_with("unit4-consumption-reconciliation")
                    && name.ends_with(".json"),
                "S08_UNIT4_QUERY_SAFE_BASENAME",
            )?;
            let query_raw = read(&self.root.join(name), 1 << 20)?;
            let query: Value = ck(serde_json::from_slice(&query_raw), "S08_UNIT4_FRESH_QUERY")?;
            need(
                report["query_report_sha256"] == hex::encode(Sha256::digest(query_raw))
                    && query["selection_sha256"] == hex::encode(selection_digest)
                    && query["supplement_sha256"] == hex::encode(supplement_digest)
                    && query["consumed_grant_digest_hex"]
                        == selected["predecessor_grant_digest_hex"],
                "S08_UNIT4_FRESH_QUERY_LINEAGE",
            )?;
            selected["query_report_sha256"] = report["query_report_sha256"].clone();
            for key in [
                "active_child_sha256",
                "consumed_record_sha256",
                "consumed_grant_digest_hex",
            ] {
                need(
                    report[key] == query[key],
                    "S08_UNIT4_FRESH_QUERY_CONSUMPTION",
                )?;
                selected["context"][key] = query[key].clone();
            }
        }
        if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some() {
            need(
                report["time_owner_decision_sha256"] == selected["time_owner_decision_sha256"],
                "S08_UNIT4_COMPLETION_SAME_TIME_DECISION",
            )?;
        }
        need(
            report["schema"]
                == if unit4 {
                    "cec-swaps-s08-unit4-recovery-preflight-v1"
                } else {
                    "cec-swaps-s08-unit3-recovery-preflight-v1"
                }
                && report["status"] == "PASS"
                && report["normal_owner_stop"] == true
                && report["financial_command_issued"] == false
                && report["proof_recovery_consumed"] == false
                && report["proof_jobs_started"] == 0
                && report["network_jobs_started"] == 0
                && report["selection_sha256"] == hex::encode(selection_digest)
                && report["supplement_sha256"] == hex::encode(supplement_digest)
                && report["predecessor_consumption_sha256"]
                    == selected["context"]["consumed_record_sha256"]
                && report["query_report_sha256"] == selected["query_report_sha256"]
                && report["owner_decision_sha256"] == selected["owner_decision_sha256"]
                && report["predecessor_grant_digest_hex"]
                    == selected["context"]["consumed_grant_digest_hex"],
            "S08_UNIT3_PREFLIGHT_EXACT_LINEAGE",
        )?;
        need(
            report["prior_financial_outcome"] == "UNKNOWN"
                && report["active_child_sha256"] == selected["context"]["active_child_sha256"]
                && report["consumed_record_sha256"]
                    == selected["context"]["consumed_record_sha256"]
                && report["consumed_grant_digest_hex"]
                    == selected["context"]["consumed_grant_digest_hex"],
            "S08_UNIT3_NO_PRIOR_ZERO_WORKER_INFERENCE",
        )?;
        need(
            report["unknown_evidence_sha256"] == selected["unknown_evidence_sha256"],
            "S08_UNIT3_SAME_UNKNOWN_DISPOSITION",
        )?;
        let actor = report["actor_report_file"]
            .as_str()
            .ok_or("S08_UNIT3_ACTOR")?;
        need(
            actor.starts_with(if unit4 {
                "s08-unit4-recovery-preflight"
            } else {
                "s08-unit3-recovery-preflight"
            }) && actor.ends_with("-actor.json")
                && !actor.contains('/')
                && !actor.contains('\\'),
            "S08_UNIT3_ACTOR_SAFE_BASENAME",
        )?;
        let actor_raw = read(&self.root.join(actor), 16384)?;
        let actor_sha: Id = Sha256::digest(&actor_raw).into();
        need(
            report["actor_report_sha256"] == hex::encode(actor_sha),
            "S08_UNIT3_PREFLIGHT_ACTOR_UNCHANGED",
        )?;
        let actor_report: Value = ck(serde_json::from_slice(&actor_raw), "S08_UNIT3_ACTOR_CODEC")?;
        need(
            actor_report["outcome"] == "stopped"
                && actor_report["proof_jobs_started"] == 0
                && actor_report["network_jobs_started"] == 0,
            "S08_UNIT3_ACTUAL_PREFLIGHT_ZERO_JOBS",
        )?;
        let expected = &supplement["expected"];
        let command: [u8; 16] = ck(
            ck(
                hex::decode(
                    expected["command_id_hex"]
                        .as_str()
                        .ok_or("S08_UNIT3_COMMAND")?,
                ),
                "S08_UNIT3_COMMAND_HEX",
            )?
            .try_into(),
            "S08_UNIT3_COMMAND_LENGTH",
        )?;
        let native = hash(
            expected["native_command_hex"]
                .as_str()
                .ok_or("S08_UNIT3_NATIVE")?,
        )?;
        let config = self.config(1, target, true)?;
        let mut owner = self.published(1, &config)?;
        let predecessor = self.unit3_predecessor(&mut owner, &selected)?;
        // Use exactly this owner's configured history/cache/service bindings.
        // Advancing also at the same height refreshes authenticated writer DATA.
        let through = target.max(owner.view.height());
        need(through < 4096, "S08_UNIT3_ORIGINAL_HEIGHT_CEILING")?;
        ck(
            self.services(&config)?.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                through,
                fees::phase_deadline()?,
            ),
            "S08_UNIT3_FRESH_SIGNED_HISTORY_BEFORE_BINDING",
        )?;
        need(
            owner.view.height() >= through
                && self.unit3_predecessor(&mut owner, &selected)? == predecessor,
            "S08_UNIT3_ORIGINAL_CONSUMPTION_STILL_NO_CHILD",
        )?;
        let binding = ck(
            owner
                .wallet
                .store
                .pndr_swap_claim_recovery_binding(command, native),
            "S08_UNIT3_FRESH_ORIGINAL_BINDING",
        )?;
        let checked: crate::wallet_store::pndr_workflow_store::OwnerRecoveryBinding = ck(
            serde_json::from_value(report["recovery_binding"].clone()),
            "S08_UNIT3_CHECKED_BINDING",
        )?;
        need(
            binding.command == predecessor.grant.base.binding.command
                && binding.native_command == predecessor.grant.base.binding.native_command
                && binding.preparation == predecessor.grant.base.binding.preparation
                && binding.source_head != predecessor.grant.base.binding.source_head
                && binding.command == checked.command
                && binding.native_command == checked.native_command
                && binding.preparation == checked.preparation,
            "S08_UNIT3_ONLY_FRESH_HEAD_SAME_UNSIGNED_ORIGINAL",
        )?;
        let grant = SwapClaimRecoveryGrant {
            base: OwnerAuthorizedProofRecovery {
                binding,
                request_sha256: hash(
                    report["monitor"]["request_digest_hex"]
                        .as_str()
                        .ok_or("S08_UNIT3_REQUEST")?,
                )?,
                native_manifest_sha256: Sha256::digest(read(
                    &self.root.join("native/manifest.json"),
                    4 << 20,
                )?)
                .into(),
                owner_decision_sha256: Sha256::digest(read(
                    &self.root.join(if unit4 {
                        "unit4-exact-original-owner-decision.json"
                    } else {
                        "startup-reissue-unit3-owner-decision.json"
                    }),
                    65536,
                )?)
                .into(),
                evidence_sha256: Sha256::digest(&raw).into(),
                // Explicit retained UNKNOWN evidence names actual accepted
                // Continue/capture/cleanup and missing terminal observation.
                // It is not a fabricated zero-worker actor report.
                failed_actor_sha256: hash(
                    selected["unknown_evidence_sha256"]
                        .as_str()
                        .ok_or("S08_UNIT3_UNKNOWN_EVIDENCE_DIGEST")?,
                )?,
                recovery_actor_sha256: actor_sha,
            },
            trade: hash(expected["trade_id_hex"].as_str().ok_or("S08_UNIT3_TRADE")?)?,
            prior_completion_digest: predecessor.grant.prior_completion_digest,
            completion: ck(
                serde_json::from_value(report["completion_authority"].clone()),
                "S08_UNIT3_CHECKED_COMPLETION",
            )?,
        };
        need(
            grant.base.request_sha256 == predecessor.grant.base.request_sha256
                && grant.base.native_manifest_sha256
                    == predecessor.grant.base.native_manifest_sha256
                && grant.base.owner_decision_sha256 != predecessor.grant.base.owner_decision_sha256
                && grant.completion.supplement == supplement_digest
                && grant.completion.local_remaining().is_some(),
            "S08_UNIT3_NEW_DECISION_SAME_MONEY_CURRENT_COMPLETION",
        )?;
        let out = self.root.join(if unit4 {
            "unit4-proof-recovery-grant.json"
        } else {
            "unit3-proof-recovery-grant.json"
        });
        if out.exists() {
            let retained: SwapClaimRecoveryGrant = ck(
                serde_json::from_slice(&read(&out, 65536)?),
                "S08_UNIT3_RETAINED_CHILD_GRANT",
            )?;
            need(retained == grant, "S08_UNIT3_CHILD_GRANT_IMMUTABLE")?;
        } else {
            save(&out, &grant)?;
        }
        drop(owner);
        let query_report_sha256 = hash(
            selected["query_report_sha256"]
                .as_str()
                .ok_or("S08_UNIT4_QUERY_DIGEST")?,
        )?;
        let request = if unit4 {
            OwnerProofRecoveryRequest::SwapClaimUnit4Reissue {
                predecessor: predecessor.grant,
                grant,
                query_report_sha256,
            }
        } else {
            OwnerProofRecoveryRequest::SwapClaimUnknownReissue {
                predecessor: predecessor.grant,
                grant,
                query_report_sha256,
            }
        };
        self.c2_continue_with_recovery(target, Some(request))
    }

    fn c2r_startup_predecessor(
        &self,
        owner: &mut Owner,
        selected: &Value,
    ) -> Check<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed> {
        let expected = &selected["context"]["expected"];
        let native = hash(
            expected["native_command_hex"]
                .as_str()
                .ok_or("S08_STARTUP_REISSUE_NATIVE")?,
        )?;
        let (predecessor, state) = ck(
            owner
                .wallet
                .store
                .pndr_swap_claim_recovery_original(&native),
            "S08_STARTUP_REISSUE_ORIGINAL_CONSUMPTION",
        )?
        .ok_or("S08_STARTUP_REISSUE_PREDECESSOR_REQUIRED")?;
        need(
            ck(
                owner.wallet.store.pndr_swap_claim_recovery_reissue(&native),
                "S08_STARTUP_REISSUE_CHILD_QUERY",
            )?
            .is_none(),
            "S08_STARTUP_REISSUE_CHILD_ALREADY_CONSUMED_QUERY_ORIGINAL",
        )?;
        let query_file = selected["context"]["predecessor_query_file"]
            .as_str()
            .ok_or("S08_STARTUP_REISSUE_QUERY_FILE")?;
        let query: Value = ck(
            serde_json::from_slice(&read(&self.root.join(query_file), 1 << 20)?),
            "S08_STARTUP_REISSUE_ORIGINAL_QUERY",
        )?;
        let actual: Id = Sha256::digest(ck(
            serde_json::to_vec(&predecessor),
            "S08_STARTUP_REISSUE_PREDECESSOR_CODEC",
        )?)
        .into();
        need(
            hex::encode(actual) == selected["predecessor_consumption_sha256"]
                && ck(
                    serde_json::to_value(&predecessor),
                    "S08_STARTUP_REISSUE_PREDECESSOR_VALUE",
                )? == query["consumed_record"]
                && ck(
                    serde_json::to_value(state),
                    "S08_STARTUP_REISSUE_PREDECESSOR_STATE",
                )?["mode"]
                    == "enabled"
                && hex::encode(ck(
                    predecessor.grant.digest(),
                    "S08_STARTUP_REISSUE_PREDECESSOR_DIGEST",
                )?) == selected["context"]["predecessor_grant_digest_hex"]
                && predecessor.grant.trade
                    == hash(
                        expected["trade_id_hex"]
                            .as_str()
                            .ok_or("S08_STARTUP_REISSUE_TRADE")?,
                    )?
                && predecessor.grant.base.binding.native_command == native
                && query["failed_actor_file"] == "c2r-status-failed-actor.json"
                && query["failed_actor_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &self.root.join("c2r-status-failed-actor.json"),
                        16384,
                    )?)),
            "S08_STARTUP_REISSUE_EXACT_PREDECESSOR_AND_FAILED_STARTUP",
        )?;
        let actor: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("c2r-status-failed-actor.json"),
                16384,
            )?),
            "S08_STARTUP_REISSUE_FAILED_ACTOR",
        )?;
        need(
            actor["outcome"] == "stopped"
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 0,
            "S08_STARTUP_REISSUE_FAILED_STARTUP_ZERO_JOBS",
        )?;
        Ok(predecessor)
    }

    pub(super) fn c2r_startup_reissue_preflight(&self, target: u64) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let (_, selected) = swaps_s08_startup_reissue_selection(&self.root)?;
        let (supplement, supplement_digest, selection_digest) = self.c2r_context()?;
        let config = self.config(1, target, true)?;
        let query_file = selected["context"]["predecessor_query_file"]
            .as_str()
            .ok_or("S08_STARTUP_REISSUE_QUERY_FILE")?;
        let query: Value = ck(
            serde_json::from_slice(&read(&self.root.join(query_file), 1 << 20)?),
            "S08_STARTUP_REISSUE_SELECTED_QUERY",
        )?;
        let predecessor: crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed = ck(
            serde_json::from_value(query["consumed_record"].clone()),
            "S08_STARTUP_REISSUE_SELECTED_PREDECESSOR",
        )?;
        // The actor checks actual predecessor completion first; the one stopped
        // reopen below joins the exact immutable row and absence of a child.
        let trade = supplement["expected"]["trade_id_hex"]
            .as_str()
            .ok_or("S08_STARTUP_REISSUE_TRADE")?
            .to_owned();
        let label = self.unused_label("s08-startup-reissue-preflight")?;
        // The retained predecessor supplies a proposal, never fresh permission.
        // MonitorRecoveryCheck joins its exact bindings to current state and
        // performs the full reservation, policy and service checks below.
        let prior = predecessor.grant.prior_completion_digest;
        let mut completion = predecessor.grant.completion.clone();
        completion.supplement = supplement_digest;
        completion.boot_id = supplement["boot_id"]
            .as_str()
            .ok_or("S08_STARTUP_REISSUE_BOOT")?
            .to_owned();
        completion.started_monotonic_ns = supplement["started_monotonic_ns"]
            .as_u64()
            .ok_or("S08_STARTUP_REISSUE_START")?;
        completion.action_deadline_monotonic_ns = supplement["action_deadline_monotonic_ns"]
            .as_u64()
            .ok_or("S08_STARTUP_REISSUE_ACTION_DEADLINE")?;
        completion.bounds.start_unix = supplement["start_unix"]
            .as_u64()
            .ok_or("S08_STARTUP_REISSUE_START_UNIX")?;
        completion.bounds.deadline_unix = supplement["action_deadline_unix"]
            .as_u64()
            .ok_or("S08_STARTUP_REISSUE_ACTION_UNIX")?;
        need(
            completion.valid(),
            "S08_STARTUP_REISSUE_PROSPECTIVE_COMPLETION",
        )?;
        let started = Instant::now();
        let mut report = self.actor_until_with_recovery(1,target,true,&label,Some(fees::phase_deadline()?),None,None,None,|client,_actor| {
            let request = ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::MonitorRecoveryCheck{trade_id_hex:trade.clone(),completion:completion.clone(),prior_completion_digest:prior}}),"S08_STARTUP_REISSUE_RETAIN_CHECK")?;
            let checked = ck(client.deliver_once(&request),"S08_STARTUP_REISSUE_ACTUAL_CURRENT_GUARDS")?;
            save(&self.root.join(format!("{label}-after.json")),&checked)?;
            self.c2_original_status(&checked,&supplement)?;
            let swap = checked.swap.as_ref().ok_or("S08_STARTUP_REISSUE_CHECKED_STATUS")?;
            let monitor = &swap["monitor"];
            need(swap["proof_dispatched"] == true && swap["transaction_id_hex"].is_null()
                && monitor["original_outbox_tx_hex"].is_null() && monitor["escrow_winner_hex"].is_null()
                && monitor["claim_recovery_consumed"] == true,
                "S08_STARTUP_REISSUE_RETAINS_CONSUMED_PREDECESSOR_WITHOUT_OUTBOX")?;
            let original: crate::swap_monitor::CompletionGrant = ck(serde_json::from_value(monitor["completion"].clone()),"S08_STARTUP_REISSUE_ORIGINAL_COMPLETION")?;
            need(ck(original.digest(),"S08_STARTUP_REISSUE_ORIGINAL_COMPLETION_DIGEST")? == prior,
                "S08_STARTUP_REISSUE_SAME_ORIGINAL_COMPLETION")?;
            let eligibility = &monitor["public_preimage_eligibility"];
            need(eligibility["classification"] == "verified_public" && eligibility["new_disclosure"] == false
                && eligibility["condition_hex"] == supplement["expected"]["condition_hex"]
                && monitor["saved_policy_lifetimes"]["valid"] == true,"S08_STARTUP_REISSUE_RETAINED_PUBLIC_KNOWLEDGE_AND_POLICIES")?;
            need(monitor["recovery_completion"] == ck(serde_json::to_value(&completion),"S08_STARTUP_REISSUE_COMPLETION_VALUE")?
                && monitor["recovery_reservations_valid"] == true && monitor["saved_policy_lifetimes"]["valid"] == true
                && monitor["service_authority"]["service_credit_authorization_verified"] == true,
                "S08_STARTUP_REISSUE_CURRENT_RESERVATIONS_POLICIES_SERVICES")?;
            Ok(json!({"schema":"cec-swaps-s08-c2r-startup-reissue-preflight-v1","status":"PASS","source_bound":true,
                "selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),
                "monitor":monitor,"checked_status":checked,"completion_authority":completion,
                "prior_completion_digest_hex":hex::encode(prior),"recovery_binding":monitor["proof_recovery_binding"],
                "predecessor_consumption_sha256":selected["predecessor_consumption_sha256"],"query_report_sha256":selected["query_report_sha256"],
                "owner_decision_sha256":selected["owner_decision_sha256"],"predecessor_grant_digest_hex":selected["context"]["predecessor_grant_digest_hex"],
                "recovery_reservations_valid":monitor["recovery_reservations_valid"],"saved_policy_lifetimes":monitor["saved_policy_lifetimes"],
                "service_authority":monitor["service_authority"],"service_horizon_unix":monitor["service_authority"]["required_until_unix"],
                "checked_height":target,"financial_command_issued":false,"proof_recovery_consumed":false}))
        })?;
        let actor_path = self.root.join(format!("{label}-actor.json"));
        let actor_raw = read(&actor_path, 16384)?;
        let actor: Value = ck(
            serde_json::from_slice(&actor_raw),
            "S08_STARTUP_REISSUE_PREFLIGHT_STOP",
        )?;
        need(
            actor["outcome"] == "stopped"
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 0,
            "S08_STARTUP_REISSUE_NORMAL_ZERO_JOB_STOP",
        )?;
        // The metadata actor may project a prospective completion, but it must
        // leave both the original consumption and absence of a child unchanged.
        let mut owner = self.published(1, &config)?;
        need(
            self.c2r_startup_predecessor(&mut owner, &selected)? == predecessor,
            "S08_STARTUP_REISSUE_METADATA_DID_NOT_CONSUME",
        )?;
        drop(owner);
        report["normal_owner_stop"] = json!(true);
        report["proof_jobs_started"] = json!(0);
        report["network_jobs_started"] = json!(0);
        report["elapsed_seconds"] = json!(started.elapsed().as_secs_f64());
        report["actor_report_file"] = json!(format!("{label}-actor.json"));
        report["actor_report_sha256"] = json!(hex::encode(Sha256::digest(actor_raw)));
        let out = if self.root.join("startup-reissue-preflight.json").exists() {
            format!("startup-reissue-preflight-{label}.json")
        } else {
            "startup-reissue-preflight.json".into()
        };
        save(&self.root.join(out), &report)
    }

    pub(super) fn c2r_startup_reissue_continue(&self, target: u64) -> Check {
        use crate::wallet_store::pndr_workflow_store::{
            OwnerAuthorizedProofRecovery, OwnerProofRecoveryRequest, SwapClaimRecoveryGrant,
        };
        let (_, selected) = swaps_s08_startup_reissue_selection(&self.root)?;
        let (supplement, supplement_digest, selection_digest) = self.c2r_context()?;
        let path = ck(
            std::fs::read_dir(&self.root),
            "S08_STARTUP_REISSUE_PREFLIGHT_DIRECTORY",
        )?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("startup-reissue-preflight") && n.ends_with(".json"))
        })
        .max_by_key(|path| path.metadata().and_then(|m| m.modified()).ok())
        .ok_or("S08_STARTUP_REISSUE_PREFLIGHT_REQUIRED")?;
        let raw = read(&path, 1 << 20)?;
        let report: Value = ck(
            serde_json::from_slice(&raw),
            "S08_STARTUP_REISSUE_PREFLIGHT_CODEC",
        )?;
        need(
            report["schema"] == "cec-swaps-s08-c2r-startup-reissue-preflight-v1"
                && report["status"] == "PASS"
                && report["normal_owner_stop"] == true
                && report["financial_command_issued"] == false
                && report["proof_recovery_consumed"] == false
                && report["proof_jobs_started"] == 0
                && report["network_jobs_started"] == 0
                && report["selection_sha256"] == hex::encode(selection_digest)
                && report["supplement_sha256"] == hex::encode(supplement_digest)
                && report["predecessor_consumption_sha256"]
                    == selected["predecessor_consumption_sha256"]
                && report["query_report_sha256"] == selected["query_report_sha256"]
                && report["owner_decision_sha256"] == selected["owner_decision_sha256"]
                && report["predecessor_grant_digest_hex"]
                    == selected["context"]["predecessor_grant_digest_hex"],
            "S08_STARTUP_REISSUE_PREFLIGHT_EXACT_LINEAGE",
        )?;
        let actor = report["actor_report_file"]
            .as_str()
            .ok_or("S08_STARTUP_REISSUE_ACTOR")?;
        need(
            actor.starts_with("s08-startup-reissue-preflight")
                && actor.ends_with("-actor.json")
                && !actor.contains('/')
                && !actor.contains('\\'),
            "S08_STARTUP_REISSUE_ACTOR_SAFE_BASENAME",
        )?;
        let actor_raw = read(&self.root.join(actor), 16384)?;
        let actor_sha: Id = Sha256::digest(&actor_raw).into();
        need(
            report["actor_report_sha256"] == hex::encode(actor_sha),
            "S08_STARTUP_REISSUE_PREFLIGHT_ACTOR_UNCHANGED",
        )?;
        let actor_report: Value = ck(
            serde_json::from_slice(&actor_raw),
            "S08_STARTUP_REISSUE_ACTOR_CODEC",
        )?;
        need(
            actor_report["outcome"] == "stopped"
                && actor_report["proof_jobs_started"] == 0
                && actor_report["network_jobs_started"] == 0,
            "S08_STARTUP_REISSUE_ACTUAL_PREFLIGHT_ZERO_JOBS",
        )?;
        let expected = &supplement["expected"];
        let command: [u8; 16] = ck(
            ck(
                hex::decode(
                    expected["command_id_hex"]
                        .as_str()
                        .ok_or("S08_STARTUP_REISSUE_COMMAND")?,
                ),
                "S08_STARTUP_REISSUE_COMMAND_HEX",
            )?
            .try_into(),
            "S08_STARTUP_REISSUE_COMMAND_LENGTH",
        )?;
        let native = hash(
            expected["native_command_hex"]
                .as_str()
                .ok_or("S08_STARTUP_REISSUE_NATIVE")?,
        )?;
        let config = self.config(1, target, true)?;
        let mut owner = self.published(1, &config)?;
        let predecessor = self.c2r_startup_predecessor(&mut owner, &selected)?;
        // Use exactly this owner's configured history/cache/service bindings.
        // Advancing also at the same height refreshes authenticated writer DATA.
        let through = target.max(owner.view.height());
        need(
            through < 4096,
            "S08_STARTUP_REISSUE_ORIGINAL_HEIGHT_CEILING",
        )?;
        ck(
            self.services(&config)?.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                through,
                fees::phase_deadline()?,
            ),
            "S08_STARTUP_REISSUE_FRESH_SIGNED_HISTORY_BEFORE_BINDING",
        )?;
        need(
            owner.view.height() >= through
                && self.c2r_startup_predecessor(&mut owner, &selected)? == predecessor,
            "S08_STARTUP_REISSUE_ORIGINAL_CONSUMPTION_STILL_NO_CHILD",
        )?;
        let binding = ck(
            owner
                .wallet
                .store
                .pndr_swap_claim_recovery_binding(command, native),
            "S08_STARTUP_REISSUE_FRESH_ORIGINAL_BINDING",
        )?;
        let checked: crate::wallet_store::pndr_workflow_store::OwnerRecoveryBinding = ck(
            serde_json::from_value(report["recovery_binding"].clone()),
            "S08_STARTUP_REISSUE_CHECKED_BINDING",
        )?;
        need(
            binding.command == predecessor.grant.base.binding.command
                && binding.native_command == predecessor.grant.base.binding.native_command
                && binding.preparation == predecessor.grant.base.binding.preparation
                && binding.source_head != predecessor.grant.base.binding.source_head
                && binding.command == checked.command
                && binding.native_command == checked.native_command
                && binding.preparation == checked.preparation,
            "S08_STARTUP_REISSUE_ONLY_FRESH_HEAD_SAME_UNSIGNED_ORIGINAL",
        )?;
        let grant = SwapClaimRecoveryGrant {
            base: OwnerAuthorizedProofRecovery {
                binding,
                request_sha256: hash(
                    report["monitor"]["request_digest_hex"]
                        .as_str()
                        .ok_or("S08_STARTUP_REISSUE_REQUEST")?,
                )?,
                native_manifest_sha256: Sha256::digest(read(
                    &self.root.join("native/manifest.json"),
                    4 << 20,
                )?)
                .into(),
                owner_decision_sha256: Sha256::digest(read(
                    &self.root.join("c2r-startup-reissue-owner-decision.json"),
                    65536,
                )?)
                .into(),
                evidence_sha256: Sha256::digest(&raw).into(),
                failed_actor_sha256: Sha256::digest(read(
                    &self.root.join("c2r-status-failed-actor.json"),
                    16384,
                )?)
                .into(),
                recovery_actor_sha256: actor_sha,
            },
            trade: hash(
                expected["trade_id_hex"]
                    .as_str()
                    .ok_or("S08_STARTUP_REISSUE_TRADE")?,
            )?,
            prior_completion_digest: predecessor.grant.prior_completion_digest,
            completion: ck(
                serde_json::from_value(report["completion_authority"].clone()),
                "S08_STARTUP_REISSUE_CHECKED_COMPLETION",
            )?,
        };
        need(
            grant.base.request_sha256 == predecessor.grant.base.request_sha256
                && grant.base.native_manifest_sha256
                    == predecessor.grant.base.native_manifest_sha256
                && grant.base.owner_decision_sha256 != predecessor.grant.base.owner_decision_sha256
                && grant.completion.supplement == supplement_digest
                && grant.completion.local_remaining().is_some(),
            "S08_STARTUP_REISSUE_NEW_DECISION_SAME_MONEY_CURRENT_COMPLETION",
        )?;
        let out = self
            .root
            .join("c2r-startup-reissue-proof-recovery-grant.json");
        if out.exists() {
            let retained: SwapClaimRecoveryGrant = ck(
                serde_json::from_slice(&read(&out, 65536)?),
                "S08_STARTUP_REISSUE_RETAINED_CHILD_GRANT",
            )?;
            need(
                retained == grant,
                "S08_STARTUP_REISSUE_CHILD_GRANT_IMMUTABLE",
            )?;
        } else {
            save(&out, &grant)?;
        }
        drop(owner);
        self.c2_continue_with_recovery(
            target,
            Some(OwnerProofRecoveryRequest::SwapClaimStartupReissue {
                predecessor: predecessor.grant,
                grant,
            }),
        )
    }

    pub(super) fn c2r_context(&self) -> Check<(Value, Id, Id)> {
        if std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").is_some() {
            let (_, selection, current, supplement) =
                swaps_s08_retained_completion_context(&self.root)?;
            need(
                current["expected"]["trade_id_hex"] == hex::encode(intended(self)?.inputs.trade),
                "S08_RETAINED_COMPLETION_EXACT_ORIGINAL_TRADE",
            )?;
            return Ok((current, supplement, selection));
        }
        if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some()
            || std::env::var_os("CEC_SWAPS_S08_UNIT4_SELECTION").is_some()
        {
            let (_, selection, current, supplement) = swaps_s08_unit4_context(&self.root)?;
            need(
                current["expected"]["trade_id_hex"] == hex::encode(intended(self)?.inputs.trade),
                "S08_UNIT4_EXACT_ORIGINAL_TRADE",
            )?;
            return Ok((current, supplement, selection));
        }
        if std::env::var_os("CEC_SWAPS_S08_UNIT3_SELECTION").is_some() {
            let (_, selection, current, supplement) = swaps_s08_unit3_context(&self.root)?;
            need(
                current["expected"]["trade_id_hex"] == hex::encode(intended(self)?.inputs.trade),
                "S08_UNIT3_EXACT_ORIGINAL_TRADE",
            )?;
            return Ok((current, supplement, selection));
        }
        if std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION").is_some() {
            let (raw, selected) = swaps_s08_startup_reissue_selection(&self.root)?;
            let path = self.root.join("s08-c2r-startup-reissue-started.json");
            need(
                std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT").as_deref()
                    == Some(path.as_os_str()),
                "S08_STARTUP_REISSUE_CURRENT_SUPPLEMENT",
            )?;
            let bytes = read(&path, 65536)?;
            let value: Value = ck(
                serde_json::from_slice(&bytes),
                "S08_STARTUP_REISSUE_CONTEXT",
            )?;
            let selection_digest: Id = Sha256::digest(raw).into();
            need(
                value["schema"] == "cec-swaps-s08-c2r-startup-reissue-local-supplement-v1"
                    && value["selection_sha256"] == hex::encode(selection_digest)
                    && value["expected"] == selected["context"]["expected"]
                    && value["expected"]["trade_id_hex"]
                        == hex::encode(intended(self)?.inputs.trade),
                "S08_STARTUP_REISSUE_EXACT_CONTEXT",
            )?;
            return Ok((value, Sha256::digest(bytes).into(), selection_digest));
        }
        let (raw, selected) = swaps_s08_c2r_selection(&self.root)?;
        let path = self.root.join("s08-c2r-started.json");
        need(
            std::env::var_os("CEC_SWAPS_S08_C2R_SUPPLEMENT").as_deref() == Some(path.as_os_str()),
            "S08_C2R_CURRENT_SUPPLEMENT_REQUIRED",
        )?;
        let bytes = read(&path, 65536)?;
        let value: Value = ck(serde_json::from_slice(&bytes), "S08_C2R_SUPPLEMENT_CODEC")?;
        let selected_digest: Id = Sha256::digest(raw).into();
        need(
            value["schema"] == "cec-swaps-s08-c2r-local-supplement-v1"
                && value["selection_sha256"] == hex::encode(selected_digest)
                && value["expected"] == selected["context"]["expected"]
                && value["expected"]["trade_id_hex"] == hex::encode(intended(self)?.inputs.trade),
            "S08_C2R_EXACT_CONTEXT",
        )?;
        Ok((value, Sha256::digest(bytes).into(), selected_digest))
    }

    pub(super) fn c2r_recovery_preflight(&self, target: u64) -> Check {
        use crate::runtime_ipc::TypedRuntimeCommand;
        let (supplement, supplement_digest, selection_digest) = self.c2r_context()?;
        let trade = supplement["expected"]["trade_id_hex"]
            .as_str()
            .ok_or("S08_C2R_TRADE")?
            .to_owned();
        let label = self.unused_label("s08-c2r-recovery-preflight")?;
        let socket = self.root.join("owner-1.sock");
        let started = Instant::now();
        let mut report=self.actor_until_with_recovery(1,target,true,&label,Some(fees::phase_deadline()?),None,None,None,|client,_actor|{
            let before=ck(crate::runtime_ipc::call(&socket,TypedRuntimeCommand::Swap{operation:Swap::MonitorStatus{trade_id_hex:trade.clone()}}),"S08_C2R_FRESH_ORIGINAL_QUERY")?;
            self.c2_original_status(&before,&supplement)?;
            save(&self.root.join(format!("{label}-before.json")),&before)?;
            let swap=before.swap.as_ref().ok_or("S08_C2R_STATUS")?;let monitor=&swap["monitor"];
            need(swap["proof_dispatched"]==true && swap["transaction_id_hex"].is_null()
                && monitor["original_outbox_tx_hex"].is_null() && monitor["escrow_winner_hex"].is_null()
                && monitor["recovery_completion"].is_null(),"S08_C2R_ORIGINAL_MARKED_NO_OUTBOX_UNUSED_RECOVERY")?;
            let old:crate::swap_monitor::CompletionGrant=ck(serde_json::from_value(monitor["completion"].clone()),"S08_C2R_PRIOR_COMPLETION")?;
            let prior=ck(old.digest(),"S08_C2R_PRIOR_COMPLETION_DIGEST")?;
            let retained:Value=ck(serde_json::from_slice(&read(&self.root.join("c2-final-original-query.json"),1<<20)?),"S08_C2R_RETAINED_C2_QUERY")?;
            need(monitor["completion"]==retained["original_status"]["monitor"]["completion"],"S08_C2R_UNCHANGED_PRIOR_AUTHORITY")?;
            let digest=|key:&str|->Check<Id>{hash(monitor[key].as_str().ok_or("S08_C2R_BINDING_DIGEST")?)};
            let eligibility=&monitor["public_preimage_eligibility"];
            need(eligibility["classification"]=="verified_public" && eligibility["new_disclosure"]==false
                && eligibility["condition_hex"]==supplement["expected"]["condition_hex"],"S08_C2R_CHECKED_PUBLIC_KNOWLEDGE")?;
            let policy:crate::swap_monitor::Policy=ck(serde_json::from_slice(&read(&self.root.join("recovery-inputs/monitor-policy.json"),16384)?),"S08_C2R_ORIGINAL_POLICY")?;
            let completion:crate::swap_monitor::CompletionGrant=ck(serde_json::from_value(json!({
                "c1_progress_digest":digest("c1_progress_digest_hex")?,"c1_grant_digest":digest("c1_grant_digest_hex")?,
                "request_digest":digest("request_digest_hex")?,"intent_digest":digest("intent_digest_hex")?,
                "public_preimage_digest":hash(eligibility["fact_digest_hex"].as_str().ok_or("S08_C2R_PUBLIC_FACT")?)?,
                "authority":monitor["successor_authority"],"supplement":supplement_digest,"boot_id":supplement["boot_id"],
                "started_monotonic_ns":supplement["started_monotonic_ns"],"action_deadline_monotonic_ns":supplement["action_deadline_monotonic_ns"],
                "bounds":{"start_unix":supplement["start_unix"],"deadline_unix":supplement["action_deadline_unix"],
                "max_height":policy.bounds.max_height,"max_ticks":policy.bounds.max_ticks,"poll_seconds":policy.bounds.poll_seconds,"max_backoff_seconds":policy.bounds.max_backoff_seconds}})),"S08_C2R_PROSPECTIVE_COMPLETION")?;
            let action=ck(client.retain(TypedRuntimeCommand::Swap{operation:Swap::MonitorRecoveryCheck{trade_id_hex:trade.clone(),completion:completion.clone(),prior_completion_digest:prior}}),"S08_C2R_RETAIN_PREFLIGHT")?;
            let checked=ck(client.deliver_once(&action),"S08_C2R_CURRENT_RECOVERY_PREFLIGHT")?;
            save(&self.root.join(format!("{label}-after.json")),&checked)?;
            self.c2_original_status(&checked,&supplement)?;
            let monitor=&checked.swap.as_ref().ok_or("S08_C2R_CHECKED_STATUS")?["monitor"];
            need(monitor["recovery_completion"]==ck(serde_json::to_value(&completion),"S08_C2R_COMPLETION_VALUE")?
                && monitor["recovery_reservations_valid"]==true
                && monitor["service_authority"]["service_credit_authorization_verified"]==true,"S08_C2R_ACTUAL_RESERVATIONS_AND_SERVICES")?;
            Ok(json!({"schema":"cec-swaps-s08-c2r-recovery-preflight-v1","status":"PASS","source_bound":true,
                "selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),
                "monitor":monitor,"checked_status":checked,"completion_authority":completion,
                "prior_completion_digest_hex":hex::encode(prior),"recovery_binding":monitor["proof_recovery_binding"],
                "recovery_reservations_valid":monitor["recovery_reservations_valid"],"saved_policy_lifetimes":monitor["saved_policy_lifetimes"],
                "service_authority":monitor["service_authority"],"service_horizon_unix":monitor["service_authority"]["required_until_unix"],
                "checked_height":target,"financial_command_issued":false,"proof_recovery_consumed":false}))
        })?;
        let actor_path = self.root.join(format!("{label}-actor.json"));
        let actor: Value = ck(
            serde_json::from_slice(&read(&actor_path, 16384)?),
            "S08_C2R_PREFLIGHT_STOP_REPORT",
        )?;
        need(
            actor["outcome"] == "stopped"
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 0,
            "S08_C2R_NORMAL_METADATA_STOP",
        )?;
        report["normal_owner_stop"] = json!(true);
        report["elapsed_seconds"] = json!(started.elapsed().as_secs_f64());
        report["actor_report_file"] = json!(format!("{label}-actor.json"));
        report["actor_report_sha256"] =
            json!(hex::encode(Sha256::digest(read(&actor_path, 16384)?)));
        let out = if self.root.join("c2r-recovery-preflight.json").exists() {
            format!("c2r-recovery-preflight-{label}.json")
        } else {
            "c2r-recovery-preflight.json".into()
        };
        save(&self.root.join(out), &report)
    }

    pub(super) fn c2r_recovery_continue(&self, target: u64) -> Check {
        use crate::wallet_store::pndr_workflow_store::{
            OwnerAuthorizedProofRecovery, OwnerProofRecoveryRequest, SwapClaimRecoveryGrant,
        };
        let (supplement, supplement_digest, selection_digest) = self.c2r_context()?;
        let path = ck(std::fs::read_dir(&self.root), "S08_C2R_PREFLIGHT_DIRECTORY")?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|name| {
                        name.starts_with("c2r-recovery-preflight") && name.ends_with(".json")
                    })
            })
            .max_by_key(|path| path.metadata().and_then(|m| m.modified()).ok())
            .ok_or("S08_C2R_PREFLIGHT_REQUIRED")?;
        let raw = read(&path, 1 << 20)?;
        let report: Value = ck(serde_json::from_slice(&raw), "S08_C2R_PREFLIGHT_CODEC")?;
        need(
            report["status"] == "PASS"
                && report["normal_owner_stop"] == true
                && report["financial_command_issued"] == false
                && report["selection_sha256"] == hex::encode(selection_digest)
                && report["supplement_sha256"] == hex::encode(supplement_digest),
            "S08_C2R_SAME_PREFLIGHT_AND_ALLOWANCE",
        )?;
        let actor = report["actor_report_file"]
            .as_str()
            .ok_or("S08_C2R_CHECKED_ACTOR")?;
        need(
            actor.starts_with("s08-c2r-recovery-preflight")
                && actor.ends_with("-actor.json")
                && !actor.contains('/'),
            "S08_C2R_EXACT_PREFLIGHT_ACTOR_PATH",
        )?;
        let actor_sha: Id = Sha256::digest(read(&self.root.join(actor), 16384)?).into();
        need(
            report["actor_report_sha256"] == hex::encode(actor_sha),
            "S08_C2R_PREFLIGHT_ACTOR_UNCHANGED",
        )?;
        let expected = &supplement["expected"];
        let command: [u8; 16] = ck(
            ck(
                hex::decode(
                    expected["command_id_hex"]
                        .as_str()
                        .ok_or("S08_C2R_COMMAND")?,
                ),
                "S08_C2R_COMMAND_HEX",
            )?
            .try_into(),
            "S08_C2R_COMMAND_LENGTH",
        )?;
        let native = hash(
            expected["native_command_hex"]
                .as_str()
                .ok_or("S08_C2R_NATIVE")?,
        )?;
        let config = self.config(1, target, true)?;
        let mut owner = self.published(1, &config)?;
        let inventory = json!({"schema":"cec-swaps-s08-c2r-preconsumption-inventory-v1",
            "selection_sha256":hex::encode(selection_digest),"supplement_sha256":hex::encode(supplement_digest),
            "actual_reopened_height":owner.view.height(),"requested_history_target":target,
            "consumed_record_present":ck(owner.wallet.store.pndr_swap_claim_recovery(&native),
                "S08_C2R_CONSUMPTION_QUERY")?.is_some(),"financial_command_issued":false});
        let inventory_label = self.unused_label("s08-c2r-preconsumption-inventory")?;
        save(
            &self.root.join(format!("{inventory_label}-before.json")),
            &inventory,
        )?;
        need(
            inventory["consumed_record_present"] == false,
            "S08_C2R_ALREADY_CONSUMED_QUERY_ORIGINAL",
        )?;
        // Reopen authenticates its retained cut; a target alone does not fetch
        // later signed history. Advance before selecting the exact source head.
        if owner.view.height() < target {
            ck(
                self.services(&config)?.advance_history(
                    &mut owner.wallet,
                    &mut owner.view,
                    target,
                    fees::phase_deadline()?,
                ),
                "S08_C2R_AUTHENTICATED_TARGET_BEFORE_BINDING",
            )?;
        }
        need(
            owner.view.height() >= target
                && ck(
                    owner.wallet.store.pndr_swap_claim_recovery(&native),
                    "S08_C2R_CONSUMPTION_AFTER_HISTORY",
                )?
                .is_none(),
            "S08_C2R_TARGET_ADVANCED_WITHOUT_CONSUMPTION",
        )?;
        save(
            &self.root.join(format!("{inventory_label}-after.json")),
            &json!({"status":"PASS","actual_verified_height":owner.view.height(),
                "requested_history_target":target,"consumed_record_present":false,
                "financial_command_issued":false,"before_sha256":hex::encode(Sha256::digest(
                    read(&self.root.join(format!("{inventory_label}-before.json")),65536)?))}),
        )?;
        let binding = ck(
            owner
                .wallet
                .store
                .pndr_swap_claim_recovery_binding(command, native),
            "S08_C2R_FRESH_ACTUAL_RETAINED_PREPARATION",
        )?;
        let checked_binding: crate::wallet_store::pndr_workflow_store::OwnerRecoveryBinding = ck(
            serde_json::from_value(report["recovery_binding"].clone()),
            "S08_C2R_CHECKED_BINDING",
        )?;
        need(
            binding.command == checked_binding.command
                && binding.native_command == checked_binding.native_command
                && binding.preparation == checked_binding.preparation,
            "S08_C2R_SAME_ORIGINAL_PREPARATION",
        )?;
        let grant = SwapClaimRecoveryGrant {
            base: OwnerAuthorizedProofRecovery {
                binding,
                request_sha256: hash(
                    report["monitor"]["request_digest_hex"]
                        .as_str()
                        .ok_or("S08_C2R_REQUEST_DIGEST")?,
                )?,
                native_manifest_sha256: Sha256::digest(read(
                    &self.root.join("native/manifest.json"),
                    4 << 20,
                )?)
                .into(),
                owner_decision_sha256: Sha256::digest(read(
                    &self.root.join("c2r-owner-decision.json"),
                    65536,
                )?)
                .into(),
                evidence_sha256: Sha256::digest(&raw).into(),
                failed_actor_sha256: Sha256::digest(read(
                    &self.root.join("c2r-failed-actor.json"),
                    16384,
                )?)
                .into(),
                recovery_actor_sha256: actor_sha,
            },
            trade: hash(expected["trade_id_hex"].as_str().ok_or("S08_C2R_TRADE")?)?,
            prior_completion_digest: hash(
                report["prior_completion_digest_hex"]
                    .as_str()
                    .ok_or("S08_C2R_PRIOR_DIGEST")?,
            )?,
            completion: ck(
                serde_json::from_value(report["completion_authority"].clone()),
                "S08_C2R_CHECKED_COMPLETION",
            )?,
        };
        let out = self.root.join("c2r-proof-recovery-grant.json");
        if out.exists() {
            let old: SwapClaimRecoveryGrant = ck(
                serde_json::from_slice(&read(&out, 65536)?),
                "S08_C2R_RETAINED_UNUSED_GRANT",
            )?;
            if old != grant {
                need(
                    std::env::var_os("CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION").is_some()
                        && old.trade == grant.trade
                        && old.prior_completion_digest == grant.prior_completion_digest
                        && old.completion == grant.completion
                        && old.base.binding.command == grant.base.binding.command
                        && old.base.binding.native_command == grant.base.binding.native_command
                        && old.base.binding.preparation == grant.base.binding.preparation
                        && old.base.request_sha256 == grant.base.request_sha256
                        && old.base.native_manifest_sha256 == grant.base.native_manifest_sha256
                        && old.base.owner_decision_sha256 == grant.base.owner_decision_sha256
                        && old.base.failed_actor_sha256 == grant.base.failed_actor_sha256,
                    "S08_C2R_UNUSED_GRANT_CORRECTION_SAME_ORIGINAL",
                )?;
                let corrected = self
                    .root
                    .join("c2r-proof-recovery-grant-ordered-history.json");
                if corrected.exists() {
                    let retained: SwapClaimRecoveryGrant = ck(
                        serde_json::from_slice(&read(&corrected, 65536)?),
                        "S08_C2R_ORDERED_GRANT_CODEC",
                    )?;
                    need(retained == grant, "S08_C2R_ORDERED_UNUSED_GRANT_UNCHANGED")?;
                } else {
                    save(&corrected, &grant)?;
                }
                let correction = json!({"schema":"cec-swaps-s08-c2r-unused-grant-history-correction-v1",
                    "original_unused_grant_sha256":hex::encode(Sha256::digest(read(&out,65536)?)),
                    "corrected_unused_grant_sha256":hex::encode(Sha256::digest(read(&corrected,65536)?)),
                    "execution_correction_sha256":hex::encode(Sha256::digest(read(
                        &self.root.join("s08-c2r-execution-correction.json"),1<<20)?)),
                    "inventory_file":format!("{inventory_label}-after.json"),
                    "consumed_record_present":false,"original_preparation_unchanged":true});
                let path = self.root.join("c2r-unused-grant-history-correction.json");
                if path.exists() {
                    need(
                        ck(
                            serde_json::from_slice::<Value>(&read(&path, 65536)?),
                            "S08_C2R_UNUSED_CORRECTION_CODEC",
                        )? == correction,
                        "S08_C2R_UNUSED_CORRECTION_UNCHANGED",
                    )?;
                } else {
                    save(&path, &correction)?;
                }
            }
        } else {
            save(&out, &grant)?;
        }
        drop(owner);
        self.c2_continue_with_recovery(target, Some(OwnerProofRecoveryRequest::SwapClaim(grant)))
    }
}
