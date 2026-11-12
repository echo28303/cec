//! The single approved operational successor of the retained S08 Claim.
//! This observes and reuses the original proof; it never prepares another one.
use super::*;
use crate::pndr_owner_backend::claim_continuation::{
    load_selected_operational_runtime, stamp_operational_inner_clock,
};
use crate::wallet_store::{CurrentState, IntentState};

impl Run {
    pub(super) fn operational_extension_continue(&self, target: u64) -> Check {
        let selected = ck(
            load_selected_operational_runtime(),
            "S08_OPERATIONAL_SELECTION",
        )?
        .ok_or("S08_OPERATIONAL_SELECTION_REQUIRED")?;
        let permit = &selected.permit;
        let clock = selected
            .clock
            .as_ref()
            .ok_or("S08_OPERATIONAL_CLOCK_REQUIRED")?;
        ck(clock.check_live(permit), "S08_OPERATIONAL_LIVE_CLOCK")?;
        let claim = permit.original_claim();
        let config = self.config(1, target, true)?;
        let services = self.services(&config)?;
        let mut owner = self.published(1, &config)?;
        if owner.view.height() < target {
            ck(
                services.advance_history(
                    &mut owner.wallet,
                    &mut owner.view,
                    target,
                    fees::phase_deadline()?,
                ),
                "S08_OPERATIONAL_QUERY_HISTORY",
            )?;
        }
        ck(
            owner.view.check_operational_extension(permit),
            "S08_OPERATIONAL_ACTIVATED_VIEW",
        )?;
        let data = ck(
            owner.wallet.store.pndr_retained_swap_reconciliation_data(
                claim.command,
                claim.native_command,
                claim.trade,
                claim.fee_nullifier,
            ),
            "S08_OPERATIONAL_RECONCILIATION_DATA",
        )?;
        let base = data.operational_completion.as_ref();
        need(
            base.is_some() == selected.is_effect_lease(),
            "S08_OPERATIONAL_EXACT_ROW_SELECTION",
        )?;
        need(
            data.operational_effect_lease_run3.is_none()
                && (selected.paths.ordinal != 5 || data.operational_effect_lease_run5.is_none())
                && data
                    .operational_further_leases
                    .iter()
                    .all(|r| r.run_ordinal < selected.paths.ordinal),
            "S08_OPERATIONAL_RUN5_LEASE_NOT_RESELECTED",
        )?;
        let base_pin_path = self.owner(1).join("swap-s08-operational-extension.json");
        need(
            std::fs::symlink_metadata(base_pin_path.with_extension("used"))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "S08_OPERATIONAL_ORIGINAL_SLOT_UNUSED",
        )?;
        let base_lineage = if let Some(base) = base {
            let base_pin = pin(&base_pin_path)?;
            need(
                base_pin.sha256_hex
                    == crate::wallet_store::pndr_workflow_store::OPERATIONAL_BASE_PIN_SHA256,
                "S08_OPERATIONAL_BASE_PIN_RETAINED_BYTES",
            )?;
            let raw = read(&base_pin_path, 32768)?;
            let old: Value = ck(serde_json::from_slice(&raw), "S08_OPERATIONAL_BASE_PIN")?;
            need(
                old["schema"] == "cec-swaps-s08-operational-extension-pin-v1",
                "S08_OPERATIONAL_BASE_PIN_SCHEMA",
            )?;
            let query_pin: crate::pndr_owner_runtime::PinnedFile = ck(
                serde_json::from_value(old["query"].clone()),
                "S08_OPERATIONAL_BASE_QUERY_PIN",
            )?;
            need(
                query_pin.path == self.root.join("s08-operational-extension-query.json")
                    && query_pin.sha256_hex
                        == crate::wallet_store::pndr_workflow_store::OPERATIONAL_BASE_QUERY_SHA256,
                "S08_OPERATIONAL_BASE_QUERY_PATH",
            )?;
            let old_query: Value = ck(
                serde_json::from_slice(&ck(
                    query_pin.private_bytes(32768),
                    "S08_OPERATIONAL_BASE_QUERY_BYTES",
                )?),
                "S08_OPERATIONAL_BASE_QUERY",
            )?;
            let old_grant: crate::swap_monitor::CompletionGrant = ck(
                serde_json::from_value(old_query["completion_authority"].clone()),
                "S08_OPERATIONAL_BASE_GRANT",
            )?;
            need(
                old_grant == base.completion
                    && old["clock"]["sha256_hex"] == hex::encode(base.completion.supplement),
                "S08_OPERATIONAL_BASE_ACTUAL_GRANT",
            )?;
            Some((base_pin, query_pin))
        } else {
            None
        };
        let previous = data
            .handover
            .as_ref()
            .ok_or("S08_OPERATIONAL_PREDECESSOR")?;
        let retained = data
            .retained
            .as_ref()
            .ok_or("S08_OPERATIONAL_RETAINED_CANDIDATE")?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&data.outbox.bytes),
            "S08_OPERATIONAL_CANDIDATE",
        )?;
        let candidate_id = ck(candidate.identity(), "S08_OPERATIONAL_CANDIDATE_ID")?;
        let candidate_sha: Id = Sha256::digest(&data.outbox.bytes).into();
        let proof_sha: Id = Sha256::digest(&candidate.proof).into();
        let original = &data.child.consumed.grant;
        need(
            original.base.binding.command == claim.command
                && original.base.binding.native_command == claim.native_command
                && original.trade == claim.trade
                && retained.transaction == claim.transaction
                && data.operation.command == claim.command
                && data.operation.native_command == claim.native_command
                && data.trade.id == claim.trade
                && data.trade.escrow == claim.escrow
                && data.trade.consumption == claim.consumption,
            "S08_OPERATIONAL_EXACT_ORIGINAL_DATA",
        )?;
        let before_used = self.owner(1).join("swap-s08-protected-claim-handover.used");
        let used = ck(
            crate::secret_store::read_private(&before_used, 128),
            "S08_OPERATIONAL_CONSUMED_PREDECESSOR",
        )?;
        need(
            <Id>::from(Sha256::digest(&used)) == claim.consumed_marker_sha256
                && used == hex::encode(claim.consumed_pin_sha256).as_bytes(),
            "S08_OPERATIONAL_PREDECESSOR_MARKER_BINDING",
        )?;
        let old_pin = ck(
            crate::secret_store::read_private(
                &self
                    .owner(1)
                    .join("swap-s08-protected-claim-handover-time.json"),
                32768,
            ),
            "S08_OPERATIONAL_PREDECESSOR_PIN",
        )?;
        need(
            <Id>::from(Sha256::digest(&old_pin)) == claim.consumed_pin_sha256,
            "S08_OPERATIONAL_PREDECESSOR_PIN_DIGEST",
        )?;
        let old_pin: Value = ck(
            serde_json::from_slice(&old_pin),
            "S08_OPERATIONAL_OLD_PIN_JSON",
        )?;
        need(
            old_pin["clock"]["sha256_hex"] == hex::encode(previous.completion.supplement),
            "S08_OPERATIONAL_ACTUAL_PREDECESSOR_CLOCK",
        )?;

        let applied = ck(
            owner.view.applied(&claim.transaction),
            "S08_OPERATIONAL_APPLIED",
        )?;
        let winner = ck(
            owner.view.spend(&claim.consumption),
            "S08_OPERATIONAL_CONSUMPTION",
        )?;
        let fee_spent = ck(
            owner.view.spend(&claim.fee_nullifier),
            "S08_OPERATIONAL_FEE",
        )?;
        let now = ck(services.trusted_now(), "S08_OPERATIONAL_TRUSTED_NOW")?;
        let policies = owner
            .wallet
            .pndr_check_saved_creation(&data.request, now)
            .is_ok();
        let mut observation = json!({"status":"PASS", "source_bound":true,
            "candidate_identity_verified":candidate_id == claim.transaction
                && data.outbox.tx == claim.transaction && data.outbox.command == claim.native_command,
            "selected_candidate_matches":candidate_sha == claim.candidate_sha256 && proof_sha == claim.proof_sha256,
            "intent_is_proved":matches!(data.intent_state,Some(IntentState::Proved{tx}) if tx == claim.transaction),
            "pending":data.current_state.as_ref().is_some_and(|row| row.state == CurrentState::Pending),
            "original_fee_lock_valid":data.fee_lock.as_ref().is_some_and(|row| row.original == claim.transaction),
            "proof_dispatched":data.proof_dispatched,"initial_protection":data.initial_protection,
            "signed_stage_verified":false,"saved_policies_valid":policies,
            "request_digest_matches":data.binding_digests.0 == original.completion.request_digest,
            "intent_digest_matches":data.binding_digests.1 == original.completion.intent_digest,
            "same_original_inputs":data.intent.inputs == vec![claim.fee_nullifier],
            "same_original_escrow":data.trade.escrow == claim.escrow && data.trade.consumption == claim.consumption,
            "applied":applied,"escrow_winner_hex":winner.map(hex::encode),
            "original_fee_spent_by_hex":fee_spent.map(hex::encode),
            "retained_frames":data.frames.as_ref().map(Vec::len),"retained_outputs":data.outbox.outputs.len(),
            "no_new_proof_recovery":true,"owner_actor_started":false,"financial_command_issued":false,
            "proof_jobs_started":0,"network_jobs_started":0,"current_height":owner.view.height(),
            "service_horizon_unix":services.config.required_until,
            "saved_policy_lifetimes":{"valid":policies,"sender_until_unix":data.request.sender_until,
                "recipient_until_unix":data.request.legs.iter().map(|leg|leg.recipient.until).collect::<Vec<_>>(),
                "verified_at_unix":now}});
        let capacity = ck(
            services.preflight_full_workflow(
                &mut owner.wallet,
                claim.native_command,
                services.send_publication_bound(),
            ),
            "S08_OPERATIONAL_FULL_WORKFLOW",
        )?;
        need(
            capacity.service_credit_authorization_verified,
            "S08_OPERATIONAL_SERVICE_CREDIT",
        )?;
        ck(
            owner.wallet.refresh_view(&mut owner.view),
            "S08_OPERATIONAL_CURRENT_VIEW",
        )?;
        ck(
            clock.check_live(permit),
            "S08_OPERATIONAL_CURRENT_INSTALL_CLOCK",
        )?;
        let fresh_now = ck(services.trusted_now(), "S08_OPERATIONAL_INSTALL_NOW")?;
        ck(
            owner
                .wallet
                .pndr_check_saved_creation(&data.request, fresh_now),
            "S08_OPERATIONAL_INSTALL_SAVED_POLICIES",
        )?;
        need(
            ck(
                services.observe_retained_signed_stage(
                    &mut owner.wallet,
                    &mut owner.view,
                    &data.operation,
                ),
                "S08_OPERATIONAL_INSTALL_SIGNED_STAGE",
            )?,
            "S08_OPERATIONAL_INSTALL_CURRENT_SIGNED_STAGE",
        )?;
        observation["signed_stage_verified"] = json!(true);
        need(
            super::c2::retained_candidate_ready(&observation, true),
            "S08_OPERATIONAL_GENUINE_PROTECTED_ORIGINAL_REQUIRED",
        )?;
        let mut completion =
            base.map_or_else(|| previous.completion.clone(), |row| row.completion.clone());
        let (mono, unix) = super::c2::retained_inner_clock_now()?;
        ck(
            stamp_operational_inner_clock(&mut completion, clock, mono, unix),
            "S08_OPERATIONAL_CONTAINED_INNER_CLOCK",
        )?;
        let lease = if let Some(base) = base {
            let (base_pin, base_query) = base_lineage
                .as_ref()
                .ok_or("S08_OPERATIONAL_BASE_LINEAGE")?;
            let binding = clock.effect_lease().ok_or("S08_OPERATIONAL_RUN5_CLOCK")?;
            need(
                binding.run_ordinal == selected.paths.ordinal
                    && (5..=10).contains(&binding.run_ordinal),
                "S08_OPERATIONAL_FINITE_ORDINAL",
            )?;
            let row = crate::wallet_store::pndr_workflow_store::OperationalEffectLease {
                native_command: claim.native_command,
                base_operational_completion_digest: ck(
                    base.digest(),
                    "S08_OPERATIONAL_BASE_DIGEST",
                )?,
                base_pin_sha256: ck(
                    hex::decode(&base_pin.sha256_hex),
                    "S08_OPERATIONAL_BASE_PIN_DIGEST",
                )?
                .try_into()
                .map_err(|_| "S08_OPERATIONAL_BASE_PIN_DIGEST_SIZE")?,
                base_query_sha256: ck(
                    hex::decode(&base_query.sha256_hex),
                    "S08_OPERATIONAL_BASE_QUERY_DIGEST",
                )?
                .try_into()
                .map_err(|_| "S08_OPERATIONAL_BASE_QUERY_DIGEST_SIZE")?,
                operational_extension_identity: permit.identity(),
                execution_selection_sha256: ck(
                    selected.selection_digest(),
                    "S08_OPERATIONAL_LEASE_SELECTION",
                )?,
                predecessor_clock_sha256: binding.predecessor_clock_sha256,
                master_authorization_sha256: binding.master_authorization_sha256,
                run_ordinal: binding.run_ordinal,
                predecessor_effect_lease_digest: Some(ck(
                    if binding.run_ordinal == 5 {
                        crate::wallet_store::pndr_workflow_store::OperationalEffectLease::run5_predecessor_digest(data.operational_effect_lease.as_ref(),data.operational_effect_lease_run4.as_ref())
                    } else {
                        crate::wallet_store::pndr_workflow_store::OperationalEffectLease::further_predecessor_digest(data.operational_effect_lease.as_ref(),data.operational_effect_lease_run4.as_ref(),data.operational_effect_lease_run5.as_ref(),&data.operational_further_leases)
                    },
                    "S08_OPERATIONAL_PREVIOUS_DATA_DIGEST",
                )?),
                completion: completion.clone(),
            };
            ck(
                owner.wallet.store.retain_swap_operational_effect_lease(
                    row.clone(),
                    &mut owner.view,
                    permit,
                    clock,
                ),
                "S08_OPERATIONAL_RETAIN_RUN5_EFFECT_LEASE",
            )?;
            Some(row)
        } else {
            let row = crate::wallet_store::pndr_workflow_store::OperationalClaimCompletion {
                native_command: claim.native_command,
                previous_handover_completion_digest: ck(
                    previous.digest(),
                    "S08_OPERATIONAL_PREVIOUS_DIGEST",
                )?,
                operational_extension_identity: permit.identity(),
                predecessor_consumed_marker_digest: claim.consumed_marker_sha256,
                completion: completion.clone(),
            };
            ck(
                owner
                    .wallet
                    .store
                    .retain_swap_operational_completion(row, &mut owner.view, permit),
                "S08_OPERATIONAL_INSTALL_DISTINCT_COMPLETION",
            )?;
            None
        };
        observation["service_credit_authorization_verified"] = json!(true);
        observation["current_height"] = json!(owner.view.height());
        let mut query = json!({"schema":"cec-swaps-s08-operational-extension-query-v1",
            "original_command_id":hex::encode(claim.command),"native_command_hex":hex::encode(claim.native_command),
            "trade_id_hex":hex::encode(claim.trade),"transaction_id_hex":hex::encode(claim.transaction),
            "candidate_sha256":hex::encode(candidate_sha),"proof_sha256":hex::encode(proof_sha),
            "supplement_sha256":hex::encode(completion.supplement),
            "selection_sha256":hex::encode(ck(selected.selection_digest(),"S08_OPERATIONAL_SELECTION_DIGEST")?),
            "operational_extension_identity":hex::encode(permit.identity()),
            "predecessor_consumed_marker_sha256":hex::encode(claim.consumed_marker_sha256),
            "initial_protection":true,"signed_stage_verified":true,"retained_time_installed":true,
            "financial_command_issued":false,"completion_authority":completion,"observation":observation});
        if let Some(lease) = &lease {
            query["base_operational_completion_digest"] =
                json!(hex::encode(lease.base_operational_completion_digest));
            query["base_pin_sha256"] = json!(hex::encode(lease.base_pin_sha256));
            query["base_query_sha256"] = json!(hex::encode(lease.base_query_sha256));
            query["effect_lease_digest"] = json!(hex::encode(ck(
                lease.digest(),
                "S08_OPERATIONAL_LEASE_DIGEST"
            )?));
            query["master_authorization_sha256"] =
                json!(hex::encode(lease.master_authorization_sha256));
            query["run_ordinal"] = json!(lease.run_ordinal);
            query["predecessor_effect_lease_digest"] =
                json!(lease.predecessor_effect_lease_digest.map(hex::encode));
        }
        let query_path = self.root.join(if lease.is_some() {
            selected.paths.query.as_str()
        } else {
            "s08-operational-extension-query.json"
        });
        save(&query_path, &query)?;
        drop(owner);
        if let Some((base_pin, base_query)) = base_lineage {
            save(
                &self.owner(1).join(&selected.paths.pin),
                &json!({
                    "schema":"cec-swaps-s08-operational-effect-lease-pin-v1",
                    "base_pin":base_pin,"base_query":base_query,
                    "clock":pin(&self.root.join(&selected.paths.clock))?,
                    "query":pin(&query_path)?,"permit":pin(&self.root.join(if selected.is_effect_lease() {"s08-operational-extension-run5-permit.json"} else {"s08-operational-extension-permit.json"}))?,
                    "execution_selection":pin(&self.root.join(&selected.paths.selection))?
                }),
            )?;
        } else {
            save(
                &base_pin_path,
                &json!({
                    "schema":"cec-swaps-s08-operational-extension-pin-v1",
                    "clock":pin(&self.root.join("s08-operational-extension-started-r4.json"))?,
                    "query":pin(&query_path)?,"permit":pin(&self.root.join(if selected.is_effect_lease() {"s08-operational-extension-run5-permit.json"} else {"s08-operational-extension-permit.json"}))?,
                    "execution_selection":pin(&self.root.join("s08-operational-extension-selection-r4.json"))?,
                    "predecessor_used":pin(&before_used)?
                }),
            )?;
        }
        self.c2_continue_mode(target, None, Some(query))
    }
}
