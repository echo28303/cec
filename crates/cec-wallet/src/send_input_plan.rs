//! Nonspending ordinary input planning over the actual native selector.
//! This call-local result contains no reservation, proof or spending authority.
use crate::{
    Id, Result, WalletError,
    holding_advice::{CecFeeAdvice, cec_funding_advice},
    native_amounts::Denomination,
    ordinary_balances::OrdinaryBalanceCut,
    wallet_v2::WalletV2,
};
use cec_abci::incremental::VerifiedIncremental;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SendInputPlan {
    pub wallet_id: Id,
    pub cut: OrdinaryBalanceCut,
    pub asset: Id,
    pub precision: u8,
    pub amount: u64,
    pub fee: u64,
    pub maximum: bool,
    pub input_count: u8,
    pub change_output_count: u8,
    pub admission_deadlines_enabled: bool,
    pub transfer_admission_supported: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputPlanFailure {
    InsufficientPrincipalInputs,
    InsufficientCecFeeInputs,
    InputCapacity,
}
impl InputPlanFailure {
    fn from_wallet(error: WalletError, insufficient: Self) -> Result<Self> {
        match error {
            WalletError::Insufficient => Ok(insufficient),
            WalletError::Consolidation => Ok(Self::InputCapacity),
            other => Err(other),
        }
    }
    #[cfg(test)]
    fn wallet_error(self) -> WalletError {
        match self {
            Self::InputCapacity => WalletError::Consolidation,
            _ => WalletError::Insufficient,
        }
    }
}

pub(crate) struct SendInputCheck {
    pub selection: std::result::Result<SendInputPlan, InputPlanFailure>,
    /// No principal is invented when a native Max has no positive payout.
    pub cec_fee_advice: Option<CecFeeAdvice>,
}

impl WalletV2 {
    /// Compatibility for focused owning input checks. Both callers use the same
    /// single native scan; this wrapper does not recalculate advice or selection.
    #[cfg(test)]
    pub(crate) fn plan_send_inputs(
        &mut self,
        view: &mut VerifiedIncremental,
        asset: Id,
        receiver: [u8; 32],
        amount: u64,
        fee: u64,
        maximum: bool,
        expected_cut: Option<&OrdinaryBalanceCut>,
    ) -> Result<SendInputPlan> {
        self.check_send_inputs(
            view,
            asset,
            receiver,
            amount,
            fee,
            maximum,
            expected_cut,
            None,
        )?
        .selection
        .map_err(InputPlanFailure::wallet_error)
    }

    /// The caller supplies the destination from its independently authenticated
    /// receiving policy and the independently supported zero-offer policy.
    pub(crate) fn check_send_inputs(
        &mut self,
        view: &mut VerifiedIncremental,
        asset: Id,
        receiver: [u8; 32],
        amount: u64,
        fee: u64,
        maximum: bool,
        expected_cut: Option<&OrdinaryBalanceCut>,
        zero_offer_allowed: Option<bool>,
    ) -> Result<SendInputCheck> {
        use cec_nam::note::NATIVE;
        let receiver =
            cec_nam::note::FieldBytes::new(receiver).map_err(|_| WalletError::Request)?;
        if receiver.is_zero() || (!maximum && amount == 0) {
            return Err(WalletError::Request);
        }
        self.pndr_context(view)?;
        let (wallet_id, cut) = self.ordinary_plan_cut(view)?;
        if expected_cut.is_some_and(|expected| expected != &cut) {
            return Err(WalletError::JournalRollback);
        }
        let registry = view.nam_registry().map_err(|_| WalletError::History)?;
        let precision =
            Denomination::select(&registry, view.network_descriptor().nam_context(), asset)
                .map_err(|_| WalletError::Request)?
                .precision()
                .digits();
        let mut thresholds =
            BTreeMap::from([(asset, u128::from(if maximum { 1 } else { amount }))]);
        let native = thresholds.entry(NATIVE).or_default();
        *native = native
            .checked_add(u128::from(fee))
            .ok_or(WalletError::Arithmetic)?;
        // Include native CEC even for token Zero: the same traversal now has an
        // actual consumer for its exact authenticated arithmetic fee advice.
        let funding = self.pndr_checked_funding(
            view,
            &thresholds,
            None,
            Some(crate::ordinary_balances::MAX_ORDINARY_BALANCE_NOTES),
        )?;
        let selection = (|| -> Result<std::result::Result<SendInputPlan, InputPlanFailure>> {
            if asset != NATIVE && fee > 0 {
                match funding.select(BTreeMap::from([(NATIVE, u128::from(fee))]), true, false) {
                    Ok((inputs, _)) if inputs.len() >= cec_nam::note::INPUTS => {
                        return Ok(Err(InputPlanFailure::InputCapacity));
                    }
                    Ok(_) => {}
                    Err(WalletError::Insufficient) if funding.eligible_cec >= u128::from(fee) => {
                        return Ok(Err(InputPlanFailure::InputCapacity));
                    }
                    Err(error) => {
                        return Ok(Err(InputPlanFailure::from_wallet(
                            error,
                            InputPlanFailure::InsufficientCecFeeInputs,
                        )?));
                    }
                }
            }
            let amount = if maximum {
                match funding.maximum(asset, fee) {
                    Ok(amount) => amount,
                    Err(error) => {
                        return Ok(Err(InputPlanFailure::from_wallet(
                            error,
                            InputPlanFailure::InsufficientPrincipalInputs,
                        )?));
                    }
                }
            } else {
                amount
            };
            if amount == 0 {
                return Ok(Err(InputPlanFailure::InsufficientPrincipalInputs));
            }
            let mut required = BTreeMap::from([(asset, u128::from(amount))]);
            if fee > 0 {
                let native = required.entry(NATIVE).or_default();
                *native = native
                    .checked_add(u128::from(fee))
                    .ok_or(WalletError::Arithmetic)?;
            }
            // This is the actual sender's unchanged source/change policy.
            let (selected, changes) = match funding.select(required, true, false) {
                Ok(selected) => selected,
                Err(error) => {
                    return Ok(Err(InputPlanFailure::from_wallet(
                        error,
                        InputPlanFailure::InsufficientPrincipalInputs,
                    )?));
                }
            };
            if selected.len() > cec_nam::note::INPUTS || 1 + changes.len() > cec_nam::note::OUTPUTS
            {
                return Ok(Err(InputPlanFailure::InputCapacity));
            }
            Ok(Ok(SendInputPlan {
                wallet_id,
                cut: cut.clone(),
                asset,
                precision,
                amount,
                fee,
                maximum,
                input_count: u8::try_from(selected.len()).map_err(|_| WalletError::Limit)?,
                change_output_count: u8::try_from(changes.len()).map_err(|_| WalletError::Limit)?,
                admission_deadlines_enabled: view
                    .network_descriptor()
                    .admission_deadlines_enabled(),
                transfer_admission_supported: view
                    .network_descriptor()
                    .admission_kind_supported(&cec_nam::operation::Kind::Transfer),
            }))
        })()?;
        let principal = if asset != NATIVE {
            Some(0)
        } else if !maximum {
            Some(u128::from(amount))
        } else {
            selection.as_ref().ok().map(|plan| u128::from(plan.amount))
        };
        let cec_fee_advice = principal
            .map(|principal| {
                cec_funding_advice(principal, fee, funding.eligible_cec, zero_offer_allowed)
                    .map_err(|_| WalletError::Arithmetic)
            })
            .transpose()?;
        // An unavailable selection still exposes exact advice. It must retain
        // the same authenticated source cut as a successful selection.
        self.pndr_context(view)?;
        if self.ordinary_plan_cut(view)? != (wallet_id, cut) {
            return Err(WalletError::JournalRollback);
        }
        Ok(SendInputCheck {
            selection,
            cec_fee_advice,
        })
    }
}

#[cfg(all(test, feature = "wallet-accounts-candidate", target_os = "linux"))]
mod owning_tests {
    use super::*;
    use crate::{
        protected_setup::{Credential, ProtectedSetup},
        wallet_store::{CursorData, IntentData, WitnessData},
    };
    use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis};
    use cec_nam::note::NATIVE;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
    };

    #[test]
    #[ignore = "explicit fresh S02 cold planning fixture must finish first; retains one owning reservation"]
    fn genuine_reserved_input_invalidates_fixed_max_without_financial_command() {
        assert_eq!(
            std::env::var("CEC_S02_RESERVATION_TEST").as_deref(),
            Ok("1")
        );
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s02/component/case-01",
        );
        assert_eq!(root.canonicalize().unwrap(), root);
        assert_eq!(
            fs::symlink_metadata(root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // These are actual production-feature cold planning outputs. The
        // interrupted parent emitted no positive plan; do not invent its files.
        for file in ["fixture.json", "cold-cec-plan.json", "cold-token-plan.json"] {
            assert!(root.join(file).is_file(), "cold fixture incomplete");
        }
        assert!(
            !root.join("reservation-test-attempt.json").exists(),
            "preserve original reservation attempt; no replacement"
        );
        let saved: Value =
            serde_json::from_slice(&fs::read(root.join("fixture.json")).unwrap()).unwrap();
        for (file, amount, precision) in [
            ("cold-cec-plan.json", "993", 0),
            ("cold-token-plan.json", "1400", 2),
        ] {
            let previous: Value =
                serde_json::from_slice(&fs::read(root.join(file)).unwrap()).unwrap();
            assert_eq!(
                previous["currentness"],
                "authenticated_retained_owner_cut_requires_current_spending_review"
            );
            assert_eq!(previous["plan"]["amount"], amount);
            assert_eq!(previous["plan"]["precision"], precision);
            assert!(
                previous["plan"]["constraints"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|value| value == "requires_current_spending_review")
            );
            for (cut, fixture) in [
                ("network", "network"),
                ("config", "configuration"),
                ("profile", "profile"),
                ("genesis", "genesis"),
            ] {
                assert_eq!(previous["plan"]["cut"][cut], saved[fixture]);
            }
        }
        let get_id = |name: &str| -> Id { serde_json::from_value(saved[name].clone()).unwrap() };
        let helper = PathBuf::from(std::env::var_os("CEC_S02_HELPER").unwrap());
        assert!(helper.is_absolute());
        let helper_sha: Id = hex::decode(std::env::var("CEC_S02_HELPER_SHA256").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            Id::from(Sha256::digest(fs::read(&helper).unwrap())),
            helper_sha
        );
        let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
        let genesis = ApplicationGenesis::load_nam(
            &helper,
            &root.join("native/engine-genesis.json"),
            get_id("engine_sha256"),
            get_id("configuration"),
            profile.artifacts(),
            profile.trust(),
        )
        .unwrap();
        let credential = || Credential::Password {
            slot: [0x22; 16],
            password: b"S02 disposable nonspending planner custody",
        };
        let setup =
            ProtectedSetup::open(&root.join("custody"), get_id("vault"), credential()).unwrap();
        let mut custody = setup.open_recipient_trust(credential()).unwrap();
        drop(setup);
        assert_eq!(custody.context.network, get_id("network"));
        assert_eq!(custody.context.config, genesis.ledger().context().config);
        assert_eq!(custody.context.profile, genesis.ledger().context().profile);
        assert_eq!(custody.context.genesis, genesis.ledger().genesis_hash());
        let pages = custody
            .wallet
            .store
            .joint_head()
            .unwrap()
            .keyring_directory()
            .parent()
            .unwrap()
            .join("public-pages");
        let mut view = VerifiedIncremental::restore(
            &genesis,
            custody.wallet.store.joint_head().unwrap(),
            &pages,
        )
        .unwrap();
        let receiver = custody.owner;
        let wallet = &mut custody.wallet;
        let native = wallet
            .plan_send_inputs(&mut view, NATIVE, receiver, 1, 7, true, None)
            .unwrap();
        assert_eq!(native.amount, 993);
        let token = wallet
            .plan_send_inputs(
                &mut view,
                [0x31; 32],
                receiver,
                1,
                7,
                true,
                Some(&native.cut),
            )
            .unwrap();
        assert_eq!(token.amount, 1400);
        let notes = wallet.store.nam_notes(None, 128).unwrap();
        let note = notes
            .iter()
            .find(|note| note.opening().unwrap().asset == NATIVE)
            .unwrap();
        assert_eq!(note.opening().unwrap().amount, 1000);
        assert!(wallet.store.lock_data(&note.nullifier).unwrap().is_none());
        let membership = view.nam_witness(note.position).unwrap();
        let original = crate::wallet_recovery_package::portable::random_package_id().unwrap();
        let mut attempt = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("reservation-test-attempt.json"))
            .unwrap();
        attempt.write_all(&serde_json::to_vec(&json!({"scope":"disposable owning reservation fixture only","intent":original,"prior_cut":native.cut})).unwrap()).unwrap();
        attempt.sync_all().unwrap();
        let operations_before = wallet.store.metadata().unwrap().operation_count;
        let receipts_before = wallet.store.metadata().unwrap().receipt_count;
        wallet
            .store
            .test_reserve_planning_input(IntentData {
                id: original,
                snapshot: CursorData {
                    height: view.height(),
                    state_hash: view.state_hash(),
                },
                anchor: view.root(),
                inputs: vec![note.nullifier],
                receiver: receiver.to_vec(),
                sequence: 0,
                witnesses: vec![WitnessData {
                    position: membership.position,
                    siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
                }],
                selection_hash: view.selection_hash(),
            })
            .unwrap();
        wallet.refresh_view(&mut view).unwrap();
        assert!(wallet.store.operation(&original).unwrap().is_none());
        assert!(wallet.store.pndr_send_request(&original).unwrap().is_none());
        let generation = wallet.store.generation();
        let metadata = wallet.store.financial_metadata_bytes().unwrap();
        assert!(matches!(
            wallet.plan_send_inputs(&mut view, NATIVE, receiver, 1, 7, true, Some(&native.cut)),
            Err(WalletError::JournalRollback)
        ));
        assert!(matches!(
            wallet.plan_send_inputs(&mut view, NATIVE, receiver, 1, 0, true, None),
            Err(WalletError::Insufficient)
        ));
        let available_token = wallet
            .plan_send_inputs(&mut view, [0x31; 32], receiver, 1, 0, true, None)
            .unwrap();
        assert_eq!(available_token.amount, 1400);
        assert_eq!(available_token.input_count, 1);
        let shortfall = wallet
            .check_send_inputs(
                &mut view,
                [0x31; 32],
                receiver,
                1,
                7,
                true,
                None,
                Some(true),
            )
            .unwrap();
        assert!(matches!(
            shortfall.selection,
            Err(InputPlanFailure::InsufficientCecFeeInputs)
        ));
        let advice = shortfall.cec_fee_advice.unwrap();
        assert_eq!(
            advice.prerequisite,
            crate::holding_advice::FundingPrerequisite::InsufficientEligibleCec
        );
        assert_eq!(advice.cec_principal.unwrap().to_string(), "0");
        assert_eq!(advice.selected_fee.unwrap().to_string(), "7");
        assert_eq!(advice.required_cec.unwrap().to_string(), "7");
        assert_eq!(advice.eligible_cec.unwrap().to_string(), "0");
        assert_eq!(advice.shortfall.unwrap().to_string(), "7");
        assert_eq!(wallet.store.generation(), generation);
        assert!(
            *wallet.store.financial_metadata_bytes().unwrap() == *metadata,
            "planning mutated private financial metadata"
        );
        assert_eq!(
            wallet.store.metadata().unwrap().operation_count,
            operations_before
        );
        assert_eq!(
            wallet.store.metadata().unwrap().receipt_count,
            receipts_before
        );
        assert_eq!(
            wallet
                .store
                .lock_data(&note.nullifier)
                .unwrap()
                .unwrap()
                .original,
            original
        );
        custody.check_current().unwrap();
        let mut result = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("reservation-test-result.json"))
            .unwrap();
        result.write_all(&serde_json::to_vec(&json!({"status":"PASS","scope":"genuine owning input planning with one retained fixture lock","stale_cut_refused":true,"reserved_cec_excluded":true,"token_zero_fee_amount":"1400","token_positive_fee_shortfall":true,"planner_generation_unchanged":true,"fixture_prepared_intents":1,"financial_commands":0,"proofs":0,"signatures":0,"dispatches":0,"lock_preserved":true})).unwrap()).unwrap();
        result.sync_all().unwrap();
    }
}
