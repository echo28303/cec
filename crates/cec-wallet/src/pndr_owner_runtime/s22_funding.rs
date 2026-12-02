//! Signed, single-original service horizon for the isolated installed-wallet fixture.
use crate::{
    Id, Result, WalletError,
    pndr_api::Quote,
    wallet_store::{
        pndr_send_store::SendRequestData,
        pndr_workflow_store::{WorkflowIntent, WorkflowOperation},
    },
};
use cec_core::pndr_wallet_gui_s25_binding::InitialActionProfile;
use cec_crypto::pndr_contacts::RequestContext;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "cec-wallet-gui-s22-initial-funding-v1";
pub const S22_SELECTION_SCHEMA: &str = "cec-wallet-gui-s22-renewed-receiving-selection-v1";
pub const S23_SELECTION_SCHEMA: &str = "cec-wallet-gui-s23-warm-chain-recovery-selection-v1";
const S25_SELECTION_SCHEMA: &str = "cec-wallet-gui-s25-installed-recovery-selection-v1";
pub const INITIAL_ACTION_SECONDS: u64 = 1_800;
pub const PAYER_ACTION_SECONDS: u64 = 3_600;
const TAG: &[u8] = b"CEC-GUI-S22-INITIAL-FUNDING\x01";

/// Check which explicit local qualification can use the initial-funding
/// format. Its signed, exact selection and payment are verified separately.
pub fn validate_selection_qualification(qualification: &serde_json::Value) -> Result<()> {
    if !matches!(
        qualification["schema"].as_str(),
        Some(S22_SELECTION_SCHEMA | S23_SELECTION_SCHEMA)
    ) {
        return Err(WalletError::RecoveryGuarded);
    }
    validate_selection_terms(qualification, INITIAL_ACTION_SECONDS)
}

/// Read the exact S25 profile from the sealed fixture selection. The caller
/// must also match it to the authenticated native permit before any effect.
pub fn validate_s25_selection_qualification(
    qualification: &serde_json::Value,
) -> Result<InitialActionProfile> {
    if qualification["schema"] != S25_SELECTION_SCHEMA {
        return Err(WalletError::RecoveryGuarded);
    }
    let profile = InitialActionProfile::from_marker(qualification.get("evaluation_profile"))
        .map_err(|_| WalletError::RecoveryGuarded)?;
    validate_selection_terms(qualification, profile.seconds())?;
    Ok(profile)
}

fn validate_selection_terms(
    qualification: &serde_json::Value,
    initial_action_seconds: u64,
) -> Result<()> {
    if qualification["initial_action_seconds"].as_u64() != Some(initial_action_seconds)
        || qualification["payer_action_seconds"].as_u64() != Some(PAYER_ACTION_SECONDS)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

/// Public identity of the exact authenticated original p recovery and change setup.
#[derive(Serialize)]
pub struct PayerOriginal {
    pub owner: Id,
    pub original: Id,
    pub saved_recovery: Id,
    pub change_signed: Id,
    pub change_bundle: Id,
    pub change_policy: Id,
    pub valid_until: u64,
}

pub const BODY_FILE: &str = "s22-initial-funding-mandate.body";
pub const SIGNATURE_FILE: &str = "s22-initial-funding-mandate.signature";

/// Public fixture evidence. The encoded body grants no authority without the
/// independently selected installer's strict signature.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InitialFunding {
    pub schema: String,
    pub selection: Id,
    pub installation: Id,
    pub p_owner: Id,
    pub p_original: Id,
    pub q_destination: Id,
    pub q_root: Id,
    pub q_package: Id,
    pub q_signed: Id,
    pub q_bundle: Id,
    pub q_policy: Id,
    pub p_change_signed: Id,
    pub p_change_bundle: Id,
    pub p_change_policy: Id,
    pub context: [Id; 4],
    pub original: [u8; 16],
    pub origin: u64,
    pub required_until: u64,
    pub payer_until: u64,
    pub principal: u64,
    pub fee: u64,
}

impl InitialFunding {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = TAG.to_vec();
        body.extend(serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?);
        Ok(body)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let decoded: Self =
            serde_json::from_slice(body.strip_prefix(TAG).ok_or(WalletError::Artifact)?)
                .map_err(|_| WalletError::Artifact)?;
        if decoded.encode()? != body {
            return Err(WalletError::Artifact);
        }
        Ok(decoded)
    }
}

#[derive(Clone)]
pub(crate) struct CheckedInitialFunding(InitialFunding);

impl CheckedInitialFunding {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify(
        body: &[u8],
        signature: &[u8],
        signer: Id,
        selection: Id,
        installation: Id,
        owner: Id,
        original: &[u8; 160],
        context: &RequestContext,
        payer_until: u64,
        initial_action_seconds: u64,
    ) -> Result<Self> {
        let key = VerifyingKey::from_bytes(&signer).map_err(|_| WalletError::Artifact)?;
        let signature = Signature::from_slice(signature).map_err(|_| WalletError::Artifact)?;
        key.verify_strict(body, &signature)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let mandate = InitialFunding::decode(body)?;
        if mandate.schema != SCHEMA
            || mandate.selection != selection
            || mandate.installation != installation
            || mandate.p_owner != owner
            || mandate.p_original != digest(original)
            || mandate.context
                != [
                    context.network,
                    context.config,
                    context.profile,
                    context.genesis,
                ]
            || mandate.payer_until != payer_until
            || mandate.origin.checked_add(initial_action_seconds) != Some(mandate.required_until)
            || mandate.origin.checked_add(PAYER_ACTION_SECONDS) != Some(mandate.payer_until)
            || (mandate.principal, mandate.fee) != (50, 1)
            || mandate.original == [0; 16]
            || [
                mandate.q_destination,
                mandate.q_root,
                mandate.q_package,
                mandate.q_signed,
                mandate.q_bundle,
                mandate.q_policy,
                mandate.p_change_signed,
                mandate.p_change_bundle,
                mandate.p_change_policy,
            ]
            .contains(&[0; 32])
            || mandate.q_destination == owner
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Self(mandate))
    }

    pub(crate) fn terms(&self) -> &InitialFunding {
        &self.0
    }

    pub(crate) fn check_horizon(&self, now: u64, maximum: u64) -> Result<()> {
        let terms = &self.0;
        if now < terms.origin || now >= terms.required_until || terms.payer_until >= maximum {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn check_confirm(&self, command: &str, quote: &Quote, now: u64) -> Result<()> {
        let terms = &self.0;
        let [leg] = quote.legs.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let [network, config, profile, genesis] = terms.context;
        if command != hex::encode(terms.original)
            || now < terms.origin
            || now >= quote.valid_until
            || quote.valid_until > terms.required_until
            || !quote.memo.is_empty()
            || quote.request_id.is_some()
            || quote.network_hex != hex::encode(network)
            || quote.config_hex != hex::encode(config)
            || quote.profile_hex != hex::encode(profile)
            || quote.genesis_hex != hex::encode(genesis)
            || quote.sender_bundle_id_hex != hex::encode(terms.p_change_bundle)
            || quote.sender_policy_commitment_hex != hex::encode(terms.p_change_policy)
            || quote.sender_bundle_generation != 1
            || leg.payment.root_hex != hex::encode(terms.q_root)
            || leg.payment.asset_hex != hex::encode(cec_nam::note::NATIVE)
            || leg.payment.amount != terms.principal
            || quote.fee != terms.fee
            || leg.bundle_id_hex != hex::encode(terms.q_bundle)
            || leg.policy_commitment_hex != hex::encode(terms.q_policy)
            || leg.bundle_generation != 1
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn effective_until(
        &self,
        request: &SendRequestData,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<u64> {
        let terms = &self.0;
        let [leg] = request.legs.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let WorkflowIntent::Payment(quote) = &operation.intent else {
            return Err(WalletError::RecoveryGuarded);
        };
        // The encrypted workflow reverse map joins the actual native command
        // with its public original. The low-level request has a separate
        // random, durable local command used by the proof path.
        if operation.command != terms.original
            || operation.native_command != request.command
            || quote.request_id.is_some()
            || request.reserve_only
            || request.supply.is_some()
            || request.contribution.is_some()
            || request.swap.is_some()
            || !request.memo.is_empty()
            || leg.asset != cec_nam::note::NATIVE
            || leg.amount != terms.principal
            || request.fee != terms.fee
            || leg.recipient.owner()? != terms.q_destination
            || digest(&leg.recipient.policy) != terms.q_signed
            || leg.recipient.until != terms.required_until
            || digest(&request.sender_policy) != terms.p_change_signed
            || request.sender_until != terms.payer_until
            || now < terms.origin
            || now >= terms.required_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(terms.required_until)
    }
}

fn digest(raw: &[u8]) -> Id {
    Sha256::digest(raw).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pndr_api::{PaymentLeg, QuoteLeg, ServiceAllowance},
        wallet_store::pndr_send_store::{RecipientData, SendLegData},
    };
    use ed25519_dalek::{Signer, SigningKey};

    const ORIGINAL: [u8; 160] = [41; 160];
    const CONTEXT: RequestContext = RequestContext {
        network: [4; 32],
        config: [5; 32],
        profile: [6; 32],
        genesis: [7; 32],
    };

    fn mandate() -> InitialFunding {
        let policy = vec![12; cec_crypto::pndr_contacts::BUNDLE_DELIVERY_GENERATION_OFFSET];
        InitialFunding {
            schema: SCHEMA.into(),
            selection: [11; 32],
            installation: [13; 32],
            p_owner: [14; 32],
            p_original: digest(&ORIGINAL),
            q_destination: [12; 32],
            q_root: [16; 32],
            q_package: [17; 32],
            q_signed: digest(&policy),
            q_bundle: [19; 32],
            q_policy: [20; 32],
            p_change_signed: digest(b"retained sender change"),
            p_change_bundle: [22; 32],
            p_change_policy: [23; 32],
            context: [
                CONTEXT.network,
                CONTEXT.config,
                CONTEXT.profile,
                CONTEXT.genesis,
            ],
            original: [24; 16],
            origin: 1000,
            required_until: 2800,
            payer_until: 4600,
            principal: 50,
            fee: 1,
        }
    }

    fn verify(body: &[u8], signature: &[u8], signer: Id) -> Result<CheckedInitialFunding> {
        verify_for_initial_term(body, signature, signer, INITIAL_ACTION_SECONDS)
    }

    fn verify_for_initial_term(
        body: &[u8],
        signature: &[u8],
        signer: Id,
        initial_action_seconds: u64,
    ) -> Result<CheckedInitialFunding> {
        let expected = mandate();
        CheckedInitialFunding::verify(
            body,
            signature,
            signer,
            expected.selection,
            expected.installation,
            expected.p_owner,
            &ORIGINAL,
            &CONTEXT,
            expected.payer_until,
            initial_action_seconds,
        )
    }

    fn sign(terms: &InitialFunding) -> (Vec<u8>, [u8; 64], Id) {
        let signer = SigningKey::from_bytes(&[71; 32]);
        let body = terms.encode().unwrap();
        let signature = signer.sign(&body).to_bytes();
        (body, signature, signer.verifying_key().to_bytes())
    }

    #[test]
    fn initial_funding_only_admits_named_qualifications_with_exact_terms() {
        use serde_json::json;

        for schema in [S22_SELECTION_SCHEMA, S23_SELECTION_SCHEMA] {
            let qualification = json!({
                "schema": schema,
                "initial_action_seconds": 1800,
                "payer_action_seconds": 3600,
            });
            assert!(validate_selection_qualification(&qualification).is_ok());
            assert!(validate_s25_selection_qualification(&qualification).is_err());
            for (field, value) in [
                (
                    "schema",
                    json!("cec-wallet-gui-s23-warm-chain-recovery-selection-v2"),
                ),
                ("schema", json!(null)),
                ("initial_action_seconds", json!(3600)),
                ("initial_action_seconds", json!(1800.0)),
                ("payer_action_seconds", json!(3599)),
                ("payer_action_seconds", json!("3600")),
            ] {
                let mut changed = qualification.clone();
                changed[field] = value;
                assert!(matches!(
                    validate_selection_qualification(&changed),
                    Err(WalletError::RecoveryGuarded)
                ));
            }
            let mut missing = qualification;
            missing
                .as_object_mut()
                .unwrap()
                .remove("payer_action_seconds");
            assert!(validate_selection_qualification(&missing).is_err());
        }
    }

    #[test]
    fn s25_selection_cannot_borrow_a_historical_purpose_or_change_terms() {
        use cec_core::pndr_wallet_gui_s25_binding::EVALUATION_PROFILE_2400;
        use serde_json::json;

        let qualification = json!({
            "schema": S25_SELECTION_SCHEMA,
            "initial_action_seconds": INITIAL_ACTION_SECONDS,
            "payer_action_seconds": PAYER_ACTION_SECONDS,
        });
        assert_eq!(
            validate_s25_selection_qualification(&qualification)
                .unwrap()
                .seconds(),
            INITIAL_ACTION_SECONDS,
        );
        assert!(validate_selection_qualification(&qualification).is_err());
        for (field, value) in [
            ("schema", json!(S22_SELECTION_SCHEMA)),
            ("schema", json!(S23_SELECTION_SCHEMA)),
            ("initial_action_seconds", json!(3600)),
            ("initial_action_seconds", json!(2400)),
            ("initial_action_seconds", json!(1800.0)),
            ("payer_action_seconds", json!(3599)),
            ("payer_action_seconds", json!(null)),
            ("evaluation_profile", json!(EVALUATION_PROFILE_2400)),
            ("evaluation_profile", json!(null)),
            ("evaluation_profile", json!(2400)),
            (
                "evaluation_profile",
                json!("wallet-gui-s25-installed-recovery-2400s-v2"),
            ),
        ] {
            let mut changed = qualification.clone();
            changed[field] = value;
            assert!(validate_s25_selection_qualification(&changed).is_err());
        }
        let mut extended = qualification;
        extended["evaluation_profile"] = json!(EVALUATION_PROFILE_2400);
        extended["initial_action_seconds"] = json!(2400);
        assert_eq!(
            validate_s25_selection_qualification(&extended)
                .unwrap()
                .seconds(),
            2400,
        );
        assert!(validate_selection_qualification(&extended).is_err());
        extended["initial_action_seconds"] = json!(2400.0);
        assert!(validate_s25_selection_qualification(&extended).is_err());
    }

    #[test]
    fn signed_s25_initial_funding_refuses_crossed_evaluation_terms() {
        let original = mandate();
        let mut extended = original.clone();
        extended.required_until = extended.origin + 2400;
        for (mandate, matching, crossed) in [
            (original, INITIAL_ACTION_SECONDS, 2400),
            (extended, 2400, INITIAL_ACTION_SECONDS),
        ] {
            let (body, signature, signer) = sign(&mandate);
            let checked = verify_for_initial_term(&body, &signature, signer, matching).unwrap();
            assert_eq!(
                checked.terms().payer_until,
                mandate.origin + PAYER_ACTION_SECONDS,
            );
            assert!(
                checked
                    .check_horizon(mandate.required_until - 1, mandate.payer_until + 1)
                    .is_ok()
            );
            assert!(
                checked
                    .check_horizon(mandate.required_until, mandate.payer_until + 1)
                    .is_err()
            );
            assert!(
                checked
                    .check_horizon(mandate.required_until - 1, mandate.payer_until)
                    .is_err()
            );
            assert!(verify_for_initial_term(&body, &signature, signer, crossed).is_err());
        }
    }

    #[test]
    fn signed_funding_scope_requires_exact_owner_context_selection_and_terms() {
        let terms = mandate();
        let (body, signature, signer) = sign(&terms);
        let checked = verify(&body, &signature, signer).unwrap();
        assert_eq!(checked.terms(), &terms);
        assert!(checked.check_horizon(1000, 4601).is_ok());
        assert!(checked.check_horizon(2799, 4601).is_ok());
        for (now, provider_ceiling) in [(999, 4601), (2800, 4601), (1100, 4600)] {
            assert!(checked.check_horizon(now, provider_ceiling).is_err());
        }
        let wrong_signer = SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes();
        assert!(verify(&body, &signature, wrong_signer).is_err());
        assert!(verify(&body, &[], signer).is_err());
        let mut altered = body.clone();
        altered[0] ^= 1;
        assert!(verify(&altered, &signature, signer).is_err());

        for change in [
            |row: &mut InitialFunding| row.selection[0] ^= 1,
            |row: &mut InitialFunding| row.installation[0] ^= 1,
            |row: &mut InitialFunding| row.p_owner[0] ^= 1,
            |row: &mut InitialFunding| row.p_original[0] ^= 1,
            |row: &mut InitialFunding| row.context[2][0] ^= 1,
            |row: &mut InitialFunding| row.q_destination = row.p_owner,
            |row: &mut InitialFunding| row.required_until += 1,
            |row: &mut InitialFunding| row.payer_until -= 1,
            |row: &mut InitialFunding| row.principal = 49,
            |row: &mut InitialFunding| row.fee = 2,
            |row: &mut InitialFunding| row.schema = "different purpose".into(),
        ] {
            let mut changed = terms.clone();
            change(&mut changed);
            let (body, signature, signer) = sign(&changed);
            assert!(verify(&body, &signature, signer).is_err());
        }
    }

    fn quote(terms: &InitialFunding) -> Quote {
        Quote {
            admission: None,
            reviewed_changes: None,
            quote_id: String::new(),
            legs: vec![QuoteLeg {
                payment: PaymentLeg {
                    root_hex: hex::encode(terms.q_root),
                    asset_hex: hex::encode(cec_nam::note::NATIVE),
                    amount: terms.principal,
                },
                bundle_id_hex: hex::encode(terms.q_bundle),
                policy_commitment_hex: hex::encode(terms.q_policy),
                bundle_generation: 1,
            }],
            sender_bundle_id_hex: hex::encode(terms.p_change_bundle),
            sender_policy_commitment_hex: hex::encode(terms.p_change_policy),
            sender_bundle_generation: 1,
            network_hex: hex::encode(CONTEXT.network),
            config_hex: hex::encode(CONTEXT.config),
            profile_hex: hex::encode(CONTEXT.profile),
            genesis_hex: hex::encode(CONTEXT.genesis),
            fee: terms.fee,
            memo: String::new(),
            request_id: None,
            valid_until: 1600,
            service_allowance: ServiceAllowance::Covered,
        }
    }

    fn request(terms: &InitialFunding) -> SendRequestData {
        SendRequestData {
            admission: None,
            command: [25; 32],
            local_command: [26; 16],
            legs: vec![SendLegData {
                asset: cec_nam::note::NATIVE,
                amount: terms.principal,
                recipient: RecipientData {
                    policy: vec![12; cec_crypto::pndr_contacts::BUNDLE_DELIVERY_GENERATION_OFFSET],
                    context: vec![],
                    key: vec![],
                    recovery_key: vec![],
                    until: terms.required_until,
                    directory: [0; 32],
                    arrangement: [0; 32],
                    receiving_policy: terms.q_policy,
                    recovery_locator: [0; 32],
                },
            }],
            supply: None,
            contribution: None,
            swap: None,
            reserve_only: false,
            sender_policy: b"retained sender change".to_vec(),
            change_context: vec![],
            sender_key: vec![],
            sender_recovery_key: vec![],
            changes: vec![],
            memo: vec![],
            fee: terms.fee,
            checked_at: 1100,
            sender_until: terms.payer_until,
            sender_directory: [0; 32],
            sender_arrangement: [0; 32],
            sender_receiving_policy: terms.p_change_policy,
            sender_recovery_locator: [0; 32],
            completion_reserve: 0,
        }
    }

    #[test]
    fn exact_native_review_and_saved_request_share_the_same_narrow_horizon() {
        let terms = mandate();
        let (body, signature, signer) = sign(&terms);
        let checked = verify(&body, &signature, signer).unwrap();
        let command = hex::encode(terms.original);
        let approved = quote(&terms);
        assert!(checked.check_confirm(&command, &approved, 1100).is_ok());
        let operation = WorkflowOperation {
            request_association: None,
            command: terms.original,
            intent: WorkflowIntent::Payment(approved.clone()),
            native_command: [25; 32],
        };
        assert_eq!(
            checked
                .effective_until(&request(&terms), &operation, 2799)
                .unwrap(),
            2800
        );
        let mut crossed = operation.clone();
        crossed.command[0] ^= 1;
        assert!(
            checked
                .effective_until(&request(&terms), &crossed, 1100)
                .is_err()
        );
        let mut reserved = operation.clone();
        reserved.intent = WorkflowIntent::ReservedPayment(approved.clone());
        assert!(
            checked
                .effective_until(&request(&terms), &reserved, 1100)
                .is_err()
        );
        assert!(
            checked
                .check_confirm(&"fe".repeat(16), &approved, 1100)
                .is_err()
        );
        assert!(checked.check_confirm(&command, &approved, 1600).is_err());
        assert!(
            checked
                .effective_until(&request(&terms), &operation, 2800)
                .is_err()
        );
        for change in [
            |row: &mut Quote| row.legs[0].payment.amount += 1,
            |row: &mut Quote| row.fee += 1,
            |row: &mut Quote| row.legs[0].payment.root_hex = "fa".repeat(32),
            |row: &mut Quote| row.legs[0].payment.asset_hex = "fb".repeat(32),
            |row: &mut Quote| row.legs[0].bundle_generation = 2,
            |row: &mut Quote| row.legs[0].bundle_id_hex = "fc".repeat(32),
            |row: &mut Quote| row.sender_bundle_id_hex = "fd".repeat(32),
            |row: &mut Quote| row.request_id = Some("fe".repeat(32)),
            |row: &mut Quote| row.valid_until = 4600,
        ] {
            let mut changed = approved.clone();
            change(&mut changed);
            assert!(checked.check_confirm(&command, &changed, 1100).is_err());
        }
        for change in [
            |row: &mut SendRequestData| row.command[0] ^= 1,
            |row: &mut SendRequestData| row.reserve_only = true,
            |row: &mut SendRequestData| row.fee += 1,
            |row: &mut SendRequestData| row.legs[0].amount += 1,
            |row: &mut SendRequestData| row.legs[0].asset = [30; 32],
            |row: &mut SendRequestData| row.legs[0].recipient.policy[0] ^= 1,
            |row: &mut SendRequestData| row.legs[0].recipient.until = 2799,
            |row: &mut SendRequestData| row.sender_until = 4599,
            |row: &mut SendRequestData| row.sender_policy[0] ^= 1,
        ] {
            let mut changed = request(&terms);
            change(&mut changed);
            assert!(checked.effective_until(&changed, &operation, 1100).is_err());
        }
    }
}
