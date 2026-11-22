//! Fresh S09 preparation. Actual protected owners own negotiation signatures.
//! Core fixture data schedules work; protected sole-owner state owns authority.
use super::*;

fn identity(root: &Path) -> Check {
    super::swaps_s09_resident::identity(root)?;
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s09-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S09_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

impl Run {
    /// This initial check owns the authenticated genesis and freshly audited
    /// stores. Bob must have no economic allocation, including nonliquid rights.
    pub(super) fn s09_genesis_inputs(&self, target: u64) -> Check<Value> {
        need(self.swaps_s09_journey(), "S09_GENESIS_SCOPE")?;
        let identities: Value = ck(
            serde_json::from_slice(&read(&self.root.join("identities.json"), 32768)?),
            "S09_IDENTITIES",
        )?;
        let bob = hash(
            identities["owners"]["bob"]
                .as_str()
                .ok_or("S09_BOB_OWNER")?,
        )?;
        let genesis = self.genesis.ledger().descriptor().nam_genesis();
        let partition = genesis.partition();
        need(
            genesis
                .allocations()
                .allocations()
                .iter()
                .all(|a| a.owner.bytes() != bob)
                && partition
                    .entitlements()
                    .iter()
                    .all(|a| a.owner.bytes() != bob)
                && partition
                    .pools()
                    .iter()
                    .all(|p| p.registration.financial_owner.bytes() != bob)
                && partition.locked().is_none_or(|l| l.owner.bytes() != bob),
            "S09_BOB_HAS_NO_ALLOCATION_BOND_STAKE_REWARD_RIGHT",
        )?;
        need(
            genesis.allocations().native().genesis_issued == cec_nam::supply::GENESIS_CEC
                && partition.totals().bonded == 4_000_000_000_000
                && partition.totals().locked == 45_000_000_000_000,
            "S09_UNCHANGED_GENESIS_ECONOMICS",
        )?;
        let mut selected = serde_json::Map::new();
        for (index, name, expected) in [
            (0, "alice", vec![1000]),
            (1, "bob", vec![]),
            (2, "carol", vec![30, 40]),
        ] {
            let mut owner = self.published(index, &self.config(index, target, false)?)?;
            need(
                owner.view.payment_count() == 0,
                "S09_NO_SETUP_NATIVE_PAYMENT",
            )?;
            let notes = ck(owner.wallet.store.nam_notes(None, 128), "S09_GENESIS_NOTES")?;
            if index == 1 {
                need(notes.is_empty(), "S09_BOB_NO_HIDDEN_INITIAL_NOTE")?;
            }
            let mut rows = Vec::new();
            for note in notes {
                let opening = ck(note.opening(), "S09_GENESIS_OPENING")?;
                if opening.asset != cec_nam::note::NATIVE {
                    continue;
                }
                need(
                    owner
                        .wallet
                        .pndr_eligible(&mut owner.view, note.nullifier)
                        .is_ok(),
                    "S09_INITIAL_NATIVE_NOTE_ELIGIBLE",
                )?;
                need(
                    genesis
                        .commitments()
                        .get(note.position as usize)
                        .map(|c| c.bytes())
                        == Some(note.commitment),
                    "S09_ORIGINAL_GENESIS_COMMITMENT",
                )?;
                rows.push((opening.amount, note.nullifier, note.commitment));
            }
            rows.sort();
            need(
                rows.iter().map(|r| r.0).collect::<Vec<_>>() == expected,
                "S09_ACTUAL_GENESIS_ALLOCATIONS",
            )?;
            selected.insert(name.into(), json!(rows.iter().map(|(amount,nf,cm)|
                json!({"amount":amount,"nullifier":hex::encode(nf),"commitment":hex::encode(cm)})).collect::<Vec<_>>()));
        }
        let mut result = Value::Object(selected);
        result["bob_no_allocation_or_staking_right"] = true.into();
        result["selected_initial_atoms"] = 1070.into();
        result["genesis_issued"] = genesis
            .allocations()
            .native()
            .genesis_issued
            .to_string()
            .into();
        Ok(result)
    }
    pub(super) fn s09_bootstrap_inputs(&self, target: u64) -> Check<Value> {
        let initial: Value = ck(
            serde_json::from_slice(&read(&self.root.join("trade.json"), 32768)?),
            "S09_INITIAL_INPUTS",
        )?;
        let transfer: Value = ck(
            serde_json::from_slice(&read(&self.root.join("results/bootstrap.json"), 32768)?),
            "S09_BOOTSTRAP_RESULT",
        )?;
        let transaction = hash(transfer["transaction"].as_str().ok_or("S09_BOOTSTRAP_TX")?)?;
        need(
            transfer["amount"] == 2 && transfer["fee"] == 1,
            "S09_BOOTSTRAP_EXACT_AMOUNT_FEE",
        )?;
        let mut result = json!({"transaction":hex::encode(transaction)});
        for (index, expected, field) in [
            (1, vec![2], "bob_received"),
            (2, vec![27, 40], "carol_change"),
        ] {
            let mut owner = self.published(index, &self.config(index, target, false)?)?;
            if index == 2 {
                let required = hash(
                    initial["genesis_inputs"]["carol"][0]["nullifier"]
                        .as_str()
                        .ok_or("S09_GENESIS30_NULLIFIER")?,
                )?;
                let capture =
                    self.s09_capture_transfer(&mut owner, "bootstrap", &transfer, required, 2, 1)?;
                save(
                    &self.root.join("results/bootstrap-inputs-selection.json"),
                    &capture,
                )?;
            }
            let mut amounts = Vec::new();
            let mut received = None;
            for note in ck(
                owner.wallet.store.nam_notes(None, 128),
                "S09_BOOTSTRAP_NOTES",
            )? {
                let opening = ck(note.opening(), "S09_BOOTSTRAP_OPENING")?;
                if opening.asset != cec_nam::note::NATIVE
                    || owner
                        .wallet
                        .pndr_eligible(&mut owner.view, note.nullifier)
                        .is_err()
                {
                    continue;
                }
                amounts.push(opening.amount);
                if note.origin == transaction {
                    need(
                        received.is_none() && opening.amount == if index == 1 { 2 } else { 27 },
                        "S09_BOOTSTRAP_OUTPUT_SHAPE",
                    )?;
                    received = Some(
                        json!({"amount":opening.amount,"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),"transaction":hex::encode(note.origin),"output_index":note.output_index,"eligible":true}),
                    );
                } else if index == 2 {
                    need(
                        opening.amount == 40
                            && hex::encode(note.nullifier)
                                == initial["genesis_inputs"]["carol"][1]["nullifier"],
                        "S09_ORIGINAL40_UNTOUCHED",
                    )?;
                }
            }
            amounts.sort();
            need(amounts == expected, "S09_BOOTSTRAP_ALL_ELIGIBLE_BALANCES")?;
            result[field] = received.ok_or("S09_BOOTSTRAP_ACTUAL_PROTECTED_INTAKE")?;
        }
        Ok(result)
    }
    fn s09_capture_transfer(
        &self,
        owner: &mut Owner,
        label: &str,
        result: &Value,
        required: Id,
        amount: u64,
        fee: u64,
    ) -> Check<Value> {
        let command: [u8; 16] = ck(
            hex::decode(result["command"].as_str().ok_or("S09_TRANSFER_COMMAND")?),
            "S09_TRANSFER_COMMAND",
        )?
        .try_into()
        .map_err(|_| "S09_TRANSFER_COMMAND")?;
        let tx = hash(result["transaction"].as_str().ok_or("S09_TRANSFER_TX")?)?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "S09_TRANSFER_WORKFLOW",
        )?
        .ok_or("S09_TRANSFER_WORKFLOW")?;
        let intent = ck(
            owner.wallet.store.intent_data(&operation.native_command),
            "S09_TRANSFER_INTENT",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "S09_TRANSFER_OUTBOX",
        )?
        .ok_or("S09_TRANSFER_OUTBOX")?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&outbox.bytes),
            "S09_TRANSFER_CANDIDATE",
        )?;
        need(
            result["amount"] == amount
                && result["fee"] == fee
                && candidate.body.fee == fee
                && operation.delivery().fee == fee
                && operation.delivery().payments().len() == 1
                && operation.delivery().payments()[0].amount == amount
                && intent.inputs == vec![required]
                && candidate
                    .body
                    .nullifiers
                    .iter()
                    .map(|n| n.bytes())
                    .collect::<Vec<_>>()
                    == intent.inputs
                && outbox.tx == tx
                && ck(candidate.identity(), "S09_TRANSFER_CANDIDATE_ID")? == tx,
            "S09_ACTUAL_ORDINARY_TRANSFER_SOLE_EXACT_INPUT",
        )?;
        if self.swaps_s18_journey() {
            let payments = operation.delivery().payments();
            need(
                matches!(&candidate.body.kind, cec_nam::operation::Kind::Transfer)
                    && candidate.body.outputs.len() == 1
                    && outbox.outputs.len() == 1
                    && payments[0].asset_hex == hex::encode(cec_nam::note::NATIVE)
                    && payments[0].root_hex == self.card(0, false)?.0,
                "S18_EXACT_PAYOUT_ONWARD_TO_ALICE_NO_CHANGE",
            )?;
        }
        Ok(
            json!({"label":label,"inputs":[hex::encode(required)],"command":hex::encode(command),"native_command":hex::encode(operation.native_command),"transaction":hex::encode(tx),"amount":amount,"fee":fee,"candidate_sha256":hex::encode(Sha256::digest(&outbox.bytes))}),
        )
    }
    pub(super) fn s09_onward_inputs(&self, target: u64) -> Check<Value> {
        let result: Value = ck(
            serde_json::from_slice(&read(&self.root.join("results/onward.json"), 32768)?),
            "S09_ONWARD_RESULT",
        )?;
        let claim: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("results/native-claim-financial.json"),
                32768,
            )?),
            "S09_ORIGINAL_CLAIM_CAPTURE",
        )?;
        let selection: Value = ck(
            serde_json::from_slice(&read(&self.root.join("trade.json"), 32768)?),
            "S09_ORIGINAL_TRADE_SELECTION",
        )?;
        self.swaps_claim_onward_inputs(
            target,
            &result,
            &claim,
            hash(
                selection["terms_digest"]
                    .as_str()
                    .ok_or("S09_ORIGINAL_TERMS_DIGEST")?,
            )?,
            1,
            None,
        )
    }
    /// Common authenticated native closure, with independently selected Terms
    /// and exact fixture fee change supplied by the owning S09/S18 adapter.
    pub(super) fn swaps_claim_onward_inputs(
        &self,
        target: u64,
        result: &Value,
        claim: &Value,
        expected_terms: Id,
        expected_fee_change: u64,
        expected_owner: Option<Id>,
    ) -> Check<Value> {
        let command: [u8; 16] = ck(
            hex::decode(
                claim["command_id"]
                    .as_str()
                    .ok_or("S09_ORIGINAL_CLAIM_COMMAND")?,
            ),
            "S09_ORIGINAL_CLAIM_COMMAND",
        )?
        .try_into()
        .map_err(|_| "S09_ORIGINAL_CLAIM_COMMAND")?;
        let mut owner = self.published(1, &self.config(1, target, false)?)?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "S09_ORIGINAL_CLAIM_OPERATION",
        )?
        .ok_or("S09_ORIGINAL_CLAIM_OPERATION")?;
        let approval = operation.swap().ok_or("S09_ORIGINAL_CLAIM_APPROVAL")?;
        let trade = ck(
            owner.wallet.store.swap_trade(&approval.trade),
            "S09_ORIGINAL_CLAIM_TRADE",
        )?;
        let signed = ck(
            cec_swap_core::nam_terms::SignedTerms::from_canonical(&ck(
                cec_api::decode(&trade.agreement, 65536),
                "S09_ORIGINAL_CLAIM_AGREEMENT",
            )?),
            "S09_ORIGINAL_CLAIM_AGREEMENT",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "S09_ORIGINAL_CLAIM_OUTBOX",
        )?
        .ok_or("S09_ORIGINAL_CLAIM_OUTBOX")?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&outbox.bytes),
            "S09_ORIGINAL_CLAIM_CANDIDATE",
        )?;
        let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
            return Err("S09_ORIGINAL_CLAIM_NOT_SWAP".into());
        };
        let statement = ck(
            cec_nam::swap::Statement::decode(statement),
            "S09_ORIGINAL_CLAIM_STATEMENT",
        )?;
        let terms = &signed.offer.terms;
        need(
            approval.branch == 2
                && approval.fee == 1
                && (self.swaps_s18_journey() || trade.s09_origin.is_some())
                && expected_owner.is_none_or(|owner| owner == trade.owner)
                && terms.native_asset == cec_nam::note::NATIVE
                && terms.native_atoms == 40
                && terms.beneficiaries.native_claim == trade.owner
                && ck(signed.verify(), "S09_ORIGINAL_CLAIM_SIGNATURES")? == expected_terms
                && ck(terms.digest(), "S09_ORIGINAL_CLAIM_TERMS_DIGEST")? == expected_terms
                && statement.branch == cec_nam::swap::Branch::Claim
                && statement.escrow.bytes() == trade.escrow
                && statement.consumption.bytes() == trade.consumption
                && claim["branch"] == 2
                && claim["fee"] == 1
                && claim["native_command"] == hex::encode(operation.native_command)
                && claim["trade_id"] == hex::encode(approval.trade)
                && claim["transaction"] == hex::encode(outbox.tx)
                && claim["candidate_sha256"] == hex::encode(Sha256::digest(&outbox.bytes))
                && ck(candidate.identity(), "S09_ORIGINAL_CLAIM_CANDIDATE_ID")? == outbox.tx,
            "S09_ORIGINAL_SELECTED_CLAIM_BINDING",
        )?;
        if self.swaps_s18_journey() {
            need(
                candidate.body.outputs.len() == 2 && outbox.outputs.len() == 2,
                "S18_EXACT_CLAIM_PAYOUT_AND_FEE_CHANGE",
            )?;
        }
        let payout_commitment = candidate
            .body
            .outputs
            .first()
            .ok_or("S09_ORIGINAL_CLAIM_OUTPUT0")?
            .bytes();
        let onward_tx = hash(
            result["transaction"]
                .as_str()
                .ok_or("S09_ONWARD_TRANSACTION")?,
        )?;
        let mut unspent = Vec::new();
        let mut payout = None;
        let mut retained_change = None;
        for note in ck(
            owner.wallet.store.nam_notes(None, 128),
            "S09_FINAL_BOB_NOTES",
        )? {
            let opening = ck(note.opening(), "S09_FINAL_BOB_OPENING")?;
            if opening.asset != cec_nam::note::NATIVE {
                continue;
            }
            let eligible = owner
                .wallet
                .pndr_eligible(&mut owner.view, note.nullifier)
                .is_ok();
            if note.origin == outbox.tx && note.output_index == 0 {
                need(
                    payout.is_none()
                        && opening.amount == 40
                        && opening.owner.bytes() == trade.owner
                        && note.commitment == payout_commitment
                        && !eligible
                        && ck(
                            owner.view.spend(&note.nullifier),
                            "S09_ORIGINAL_PAYOUT_SPENDER",
                        )? == Some(onward_tx),
                    "S09_EXACT_ORIGINAL_CLAIM_PAYOUT_ONWARD_SPENT",
                )?;
                payout = Some((
                    note.nullifier,
                    json!({"nullifier":hex::encode(note.nullifier),
                    "commitment":hex::encode(note.commitment),"transaction":hex::encode(note.origin),
                    "output_index":note.output_index,"amount":opening.amount,"spent_by":hex::encode(onward_tx)}),
                ));
            }
            if eligible {
                need(
                    note.origin == outbox.tx
                        && note.output_index == 1
                        && opening.amount == expected_fee_change,
                    "S09_ORIGINAL_CLAIM_CHANGE1_UNSPENT",
                )?;
                if self.swaps_s18_journey() {
                    need(
                        opening.owner.bytes() == trade.owner
                            && candidate.body.outputs.get(1).map(|cm| cm.bytes())
                                == Some(note.commitment),
                        "S18_ORIGINAL_BOB_FEE_CHANGE_COMMITMENT",
                    )?;
                    retained_change = Some(json!({"nullifier":hex::encode(note.nullifier),
                        "commitment":hex::encode(note.commitment),"transaction":hex::encode(note.origin),
                        "output_index":note.output_index,"amount":opening.amount,"eligible":true}));
                }
                unspent.push(opening.amount);
            }
        }
        need(
            unspent == vec![expected_fee_change],
            "S09_BOB_EXACT_FEE_CHANGE_UNSPENT",
        )?;
        let (required, original_payout) = payout.ok_or("S09_ORIGINAL_CLAIM_PAYOUT_NOTE")?;
        let mut capture =
            self.s09_capture_transfer(&mut owner, "onward", &result, required, 39, 1)?;
        capture["original_payout"] = original_payout;
        capture["original_claim_command"] = hex::encode(command).into();
        if self.swaps_s18_journey() {
            capture["retained_fee_change"] =
                retained_change.ok_or("S18_ORIGINAL_FEE_CHANGE_NOTE")?;
        }
        Ok(capture)
    }
    pub(super) fn s09_trade_requests(&self, target: u64) -> Check {
        use cec_swap_btc::{
            bitcoin::{self, hashes::Hash as _},
            nam::SelectedLocalPolicy,
        };
        use cec_swap_core::nam_terms::*;
        need(
            self.protected_swaps_journey() && self.root.join("setup-result.json").is_file(),
            "S09_ORIGINAL_PROTECTED_SETUP",
        )?;
        let output = self.root.join("trade.json");
        need(!output.exists(), "S09_ORIGINAL_TERMS_ALREADY_SIGNED")?;
        let input: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/terms.json"), 16384)?),
            "S09_TERMS_SELECTION",
        )?;
        let core: Value = ck(
            serde_json::from_slice(&read(&self.root.join("core/setup.json"), 131072)?),
            "S09_INDEPENDENT_CORE_PREFLIGHT",
        )?;
        need(
            core["schema"]
                == (if self.swaps_s18_journey() {
                    "cec-swaps-s18-core-preflight-v1"
                } else {
                    "cec-swaps-s09-core-preflight-v1"
                })
                && core["mocktime_used"] == false
                && core["trade_transactions"] == 0,
            "S09_REAL_PREFLIGHT_WITHOUT_TRADE",
        )?;
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
            "S09_OWNERS",
        )?;
        let carol = hash(owners["carol"].as_str().ok_or("S09_CAROL")?)?;
        let bob = hash(owners["bob"].as_str().ok_or("S09_BOB")?)?;
        let mut state = self.published(2, &self.config(2, target, false)?)?;
        let native = ck(
            crate::swap_owner::native_context(&state.view),
            "S09_ACTUAL_NATIVE_CONTEXT",
        )?;
        let asset = hash(input["asset_hex"].as_str().ok_or("S09_ASSET")?)?;
        let amount = input["principal_atoms"].as_u64().ok_or("S09_AMOUNT")?;
        let fee = input["fee"].as_u64().ok_or("S09_FEE")?;
        need(
            asset == cec_nam::note::NATIVE && amount == 40 && fee == 1,
            "S09_SELECTED_40_CEC_AND_SEPARATE_FEE",
        )?;
        drop(state);
        let genesis_inputs = if self.swaps_s18_journey() {
            self.s18_genesis_inputs(target)?
        } else {
            self.s09_genesis_inputs(target)?
        };
        let timing: Timing = ck(
            serde_json::from_value(input["timing"].clone()),
            "S09_PROSPECTIVE_TIMING",
        )?;
        // Negotiation identities are exported by their own protected resident
        // owners; this helper never creates, reads or signs with either key.
        let native_identity = hash(
            input["native_identity_hex"]
                .as_str()
                .ok_or("S09_ACTUAL_CAROL_IDENTITY")?,
        )?;
        let external_identity = hash(
            input["external_identity_hex"]
                .as_str()
                .ok_or("S09_ACTUAL_BOB_IDENTITY")?,
        )?;
        ck(cec_nam::supply::key(native_identity), "S09_NATIVE_IDENTITY")?;
        ck(
            cec_nam::supply::key(external_identity),
            "S09_EXTERNAL_IDENTITY",
        )?;
        need(
            native_identity != external_identity,
            "S09_INDEPENDENT_NEGOTIATION_IDENTITIES",
        )?;
        let mut secret = zeroize::Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut *secret);
        OsRng.fill_bytes(&mut nonce);
        let external_atoms = input["external_atoms"]
            .as_str()
            .ok_or("S09_EXTERNAL_AMOUNT")?
            .parse::<u128>()
            .map_err(|_| "S09_EXTERNAL_U128")?;
        let external_fee = input["external_fee_ceiling"]
            .as_str()
            .ok_or("S09_EXTERNAL_FEE")?
            .parse::<u128>()
            .map_err(|_| "S09_EXTERNAL_FEE_U128")?;
        let mut selected = core["policy"].clone();
        selected["escrow"] = json!({"hash":<[u8;32]>::from(Sha256::digest(&*secret)),
            "claim_key":core["actors"]["carol"]["pubkey"],
            "refund_key":core["actors"]["bob"]["pubkey"],
            "expiry":u32::try_from(timing.external_refund).map_err(|_| "S09_CLTV_RANGE")?});
        let policy: SelectedLocalPolicy =
            ck(serde_json::from_value(selected), "S09_SELECTED_CORE_POLICY")?;
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
            .block_hash()
            .to_byte_array();
        // The independently provisioned actor/policy selection precedes each
        // owner's approval and never comes from an incoming signed offer.
        let protected_policy = if self.is_w21_swap_fixture() {
            let accounts: Value = ck(
                serde_json::from_slice(&read(&self.root.join("s09-external-accounts.json"), 8192)?),
                "W21_S09_SELECTED_BITCOIN_ACCOUNTS",
            )?;
            need(
                accounts["schema"] == "cec-wallet-w21-s09-selected-bitcoin-accounts-v1",
                "W21_S09_SELECTED_BITCOIN_ACCOUNT_SCHEMA",
            )?;
            for (owner, actor) in [(2, "carol"), (1, "bob")] {
                let key = accounts["actors"][actor]["pubkey"]
                    .as_str()
                    .ok_or("W21_S09_SELECTED_BITCOIN_PUBKEY")?;
                need(
                    core["actors"][actor]["pubkey"] == key
                        && core["actors"][actor].get("signer_key").is_none()
                        && !self.owner(owner).join("swap-external-key").exists()
                        && !self
                            .owner(owner)
                            .join("swap-external-selection.json")
                            .exists(),
                    "W21_S09_GENUINE_S07_KEY_PROVISIONING",
                )?;
            }
            let funding: cec_swap_btc::FundingCoin = ck(
                serde_json::from_value(core["coins"]["bob_funding"].clone()),
                "W21_S09_BITCOIN_FUNDING_COIN",
            )?;
            let funding_fee_sats = core["fee_satoshis"]["Fund"]
                .as_u64()
                .ok_or("W21_S09_BITCOIN_FUNDING_FEE")?;
            let path = self.root.join("w21-s09-bitcoin-policy.json");
            save(
                &path,
                &crate::native_session::swap_custody::SelectedBitcoinPolicy {
                    policy: policy.clone(),
                    funding_input: funding.outpoint(),
                    funding_fee_sats,
                },
            )?;
            Some(pin(&path)?)
        } else {
            for (owner, actor) in [(2, "carol"), (1, "bob")] {
                let source: PinnedFile = ck(
                    serde_json::from_value(core["actors"][actor]["signer_key"].clone()),
                    "S09_PREFLIGHT_KEY_PIN",
                )?;
                let key_path = self.owner(owner).join("swap-external-key");
                need(!key_path.exists(), "S09_OWNER_SIGNER_ONCE")?;
                let key = ck(source.private_bytes(32), "S09_PREFLIGHT_KEY_BYTES")?;
                need(key.len() == 32, "S09_SIGNER_LENGTH")?;
                let key_pin = self.s09_retain_private(owner, "swap-external-key", &key, 32)?;
                let selection = json!({"backend":"bitcoin","policy":policy,
                    "signer_key":key_pin});
                let path = self.owner(owner).join("swap-external-selection.json");
                need(!path.exists(), "S09_OWNER_SELECTION_ONCE")?;
                let bytes = ck(serde_json::to_vec(&selection), "S09_PRIVATE_POLICY_CODEC")?;
                self.s09_retain_private(owner, "swap-external-selection.json", &bytes, 32768)?;
            }
            None
        };
        let terms = Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: native,
            native_asset: asset,
            native_atoms: amount,
            external: External::Bitcoin {
                genesis,
                script_template: ck(policy.script_template(), "S09_CANONICAL_COMPLETE_SCRIPT")?,
            },
            external_atoms,
            external_minimum: external_atoms,
            native_identity: native_identity,
            external_identity: external_identity,
            beneficiaries: Beneficiaries {
                native_claim: bob,
                native_refund: carol,
                external_claim: ExternalDestination::BitcoinScript(
                    ck(policy.claim_script(), "S09_CAROL_PAYOUT")?.into_bytes(),
                ),
                external_refund: ExternalDestination::BitcoinScript(
                    ck(policy.refund_script(), "S09_BOB_PAYOUT")?.into_bytes(),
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
        ck(policy.check(&terms), "S09_MATCH_ACTUAL_SELECTED_POLICY")?;
        need(
            external_atoms == 1_000_000 && external_fee == 10_000,
            "S09_EXACT_BTC_PRINCIPAL_AND_CEILINGS",
        )?;
        // Both independently retained approval selections precede negotiation.
        let ne = ck(
            ExpectedTerms::new(&terms, Role::NativeContributor, native_identity),
            "S09_CAROL_EXPECTED",
        )?;
        let ee = ck(
            ExpectedTerms::new(&terms, Role::ExternalContributor, external_identity),
            "S09_BOB_EXPECTED",
        )?;
        // These private independent expectations precede Propose/Accept.
        // The real owner commands perform every negotiation signature.
        for (actor, expected) in [("carol", ne), ("bob", ee)] {
            save(
                &self
                    .root
                    .join("requests")
                    .join(format!("expected-{actor}.json")),
                &json!({"expected_b64":cec_api::encode(&expected.encode_private()),
                    "role":expected.role(), "identity_hex":hex::encode(expected.identity())}),
            )?;
        }
        // Carol's original secret stays in Carol's private owner directory. Bob
        // learns it only through the external adapter's verified public witness.
        self.s09_retain_private(2, "swap-secret", &*secret, 32)?;
        let mut selected = json!({"schema":if self.swaps_s18_journey(){"cec-swaps-s18-selected-trade-v1"}else{"cec-swaps-s09-selected-trade-v1"},"terms":terms,
            "terms_digest":hex::encode(ck(terms.digest(),"S09_DIGEST")?),"terms_b64":cec_api::encode(&ck(terms.canonical(),"S09_PRIVATE_TERMS_BYTES")?),"genesis_principal_and_fee_verified":true,"genesis_inputs":genesis_inputs});
        if let Some(policy) = protected_policy {
            selected["w21_s09_bitcoin_policy"] = json!(policy);
        }
        save(&output, &selected)
    }
}

#[test]
#[ignore = "exact S09 controller, matching artifacts and actual native/Bitcoin Core services required"]
fn native_swaps_s09_phase() {
    let result = (|| -> Check {
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S09_ROOT").ok_or("S09_ROOT")?);
        need(
            cec_core::pndr_swaps_s09_binding::is_fixture_root(&root),
            "S09_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S09_PHASE").map_err(|_| "S09_PHASE")?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.swaps_s09_journey()
                && run.genesis.ledger().descriptor().swaps_s09_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S09_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 5,
            "S09_ACTUAL_PROFILE_AND_FIVE_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S09_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S09_HEIGHT")?;
        match phase.as_str() {
            "native-context" => save(
                &root.join("native-context.json"),
                &ck(
                    crate::swap_owner::native_context_for_descriptor(
                        run.genesis.ledger().descriptor(),
                    ),
                    "S09_NATIVE_CONTEXT",
                )?,
            ),
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "trade-requests" => run.s09_trade_requests(target),
            "genesis-inputs" => save(
                &root.join("genesis-inputs.json"),
                &run.s09_genesis_inputs(target)?,
            ),
            "onward-inputs" => save(
                &root.join("results/onward-inputs.json"),
                &run.s09_onward_inputs(target)?,
            ),
            "bootstrap-inputs" => save(
                &root.join("results/bootstrap-inputs.json"),
                &run.s09_bootstrap_inputs(target)?,
            ),
            "capture-command" => {
                let path = PathBuf::from(
                    std::env::var_os("CEC_SWAPS_S09_REQUEST").ok_or("S09_CAPTURE_REQUEST")?,
                );
                let request: Value = ck(
                    serde_json::from_slice(&read(&path, 65536)?),
                    "S09_CAPTURE_REQUEST",
                )?;
                let label = request["label"].as_str().ok_or("S09_CAPTURE_LABEL")?;
                let owner = request["owner"]
                    .as_u64()
                    .filter(|n| *n < 3)
                    .ok_or("S09_CAPTURE_OWNER")? as usize;
                need(
                    path == root.join("requests").join(format!("{label}.json"))
                        && request["schema"] == "cec-swaps-s09-capture-v1",
                    "S09_CAPTURE_SCOPE",
                )?;
                run.swaps_command_capture(
                    owner,
                    target,
                    label,
                    request["command"].as_str().ok_or("S09_CAPTURE_COMMAND")?,
                    request.get("native_observation"),
                )
            }
            "command" | "transfer" => Err("S09_REQUIRES_RESIDENT_PROTECTED_COMMAND".into()),
            "snapshot" => run.swaps_snapshot(target),
            _ => super::swaps_s09_resident::dispatch(&run, &phase, target),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S09_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S09_PHASE_FAILED");
    println!("SWAPS_S09_PHASE_PASS");
}
