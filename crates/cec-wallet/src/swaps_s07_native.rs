//! Fresh S07 fixture. Reuses native owner operations and actual genesis inputs.
//! Core fixture data schedules work; protected sole-owner state owns authority.
use super::*;
use crate::swap_owner::Command as Swap;

fn identity(root: &Path) -> Check {
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s07-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S07_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

impl Run {
    fn s07_trade_requests(&self, target: u64) -> Check {
        use cec_swap_btc::{
            bitcoin::{self, hashes::Hash as _},
            nam::SelectedLocalPolicy,
        };
        use cec_swap_core::nam_terms::*;
        use ed25519_dalek::SigningKey;
        need(
            self.swaps_s07_journey() && self.root.join("setup-result.json").is_file(),
            "S07_ORIGINAL_PROTECTED_SETUP",
        )?;
        let output = self.root.join("trade.json");
        need(!output.exists(), "S07_ORIGINAL_TERMS_ALREADY_SIGNED")?;
        let input: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/terms.json"), 16384)?),
            "S07_TERMS_SELECTION",
        )?;
        let core: Value = ck(
            serde_json::from_slice(&read(&self.root.join("core/setup.json"), 131072)?),
            "S07_INDEPENDENT_CORE_PREFLIGHT",
        )?;
        need(
            core["schema"] == "cec-swaps-s07-core-preflight-v1"
                && core["mocktime_used"] == false
                && core["trade_transactions"] == 0,
            "S07_REAL_PREFLIGHT_WITHOUT_TRADE",
        )?;
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
            "S07_OWNERS",
        )?;
        let carol = hash(owners["carol"].as_str().ok_or("S07_CAROL")?)?;
        let bob = hash(owners["bob"].as_str().ok_or("S07_BOB")?)?;
        let mut state = self.published(2, &self.config(2, target, false)?)?;
        let native = ck(
            crate::swap_owner::native_context(&state.view),
            "S07_ACTUAL_NATIVE_CONTEXT",
        )?;
        let asset = hash(input["asset_hex"].as_str().ok_or("S07_ASSET")?)?;
        let amount = input["principal_atoms"].as_u64().ok_or("S07_AMOUNT")?;
        let fee = input["fee"].as_u64().ok_or("S07_FEE")?;
        need(
            asset == cec_nam::note::NATIVE && amount == 40 && fee == 1,
            "S07_SELECTED_40_CEC_AND_SEPARATE_FEE",
        )?;
        drop(state);
        let genesis_inputs = self.s06_genesis_inputs(target)?;
        let now = u64::from_be_bytes(
            read(&self.root.join("clock"), 8)?
                .try_into()
                .map_err(|_| "S07_CLOCK")?,
        );
        let timing: Timing = ck(
            serde_json::from_value(input["timing"].clone()),
            "S07_PROSPECTIVE_TIMING",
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
            .ok_or("S07_EXTERNAL_AMOUNT")?
            .parse::<u128>()
            .map_err(|_| "S07_EXTERNAL_U128")?;
        let external_fee = input["external_fee_ceiling"]
            .as_str()
            .ok_or("S07_EXTERNAL_FEE")?
            .parse::<u128>()
            .map_err(|_| "S07_EXTERNAL_FEE_U128")?;
        let mut selected = core["policy"].clone();
        selected["escrow"] = json!({"hash":<[u8;32]>::from(Sha256::digest(&*secret)),
            "claim_key":core["actors"]["carol"]["pubkey"],
            "refund_key":core["actors"]["bob"]["pubkey"],
            "expiry":u32::try_from(timing.external_refund).map_err(|_| "S07_CLTV_RANGE")?});
        let policy: SelectedLocalPolicy =
            ck(serde_json::from_value(selected), "S07_SELECTED_CORE_POLICY")?;
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
            .block_hash()
            .to_byte_array();
        // The independently provisioned actor/policy selection precedes each
        // owner's approval and never comes from an incoming signed offer.
        for (owner, actor) in [(2, "carol"), (1, "bob")] {
            let source: PinnedFile = ck(
                serde_json::from_value(core["actors"][actor]["signer_key"].clone()),
                "S07_PREFLIGHT_KEY_PIN",
            )?;
            let key_path = self.owner(owner).join("swap-external-key");
            need(!key_path.exists(), "S07_OWNER_SIGNER_ONCE")?;
            let key = ck(source.private_bytes(32), "S07_PREFLIGHT_KEY_BYTES")?;
            need(key.len() == 32, "S07_SIGNER_LENGTH")?;
            ck(setup::write_new(&key_path, &key), "S07_RETAIN_OWNER_SIGNER")?;
            let selection = json!({"backend":"bitcoin","policy":policy,
                "signer_key":pin(&key_path)?});
            let path = self.owner(owner).join("swap-external-selection.json");
            need(!path.exists(), "S07_OWNER_SELECTION_ONCE")?;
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
                script_template: ck(policy.script_template(), "S07_CANONICAL_COMPLETE_SCRIPT")?,
            },
            external_atoms,
            external_minimum: external_atoms,
            native_identity: n.verifying_key().to_bytes(),
            external_identity: e.verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: bob,
                native_refund: carol,
                external_claim: ExternalDestination::BitcoinScript(
                    ck(policy.claim_script(), "S07_CAROL_PAYOUT")?.into_bytes(),
                ),
                external_refund: ExternalDestination::BitcoinScript(
                    ck(policy.refund_script(), "S07_BOB_PAYOUT")?.into_bytes(),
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
        ck(policy.check(&terms), "S07_MATCH_ACTUAL_SELECTED_POLICY")?;
        need(
            external_atoms == 1_000_000 && external_fee == 10_000,
            "S07_EXACT_BTC_PRINCIPAL_AND_CEILINGS",
        )?;
        // Both independently retained approval selections precede negotiation.
        let ne = ck(
            ExpectedTerms::new(
                &terms,
                Role::NativeContributor,
                n.verifying_key().to_bytes(),
            ),
            "S07_CAROL_EXPECTED",
        )?;
        let ee = ck(
            ExpectedTerms::new(
                &terms,
                Role::ExternalContributor,
                e.verifying_key().to_bytes(),
            ),
            "S07_BOB_EXPECTED",
        )?;
        let signed = ck(
            ck(
                SignedOffer::create(terms.clone(), &n, &ne, now),
                "S07_CAROL_OFFER",
            )?
            .countersign(&e, &ee, now),
            "S07_BOB_ACCEPT",
        )?;
        let agreement_b64 = cec_api::encode(&ck(signed.canonical(), "S07_CANONICAL_TERMS")?);
        for (owner, actor, expected) in [(2, "carol", ne), (1, "bob", ee)] {
            save(
                &self
                    .root
                    .join("requests")
                    .join(format!("approve-{actor}.json")),
                &json!({"schema":"cec-swaps-s07-command-v1","label":format!("approve-{actor}"),"owner":owner,
                    "operation":Swap::Approve {agreement_b64:agreement_b64.clone(),expected_b64:cec_api::encode(&expected.encode_private()),
                        role:expected.role(),identity_hex:hex::encode(expected.identity())},"drop_native_ack":false}),
            )?;
        }
        // Carol's original secret stays in Carol's private owner directory. Bob
        // learns it only through the external adapter's verified public witness.
        ck(
            setup::write_new(&self.owner(2).join("swap-secret"), &*secret),
            "S07_CAROL_SECRET",
        )?;
        save(
            &output,
            &json!({"schema":"cec-swaps-s07-selected-trade-v1","terms":terms,
            "terms_digest":hex::encode(ck(terms.digest(),"S07_DIGEST")?),"genesis_principal_and_fee_verified":true,"genesis_inputs":genesis_inputs}),
        )
    }
}

#[test]
#[ignore = "exact S07 controller, matching artifacts and actual native/Bitcoin Core services required"]
fn native_swaps_s07_phase() {
    let result = (|| -> Check {
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S07_ROOT").ok_or("S07_ROOT")?);
        need(
            cec_core::pndr_swaps_s07_binding::is_fixture_root(&root),
            "S07_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S07_PHASE").map_err(|_| "S07_PHASE")?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.swaps_s07_journey()
                && run.genesis.ledger().descriptor().swaps_s07_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S07_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 5,
            "S07_ACTUAL_PROFILE_AND_FIVE_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S07_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S07_HEIGHT")?;
        match phase.as_str() {
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "trade-requests" => run.s07_trade_requests(target),
            "command" => run.swaps_command(target),
            "snapshot" => run.swaps_snapshot(target),
            "transfer" => run.swaps_transfer(target),
            _ => Err("S07_UNKNOWN_PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S07_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S07_PHASE_FAILED");
    println!("SWAPS_S07_PHASE_PASS");
}
