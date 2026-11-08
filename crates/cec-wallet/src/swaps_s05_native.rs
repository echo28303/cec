//! S05 fixture: current signed terms, the real owner and independently selected
//! local EVM. JSON results schedule work; they never supply funding authority.
use super::*;
use crate::swap_owner::Command as Swap;

fn identity(root: &Path) -> Check {
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s05-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S05_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

impl Run {
    fn s05_original_claim_query(&self, target: u64) -> Check {
        let name = "native-claim-original-query";
        let output = self.root.join("results").join(format!("{name}.json"));
        need(
            self.s05_journey() && !output.exists(),
            "S05_ORIGINAL_QUERY_ONCE",
        )?;
        let command_id = "08f3f999ac683faf46af2490cac9571e";
        need(
            read(&self.root.join("requests/native-claim.retained"), 64)? == command_id.as_bytes(),
            "S05_ORIGINAL_CLAIM_ID",
        )?;
        let original: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/native-claim.json"), 65536)?),
            "S05_ORIGINAL_CLAIM_REQUEST",
        )?;
        need(
            original["owner"] == 1
                && original["operation"]["op"] == "protective_claim"
                && original["operation"]["command_id"] == command_id,
            "S05_ORIGINAL_CLAIM_REQUEST",
        )?;
        let deadline = fees::phase_deadline()?;
        let config = self.config(1, target, true)?;
        {
            let services = self.services(&config)?;
            let mut state = self.published_until(1, &config, Some(deadline))?;
            ck(
                services.refresh_swaps_history(&mut state.wallet, &mut state.view, deadline),
                "S05_ORIGINAL_QUERY_FRESH_HISTORY",
            )?;
        }
        let actor_label = self.unused_label("s05-native-claim-original-query")?;
        let response = self.actor_until(1, target, true, &actor_label, Some(deadline), None, |client, _| {
            let retained = ck(client.load(command_id), "S05_ORIGINAL_QUERY_RETAINED")?;
            need(retained.local_request_id() == command_id, "S05_ORIGINAL_QUERY_BINDING")?;
            let response = ck(client.query_original(&retained), "S05_ORIGINAL_QUERY")?;
            Ok(json!({"schema":"cec-swaps-s05-original-claim-query-v1",
                "local_request_id": retained.local_request_id(), "request_sha256":retained.request_sha256_hex(),
                "response":response}))
        })?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{actor_label}-actor.json")),
                16384,
            )?),
            "S05_ORIGINAL_QUERY_REPORT",
        )?;
        need(
            report["outcome"] == "stopped"
                && report["terminal_error"].is_null()
                && report["proof_jobs_started"] == 0
                && report["network_jobs_started"] == 0
                && report["worker_failures"] == 0,
            "S05_ORIGINAL_QUERY_HEALTHY_ZERO_JOBS",
        )?;
        save(&output, &response)?;
        self.swaps_command_capture(1, target, name, command_id, None)
    }

    fn s05_trade_requests(&self, target: u64) -> Check {
        use cec_swap_base::nam::SelectedLocalPolicy;
        use cec_swap_core::nam_terms::*;
        use ed25519_dalek::SigningKey;
        need(
            self.s05_journey() && self.root.join("setup-result.json").is_file(),
            "S05_ORIGINAL_PROTECTED_SETUP",
        )?;
        let output = self.root.join("trade.json");
        need(!output.exists(), "S05_ORIGINAL_TERMS_ALREADY_SIGNED")?;
        let input: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/terms.json"), 16384)?),
            "S05_TERMS_SELECTION",
        )?;
        let selection: Value = ck(
            serde_json::from_slice(&read(
                &self.owner(0).join("swap-external-selection.json"),
                16384,
            )?),
            "S05_EXTERNAL_SELECTION",
        )?;
        let policy: SelectedLocalPolicy = ck(
            serde_json::from_value(selection["policy"].clone()),
            "S05_SELECTED_POLICY",
        )?;
        let deployment: Value = ck(
            serde_json::from_slice(&read(&self.root.join("evm/deployment.json"), 65536)?),
            "S05_DEPLOYMENT",
        )?;
        let address = |actor: &str| -> Check<[u8; 20]> {
            ck(
                hex::decode(
                    deployment["roles"][actor]
                        .as_str()
                        .ok_or("S05_EXTERNAL_ACTOR")?
                        .trim_start_matches("0x"),
                ),
                "S05_EXTERNAL_ADDRESS",
            )?
            .try_into()
            .map_err(|_| "S05_EXTERNAL_ADDRESS".into())
        };
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
            "S05_OWNERS",
        )?;
        let alice = hash(owners["alice"].as_str().ok_or("S05_ALICE")?)?;
        let bob = hash(owners["bob"].as_str().ok_or("S05_BOB")?)?;
        let mut state = self.published(0, &self.config(0, target, false)?)?;
        let native = ck(
            crate::swap_owner::native_context(&state.view),
            "S05_ACTUAL_NATIVE_CONTEXT",
        )?;
        // Authenticate actual generated holdings before choosing the principal
        // and separate fee route. These allocations are setup, never delivery.
        let notes = ck(state.wallet.store.nam_notes(None, 128), "S05_GENESIS_NOTES")?;
        let asset = hash(input["asset_hex"].as_str().ok_or("S05_ASSET")?)?;
        let amount = input["principal_atoms"]
            .as_u64()
            .filter(|v| *v > 0)
            .ok_or("S05_AMOUNT")?;
        let fee = input["fee"].as_u64().filter(|v| *v > 0).ok_or("S05_FEE")?;
        let mut principal = false;
        let mut fee_note = false;
        for note in notes {
            if state
                .wallet
                .pndr_eligible(&mut state.view, note.nullifier)
                .is_err()
            {
                continue;
            }
            let opening = ck(note.opening(), "S05_GENESIS_OPENING")?;
            principal |= opening.asset == asset && opening.amount >= amount;
            fee_note |= opening.asset == cec_nam::note::NATIVE
                && opening.amount >= fee.checked_mul(2).ok_or("S05_FEES")?;
        }
        need(
            asset != [0; 32] && principal && fee_note,
            "S05_ACTUAL_GENESIS_PRINCIPAL_AND_FEE_NOTES",
        )?;
        let now = u64::from_be_bytes(
            read(&self.root.join("clock"), 8)?
                .try_into()
                .map_err(|_| "S05_CLOCK")?,
        );
        let timing: Timing = ck(
            serde_json::from_value(input["timing"].clone()),
            "S05_PROSPECTIVE_TIMING",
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
            .ok_or("S05_EXTERNAL_AMOUNT")?
            .parse::<u128>()
            .map_err(|_| "S05_EXTERNAL_U128")?;
        let external_fee = input["external_fee_ceiling"]
            .as_str()
            .ok_or("S05_EXTERNAL_FEE")?
            .parse::<u128>()
            .map_err(|_| "S05_EXTERNAL_FEE_U128")?;
        let terms = Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: native,
            native_asset: asset,
            native_atoms: amount,
            external: External::Evm {
                chain_id: 31337,
                genesis: policy.genesis,
                asset: EvmAsset::Erc20 {
                    token: policy.token,
                    code_hash: policy.token_code_hash,
                    implementation: TokenImplementation::Direct {},
                },
                escrow: policy.escrow,
                escrow_code_hash: policy.escrow_code_hash,
                template: SelectedLocalPolicy::template(),
            },
            external_atoms,
            external_minimum: external_atoms,
            native_identity: n.verifying_key().to_bytes(),
            external_identity: e.verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: bob,
                native_refund: alice,
                external_claim: ExternalDestination::EvmAddress(address("alice")?),
                external_refund: ExternalDestination::EvmAddress(address("bob")?),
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
            execution_policy: SelectedLocalPolicy::execution_digest(),
            finality_policy: policy.finality().digest(31337),
            asset_behavior_policy: SelectedLocalPolicy::asset_behavior_digest(),
        };
        // Both independently retained approval selections precede negotiation.
        let ne = ck(
            ExpectedTerms::new(
                &terms,
                Role::NativeContributor,
                n.verifying_key().to_bytes(),
            ),
            "S05_ALICE_EXPECTED",
        )?;
        let ee = ck(
            ExpectedTerms::new(
                &terms,
                Role::ExternalContributor,
                e.verifying_key().to_bytes(),
            ),
            "S05_BOB_EXPECTED",
        )?;
        let signed = ck(
            ck(
                SignedOffer::create(terms.clone(), &n, &ne, now),
                "S05_ALICE_OFFER",
            )?
            .countersign(&e, &ee, now),
            "S05_BOB_ACCEPT",
        )?;
        let agreement_b64 = cec_api::encode(&ck(signed.canonical(), "S05_CANONICAL_TERMS")?);
        for (owner, actor, expected) in [(0, "alice", ne), (1, "bob", ee)] {
            save(
                &self
                    .root
                    .join("requests")
                    .join(format!("approve-{actor}.json")),
                &json!({"schema":"cec-swaps-s05-command-v1","label":format!("approve-{actor}"),"owner":owner,
                    "operation":Swap::Approve {agreement_b64:agreement_b64.clone(),expected_b64:cec_api::encode(&expected.encode_private()),
                        role:expected.role(),identity_hex:hex::encode(expected.identity())},"drop_native_ack":false}),
            )?;
        }
        // Alice's original secret stays in Alice's private owner directory. Bob
        // learns it only through the external adapter's fetched public calldata.
        ck(
            setup::write_new(&self.owner(0).join("swap-secret"), &*secret),
            "S05_ALICE_SECRET",
        )?;
        save(
            &output,
            &json!({"schema":"cec-swaps-s05-selected-trade-v1","terms":terms,
            "terms_digest":hex::encode(ck(terms.digest(),"S05_DIGEST")?),"genesis_principal_and_fee_verified":true}),
        )
    }
}

#[test]
#[ignore = "exact S05 controller, matching artifacts and actual native/EVM services required"]
fn native_swaps_s05_phase() {
    let result = (|| -> Check {
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S05_ROOT").ok_or("S05_ROOT")?);
        need(
            cec_core::pndr_swaps_s05_binding::is_fixture_root(&root),
            "S05_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S05_PHASE").map_err(|_| "S05_PHASE")?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.s05_journey()
                && run.genesis.ledger().descriptor().swaps_s05_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S05_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 240,
            "S05_ACTUAL_PROFILE_AND_240_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S05_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S05_HEIGHT")?;
        match phase.as_str() {
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "trade-requests" => run.s05_trade_requests(target),
            "query-original-claim" => run.s05_original_claim_query(target),
            "command" => run.swaps_command(target),
            "snapshot" => run.swaps_snapshot(target),
            "transfer" => run.swaps_transfer(target),
            _ => Err("S05_UNKNOWN_PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S05_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S05_PHASE_FAILED");
    println!("SWAPS_S05_PHASE_PASS");
}
