//! S06 fixture: current signed terms, the real owner and independently selected
//! local EVM. JSON results schedule work; they never supply funding authority.
use super::*;
use crate::swap_owner::Command as Swap;

fn identity(root: &Path) -> Check {
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s06-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S06_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

impl Run {
    /// Observe only the original interrupted r2 Fund. The retained SDK request
    /// selects CommandStatus; this path never delivers or continues a command.
    fn s06_original_fund_query(&self, target: u64) -> Check {
        let name = "native-fund-original-query";
        let output = self.root.join("results").join(format!("{name}.json"));
        let started = self
            .root
            .join("results")
            .join(format!("{name}-started.json"));
        let financial = self
            .root
            .join("results")
            .join(format!("{name}-financial.json"));
        let command_id = "de259c8421f1ea41feddafe090b15b10";
        need(
            self.swaps_s06_journey()
                && !output.exists()
                && !financial.exists()
                && !started.exists(),
            "S06_ORIGINAL_FUND_QUERY_ONCE",
        )?;
        need(
            std::env::var_os("CEC_SWAPS_S06_FUND_CONTINUATION").is_none(),
            "S06_ORIGINAL_FUND_QUERY_NO_FINANCIAL_CAPABILITY",
        )?;
        need(
            read(&self.root.join("requests/native-fund.retained"), 64)? == command_id.as_bytes(),
            "S06_ORIGINAL_FUND_QUERY_ID",
        )?;
        let original = read(&self.root.join("requests/native-fund.json"), 65536)?;
        need(
            hex::encode(Sha256::digest(&original))
                == "1576df22cde1343059e900b2ee244180feb4d9a4253ab1033a8e80da30da5507",
            "S06_ORIGINAL_FUND_QUERY_REQUEST",
        )?;
        let original: Value = ck(
            serde_json::from_slice(&original),
            "S06_ORIGINAL_FUND_QUERY_CODEC",
        )?;
        need(
            original["owner"] == 2
                && original["operation"]["op"] == "fund"
                && original["operation"]["command_id"] == command_id,
            "S06_ORIGINAL_FUND_QUERY_REQUEST",
        )?;
        let parent: Value = ck(
            serde_json::from_slice(&read(&self.root.join("controller-parent.json"), 4096)?),
            "S06_ORIGINAL_FUND_QUERY_PARENT",
        )?;
        let phase_parent: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join("captures/s06-command-native-fund/native-ready-parent.json"),
                4096,
            )?),
            "S06_ORIGINAL_FUND_QUERY_PHASE_PARENT",
        )?;
        let boot = ck(
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
            "S06_ORIGINAL_FUND_QUERY_BOOT",
        )?;
        need(
            parent["schema"] == "cec-swaps-s06-parent-v1"
                && parent["boot_id"] == boot.trim()
                && parent["deadline_monotonic_ns"] == 492176680851346u64
                && parent["cleanup_reserve_seconds"] == 480
                && phase_parent["schema"] == "cec-nam-native-ready-parent-v1"
                && phase_parent["capture"] == "s06-command-native-fund"
                && phase_parent["boot_id"] == boot.trim()
                && phase_parent["deadline_monotonic_ns"] == 485497690678974u64,
            "S06_ORIGINAL_FUND_QUERY_UNCHANGED_PARENTS",
        )?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "S06_ORIGINAL_FUND_QUERY_CLOCK",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let remaining = 485497690678974u128
            .checked_sub(now)
            .filter(|n| *n > 0)
            .ok_or("S06_ORIGINAL_FUND_QUERY_PARENT_EXPIRED")?;
        let deadline = fees::phase_deadline()?.min(
            Instant::now()
                + Duration::from_nanos(
                    u64::try_from(remaining)
                        .map_err(|_| "S06_ORIGINAL_FUND_QUERY_PARENT_EXPIRED")?,
                ),
        );
        let executable = pin(&ck(
            std::env::current_exe(),
            "S06_ORIGINAL_FUND_QUERY_EXECUTABLE",
        )?)?;
        save(
            &started,
            &json!({"schema":"cec-swaps-s06-original-fund-query-started-v1",
            "command_id":command_id,"owner":2,"target":target,
            "controller_deadline_monotonic_ns":492176680851346u64,
            "original_phase_deadline_monotonic_ns":485497690678974u64,"owner_executable":executable}),
        )?;
        let config = self.config(2, target, true)?;
        {
            let services = self.services(&config)?;
            let mut state = self.published_until(2, &config, Some(deadline))?;
            ck(
                services.refresh_swaps_history(&mut state.wallet, &mut state.view, deadline),
                "S06_ORIGINAL_FUND_QUERY_FRESH_HISTORY",
            )?;
        }
        let actor_label = self.unused_label("s06-native-fund-original-query")?;
        let response = self.actor_until(2, target, true, &actor_label, Some(deadline), None, |client, _| {
            let retained = ck(client.load(command_id), "S06_ORIGINAL_FUND_QUERY_RETAINED")?;
            need(retained.local_request_id() == command_id
                && retained.request_sha256_hex() == "f0238e1f070b0c6833f23e6eab2ca0dc6de7d2cd40b9f23521b382071ea4bcdc",
                "S06_ORIGINAL_FUND_QUERY_BINDING")?;
            let response = ck(client.query_original(&retained), "S06_ORIGINAL_FUND_QUERY")?;
            Ok(json!({"schema":"cec-swaps-s06-original-fund-query-v1",
                "local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),
                "owner_executable":executable,"response":response}))
        })?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{actor_label}-actor.json")),
                16384,
            )?),
            "S06_ORIGINAL_FUND_QUERY_REPORT",
        )?;
        need(
            report["outcome"] == "stopped"
                && report["terminal_error"].is_null()
                && report["proof_jobs_started"] == 0
                && report["network_jobs_started"] == 0
                && report["worker_failures"] == 0,
            "S06_ORIGINAL_FUND_QUERY_HEALTHY_ZERO_JOBS",
        )?;
        self.swaps_command_capture(2, target, name, command_id, None)?;
        let capture: Value = ck(
            serde_json::from_slice(&read(&financial, 262144)?),
            "S06_ORIGINAL_FUND_QUERY_FINANCIAL",
        )?;
        need(
            capture["command_id"] == command_id
                && capture["branch"] == 1
                && capture["native_command"]
                    == "718285151cf028810dd183d3a902c6e6b16eb19473c45f4e13b106aa15c792e4"
                && capture["trade_id"]
                    == "4e3f995c08caa0f9d3bec4cf0a37aaf0c3fb55a5f0c165218f826373f65fd861"
                && Instant::now() < deadline,
            "S06_ORIGINAL_FUND_QUERY_EXACT_CAPTURE",
        )?;
        save(&output, &response)
    }

    /// Bind the actual spendable genesis commitments before signing terms. No
    /// note, setup payment or balance label can stand in for these originals.
    fn s06_genesis_inputs(&self, target: u64) -> Check<Value> {
        let mut selected = serde_json::Map::new();
        for (index, name, expected) in [
            (0, "alice", vec![1000]),
            (1, "bob", vec![30]),
            (2, "carol", vec![30, 40]),
        ] {
            let mut owner = self.published(index, &self.config(index, target, false)?)?;
            need(
                owner.view.payment_count() == 0,
                "S06_NO_SETUP_NATIVE_PAYMENT",
            )?;
            let mut rows = Vec::new();
            for note in ck(owner.wallet.store.nam_notes(None, 128), "S06_GENESIS_NOTES")? {
                let opening = ck(note.opening(), "S06_GENESIS_OPENING")?;
                if opening.asset != cec_nam::note::NATIVE
                    || owner
                        .wallet
                        .pndr_eligible(&mut owner.view, note.nullifier)
                        .is_err()
                {
                    continue;
                }
                need(
                    self.genesis
                        .ledger()
                        .descriptor()
                        .nam_genesis()
                        .commitments()
                        .get(note.position as usize)
                        .map(|c| c.bytes())
                        == Some(note.commitment),
                    "S06_ORIGINAL_GENESIS_COMMITMENT",
                )?;
                rows.push((opening.amount, note.nullifier, note.commitment));
            }
            rows.sort();
            need(
                rows.iter().map(|r| r.0).collect::<Vec<_>>() == expected,
                "S06_ACTUAL_GENESIS_ALLOCATIONS",
            )?;
            selected.insert(
                name.into(),
                json!(rows.iter().map(|(amount,nf,cm)|
                json!({"amount":amount,"nullifier":hex::encode(nf),"commitment":hex::encode(cm)}))
                .collect::<Vec<_>>()),
            );
        }
        let result = Value::Object(selected);
        need(
            result["carol"][0]["nullifier"] != result["carol"][1]["nullifier"]
                && result["carol"][0]["commitment"] != result["carol"][1]["commitment"]
                && result["bob"][0]["nullifier"] != result["carol"][0]["nullifier"],
            "S06_DISTINCT_PRINCIPAL_AND_FEE_IDENTITIES",
        )?;
        Ok(result)
    }
    fn s06_trade_requests(&self, target: u64) -> Check {
        use cec_swap_base::nam::SelectedLocalPolicy;
        use cec_swap_core::nam_terms::*;
        use ed25519_dalek::SigningKey;
        need(
            self.swaps_s06_journey() && self.root.join("setup-result.json").is_file(),
            "S06_ORIGINAL_PROTECTED_SETUP",
        )?;
        let output = self.root.join("trade.json");
        need(!output.exists(), "S06_ORIGINAL_TERMS_ALREADY_SIGNED")?;
        let input: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/terms.json"), 16384)?),
            "S06_TERMS_SELECTION",
        )?;
        let selection: Value = ck(
            serde_json::from_slice(&read(
                &self.owner(2).join("swap-external-selection.json"),
                16384,
            )?),
            "S06_EXTERNAL_SELECTION",
        )?;
        let policy: SelectedLocalPolicy = ck(
            serde_json::from_value(selection["policy"].clone()),
            "S06_SELECTED_POLICY",
        )?;
        need(
            policy.route == cec_swap_base::nam::LocalRoute::NativeEth
                && policy.token == [0; 20]
                && policy.token_code_hash == [0; 32],
            "S06_INDEPENDENT_NATIVE_ETH_ROUTE",
        )?;
        let deployment: Value = ck(
            serde_json::from_slice(&read(&self.root.join("evm/deployment.json"), 65536)?),
            "S06_DEPLOYMENT",
        )?;
        let address = |actor: &str| -> Check<[u8; 20]> {
            ck(
                hex::decode(
                    deployment["roles"][actor]
                        .as_str()
                        .ok_or("S06_EXTERNAL_ACTOR")?
                        .trim_start_matches("0x"),
                ),
                "S06_EXTERNAL_ADDRESS",
            )?
            .try_into()
            .map_err(|_| "S06_EXTERNAL_ADDRESS".into())
        };
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
            "S06_OWNERS",
        )?;
        let carol = hash(owners["carol"].as_str().ok_or("S06_CAROL")?)?;
        let bob = hash(owners["bob"].as_str().ok_or("S06_BOB")?)?;
        let mut state = self.published(2, &self.config(2, target, false)?)?;
        let native = ck(
            crate::swap_owner::native_context(&state.view),
            "S06_ACTUAL_NATIVE_CONTEXT",
        )?;
        let asset = hash(input["asset_hex"].as_str().ok_or("S06_ASSET")?)?;
        let amount = input["principal_atoms"].as_u64().ok_or("S06_AMOUNT")?;
        let fee = input["fee"].as_u64().ok_or("S06_FEE")?;
        need(
            asset == cec_nam::note::NATIVE && amount == 40 && fee == 1,
            "S06_SELECTED_40_CEC_AND_SEPARATE_FEE",
        )?;
        drop(state);
        let genesis_inputs = self.s06_genesis_inputs(target)?;
        let now = u64::from_be_bytes(
            read(&self.root.join("clock"), 8)?
                .try_into()
                .map_err(|_| "S06_CLOCK")?,
        );
        let timing: Timing = ck(
            serde_json::from_value(input["timing"].clone()),
            "S06_PROSPECTIVE_TIMING",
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
            .ok_or("S06_EXTERNAL_AMOUNT")?
            .parse::<u128>()
            .map_err(|_| "S06_EXTERNAL_U128")?;
        let external_fee = input["external_fee_ceiling"]
            .as_str()
            .ok_or("S06_EXTERNAL_FEE")?
            .parse::<u128>()
            .map_err(|_| "S06_EXTERNAL_FEE_U128")?;
        let terms = Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: native,
            native_asset: asset,
            native_atoms: amount,
            external: External::Evm {
                chain_id: 31337,
                genesis: policy.genesis,
                asset: EvmAsset::NativeCoin {},
                escrow: policy.escrow,
                escrow_code_hash: policy.escrow_code_hash,
                template: policy.selected_template(),
            },
            external_atoms,
            external_minimum: external_atoms,
            native_identity: n.verifying_key().to_bytes(),
            external_identity: e.verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: bob,
                native_refund: carol,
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
                    ceiling: external_fee,
                    payer: Role::NativeContributor,
                },
            },
            timing,
            hashlock: Sha256::digest(&*secret).into(),
            nonce,
            execution_policy: policy.selected_execution_digest(),
            finality_policy: policy.selected_finality_digest(),
            asset_behavior_policy: policy.selected_asset_behavior_digest(),
        };
        // Both independently retained approval selections precede negotiation.
        let ne = ck(
            ExpectedTerms::new(
                &terms,
                Role::NativeContributor,
                n.verifying_key().to_bytes(),
            ),
            "S06_CAROL_EXPECTED",
        )?;
        let ee = ck(
            ExpectedTerms::new(
                &terms,
                Role::ExternalContributor,
                e.verifying_key().to_bytes(),
            ),
            "S06_BOB_EXPECTED",
        )?;
        let signed = ck(
            ck(
                SignedOffer::create(terms.clone(), &n, &ne, now),
                "S06_CAROL_OFFER",
            )?
            .countersign(&e, &ee, now),
            "S06_BOB_ACCEPT",
        )?;
        let agreement_b64 = cec_api::encode(&ck(signed.canonical(), "S06_CANONICAL_TERMS")?);
        for (owner, actor, expected) in [(2, "carol", ne), (1, "bob", ee)] {
            save(
                &self
                    .root
                    .join("requests")
                    .join(format!("approve-{actor}.json")),
                &json!({"schema":"cec-swaps-s06-command-v1","label":format!("approve-{actor}"),"owner":owner,
                    "operation":Swap::Approve {agreement_b64:agreement_b64.clone(),expected_b64:cec_api::encode(&expected.encode_private()),
                        role:expected.role(),identity_hex:hex::encode(expected.identity())},"drop_native_ack":false}),
            )?;
        }
        // Carol's original secret stays in Carol's private owner directory. Bob
        // learns it only through the external adapter's fetched public calldata.
        ck(
            setup::write_new(&self.owner(2).join("swap-secret"), &*secret),
            "S06_CAROL_SECRET",
        )?;
        save(
            &output,
            &json!({"schema":"cec-swaps-s06-selected-trade-v1","terms":terms,
            "terms_digest":hex::encode(ck(terms.digest(),"S06_DIGEST")?),"genesis_principal_and_fee_verified":true,"genesis_inputs":genesis_inputs}),
        )
    }
}

#[test]
#[ignore = "exact S06 controller, matching artifacts and actual native/EVM services required"]
fn native_swaps_s06_phase() {
    let result = (|| -> Check {
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S06_ROOT").ok_or("S06_ROOT")?);
        need(
            cec_core::pndr_swaps_s06_binding::is_fixture_root(&root),
            "S06_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S06_PHASE").map_err(|_| "S06_PHASE")?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.swaps_s06_journey()
                && run.genesis.ledger().descriptor().swaps_s06_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S06_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 5,
            "S06_ACTUAL_PROFILE_AND_FIVE_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S06_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S06_HEIGHT")?;
        match phase.as_str() {
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "trade-requests" => run.s06_trade_requests(target),
            "query-original-fund" => run.s06_original_fund_query(target),
            "command" => run.swaps_command(target),
            "snapshot" => run.swaps_snapshot(target),
            "transfer" => run.swaps_transfer(target),
            _ => Err("S06_UNKNOWN_PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S06_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S06_PHASE_FAILED");
    println!("SWAPS_S06_PHASE_PASS");
}
