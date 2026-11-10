//! Actual wallet eligibility/preparation plus genuine, fresh Core observation.
//! The native escrow/request is structural component DATA: this test does not
//! prove a native Claim, native anchor acceptance, monetary inclusion or finality.
//! The runner owns a separate Core and fresh wallet; retained r2 is PUBLIC genesis only.
use super::*;
use crate::{
    pndr_import_history::{HistoryPaths, create_fresh, reopen},
    swap_monitor::{Bounds, MonitorData, Policy},
    wallet_v2::{WalletV2, pndr_send::PndrProofIntent},
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_swap_btc::{
    bitcoin::{self, hashes::Hash as _},
    nam::{LocalNamAdapter, SelectedLocalPolicy},
};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn save<T: Serialize>(path: &Path, value: &T) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
    file.sync_all().unwrap();
}
fn genesis(root: &Path) -> (ApplicationGenesis, PathBuf, PathBuf) {
    // Only these public files may be read from the retained run. No original
    // wallet, keyring, external journal, process, proof or outbox is opened.
    let native = PathBuf::from(std::env::var_os("CEC_SWAPS_C2_PUBLIC_NATIVE").unwrap());
    let helper = PathBuf::from(std::env::var_os("CEC_SWAPS_C2_PUBLIC_HELPER").unwrap());
    let manifest: serde_json::Value = read(&native.join("manifest.json"));
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let engine = native.join("engine-genesis.json");
    let genesis = ApplicationGenesis::load_swaps_s08_local_with_cancel(
        &helper,
        &engine,
        cec_api::id(manifest["engine_genesis_sha256"].as_str().unwrap()).unwrap(),
        cec_api::id(manifest["config_hash_hex"].as_str().unwrap()).unwrap(),
        profile.artifacts(),
        profile.trust(),
        &fs::read(native.join("pndr-local-authorization.json")).unwrap(),
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(300),
    )
    .unwrap();
    assert!(genesis.ledger().descriptor().swaps_s08_local());
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    // The authenticated S08 descriptor/loader binds 12-second blocks as well.
    assert!(root.is_absolute());
    (genesis, helper, engine)
}
fn signer(root: &Path, actor: &str) -> cec_swap_btc::SoftwareSigner {
    let key = fs::read(root.join("core/actors").join(actor).join("key")).unwrap();
    cec_swap_btc::SoftwareSigner::new(bitcoin::secp256k1::SecretKey::from_slice(&key).unwrap())
}
fn rpc(policy: &SelectedLocalPolicy) -> cec_swap_btc::rpc::CoreRpc {
    cec_swap_btc::rpc::CoreRpc {
        bitcoin_cli: policy.bitcoin_cli.clone(),
        datadir: policy.datadir.clone(),
        port: policy.port,
    }
}
fn native_intent(
    wallet: &mut WalletV2,
    view: &VerifiedIncremental,
    command: Id,
) -> PndrProofIntent {
    let intent = wallet.store.intent_data(&command).unwrap();
    let request = wallet.store.pndr_send_request(&command).unwrap().unwrap();
    PndrProofIntent::component_from_request(view, &intent, &request)
}
fn refuses(wallet: &mut WalletV2, view: &mut VerifiedIncremental, command: Id, now: u64) {
    wallet.refresh_view(view).unwrap();
    let mut intent = native_intent(wallet, view, command);
    assert!(
        wallet
            .pndr_test_check_proof_intent(view, &intent, now)
            .is_err()
    );
    assert!(
        wallet
            .pndr_prepare_current_proof(
                view,
                &mut intent,
                now,
                Instant::now() + Duration::from_secs(10)
            )
            .is_err()
    );
    assert!(!wallet.store.swap_exposed(&command).unwrap());
    assert!(
        !wallet
            .store
            .pndr_workflow_proof_dispatched(&command)
            .unwrap()
    );
    assert!(wallet.store.pndr_outbox(&command).unwrap().is_none());
}
fn permits(wallet: &mut WalletV2, view: &mut VerifiedIncremental, command: Id, now: u64) {
    wallet.refresh_view(view).unwrap();
    let request = wallet.store.pndr_send_request(&command).unwrap().unwrap();
    let snapshot = reservation_snapshot(&mut wallet.store);
    wallet.pndr_check_saved_creation(&request, now).unwrap();
    assert!(snapshot == reservation_snapshot(&mut wallet.store));
    let mut intent = native_intent(wallet, view, command);
    wallet
        .pndr_test_check_proof_intent(view, &intent, now)
        .unwrap();
    wallet
        .pndr_prepare_current_proof(
            view,
            &mut intent,
            now,
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
    assert!(!wallet.store.swap_exposed(&command).unwrap());
    assert!(
        !wallet
            .store
            .pndr_workflow_proof_dispatched(&command)
            .unwrap()
    );
    assert!(wallet.store.pndr_outbox(&command).unwrap().is_none());
    let snapshot = reservation_snapshot(&mut wallet.store);
    assert!(wallet.pndr_check_saved_creation(&request, now - 1).is_err());
    assert!(snapshot == reservation_snapshot(&mut wallet.store));
}

/// Fresh independently signed policy, installed before request confirmation.
/// Only its explicit lifetime differs; no retained request is ever rewritten.
fn shorter_policy(
    store: &mut WalletStore,
    trade: &TradeData,
    role: u8,
) -> crate::pndr_send_contact::CheckedReceivingPolicy {
    use cec_crypto::{
        pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer},
        pndr_nd1::{Context, Purpose},
    };
    let issuer = ContactIssuer::generate().unwrap();
    let root = issuer.public_key().contact_exchange_bytes();
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(root);
    let context = Context::new(
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
        Purpose::Delivery,
        role,
        1,
    )
    .unwrap();
    for value in [
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
    ] {
        body.extend(value);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(NOW.to_be_bytes());
    body.extend((NOW + 1000).to_be_bytes());
    body.push(4);
    body.extend(trade.owner);
    body.extend(1u64.to_be_bytes());
    body.extend([5; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([6; 1216]);
    body.push(0);
    for value in [0x647au16, 1, 3] {
        body.extend(value.to_be_bytes());
    }
    for value in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(value);
    }
    body.push(1);
    assert_eq!(body.len(), BUNDLE_BODY_LEN);
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    store
        .pndr_save_contact(&pndr_contact_store::ContactData {
            root,
            context: [
                trade.native.network,
                trade.native.configuration,
                trade.native.nam.proof,
                trade.native.nam.genesis,
            ]
            .concat(),
            history: vec![body.clone()],
            highwater: NOW,
            conflict: None,
        })
        .unwrap();
    crate::pndr_send_contact::CheckedReceivingPolicy::verify_inner(
        &body, root, &context, NOW, true, true,
    )
    .unwrap()
}

#[test]
#[ignore = "fresh Core component runner only; public native genesis; no retained r2 actor or native proof"]
fn actual_wallet_public_knowledge_proof_preparation_component() {
    let fixture = PathBuf::from(std::env::var_os("CEC_SWAPS_C2_COMPONENT_ROOT").unwrap());
    assert!(fixture.is_absolute() && !fixture.to_string_lossy().contains("/S08/r2"));
    assert_eq!(fixture.canonicalize().unwrap(), fixture);
    let phase = std::env::var("CEC_SWAPS_C2_COMPONENT_PHASE").unwrap();
    let (genesis, helper, engine) = genesis(&fixture);
    for case in ["main", "sender", "recipient"] {
        run_case(&fixture, case, &phase, &genesis, &helper, &engine);
    }
}
fn run_case(
    fixture: &Path,
    case: &str,
    phase: &str,
    genesis: &ApplicationGenesis,
    helper: &Path,
    engine: &Path,
) {
    if phase == "dispatched" && case != "sender" {
        return;
    }
    let root = fixture.join(case);
    if phase == "prepare" {
        crate::secret_store::create_private_dir(&root).unwrap();
    }
    let pages = root.join("public-pages");
    let wallet_path = root.join("wallet");
    let keyring = root.join("keyring");
    if phase == "prepare" {
        crate::secret_store::create_private_dir(&pages).unwrap();
        let blocks = root.join("empty-history");
        crate::secret_store::create_private_dir(&blocks).unwrap();
        let paths = HistoryPaths {
            helper: &helper,
            engine_genesis: &engine,
            blocks: &blocks,
            pages: &pages,
        };
        let mut seed = Zeroizing::new([0; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, seed.as_mut());
        let (mut wallet, view) =
            create_fresh(&wallet_path, &keyring, seed, &genesis, &paths, 0).unwrap();
        let core: serde_json::Value = read(&fixture.join("core/setup.json"));
        let mut selected = core["policy"].clone();
        let bob = signer(fixture, "bob");
        let carol = signer(fixture, "carol");
        selected["escrow"] = serde_json::to_value(cec_swap_btc::Escrow {
            hash: Sha256::digest([42; 32]).into(),
            claim_key: carol.public_key(),
            refund_key: bob.public_key(),
            expiry: (NOW + 1000) as u32,
        })
        .unwrap();
        let selected: SelectedLocalPolicy = serde_json::from_value(selected).unwrap();
        let a = SigningKey::from_bytes(&[31; 32]);
        let b = SigningKey::from_bytes(&[32; 32]);
        let mut t = terms(&a, &b);
        t.context = crate::swap_owner::native_context(&view).unwrap();
        t.native_atoms = 40;
        t.external = External::Bitcoin {
            genesis: bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash()
                .to_byte_array(),
            script_template: selected.script_template().unwrap(),
        };
        t.external_atoms = 1_000_000;
        t.external_minimum = 1_000_000;
        t.beneficiaries.native_claim = wallet.nam_owner().unwrap().bytes();
        t.beneficiaries.native_refund = t.beneficiaries.native_claim;
        t.beneficiaries.external_claim =
            ExternalDestination::BitcoinScript(selected.claim_script().unwrap().into_bytes());
        t.beneficiaries.external_refund =
            ExternalDestination::BitcoinScript(selected.refund_script().unwrap().into_bytes());
        t.execution_policy = selected.execution_digest();
        t.finality_policy = selected.finality_digest();
        t.asset_behavior_policy = SelectedLocalPolicy::asset_behavior_digest();
        t.fees.external_funding.ceiling = 10_000;
        t.fees.external_claim.ceiling = 10_000;
        t.fees.external_refund.ceiling = 10_000;
        let ne =
            ExpectedTerms::new(&t, Role::NativeContributor, a.verifying_key().to_bytes()).unwrap();
        let ee = ExpectedTerms::new(&t, Role::ExternalContributor, b.verifying_key().to_bytes())
            .unwrap();
        let signed = SignedOffer::create(t.clone(), &a, &ne, NOW)
            .unwrap()
            .countersign(&b, &ee, NOW)
            .unwrap();
        let escrow =
            EscrowOpening::new(cec_swap_core::nam_intent::native_intent(&t).unwrap()).unwrap();
        let trade = TradeData::approved(
            &signed,
            &ee,
            &t.context,
            &escrow,
            t.beneficiaries.native_claim,
            NOW,
        )
        .unwrap();
        wallet
            .store
            .retain_swap_approval(&trade.approval_data())
            .unwrap();
        // Deliberately structural escrow/request DATA, using the maintained
        // store checks. This is not native funding proof or accepted root evidence.
        retain_claimant_trade(&mut wallet.store, &trade);
        let (mut intent, plan) = zero_claim(&trade, [61; 32]);
        intent.snapshot = CursorData {
            height: view.height(),
            state_hash: view.state_hash(),
        };
        intent.selection_hash = view.selection_hash();
        let mut request = request(&mut wallet.store, &mut intent, plan);
        if case != "main" {
            let policy = shorter_policy(
                &mut wallet.store,
                &trade,
                if case == "sender" { 2 } else { 1 },
            );
            if case == "sender" {
                request.sender_policy = policy.signed_bundle().to_vec();
                request.change_context = policy.context().encode().to_vec();
                request.sender_key = policy.delivery_key().to_vec();
                request.sender_recovery_key = policy.recovery_key().to_vec();
                request.sender_until = policy.valid_until();
                request.sender_directory = policy.directory_root();
                request.sender_arrangement = policy.arrangement_root();
                request.sender_receiving_policy = policy.policy_commitment();
                request.sender_recovery_locator = policy.locator();
            } else {
                request.legs[0].recipient = pndr_send_store::RecipientData {
                    policy: policy.signed_bundle().to_vec(),
                    context: policy.context().encode().to_vec(),
                    key: policy.delivery_key().to_vec(),
                    recovery_key: policy.recovery_key().to_vec(),
                    until: policy.valid_until(),
                    directory: policy.directory_root(),
                    arrangement: policy.arrangement_root(),
                    receiving_policy: policy.policy_commitment(),
                    recovery_locator: policy.locator(),
                };
            }
            intent.receiver = request.intent_commitment().unwrap().to_vec();
        }
        install(&mut wallet.store, &intent, &request);
        let mut prepared = wallet.store.batch();
        prepared
            .current(
                current_key(b"proof-intent/", &intent.id).unwrap(),
                &IntentState::Prepared,
            )
            .unwrap();
        wallet.store.commit(prepared).unwrap();
        let monitor = MonitorData::new(
            Policy {
                trade: trade.id,
                approval: trade.approval,
                owner: trade.owner,
                role: trade.role,
                native: trade.native.clone(),
                terms: escrow.intent().terms,
                backend: t.external.clone(),
                beneficiary: trade.owner,
                command: request.local_command,
                fee: 0,
                bounds: Bounds {
                    start_unix: NOW,
                    deadline_unix: NOW + 1500,
                    max_height: 4095,
                    max_ticks: 8,
                    poll_seconds: 1,
                    max_backoff_seconds: 2,
                },
            },
            intent.id,
        )
        .unwrap();
        wallet.store.retain_swap_monitor(&monitor).unwrap();
        let external_owner = root.join("external-owner");
        crate::secret_store::create_private_dir(&external_owner).unwrap();
        crate::secret_store::create_private_dir(&external_owner.join("swap-external")).unwrap();
        let selection_path = external_owner.join("swap-external-selection.json");
        save(&selection_path, &selected);
        let selection: Id = Sha256::digest(fs::read(&selection_path).unwrap()).into();
        let dependency = ExternalHistoryData {
            schema: "cec-swap-external-history-dependency-v1".into(),
            trade: trade.id,
            approval: trade.approval,
            owner: trade.owner,
            role: trade.role,
            selection,
            selection_path,
            signer_key_path: external_owner.join("swap-external-key"),
            directory: external_owner
                .join("swap-external")
                .join(hex::encode(trade.id)),
            keyring: external_owner
                .join("swap-external")
                .join(format!("{}-keyring", hex::encode(trade.id))),
        };
        let adapter = LocalNamAdapter::create(
            rpc(&selected),
            &signed,
            &ee,
            &t.context,
            selected.clone(),
            Some(bob),
            &dependency.directory,
            &dependency.keyring,
        )
        .unwrap();
        drop(adapter);
        wallet
            .store
            .retain_swap_external_history(&dependency)
            .unwrap();
        save(&root.join("trade.json"), &trade);
        save(&root.join("dependency.json"), &dependency);
        save(&root.join("selected.json"), &selected);
        // Fresh Core accepts these real secp256k1-signed transactions. Secret
        // bytes remain in this private component directory and are never logged.
        let coin = |kind: &str| {
            cec_swap_btc::FundingCoin::from_raw(
                &hex::decode(core["coins"][kind]["parent"].as_str().unwrap()).unwrap(),
                core["coins"][kind]["vout"].as_u64().unwrap() as u32,
            )
            .unwrap()
        };
        let source = coin("bob_funding");
        let unsigned = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: source.outpoint(),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence(0xfffffffd),
                witness: bitcoin::Witness::new(),
            }],
            output: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1_000_000),
                    script_pubkey: selected.escrow.script_pubkey().unwrap(),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(9000),
                    script_pubkey: selected.refund_script().unwrap(),
                },
            ],
        };
        let fund = signer(fixture, "bob")
            .sign_p2wpkh(&unsigned, &[source])
            .unwrap();
        let claim_intent = cec_swap_btc::SpendIntent {
            escrow: selected.escrow.clone(),
            principal: cec_swap_btc::FundingCoin {
                parent: fund.clone(),
                vout: 0,
            },
            fee_coin: coin("carol_claim_fee"),
            destination: selected.claim_script().unwrap(),
            fee_sats: 1000,
            policy: cec_swap_btc::FeePolicy {
                maximum_sats: 10_000,
                minimum_sat_vbyte: 2,
                dust_sats: 294,
            },
            path: cec_swap_btc::Path::Claim,
        };
        let mut psbt = claim_intent.psbt().unwrap();
        signer(fixture, "carol")
            .sign(&claim_intent, &mut psbt)
            .unwrap();
        let claim = claim_intent.finalize(&psbt, Some(&[42; 32])).unwrap();
        save(
            &root.join("transactions.json"),
            &serde_json::json!({"fund":cec_swap_btc::transaction_hex(&fund),"claim":cec_swap_btc::transaction_hex(&claim),"fund_id":fund.compute_txid().to_byte_array()}),
        );
        save(
            &root.join("prepare.result.json"),
            &serde_json::json!({"status":"PASS","scope":"fresh Core bytes and structural native request only"}),
        );
        return;
    }
    let (mut wallet, mut view) = reopen(&wallet_path, &keyring, &genesis, &pages).unwrap();
    let trade: TradeData = read(&root.join("trade.json"));
    let dependency: ExternalHistoryData = read(&root.join("dependency.json"));
    let selected: SelectedLocalPolicy = read(&root.join("selected.json"));
    let (approved, _) = trade.restore(&trade.native, trade.owner).unwrap();
    let after = approved.reveal_before().unwrap() + 1;
    assert!(approved.check_new_reveal(approved.intent(), after).is_err());
    assert!(after < NOW + 1500);
    let command = [61; 32];
    let signed = SignedTerms::from_canonical(&bytes(&trade.agreement, 32768).unwrap()).unwrap();
    let expected = ExpectedTerms::decode_private(
        &bytes(&trade.expected, 256).unwrap(),
        trade.role,
        trade.identity,
    )
    .unwrap();
    let mut adapter = LocalNamAdapter::open_retained(
        rpc(&selected),
        &signed,
        &expected,
        &trade.native,
        selected.clone(),
        None,
        &dependency.directory,
        &dependency.keyring,
    )
    .unwrap();
    let txs: serde_json::Value = read(&root.join("transactions.json"));
    let funding: Id = serde_json::from_value(txs["fund_id"].clone()).unwrap();
    let monitor = wallet.store.swap_monitor(&trade.id).unwrap().unwrap();
    if phase == "guards" {
        let mut issued = monitor.clone();
        issued.issued = true;
        wallet.store.retain_swap_monitor(&issued).unwrap();
        let request = wallet.store.pndr_send_request(&command).unwrap().unwrap();
        let cutoff = if case == "main" {
            NOW + 1500
        } else {
            NOW + 1000
        };
        // Demonstrate all boundaries just below expiry before selecting the
        // targeted refusal. Both policy lifetimes and monitor are independent.
        permits(&mut wallet, &mut view, command, cutoff - 1);
        if case == "sender" {
            assert_eq!(request.sender_until, cutoff);
            assert!(request.recipient_until().unwrap() > cutoff);
            assert!(issued.permits_action(cutoff, view.height()));
        } else if case == "recipient" {
            assert_eq!(request.recipient_until().unwrap(), cutoff);
            assert!(request.sender_until > cutoff);
            assert!(issued.permits_action(cutoff, view.height()));
        } else {
            assert!(request.sender_until > cutoff && request.recipient_until().unwrap() > cutoff);
        }
        let snapshot = reservation_snapshot(&mut wallet.store);
        let creation = wallet.pndr_check_saved_creation(&request, cutoff);
        assert_eq!(creation.is_ok(), case == "main");
        assert!(snapshot == reservation_snapshot(&mut wallet.store));
        refuses(&mut wallet, &mut view, command, cutoff);
        save(
            &root.join("guards.result.json"),
            &serde_json::json!({"status":"PASS","target":case,"targeted_expiry_refused":true,"immediately_before_expiry_passed":true}),
        );
        return;
    }
    if phase == "dispatched" {
        let dispatch_time = NOW + 999;
        // The previous sender-only expiry refusal could not advance its
        // contact floor. This exact pre-expiry time still permits preparation.
        permits(&mut wallet, &mut view, command, dispatch_time);
        // The marker records an intentionally uncertain component dispatch;
        // no proof worker is invoked. It must forbid re-preparation forever.
        wallet
            .store
            .pndr_workflow_mark_proof_dispatch(monitor.policy.command, command)
            .unwrap();
        wallet.refresh_view(&mut view).unwrap();
        let mut intent = native_intent(&mut wallet, &view, command);
        assert!(
            wallet
                .pndr_test_check_proof_intent(&mut view, &intent, dispatch_time)
                .is_err()
        );
        assert!(
            wallet
                .pndr_prepare_current_proof(
                    &mut view,
                    &mut intent,
                    dispatch_time,
                    Instant::now() + Duration::from_secs(10)
                )
                .is_err()
        );
        assert!(
            wallet
                .store
                .pndr_workflow_mark_proof_dispatch(monitor.policy.command, command)
                .is_err()
        );
        assert!(
            wallet
                .store
                .swap_public_preimage(&command)
                .unwrap()
                .is_some()
        );
        assert!(!wallet.store.swap_exposed(&command).unwrap());
        assert!(wallet.store.pndr_outbox(&command).unwrap().is_none());
        save(
            &root.join("dispatched.result.json"),
            &serde_json::json!({"status":"PASS","uncertain_dispatch_forbids_second_proof":true,"native_worker_invoked":false}),
        );
        return;
    }
    if phase == "offline" {
        assert!(adapter.observed_preimage().is_some());
        // No scan or Core RPC: authenticated knowledge and wallet eligibility
        // survive source outage. Financial/current external state is separate.
        permits(&mut wallet, &mut view, command, after);
        let original = wallet.store.intent_data(&command).unwrap();
        let request = wallet.store.pndr_send_request(&command).unwrap().unwrap();
        assert!(
            wallet
                .store
                .check_swap_reservation(&original, request.swap.as_ref().unwrap())
                .is_ok()
        );
        save(
            &root.join("offline.result.json"),
            &serde_json::json!({"status":"PASS","knowledge_survives_source_outage":true,"obligations_retained":true}),
        );
        return;
    }
    if phase == "unobserved" {
        adapter.track_funding(funding).unwrap();
        assert!(adapter.scan_preimages().unwrap().is_none());
        assert!(
            CheckedPublicPreimage::bitcoin(
                &trade,
                &monitor,
                &adapter,
                dependency.selection,
                &selected.escrow
            )
            .is_err()
        );
        // A raw private preimage is already retained in the original request;
        // it cannot exempt either actual wallet gate from the signed cutoff.
        refuses(&mut wallet, &mut view, command, after);
        save(
            &root.join("unobserved.result.json"),
            &serde_json::json!({"status":"PASS","private_and_unobserved_refused":true}),
        );
        return;
    }
    assert_eq!(phase, "observed");
    adapter.scan_preimages().unwrap().unwrap();
    let mut crossed = monitor.clone();
    crossed.native_command = [62; 32];
    let crossed_fact = CheckedPublicPreimage::bitcoin(
        &trade,
        &crossed,
        &adapter,
        dependency.selection,
        &selected.escrow,
    )
    .unwrap();
    assert!(
        wallet
            .store
            .retain_swap_public_preimage(crossed_fact)
            .is_err()
    );
    refuses(&mut wallet, &mut view, command, after);
    let mut forged_escrow = selected.escrow.clone();
    forged_escrow.hash[0] ^= 1;
    assert!(
        CheckedPublicPreimage::bitcoin(
            &trade,
            &monitor,
            &adapter,
            dependency.selection,
            &forged_escrow
        )
        .is_err()
    );
    refuses(&mut wallet, &mut view, command, after);
    let checked = CheckedPublicPreimage::bitcoin(
        &trade,
        &monitor,
        &adapter,
        dependency.selection,
        &selected.escrow,
    )
    .unwrap();
    wallet.store.retain_swap_public_preimage(checked).unwrap();
    let fact = wallet
        .store
        .swap_public_preimage(&command)
        .unwrap()
        .unwrap();
    permits(&mut wallet, &mut view, command, after);
    wallet.store.audit_swap_owner().unwrap();
    drop(adapter);
    drop(view);
    drop(wallet);
    let (mut wallet, mut view) = reopen(&wallet_path, &keyring, &genesis, &pages).unwrap();
    assert!(
        wallet
            .store
            .swap_public_preimage(&command)
            .unwrap()
            .as_ref()
            == Some(&fact)
    );
    permits(&mut wallet, &mut view, command, after);
    // Simulate a missing current consumption association. Restoring that exact
    // DATA row cannot manufacture knowledge or release an original obligation.
    let mut missing = wallet.store.batch();
    missing
        .removed
        .push(current_key(LOCK, &trade.consumption).unwrap());
    wallet.store.commit(missing).unwrap();
    refuses(&mut wallet, &mut view, command, after);
    let mut restored = wallet.store.batch();
    restored
        .current(
            current_key(LOCK, &trade.consumption).unwrap(),
            &ConsumptionData {
                command,
                trade: trade.id,
                consumption: trade.consumption,
            },
        )
        .unwrap();
    wallet.store.commit(restored).unwrap();
    permits(&mut wallet, &mut view, command, after);
    save(
        &root.join("observed.result.json"),
        &serde_json::json!({"status":"PASS","actual_wallet_check_and_preparation_after_cutoff":true,"reopen_without_dispatch":true,
        "private_unobserved_crossed_forged_missing_refused":true,"native_proof_generated":false,"scope":"structural native escrow/request DATA plus genuine Core observation"}),
    );
}
