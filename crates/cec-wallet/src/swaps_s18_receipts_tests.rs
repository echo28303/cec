//! Signed-offline owner selection over real encrypted private state and public
//! replay, followed by the actual Unix transport and private export writer.
use super::*;
use crate::{
    pndr_disclosure::DisclosureSelector,
    pndr_import_history::HistoryPaths,
    runtime_ipc::{
        self, ResponseCode, ResponseStatus, RuntimeResponse, TypedRuntimeCommand, UnixServer,
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    incremental::{self, VerifiedIncremental},
    joint_head::{Context, OpenedJointHead},
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;
#[path = "swaps_s18_fixture.rs"]
pub(crate) mod fixture;
use fixture::{SelectedPayout, SignedFixture};

struct Actor {
    stopping: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Actor {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let result = thread.join();
            if !std::thread::panicking() {
                result.unwrap();
            }
        }
    }
}
const SEED: [u8; 32] = [197; 32];
const OWNER: Id = [198; 32];
const NOW: u64 = 1_700_000_000;
use sha2::{Digest, Sha256};
fn contact(
    store: &mut WalletStore,
    trade: &swap_owner_store::TradeData,
) -> (Id, cec_crypto::pndr_contacts::ContactIssuer) {
    use cec_crypto::{
        pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer},
        pndr_nd1::{Context, Purpose},
    };
    let issuer = ContactIssuer::generate().unwrap();
    let root = issuer.public_key().contact_exchange_bytes();
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(root);
    for id in [
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
    ] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(NOW.to_be_bytes());
    body.extend((NOW + 2000).to_be_bytes());
    body.push(4);
    body.extend(trade.owner);
    body.extend(1u64.to_be_bytes());
    body.extend([5; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([6; 1216]);
    body.push(0);
    for n in [0x647au16, 1, 3] {
        body.extend(n.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), BUNDLE_BODY_LEN);
    let bundle_sig = issuer.sign_bundle(&body).unwrap();
    body.extend(bundle_sig);
    let data = pndr_contact_store::ContactData {
        root,
        context: [
            trade.native.network,
            trade.native.configuration,
            trade.native.nam.proof,
            trade.native.nam.genesis,
        ]
        .concat(),
        history: vec![body],
        highwater: NOW,
        conflict: None,
    };
    store.pndr_save_contact(&data).unwrap();
    store
        .pndr_workflow_trust(root, "Original funder".into())
        .unwrap();
    (root, issuer)
}
fn request_with_contact(
    store: &mut WalletStore,
    intent: &mut IntentData,
    plan: swap_owner_store::SwapPlanData,
    root: Id,
) -> pndr_send_store::SendRequestData {
    use crate::pndr_send_contact::CheckedReceivingPolicy;
    use cec_crypto::pndr_nd1::{Context, Purpose};
    let trade = store.swap_trade(&plan.trade).unwrap();
    let policy = store.pndr_contact(&root).unwrap().unwrap().history[0].clone();
    let context = Context::new(
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let recipient =
        CheckedReceivingPolicy::verify_inner(&policy, root, &context, NOW, false, false).unwrap();
    let sender_context = Context::new(
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
        Purpose::Delivery,
        2,
        1,
    )
    .unwrap();
    let sender =
        CheckedReceivingPolicy::verify_inner(&policy, root, &sender_context, NOW, false, false)
            .unwrap();
    let (approval, _) = trade.restore(&trade.native, trade.owner).unwrap();
    let recipient = pndr_send_store::RecipientData {
        policy: recipient.signed_bundle().to_vec(),
        context: recipient.context().encode().to_vec(),
        key: recipient.delivery_key().to_vec(),
        recovery_key: recipient.recovery_key().to_vec(),
        until: recipient.valid_until(),
        directory: recipient.directory_root(),
        arrangement: recipient.arrangement_root(),
        receiving_policy: recipient.policy_commitment(),
        recovery_locator: recipient.locator(),
    };
    let changes = plan
        .fee_change_opening()
        .unwrap()
        .into_iter()
        .map(|o| (o.asset, o.amount))
        .collect();
    let local_command = [plan.branch; 16];
    let r = pndr_send_store::SendRequestData {
        admission: None,
        command: intent.id,
        local_command,
        legs: vec![pndr_send_store::SendLegData {
            asset: approval.intent().asset,
            amount: approval.intent().principal,
            recipient,
        }],
        supply: None,
        contribution: None,
        fee: plan.fee,
        swap: Some(plan),
        reserve_only: false,
        sender_policy: sender.signed_bundle().to_vec(),
        change_context: sender_context.encode().to_vec(),
        sender_key: sender.delivery_key().to_vec(),
        sender_recovery_key: sender.recovery_key().to_vec(),
        changes,
        memo: vec![],
        checked_at: NOW,
        sender_until: sender.valid_until(),
        sender_directory: sender.directory_root(),
        sender_arrangement: sender.arrangement_root(),
        sender_receiving_policy: sender.policy_commitment(),
        sender_recovery_locator: sender.locator(),
        completion_reserve: 32768,
    };
    intent.receiver = r.intent_commitment().unwrap().to_vec();
    r
}
fn confirm_request(store: &mut WalletStore, r: &pndr_send_store::SendRequestData) {
    use crate::{
        pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
        pndr_send_contact::CheckedReceivingPolicy,
    };
    use cec_crypto::pndr_nd1::Context;
    let root: Id = r.legs[0].recipient.policy[11..43].try_into().unwrap();
    let recipient = CheckedReceivingPolicy::verify_inner(
        &r.legs[0].recipient.policy,
        root,
        &Context::decode(&r.legs[0].recipient.context).unwrap(),
        r.checked_at,
        false,
        false,
    )
    .unwrap();
    let sender_context = Context::decode(&r.change_context).unwrap();
    let sender_root = r.sender_policy[11..43].try_into().unwrap();
    let sender = CheckedReceivingPolicy::verify_inner(
        &r.sender_policy,
        sender_root,
        &sender_context,
        r.checked_at,
        false,
        false,
    )
    .unwrap();
    let mut quote = Quote {
        admission: None,
        quote_id: String::new(),
        legs: vec![QuoteLeg {
            payment: PaymentLeg {
                root_hex: hex::encode(root),
                asset_hex: hex::encode(r.legs[0].asset),
                amount: r.legs[0].amount,
            },
            bundle_id_hex: hex::encode(recipient.bundle_id()),
            policy_commitment_hex: hex::encode(recipient.policy_commitment()),
            bundle_generation: recipient.generation(),
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: hex::encode(sender.bundle_id()),
        sender_policy_commitment_hex: hex::encode(sender.policy_commitment()),
        sender_bundle_generation: sender.generation(),
        network_hex: hex::encode(sender_context.network()),
        config_hex: hex::encode(sender_context.config()),
        profile_hex: hex::encode(sender_context.profile()),
        genesis_hex: hex::encode(sender_context.genesis()),
        fee: r.fee,
        memo: String::new(),
        request_id: None,
        valid_until: recipient.valid_until().min(sender.valid_until()),
        service_allowance: ServiceAllowance::Covered,
    };
    quote.quote_id = crate::pndr_contact_runtime::digest_quote(&quote).unwrap();
    let plan = r.swap.as_ref().unwrap();
    let approval = crate::swap_owner::SwapApproval {
        admission: None,
        reviewed_inputs: None,
        trade: plan.trade,
        branch: plan.branch,
        fee: plan.fee,
        preimage: plan.preimage,
        delivery: quote,
    };
    store
        .pndr_workflow_confirm_swap(r.local_command, &approval, r.command, None)
        .unwrap();
    store.pndr_check_swap_workflow(r).unwrap();
}

fn install_outgoing(wallet: &mut WalletV2, p: &SelectedPayout) -> DisclosureSelector {
    use swap_owner_store::{PathData, SwapPlanData};
    let store = &mut wallet.store;
    store.retain_swap_approval(&p.approval).unwrap();
    store.retain_swap_trade(&p.trade).unwrap();
    let (root, issuer) = contact(store, &p.trade);
    if p.trade.role == cec_swap_core::nam_terms::Role::ExternalContributor {
        // The retained Claim source includes the real participant package and
        // issuer signature, exact genuine funding location and receiving grant.
        // Transport framing is the existing component envelope shape; no PNDR
        // service availability or encrypted live delivery is claimed.
        let context = cec_crypto::pndr_nd1::Context::new(
            p.trade.native.network,
            p.trade.native.configuration,
            p.trade.native.nam.proof,
            p.trade.native.nam.genesis,
            cec_crypto::pndr_nd1::Purpose::Delivery,
            1,
            1,
        )
        .unwrap();
        let delivery_key = cec_crypto::pndr_nd1::key_id(&[5; 1216]).unwrap();
        let recovery_key = cec_crypto::pndr_nd1::key_id(&[6; 1216]).unwrap();
        let mut commitment = Sha256::new();
        commitment.update(b"CEC-NAM-LOCAL-GRANT-v1");
        commitment.update([44; 32]);
        commitment.update(context.encode().as_slice());
        store
            .pndr_write_ring(&[pndr_import::GrantData {
                context: context.encode().to_vec(),
                seed_commitment: commitment.finalize().into(),
                seed: Some([44; 32]),
                recipient: p.trade.owner,
                delivery_key,
                recovery_key,
            }])
            .unwrap();
        let (_, escrow) = p.trade.restore(&p.trade.native, p.trade.owner).unwrap();
        let tx = p.funding.identity().unwrap();
        let package = cec_crypto::pndr_escrow::ParticipantPackage::new(
            tx,
            0,
            cec_nam::private::Association {
                recipient: p.trade.owner,
                delivery_key,
                recovery_key,
                generation: 1,
                purpose: cec_nam::private::KeyPurpose::Delivery,
            },
            escrow,
        )
        .unwrap();
        let signature = issuer.sign_escrow_package(&package).unwrap();
        let at = store.payment_position(&tx).unwrap().unwrap();
        let funding = cec_ledger::paged_state::PublicPaymentRow {
            tx,
            height: at.height,
            index: at.index,
            first_position: at.first_position,
            nullifiers: p
                .funding
                .body
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect(),
            output_positions: (0..p.funding.body.outputs.len())
                .map(|i| at.first_position + i as u64)
                .collect(),
            payment: p.funding.encode().unwrap(),
        };
        let mut frame = vec![0; cec_crypto::pndr_escrow::ENVELOPE_LEN];
        frame[..16].copy_from_slice(cec_crypto::pndr_escrow::ENVELOPE_PREFIX);
        frame[16..18].copy_from_slice(&1120u16.to_be_bytes());
        frame[18..22].copy_from_slice(&906u32.to_be_bytes());
        store
            .retain_swap_handoff(&p.trade, &frame, &funding, &package, &signature, root)
            .unwrap();
    }
    let statement = match &p.candidate.body.kind {
        cec_nam::operation::Kind::Swap { statement } => {
            cec_nam::swap::Statement::decode(statement).unwrap()
        }
        _ => unreachable!(),
    };
    let fee_path = p
        .resolution_state
        .tree()
        .nam_witness(p.fee_position)
        .unwrap();
    let escrow_path = p
        .resolution_state
        .tree()
        .nam_witness(p.escrow_position)
        .unwrap();
    let mut intent = IntentData {
        id: [if statement.preimage.is_some() {
            202
        } else {
            203
        }; 32],
        snapshot: CursorData {
            height: p.resolution_state.height(),
            state_hash: p.resolution_state.state_hash(),
        },
        anchor: p.resolution_state.root(),
        inputs: vec![p.fee_nullifier],
        receiver: vec![0; 32],
        sequence: 1,
        witnesses: vec![WitnessData {
            position: fee_path.position,
            siblings: fee_path.siblings.iter().map(|s| s.bytes()).collect(),
        }],
        selection_hash: [204; 32],
    };
    let plan = SwapPlanData {
        admission: None,
        schema: "cec-swap-owner-plan-v1".into(),
        trade: p.trade.id,
        branch: if statement.preimage.is_some() { 2 } else { 3 },
        fee: p.candidate.body.fee,
        swap_profile: statement.profile,
        statement: cec_api::encode(&statement.encode().unwrap()),
        principal_input: None,
        payout: Some(cec_api::encode(&p.opening.encode().unwrap())),
        principal_change: None,
        fee_change: Some(cec_api::encode(&p.fee_change.encode().unwrap())),
        escrow_membership: Some(PathData {
            position: escrow_path.position,
            siblings: escrow_path.siblings.iter().map(|s| s.bytes()).collect(),
        }),
        preimage: statement.preimage,
    };
    let request = request_with_contact(store, &mut intent, plan, root);
    confirm_request(store, &request);
    let intent = store.pndr_reserve_send(intent, &request, 32768).unwrap();
    if statement.preimage.is_some() {
        store.mark_swap_exposed(intent.id).unwrap();
    }
    let payload = |index: u16, opening: &cec_nam::note::Opening, role: u8| {
        let context = cec_crypto::pndr_nd1::Context::decode(if role == 1 {
            &request.legs[0].recipient.context
        } else {
            &request.change_context
        })
        .unwrap();
        let (delivery, recovery) = if role == 1 {
            (
                &request.legs[0].recipient.key,
                &request.legs[0].recipient.recovery_key,
            )
        } else {
            (&request.sender_key, &request.sender_recovery_key)
        };
        cec_nam::private::Payload {
            request: None,
            context: p.candidate.body.context.identity(),
            transaction: p.candidate.identity().unwrap(),
            output_index: index,
            opening: opening.clone(),
            association: cec_nam::private::Association {
                recipient: opening.owner.bytes(),
                delivery_key: cec_crypto::pndr_nd1::key_id(delivery).unwrap(),
                recovery_key: cec_crypto::pndr_nd1::key_id(recovery).unwrap(),
                generation: context.generation(),
                purpose: cec_nam::private::KeyPurpose::Delivery,
            },
        }
        .encode()
        .unwrap()
        .to_vec()
    };
    let outbox = pndr_send_store::SignedOutboxData {
        command: intent.id,
        tx: p.candidate.identity().unwrap(),
        bytes: p.candidate.encode().unwrap(),
        outputs: vec![
            pndr_send_store::RetainedOutput {
                payload: payload(0, &p.opening, 1),
                role: 1,
                leg: Some(0),
            },
            pndr_send_store::RetainedOutput {
                payload: payload(1, &p.fee_change, 2),
                role: 2,
                leg: None,
            },
        ],
        exposure: pndr_send_store::ExposurePresumption::PotentialExternalExposure,
    };
    store
        .pndr_finish_send(
            &outbox,
            p.candidate
                .body
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect(),
        )
        .unwrap();
    store.audit_swap_owner().unwrap();
    store.audit_pndr_send().unwrap();
    store.audit_pndr_workflow().unwrap();
    DisclosureSelector::Outgoing {
        workflow_id: request.local_command,
        output_index: 0,
        include_change: false,
    }
}

fn env_path(name: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is required")));
    assert!(
        path.is_absolute() && path.is_file(),
        "{name} must select an absolute executable"
    );
    path
}
fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn incoming(p: &SelectedPayout, index: u16, change: bool) -> DisclosureSelector {
    DisclosureSelector::Incoming {
        transaction_id: p.candidate.identity().unwrap(),
        output_index: index,
        include_change: change,
    }
}
fn initialize(root: &Path, f: &SignedFixture, end_height: u64) -> (WalletV2, VerifiedIncremental) {
    let wallet_dir = root.join("wallet");
    let keyring = root.join("keyring");
    directory(&wallet_dir);
    directory(&keyring);
    let context = f.genesis.ledger().context();
    let binding = Context {
        network: context.network,
        config: context.config,
        profile: context.profile,
        genesis: f.genesis.ledger().genesis_hash(),
    };
    let raw =
        crate::financial_custody::initialization_bytes(&SEED, &binding, f.genesis.engine_sha256())
            .unwrap();
    crate::secret_store::prepare_initial(&wallet_dir, &keyring, &raw).unwrap();
    let identity = crate::secret_store::initial_wallet_identity(&keyring).unwrap();
    let indexed = wallet_dir.join("indexed-objects-v2");
    directory(&indexed);
    directory(&indexed.join("objects"));
    let head = OpenedJointHead::create_fresh(&keyring, &indexed.join("objects"), binding, identity)
        .unwrap();
    let pages = root.join("owner-pages");
    let completed = incremental::bootstrap(
        &f.genesis,
        &head,
        &pages,
        &f.helper,
        &f.native_root.join("engine-genesis.json"),
        &f.native_root.join("blocks"),
        end_height,
    )
    .unwrap();
    let engine = IndexedStore::stage_joint_fresh(&indexed, head).unwrap();
    let store = WalletStore::stage_fresh(engine, SEED, &f.genesis).unwrap();
    let wallet = crate::pndr_import_history::qualification_initialize_pndr_with_private(
        store,
        &f.genesis,
        completed,
        &pages,
        |store, completed| {
            // Controlled received opening DATA. The ordinary selection below
            // audits the complete private index against the genuine completion.
            for selected in [&f.claim, &f.refund] {
                for (tx, index, position, opening, height) in [
                    (
                        selected.candidate.identity().unwrap(),
                        0,
                        selected.first_position,
                        &selected.opening,
                        selected.height,
                    ),
                    (
                        f.bootstrap.identity().unwrap(),
                        u16::try_from(selected.fee_position - f.bootstrap_position).unwrap(),
                        selected.fee_position,
                        &selected.fee_note,
                        1,
                    ),
                ] {
                    if height > end_height {
                        continue;
                    }
                    let nf = opening
                        .nullifier(f.wallet_secret.field())
                        .map_err(|_| WalletError::Note)?
                        .bytes();
                    let note = NamNoteData {
                        origin: tx,
                        output_index: index,
                        nullifier: nf,
                        commitment: opening.commitment().map_err(|_| WalletError::Note)?.bytes(),
                        opening: opening.encode().map_err(|_| WalletError::Note)?.to_vec(),
                        internal: false,
                        position,
                    };
                    let association = pndr_import::ImportAssociation {
                        request: None,
                        network: context.network,
                        genesis: f.genesis.ledger().genesis_hash(),
                        profile: context.profile,
                        tid: tx,
                        output_index: index,
                        commitment: note.commitment,
                        nullifier: nf,
                        position,
                        accepted_height: height,
                        accepted_state: completed
                            .state_hash_at(height)
                            .map_err(|_| WalletError::History)?,
                    };
                    let mut batch = store.batch();
                    store.nam_append_owned_note(&mut batch, &note, &association)?;
                    store.commit(batch)?;
                }
            }
            Ok(())
        },
    )
    .unwrap();
    let view = VerifiedIncremental::restore(&f.genesis, wallet.store.joint_head().unwrap(), &pages)
        .unwrap();
    (wallet, view)
}
fn reopen(root: &Path, f: &SignedFixture) -> (WalletV2, VerifiedIncremental) {
    let paths = HistoryPaths {
        helper: &f.helper,
        engine_genesis: &f.native_root.join("engine-genesis.json"),
        blocks: &f.native_root.join("blocks"),
        pages: &root.join("owner-pages"),
    };
    crate::pndr_import_history::create_or_resume_fresh_enrollment(
        &root.join("wallet"),
        &root.join("keyring"),
        Zeroizing::new(SEED),
        &f.genesis,
        &paths,
        f.anchor_height,
    )
    .unwrap()
}
fn fingerprint(wallet: &mut WalletV2) -> (u64, Id, Vec<u8>, Id) {
    // The selected Joint hash binds every private row. Also explicitly compare
    // the tiny mutable financial domains requested by this read contract.
    let mut financial = Sha256::new();
    for prefix in [
        b"p/swap-exposure/".as_slice(),
        b"p/swap-consumption/".as_slice(),
    ] {
        let rows = wallet
            .store
            .engine
            .prefix(prefix, None, 32, indexed_store::MAX_PAGE_BYTES)
            .unwrap();
        assert!(rows.next.is_none());
        for (key, raw) in rows.rows {
            financial.update(key);
            financial.update(raw);
        }
    }
    for command in wallet.store.pndr_send_commands(256).unwrap() {
        let intent = wallet.store.intent_data(&command).unwrap();
        financial.update(command);
        financial.update([u8::from(
            wallet
                .store
                .pndr_workflow_proof_dispatched(&command)
                .unwrap(),
        )]);
        for nf in intent.inputs {
            financial.update(nf);
            financial.update(serde_json::to_vec(&wallet.store.lock_data(&nf).unwrap()).unwrap());
        }
    }
    (
        wallet.store.generation(),
        wallet.store.joint_head().unwrap().selection_hash().unwrap(),
        serde_json::to_vec(&wallet.store.metadata().unwrap()).unwrap(),
        financial.finalize().into(),
    )
}
fn select(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    selector: &DisclosureSelector,
) -> crate::Result<(
    crate::pndr_disclosure::DisclosurePreview,
    Zeroizing<Vec<u8>>,
)> {
    crate::pndr_owner_backend::disclosure_selection::select(wallet, view, selector, OWNER)
}
fn verify_cli(binary: &Path, f: &SignedFixture, record: &Path) -> std::process::Output {
    Command::new(binary)
        .arg("verify")
        .arg("--disclosure")
        .arg(record)
        .arg("--profile")
        .arg(&f.profile)
        .arg("--native-helper")
        .arg(&f.helper)
        .arg("--genesis")
        .arg(f.native_root.join("engine-genesis.json"))
        .arg("--genesis-sha256")
        .arg(hex::encode(f.genesis.engine_sha256()))
        .arg("--config-hash")
        .arg(hex::encode(f.genesis.ledger().context().config))
        .arg("--blocks")
        .arg(f.native_root.join("blocks"))
        .arg("--height")
        .arg(f.anchor_height.to_string())
        .arg("--swaps-freshness-component")
        .output()
        .unwrap()
}

#[test]
#[ignore = "requires explicitly selected S18 offline executables"]
fn s18_signed_payout_encrypted_owner_ipc_cli_receipts() {
    let fixture_binary = env_path("CEC_S18_FIXTURE_BIN");
    let helper = env_path("CEC_S18_OBSERVER");
    let wallet_cli = env_path("CEC_S18_WALLET_CLI");
    let disclosure_cli = env_path("CEC_S18_DISCLOSURE_CLI");
    let root = std::env::temp_dir().join(format!("cec-s18-owner-{}", std::process::id()));
    eprintln!("S18_PRIVATE_DIAGNOSTICS {}", root.display());
    let native_started = std::time::Instant::now();
    let f = SignedFixture::build(&root, &fixture_binary, &helper, &SEED);
    let native_seconds = native_started.elapsed().as_secs_f64();
    assert_eq!(f.replay.ledger().committed_payments().len(), 6);
    let ledger = f.replay.ledger();
    let staking = ledger.staking().unwrap();
    let committed_fees: u128 = ledger
        .committed_payments()
        .iter()
        .map(|row| u128::from(row.payment().nam().unwrap().body().fee))
        .sum();
    assert_eq!(committed_fees, 24);
    // This authenticated native profile consumes each actual block's fee
    // holding into staking backing in the same prepared state. The legacy
    // holding accumulator therefore stays zero; fees must be funded once.
    assert_eq!(ledger.collected_fees(), 0);
    assert_eq!(staking.funded_fee_atoms(), committed_fees);
    for (index, expected_fee) in [2, 10, 5, 0, 5, 2].into_iter().enumerate() {
        let height = index as u64 + 1;
        let funding = staking.funding_record(height).unwrap();
        assert_eq!(funding.fee_atoms, expected_fee);
        let exact: u128 = ledger
            .committed_payments()
            .iter()
            .filter(|row| row.height() == height)
            .map(|row| u128::from(row.payment().nam().unwrap().body().fee))
            .sum();
        assert_eq!(u128::from(funding.fee_atoms), exact);
        let allocations: u128 = funding
            .allocations
            .values()
            .map(|a| u128::from(a.allocation_atoms))
            .sum();
        assert_eq!(allocations, u128::from(funding.reward_atoms) + exact);
        let block = f
            .replay
            .blocks()
            .iter()
            .find(|block| block.height == height)
            .unwrap();
        let holding = ledger.fee_holding(&block.block_hash).unwrap();
        assert_eq!(holding.height, height);
        assert_eq!(holding.amount, 0);
    }
    assert_eq!(
        ledger.issued() - f.genesis.ledger().issued(),
        staking.funded_subsidy_atoms()
    );
    assert_eq!(
        f.genesis
            .ledger()
            .staking()
            .unwrap()
            .config()
            .epoch_blocks(),
        5
    );
    for payout in [&f.claim, &f.refund] {
        assert_eq!(payout.opening.amount, 100);
        assert_eq!(payout.candidate.body.fee, 5);
        let at = f
            .replay
            .ledger()
            .committed_payments()
            .iter()
            .find(|row| row.payment().tx_id() == &payout.candidate.identity().unwrap())
            .unwrap();
        assert_eq!(at.height(), payout.height);
        assert_eq!(at.index(), payout.transaction_index);
        assert_eq!(at.first_position(), payout.first_position);
    }
    let owner_started = std::time::Instant::now();
    let profile = cec_abci::cli::NamProfileFiles::load(&f.profile).unwrap();
    let mut wrong_genesis_pin = f.genesis.engine_sha256();
    wrong_genesis_pin[0] ^= 1;
    assert!(
        cec_abci::genesis::ApplicationGenesis::load_swaps_freshness_component(
            &f.helper,
            &f.native_root.join("engine-genesis.json"),
            wrong_genesis_pin,
            f.genesis.ledger().context().config,
            profile.artifacts(),
            profile.trust(),
            Arc::new(AtomicBool::new(false)),
            std::time::Instant::now() + Duration::from_secs(30),
        )
        .is_err()
    );
    assert!(
        profile
            .load_application(
                &f.helper,
                &f.native_root.join("engine-genesis.json"),
                f.genesis.engine_sha256(),
                f.genesis.ledger().context().config,
                None,
                std::time::Instant::now() + Duration::from_secs(30)
            )
            .is_err()
    );
    // This distinct authenticated H3 private scope tests included-but-not-finalized receipts;
    // it reuses the same signed corpus and creates no proof/signature/service.
    let pending_root = root.join("pending-owner");
    directory(&pending_root);
    let (mut pending, mut pending_view) = initialize(&pending_root, &f, 3);
    let pending_selector = install_outgoing(&mut pending, &f.claim);
    // Setup selected new private generations; rebind the existing immutable
    // native reader through the maintained lease refresh before any reads.
    pending.refresh_view(&mut pending_view).unwrap();
    assert!(
        pending_view
            .applied(&f.claim.candidate.identity().unwrap())
            .unwrap()
            .is_some()
    );
    let pending_before = fingerprint(&mut pending);
    assert!(select(&mut pending, &mut pending_view, &pending_selector).is_err());
    assert!(
        select(
            &mut pending,
            &mut pending_view,
            &incoming(&f.claim, 0, false)
        )
        .is_err()
    );
    assert!(
        crate::pndr_owner_backend::disclosure_selection::export(
            &mut pending,
            &mut pending_view,
            &pending_selector,
            OWNER,
            [0; 32]
        )
        .is_err()
    );
    assert!(pending_before == fingerprint(&mut pending));
    drop(pending_view);
    drop(pending);
    let (mut wallet, mut view) = initialize(&root, &f, f.anchor_height);
    let outgoing = [
        install_outgoing(&mut wallet, &f.claim),
        install_outgoing(&mut wallet, &f.refund),
    ];
    wallet.refresh_view(&mut view).unwrap();
    let before = fingerprint(&mut wallet);
    // The same immutable native replay and already imported historical fee
    // note cover unchanged ordinary Transfer selection. No new proof or replay.
    let ordinary = DisclosureSelector::Incoming {
        transaction_id: f.bootstrap.identity().unwrap(),
        output_index: u16::try_from(f.claim.fee_position - f.bootstrap_position).unwrap(),
        include_change: false,
    };
    let (ordinary_preview, ordinary_record) = select(&mut wallet, &mut view, &ordinary).unwrap();
    assert!(ordinary_preview.valid());
    assert_eq!(
        ordinary_preview.origin,
        cec_disclosure::ReceiptOrigin::Transfer
    );
    assert!(ordinary_preview.cut_height.is_none() && ordinary_preview.anchor_height.is_none());
    let receipt =
        cec_disclosure::verify_transfer_receipt(&ordinary_record, &f.replay, &f.genesis).unwrap();
    assert!(receipt.disclosure().opening == f.claim.fee_note);
    let exported = crate::pndr_owner_backend::disclosure_selection::export(
        &mut wallet,
        &mut view,
        &ordinary,
        OWNER,
        ordinary_preview.preview_digest,
    )
    .unwrap();
    assert!(exported.valid_for(&ordinary, &ordinary_preview.preview_digest));
    assert!(exported.record.as_slice() == ordinary_record.as_slice());
    for payout in [&f.claim, &f.refund] {
        let selector = incoming(payout, 0, false);
        let (preview, bytes) = select(&mut wallet, &mut view, &selector).unwrap();
        assert!(preview.valid() && preview.matches_selector(&selector));
        assert_eq!(preview.atomic_amount, payout.opening.amount.to_string());
        assert_eq!(preview.cut_height, Some(f.anchor_height - 1));
        assert_eq!(preview.anchor_height, Some(f.anchor_height));
        let public = serde_json::to_value(&preview).unwrap();
        assert!(public.get("rho").is_none() && public.get("record").is_none());
        let decoded = cec_disclosure::SelectedOutputDisclosureV1::decode(&bytes).unwrap();
        assert!(decoded.opening == payout.opening);
        let receipt = cec_disclosure::verify_receipt(&bytes, &f.replay, &f.genesis).unwrap();
        for mode in [
            crate::pndr_control::ControlMode::ControlOnly,
            crate::pndr_control::ControlMode::Nullifier,
        ] {
            let request = crate::pndr_control::ControlRequest {
                selector: selector.clone(),
                mode,
                challenge: [222; 32],
            };
            let binding = cec_disclosure::control::ControlBinding {
                context: receipt.context(),
                engine_genesis_sha256: receipt.engine_genesis_sha256(),
                committed_height: receipt.committed_height(),
                transaction_index: receipt.transaction_index(),
                position: receipt.position(),
                cut_height: receipt.cut_height(),
                cut_state_hash: receipt.cut_state_hash(),
                anchor_height: receipt.anchor_height(),
                anchor_block_hash: receipt.anchor_block_hash(),
            };
            assert!(matches!(
                crate::pndr_control::ControlPlan::new(
                    request,
                    preview.clone(),
                    decoded.clone(),
                    binding
                ),
                Err(WalletError::Request)
            ));
        }
        assert!(cec_disclosure::verify_transfer_receipt(&bytes, &f.replay, &f.genesis).is_err());
        let mut foreign = decoded.clone();
        foreign.context.policy[0] ^= 1;
        assert!(
            cec_disclosure::verify_receipt(&foreign.encode().unwrap(), &f.replay, &f.genesis)
                .is_err()
        );
        let mut wrong_tx = decoded.clone();
        wrong_tx.transaction = [217; 32];
        assert!(
            cec_disclosure::verify_receipt(&wrong_tx.encode().unwrap(), &f.replay, &f.genesis)
                .is_err()
        );
        let mut wrong_opening = decoded.clone();
        wrong_opening.opening.amount += 1;
        assert!(
            cec_disclosure::verify_receipt(&wrong_opening.encode().unwrap(), &f.replay, &f.genesis)
                .is_err()
        );
        assert!(
            crate::pndr_owner_backend::disclosure_selection::export(
                &mut wallet,
                &mut view,
                &selector,
                [199; 32],
                preview.preview_digest
            )
            .is_err()
        );
        assert!(
            crate::pndr_owner_backend::disclosure_selection::export(
                &mut wallet,
                &mut view,
                &selector,
                OWNER,
                [0; 32]
            )
            .is_err()
        );
        assert!(select(&mut wallet, &mut view, &incoming(payout, 1, true)).is_err());
        assert!(select(&mut wallet, &mut view, &incoming(payout, 0, true)).is_err());
    }
    assert!(
        select(
            &mut wallet,
            &mut view,
            &DisclosureSelector::Incoming {
                transaction_id: [211; 32],
                output_index: 0,
                include_change: false
            }
        )
        .is_err()
    );
    assert!(
        select(
            &mut wallet,
            &mut view,
            &DisclosureSelector::Outgoing {
                workflow_id: [212; 16],
                output_index: 0,
                include_change: false
            }
        )
        .is_err()
    );
    // Funding's protected principal and ordinary change both refuse this path.
    for index in [0, 1] {
        assert!(
            select(
                &mut wallet,
                &mut view,
                &DisclosureSelector::Incoming {
                    transaction_id: f.claim.funding.identity().unwrap(),
                    output_index: index,
                    include_change: index != 0
                }
            )
            .is_err()
        );
    }
    for (selector, payout) in outgoing.iter().zip([&f.claim, &f.refund]) {
        let (preview, record) = select(&mut wallet, &mut view, selector).unwrap();
        assert!(preview.valid());
        assert_eq!(preview.transaction_id, payout.candidate.identity().unwrap());
        cec_disclosure::verify_receipt(&record, &f.replay, &f.genesis).unwrap();
    }
    assert!(before == fingerprint(&mut wallet));
    let claim_nf = f
        .claim
        .opening
        .nullifier(f.wallet_secret.field())
        .unwrap()
        .bytes();
    assert_eq!(
        view.spend(&claim_nf).unwrap(),
        Some(f.onward.identity().unwrap())
    );
    drop(view);
    drop(wallet);
    let (mut wallet, mut view) = reopen(&root, &f);
    assert!(before == fingerprint(&mut wallet));
    let claim_selector = incoming(&f.claim, 0, false);
    let refund_selector = incoming(&f.refund, 0, false);
    let expected_claim = select(&mut wallet, &mut view, &claim_selector).unwrap().1;
    let expected_refund = select(&mut wallet, &mut view, &refund_selector).unwrap().1;
    let owner_seconds = owner_started.elapsed().as_secs_f64();
    let ipc_started = std::time::Instant::now();
    let socket = root.join("runtime.sock");
    let (channels, inbox) = runtime_ipc::bounded_actor_channels();
    let server = UnixServer::bind(&socket, channels).unwrap();
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = stopping.clone();
    // Synthetic session host; all private/public selection and consent decisions
    // below are the exact production functions, with genuine finalized history.
    let actor = std::thread::spawn(move || {
        let start = fingerprint(&mut wallet);
        let mut reads = 0;
        while !stop.load(Ordering::SeqCst) {
            let Ok(message) = inbox.normal.recv_timeout(Duration::from_millis(100)) else {
                continue;
            };
            let response = match &message.command {
                TypedRuntimeCommand::DisclosurePreview { selector } => {
                    match select(&mut wallet, &mut view, selector) {
                        Ok((preview, _)) => {
                            let mut r = RuntimeResponse::new(ResponseStatus::Observed);
                            r.disclosure_preview = Some(preview);
                            r
                        }
                        Err(_) => RuntimeResponse::refused(ResponseCode::RuntimeRefused),
                    }
                }
                TypedRuntimeCommand::DisclosureExport {
                    selector,
                    preview_digest,
                } => {
                    match crate::pndr_owner_backend::disclosure_selection::export(
                        &mut wallet,
                        &mut view,
                        selector,
                        OWNER,
                        *preview_digest,
                    ) {
                        Ok(export) => {
                            let mut r = RuntimeResponse::new(ResponseStatus::Observed);
                            r.disclosure_export = Some(export);
                            r
                        }
                        Err(_) => RuntimeResponse::refused(ResponseCode::RuntimeRefused),
                    }
                }
                _ => panic!("receipt actor received a non-read command"),
            };
            assert!(start == fingerprint(&mut wallet));
            reads += 1;
            let _ = message.reply.send(response);
        }
        assert!(reads >= 7);
        assert_eq!(wallet.store.pndr_send_commands(256).unwrap().len(), 2);
        assert_eq!(
            wallet
                .store
                .pndr_workflow_operations(None, 32)
                .unwrap()
                .len(),
            2
        );
    });
    let _actor = Actor {
        stopping: stopping.clone(),
        thread: Some(actor),
    };
    for (index, selector) in outgoing.iter().enumerate() {
        let preview = crate::runtime_client::disclosure_preview(&socket, selector.clone()).unwrap();
        let destination = root.join(format!("outgoing-{index}.receipt"));
        crate::runtime_client::disclosure_export(
            &socket,
            selector.clone(),
            preview.preview_digest,
            &destination,
        )
        .unwrap();
        let result = verify_cli(&disclosure_cli, &f, &destination);
        assert!(
            result.status.success(),
            "outgoing standalone receipt verifier failed"
        );
    }
    let claim_preview =
        crate::runtime_client::disclosure_preview(&socket, claim_selector.clone()).unwrap();
    let export = root.join("claim.receipt");
    crate::runtime_client::disclosure_export(
        &socket,
        claim_selector.clone(),
        claim_preview.preview_digest,
        &export,
    )
    .unwrap();
    assert!(fs::read(&export).unwrap() == expected_claim.as_slice());
    assert_eq!(
        fs::metadata(&export).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        crate::runtime_client::disclosure_export(
            &socket,
            claim_selector.clone(),
            claim_preview.preview_digest,
            &export
        )
        .is_err()
    );
    let link = root.join("symlink.receipt");
    symlink(&export, &link).unwrap();
    assert!(
        crate::runtime_client::disclosure_export(
            &socket,
            claim_selector.clone(),
            claim_preview.preview_digest,
            &link
        )
        .is_err()
    );
    let wrong = root.join("wrong-consent.receipt");
    assert!(
        crate::runtime_client::disclosure_export(&socket, claim_selector.clone(), [0; 32], &wrong)
            .is_err()
    );
    assert!(!wrong.exists());
    let changed = root.join("changed-selector.receipt");
    assert!(
        crate::runtime_client::disclosure_export(
            &socket,
            refund_selector.clone(),
            claim_preview.preview_digest,
            &changed
        )
        .is_err()
    );
    assert!(!changed.exists());
    let request_args = [
        "disclosure-preview",
        "--socket",
        socket.to_str().unwrap(),
        "--source",
        "incoming",
        "--id",
        &hex::encode(f.refund.candidate.identity().unwrap()),
        "--output-index",
        "0",
    ];
    let result = Command::new(&wallet_cli)
        .args(request_args)
        .output()
        .unwrap();
    assert!(result.status.success(), "wallet CLI preview failed");
    let json: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let digest = json["preview_digest"]
        .as_str()
        .or_else(|| json["value"]["preview_digest"].as_str())
        .expect("CLI consent digest");
    let refund_export = root.join("refund.receipt");
    let result = Command::new(&wallet_cli)
        .args([
            "disclosure-export",
            "--socket",
            socket.to_str().unwrap(),
            "--source",
            "incoming",
            "--id",
            &hex::encode(f.refund.candidate.identity().unwrap()),
            "--output-index",
            "0",
            "--preview-digest",
            digest,
            "--out",
            refund_export.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "wallet CLI export failed");
    assert!(fs::read(&refund_export).unwrap() == expected_refund.as_slice());
    for receipt in [&export, &refund_export] {
        let result = verify_cli(&disclosure_cli, &f, receipt);
        assert!(
            result.status.success(),
            "standalone receipt verifier failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(value.to_string().contains("receipt"));
    }
    drop(_actor);
    drop(server);
    // The ordinary persisted guard refuses a stale/guarded read, including after
    // a healthy earlier preview; no last-good result can bypass reselection.
    let (mut wallet, mut view) = reopen(&root, &f);
    wallet.store.pndr_test_guard(true, None).unwrap();
    wallet.refresh_view(&mut view).unwrap();
    assert!(matches!(
        select(&mut wallet, &mut view, &claim_selector),
        Err(WalletError::RecoveryGuarded)
    ));
    drop(view);
    drop(wallet);
    eprintln!(
        "S18_RESULT {}",
        serde_json::json!({"status":"PASS","scope":"signed-offline-owner-receipts",
        "cut_height":f.anchor_height-1,"anchor_height":f.anchor_height,"epoch_blocks":5,
        "native_effects":6,"native_cec_fees":24,"payout0_amounts":[100,100],
        "claim_payout_position":f.claim.first_position,"refund_payout_position":f.refund.first_position,
        "exact_retained_workflows":2,"ordinary_transfer_receipts":1,"financial_read_mutations":0,
        "signed_offline_fixture_seconds":native_seconds,"owner_initialization_seconds":owner_seconds,
        "ipc_and_verifier_seconds":ipc_started.elapsed().as_secs_f64(),"actor":"synthetic-session-production-selector",
        "native_signing":"separate-genuine-signed-fixture","provider_availability":"NOT_RUN"})
    );
    fs::remove_dir_all(&root).unwrap();
}
