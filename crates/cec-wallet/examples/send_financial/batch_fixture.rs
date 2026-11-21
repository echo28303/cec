//! Genuine S05 batches over the same signed native, protected owner and CEC
//! writer boundaries as the single Send fixture.
use super::*;
use cec_crypto::{pndr_contacts::ContactPublicKey, pndr_nd1};
use cec_wallet::{
    native_network::{
        BatchOriginalState, BatchRowInput, BatchTerms, DraftView, NativeOutgoingStatus,
        ShareDraftChoice, ShareDraftOutcome,
    },
    native_network_input::SignedInput,
    native_send_planning::SendChoices,
    ordinary_balances::OrdinaryBalances,
    pndr_api::{DeliveryState, FinancialState, InitialProtection, ProtectionState, Response},
    runtime_client::{OriginalCommandRoute, RuntimeClient},
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    send_plan_policy::{DeadlineChoice, FeeChoice},
    send_planning::BatchAssessment,
};
use std::{collections::BTreeSet, sync::atomic::Ordering};

const TOKEN: Id = [0x31; 32];
const MEMO: &str = "S05 recipient-visible batch message";
const PRIVATE_NOTE: &str = "S05 LOCAL ONLY draft annotation";
type DraftSelection = (Id, Id);

fn split() -> bool {
    matches!(fixture(), Fixture::S05Split | Fixture::S05SplitRepair)
}

fn atomic_principal() -> u64 {
    if fixture() == Fixture::S05AtomicRepair {
        6
    } else {
        7
    }
}

fn atomic_change() -> u64 {
    9 - (atomic_principal() + 1)
}

fn save(name: &str, data: &impl serde::Serialize) {
    put(&root().join(name), &serde_json::to_vec(data).unwrap());
}

fn load<T: serde::de::DeserializeOwned>(name: &str) -> T {
    serde_json::from_slice(&fs::read(root().join(name)).unwrap()).unwrap()
}

pub(super) fn allocations(
    owners: [Id; 3],
    issuer: Id,
) -> (Vec<supply::TokenRecord>, Vec<Allocation>) {
    let [payer, receiver, onward] = owners.map(|owner| FieldBytes::new(owner).unwrap());
    let (cec, token): (&[u64], &[u64]) = if split() {
        (&[11, 11], &[30, 30])
    } else {
        (&[9], &[24])
    };
    let mut native = cec
        .iter()
        .map(|amount| (*amount, payer))
        .collect::<Vec<_>>();
    native.extend([(1000, receiver), (1000, onward)]);
    let remainder = u64::try_from(supply::GENESIS_CEC).unwrap()
        - native.iter().map(|(amount, _)| *amount).sum::<u64>();
    let outside = cec_wallet::nam_owner_from_seed(&random()).unwrap();
    native.push((remainder, FieldBytes::new(outside).unwrap()));
    let balances = native
        .into_iter()
        .enumerate()
        .map(|(ordinal, (amount, owner))| Allocation {
            asset: NATIVE,
            ordinal: ordinal.try_into().unwrap(),
            amount,
            owner,
        });
    let issued = token.iter().sum();
    let tokens = token
        .iter()
        .enumerate()
        .map(|(ordinal, &amount)| Allocation {
            asset: TOKEN,
            ordinal: ordinal.try_into().unwrap(),
            amount,
            owner: payer,
        });
    (
        vec![nam_genesis::fixture_token(TOKEN, issuer, issued)],
        balances.chain(tokens).collect(),
    )
}

fn recipient_policies() -> [(String, Vec<u8>); 2] {
    ["q", "r"].map(|role| {
        let bundle = fs::read(root().join(format!("{role}-receive.public"))).unwrap();
        (hex::encode(&bundle[11..43]), bundle)
    })
}

pub(super) fn save_draft(owner: &mut Owner, env: &SetupEnvironment<'_>, workers: &Workers) {
    // Both peers have finished their genuine protection setup. This payer has
    // not published its store yet, so its initialized recipient reader owns
    // the exact local S04 draft path without competing with a managed writer.
    let mut reader = owner
        .wallet
        .open_recipient_trust(
            &owner.session,
            credential(),
            &workers.contact.path,
            hex::decode(&workers.contact.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
    let recipients = recipient_policies();
    for (root_hex, bundle) in &recipients {
        let action = owner
            .wallet
            .recipient_contact_preview(
                &owner.session,
                &mut reader,
                &owner.network,
                &owner.network.token().unwrap(),
                random(),
                root_hex,
                "S05 independent recipient",
                &[cec_api::encode(bundle)],
            )
            .unwrap();
        owner
            .wallet
            .recipient_contact_display(&owner.session, &reader, &owner.network, &action)
            .unwrap();
        let grant = owner
            .wallet
            .approve(&owner.session, action.authorization_preview())
            .unwrap();
        owner
            .wallet
            .accept_recipient_contact(&owner.session, &mut reader, &owner.network, &action, &grant)
            .unwrap();
    }
    assert_ne!(recipients[0].0, recipients[1].0);
    let payer_first_leg = (atomic_principal() - 3).to_string();
    let amounts = if split() {
        [["10", "0.30"]; 2]
    } else {
        [[payer_first_leg.as_str(), "0.10"], ["3", "0.12"]]
    };
    let rows = recipients
        .iter()
        .zip(amounts)
        .flat_map(|((recipient_root, _), amounts)| {
            [NATIVE, TOKEN]
                .into_iter()
                .zip(amounts)
                .map(|(asset, amount)| BatchRowInput {
                    recipient_root: recipient_root.clone(),
                    asset_id: hex::encode(asset),
                    amount: amount.to_owned(),
                })
        })
        .collect::<Vec<_>>();
    let editor = owner
        .network
        .begin_batch_editor(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &mut reader,
            &env.genesis,
        )
        .unwrap();
    let revision = random();
    let preview = editor
        .preview(
            &owner.network,
            &mut reader,
            &rows,
            BatchTerms {
                memo: MEMO.to_owned(),
                private_note: PRIVATE_NOTE.to_owned(),
                selected_fee: Some(1),
            },
        )
        .unwrap();
    let ShareDraftOutcome::Saved {
        id,
        revision: saved,
    } = editor
        .save(
            &mut owner.network,
            &mut reader,
            &preview,
            ShareDraftChoice::Create { revision },
            false,
        )
        .unwrap()
    else {
        panic!("exact S04 draft was not saved")
    };
    assert_eq!(saved, revision);
    save("s05-draft-selection.json", &(id, revision));
    eprintln!("S05_SAVED_BATCH_DRAFT rows=4 independently_accepted_recipients=2");
}

fn financial_inputs<'a>(
    draft: &'a DraftView,
    recipients: &[(String, Vec<u8>); 2],
    context: &'a pndr_nd1::Context,
) -> Vec<SignedInput<'a>> {
    draft
        .fields
        .rows
        .iter()
        .map(|row| {
            let (_, receiving) = recipients
                .iter()
                .find(|(root_hex, _)| root_hex == &row.payment.root_hex)
                .unwrap();
            assert_eq!(row.input, *receiving);
            SignedInput::Receiving {
                bytes: &row.input,
                intended_contact: ContactPublicKey::parse(receiving[11..43].try_into().unwrap())
                    .unwrap(),
                expected_delivery: context,
            }
        })
        .collect()
}

fn choices() -> SendChoices {
    SendChoices {
        maximum: false,
        fee: FeeChoice::Custom {
            atoms: "1".to_owned(),
        },
        deadline: DeadlineChoice::NoExpiration,
    }
}

fn balances(
    owner: &RuntimeClient,
    height: u64,
    holdings: [u64; 2],
    spent: u64,
) -> OrdinaryBalances {
    let balance = owner.ordinary_balances().unwrap();
    assert_eq!(balance.cut.verified_height, height);
    assert_eq!(balance.cut.private_scan_height, height);
    assert_eq!(balance.coverage.spent_notes, spent);
    assert!(balance.coverage.scan_coherent);
    for ((asset, precision), exact) in [(NATIVE, 0), (TOKEN, 2)].into_iter().zip(holdings) {
        if let Some(row) = balance.assets.iter().find(|row| row.asset == asset) {
            assert_eq!(row.precision, Some(precision));
            assert_eq!(row.ordinary_held.to_string(), exact.to_string());
            assert_eq!(row.available_at_cut.to_string(), exact.to_string());
            assert_eq!(row.reserved_inputs.to_string(), "0");
        } else {
            assert_eq!(exact, 0);
        }
    }
    balance
}

fn wait_for<T>(label: &str, mut read: impl FnMut() -> Option<T>) -> T {
    let wait = Instant::now();
    loop {
        if let Some(value) = read() {
            return value;
        }
        assert!(
            wait.elapsed() < Duration::from_secs(900),
            "{label}: no progress in 15 minutes"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn settle(
    chain: &mut Chain,
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    api: &Arc<Mutex<api::FinancialApi>>,
    client: &RuntimeClient,
    original: &OriginalCommandRoute,
    number: usize,
) -> Value {
    let entries = wait_for("genuine guarded payment packet", || {
        let entries = api.lock().unwrap().pending_entries();
        if entries.is_empty() {
            assert!(
                !owner.wallet.runtime_is_finished(),
                "original actor stopped before a packet"
            );
            let _ = original.query_original();
            None
        } else {
            Some(entries)
        }
    });
    assert_eq!(entries.len(), 1);
    assert_eq!(api.lock().unwrap().submit_requests, number as u64);
    let verified = |chain: &Chain, height| {
        VerifiedReplay::replay(
            &chain.genesis,
            env.history_helper,
            &chain.engine,
            &chain.blocks,
            height,
        )
        .unwrap()
    };
    let before = verified(chain, chain.height);
    sign_block(chain, before.ledger().state_hash(), &entries);
    api.lock()
        .unwrap()
        .commit_signed(&[], signed_checkpoint(chain, env.history_helper, before));
    let height = chain.height;
    let monetary = verified(chain, height);
    let successor = sign_block(chain, monetary.ledger().state_hash(), &[]);
    save_pin(chain, height + 1, &successor);
    let checkpoint = signed_checkpoint(chain, env.history_helper, monetary);
    api.lock().unwrap().commit_signed(&entries, checkpoint);

    wait_for("own signed history advance admission", || {
        assert!(
            !owner.wallet.runtime_is_finished(),
            "original actor stopped before history"
        );
        let sync = client.sync().unwrap();
        let preview = owner
            .wallet
            .preview_command(&owner.session, sync.command())
            .unwrap();
        let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
        let status = client.deliver_once_authorized(&sync, &grant).unwrap();
        if status.error_code == Some(cec_wallet::runtime_ipc::ResponseCode::TransportBusy) {
            return None;
        }
        assert!(
            matches!(
                status.status,
                ResponseStatus::Accepted | ResponseStatus::Unknown
            ) || status.error_code
                == Some(cec_wallet::runtime_ipc::ResponseCode::ChainTrustGuarded)
        );
        Some(())
    });
    wait_for("authenticated history intake", || {
        assert!(
            !owner.wallet.runtime_is_finished(),
            "original actor stopped during history"
        );
        client
            .status_details()
            .ok()
            .filter(|state| state.verified_height == height && state.private_scan_height == height)
    });
    owner
        .wallet
        .renew_chain_trust(
            &owner.session,
            &chain.engine,
            &chain.blocks,
            height + 1,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    let response = wait_for("exact original finality", || {
        let response = original.query_original().ok()?;
        matches!(&response.contact_payment, Some(Response::Operation { operation })
            if operation.financial == FinancialState::VerifiedFinal)
        .then_some(response)
    });
    let retained = original.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: cec_wallet::pndr_api::Command::Confirm { quote, .. },
    } = retained.command()
    else {
        panic!("retained batch child did not carry its complete Confirm");
    };
    let Some(Response::Operation { operation }) = response.contact_payment.as_ref() else {
        unreachable!()
    };
    assert!(operation.legs == quote.payments());
    assert_eq!(operation.fee, Some(1));
    assert!(operation.delivery == DeliveryState::Protected);
    assert!(operation.protection == ProtectionState::Protected);
    assert!(operation.initial_protection == InitialProtection::Established);
    assert_eq!(operation.verified_height, height);
    let state = api.lock().unwrap();
    let ledger = state.ledger();
    assert_eq!(ledger.height(), height);
    assert_eq!(ledger.collected_fees(), number as u128);
    assert_eq!(state.retained_packet_count(), number);
    let committed = ledger.committed_payments().back().unwrap();
    assert_eq!(committed.height(), height);
    let payment = committed.payment();
    assert_eq!(
        operation.transaction_id_hex,
        Some(hex::encode(payment.tx_id()))
    );
    assert_eq!(payment.fee(), 1);
    assert_eq!(payment.nullifiers().len(), 2);
    let change_count = if split() { 0 } else { 2 };
    assert_eq!(payment.commitments().len(), quote.legs.len() + change_count);
    for nullifier in payment.nullifiers() {
        assert_eq!(ledger.spends().get(nullifier), Some(payment.tx_id()));
    }
    json!({
        "original_id": original.local_request_id(),
        "request_sha256": original.request_sha256_hex(),
        "retained_quote_id": quote.quote_id,
        "response": response,
        "actual_input_nullifiers": payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),
        "actual_output_count": payment.commitments().len(),
        "committed_transaction_id": hex::encode(payment.tx_id()),
        "actual_collect_fee_atoms": payment.fee(),
        "accepted_packet_sha256": hex::encode(Sha256::digest(&entries[0])),
        "verified_height": height,
        "independent_successor": height + 1,
    })
}

fn protected_routes() -> Vec<Value> {
    ["q", "r"].into_iter().map(|role| {
        let locator = hex::encode(sha(&root().join("w").join(role).join("receive-key.cipher")));
        let directory = root().join("p/routes").join(&locator).join("recv/admitted-delivery");
        let receipts = fs::read_dir(directory).into_iter().flatten().map(|entry| {
            let entry = entry.unwrap();
            let paths = fs::read_dir(entry.path()).unwrap().map(|r| r.unwrap().path()).collect::<Vec<_>>();
            let mut domains = [Vec::new(), Vec::new()];
            for path in paths {
                for (domain, receipts) in domains.iter_mut().enumerate() {
                    if path.file_name().unwrap().to_string_lossy().starts_with(&format!("receipt-{domain}-")) {
                        receipts.push(hex::encode(sha(&path)));
                    }
                }
            }
            assert!(domains.iter().all(|domain| !domain.is_empty()));
            domains.iter_mut().for_each(|domain| domain.sort());
            json!({"route_operation":entry.file_name(),"signed_object_receipts_by_domain":domains})
        }).collect::<Vec<_>>();
        json!({"recipient_role":role,"key_cipher_locator":locator,"retained_admissions":receipts})
    }).collect()
}

pub(super) fn run(
    chain: &mut Chain,
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    selection: &Path,
    required_until: u64,
) {
    let api = initial_api(chain, env);
    let server = api::ApiServer::start("127.0.0.1:29402".parse().unwrap(), api.clone());
    let (draft, revision): DraftSelection = load("s05-draft-selection.json");
    let saved = owner
        .network
        .draft(&owner.network.token().unwrap(), &owner.account, draft)
        .unwrap();
    assert_eq!(saved.revision, revision);
    let context = owner.binding.context;
    let delivery = pndr_nd1::Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        pndr_nd1::Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let recipients = recipient_policies();
    let inputs = financial_inputs(&saved, &recipients, &delivery);

    trust(owner, env, 3, cec_abci::client_trust::GuardMode::Create);
    let config = runtime_config(owner, env, workers, required_until, None);
    owner
        .wallet
        .start(
            &owner.session,
            config,
            Instant::now() + Duration::from_secs(1800),
        )
        .unwrap();
    let state = owner.request.directory.join("runtime-client");
    mkdir(&state);
    let proxy = owner.request.directory.join("client.sock");
    let transport = reply_loss::ReplyLoss::exact(
        &proxy,
        &owner.request.directory.join("actor.sock"),
        &root().join("s05-lost-reply.json"),
    );
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &proxy, &state)
            .unwrap(),
    );
    let sender = fs::read(root().join("p-change.public")).unwrap();
    import_policy(owner, &client, &sender, "S05 own enrolled change policy");
    let before = balances(&client, 2, if split() { [22, 60] } else { [9, 24] }, 0);
    let mut plan = owner
        .network
        .plan_batch_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            draft,
            revision,
            &inputs,
            choices(),
        )
        .unwrap();
    let count = if split() { 2 } else { 1 };
    owner
        .network
        .publish_batch_plan(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &mut plan,
            &inputs,
            |summary| {
                assert_eq!(summary.distinct_recipients, 2);
                assert_eq!(summary.transaction_count, Some(count));
                assert_eq!(
                    summary.total_cec_fee_atoms.as_deref(),
                    Some(if split() { "2" } else { "1" })
                );
                assert_eq!(
                    summary.whole_assessment,
                    if split() {
                        BatchAssessment::InputCapacity
                    } else {
                        BatchAssessment::Ready
                    }
                );
                assert_eq!(summary.partial_completion_possible, split());
                assert_eq!(summary.proposed_parts.len(), count);
                assert!(
                    summary
                        .proposed_parts
                        .iter()
                        .all(|part| part.fee_atoms == "1" && part.input_count == Some(2))
                );
                save("s05-displayed-plan.json", summary);
            },
        )
        .unwrap();
    assert_eq!(transport.financial_dispatches(), [0; 3]);
    assert_eq!(api.lock().unwrap().retained_packet_count(), 0);
    let selection_data = owner
        .network
        .select_batch_plan(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            plan,
            &inputs,
            split(),
        )
        .unwrap();
    let batch = selection_data.id();
    assert_eq!(transport.financial_dispatches(), [0; 3]);

    let mut initial = Some(selection_data);
    let mut outcomes = Vec::new();
    for index in 0..count {
        let selected = initial.take().unwrap_or_else(|| {
            owner
                .network
                .open_batch_selection(
                    &owner.wallet,
                    &owner.session,
                    &owner.account,
                    draft,
                    revision,
                )
                .unwrap()
        });
        assert_eq!(selected.id(), batch);
        let mut review = owner
            .network
            .review_batch_part(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &selected,
                &inputs,
                index,
                choices(),
            )
            .unwrap();
        owner
            .network
            .publish_batch_review(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &mut review,
                &inputs,
                |summary, exact| {
                    let rows = if split() {
                        index * 2..index * 2 + 2
                    } else {
                        0..4
                    };
                    assert_eq!(exact.legs.len(), rows.len());
                    for (leg, saved) in exact.legs.iter().zip(&saved.fields.rows[rows]) {
                        assert_eq!(leg.recipient_root_hex, saved.payment.root_hex);
                        assert_eq!(leg.payment.asset_hex, saved.payment.asset_hex);
                        assert_eq!(leg.payment.atoms, saved.payment.amount.to_string());
                    }
                    assert_eq!(exact.cec_fee.atoms, "1");
                    assert_eq!(
                        exact.total_cec_funding.atoms,
                        if split() { 11 } else { atomic_principal() + 1 }.to_string()
                    );
                    assert_eq!(exact.input_count, 2);
                    assert_eq!(exact.change_output_count, if split() { 0 } else { 2 });
                    assert_eq!(exact.changes.len(), usize::from(exact.change_output_count));
                    if !split() {
                        for (asset, change) in [
                            (NATIVE, atomic_change().to_string()),
                            (TOKEN, "2".to_owned()),
                        ] {
                            let denomination = hex::encode(asset);
                            let actual = exact
                                .changes
                                .iter()
                                .find(|change| change.asset_hex == denomination)
                                .unwrap();
                            assert_eq!(actual.atoms, change);
                        }
                    }
                    assert_eq!(exact.recipient_message, MEMO);
                    let display = serde_json::to_vec(&(summary, exact)).unwrap();
                    assert!(!String::from_utf8_lossy(&display).contains(PRIVATE_NOTE));
                    put(
                        &root().join(format!("s05-part-{index}-review.json")),
                        &display,
                    );
                },
            )
            .unwrap();
        let original_id = review.original_id().to_owned();
        let approved = owner
            .network
            .approve_batch_part(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                review,
                &inputs,
            )
            .unwrap();
        assert_eq!(approved.original().local_request_id(), original_id);
        let request = approved.original().request_sha256_hex().to_owned();
        save(
            &format!("s05-part-{index}-approved.json"),
            &json!({
                "batch":batch,"original_id":original_id,"request_sha256":request,
            }),
        );
        let unknown = split() && index == 1;
        if unknown {
            transport.withhold_once(&original_id);
        }
        let delivery = approved.deliver_once(&client);
        let response = delivery.result.unwrap();
        save(&format!("s05-part-{index}-attempted.json"), &response);
        assert!(
            response.status == ResponseStatus::Unknown
                || (!unknown && response.status == ResponseStatus::Accepted)
        );
        let original = delivery.original;
        if unknown {
            wait_for("forwarded selected Confirm reply withheld", || {
                assert!(
                    !owner.wallet.runtime_is_finished(),
                    "selected original actor stopped"
                );
                transport.dropped.load(Ordering::Acquire).then_some(())
            });
            let group = owner
                .network
                .observe_batch(
                    &owner.wallet,
                    &owner.session,
                    &owner.account,
                    &client,
                    draft,
                    revision,
                )
                .unwrap();
            assert!(!group.complete);
            assert_eq!(group.parts[0].state, BatchOriginalState::Verified);
            assert!(group.parts[1].historical_transport == Some(ResponseStatus::Unknown));
            assert_eq!(group.parts[1].original_id, original_id);
            save("s05-partial-unknown.json", &group);
            let same_selection = owner
                .network
                .open_batch_selection(
                    &owner.wallet,
                    &owner.session,
                    &owner.account,
                    draft,
                    revision,
                )
                .unwrap();
            assert!(
                owner
                    .network
                    .review_batch_part(
                        &owner.wallet,
                        &owner.session,
                        &owner.account,
                        &client,
                        &same_selection,
                        &inputs,
                        index,
                        choices(),
                    )
                    .is_err()
            );
            let retained = original.load_original().unwrap();
            let preview = owner
                .wallet
                .preview_command(&owner.session, retained.command())
                .unwrap();
            let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
            assert!(original.deliver_once_authorized(&grant).is_err());
            assert_eq!(transport.financial_dispatches(), [2, 0, 0]);
        }

        let result = settle(chain, owner, env, &api, &client, &original, index + 1);
        assert_eq!(original.request_sha256_hex(), request);
        let group = owner
            .network
            .observe_batch(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                draft,
                revision,
            )
            .unwrap();
        assert_eq!(group.parts[index].original_id, original_id);
        assert_eq!(
            group.parts[index].request_hash.map(hex::encode).as_deref(),
            Some(request.as_str())
        );
        assert_eq!(group.parts[index].state, BatchOriginalState::Verified);
        assert_eq!(group.complete, index + 1 == count);
        if index + 1 < count {
            assert_eq!(group.parts[index + 1].state, BatchOriginalState::Unapproved);
            assert!(group.parts[index + 1].request_hash.is_none());
            assert_eq!(transport.financial_dispatches(), [1, 0, 0]);
        }
        let held = if !split() {
            [atomic_change(), 2]
        } else if index == 0 {
            [11, 30]
        } else {
            [0, 0]
        };
        let after = balances(&client, chain.height - 1, held, 2 * (index as u64 + 1));
        save(
            &format!("s05-part-{index}-final.json"),
            &json!({
                "actual":result, "after":after, "group":group,
            }),
        );
        outcomes.push(result);
    }
    let mut used = BTreeSet::new();
    for part in &outcomes {
        for nullifier in part["actual_input_nullifiers"].as_array().unwrap() {
            assert!(used.insert(nullifier.as_str().unwrap()));
        }
    }
    assert_eq!(used.len(), count * 2);
    let routes = protected_routes();
    for route in &routes {
        assert_eq!(route["retained_admissions"].as_array().unwrap().len(), 1);
    }
    let dispatches = transport.financial_dispatches();
    assert_eq!(dispatches, [count, 0, 0]);
    drop(client);
    drop(transport);
    let report = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, count as u64);
    assert_eq!(report.unfinished_workers, 0);
    save("s05-primary-actor.json", &report);
    save(
        "s05-financial-final.json",
        &json!({
            "batch":batch, "draft":draft, "revision":revision, "before":before,
            "parts":outcomes, "actual_routes":routes, "verified_height":chain.height - 1,
            "financial_dispatches":dispatches,
            "actual_cec_fees":api.lock().unwrap().ledger().collected_fees().to_string(),
        }),
    );

    api.lock().unwrap().observe_only();
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .arg(selection)
            .args(["--phase", "cold"])
            .status()
            .unwrap()
            .success()
    );
    let api = api.lock().unwrap();
    assert_eq!(api.submit_requests, count as u64);
    assert_eq!(api.blocked_submissions, 0);
    assert_eq!(api.retained_packet_count(), count);
    save(
        "s05-api-accounting.json",
        &json!({
            "total_original_submissions":api.submit_requests,
            "cold_http_submissions":0,"blocked_cold_http_submissions":api.blocked_submissions,
            "retained_packets":api.retained_packet_count(),"ledger_fee_total":api.ledger().collected_fees().to_string(),
        }),
    );
    // The lock is released before stopping the owned HTTP server.
    drop(api);
    drop(server);
}

pub(super) fn retained_genesis(helper: &Path) -> (Arc<ApplicationGenesis>, PathBuf, PathBuf) {
    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let identity = |key: &str| {
        hex::decode(manifest[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("profile")).unwrap();
    let engine = root().join("native/engine-genesis.json");
    let blocks = root().join("native/blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            identity("engine_genesis_sha256_hex"),
            identity("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    (genesis, engine, blocks)
}

/// Continue observations for the exact atomic original that already reached
/// the signed writer. No original approval, proof job or release is reachable.
pub(super) fn reconcile(selection: &Path, selected: &Value, workers: &Workers, helper: &Path) {
    assert_eq!(fixture(), Fixture::S05AtomicRepair);
    let deadline = Instant::now() + Duration::from_secs(600);
    let approved: Value = load("s05-part-0-approved.json");
    let (draft, revision): DraftSelection = load("s05-draft-selection.json");
    let (genesis, engine, blocks) = retained_genesis(helper);
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let height = 4;
    let checkpoints = (1..=height)
        .map(|height| {
            let replay =
                VerifiedReplay::replay(&genesis, helper, &engine, &blocks, height).unwrap();
            api::SignedCheckpoint::verify(
                &genesis,
                replay,
                helper,
                &engine,
                &blocks,
                fs::read(blocks.join(format!("block-{height}.json"))).unwrap(),
                fs::read(blocks.join(format!("commit-{height}.json"))).unwrap(),
            )
        })
        .collect();
    let mut state = api::FinancialApi::open(&root().join("api"), genesis, checkpoints);
    let ledger = state.ledger();
    assert_eq!(ledger.height(), height);
    assert_eq!(ledger.collected_fees(), 1);
    assert_eq!(state.retained_packet_count(), 1);
    assert!(state.pending_entries().is_empty());
    let committed = ledger.committed_payments().back().unwrap();
    assert_eq!(committed.height(), height);
    let payment = committed.payment();
    assert_eq!(payment.fee(), 1);
    assert_eq!(payment.nullifiers().len(), 2);
    assert_eq!(payment.commitments().len(), 6);
    for nullifier in payment.nullifiers() {
        assert_eq!(ledger.spends().get(nullifier), Some(payment.tx_id()));
    }
    state.observe_only();
    let api = Arc::new(Mutex::new(state));
    let server = api::ApiServer::start("127.0.0.1:29402".parse().unwrap(), api.clone());
    let clock = WallClock::start();
    let server_pin = selected
        .get("coordinator_server")
        .map(|pin| serde_json::from_value(pin.clone()).unwrap())
        .unwrap_or_else(|| workers.coordinator.clone());
    let services = Services::resume_fixture(fixture(), workers, &server_pin, deadline).unwrap();
    let owner = open_retained_owner(&env);
    let original_id = approved["original_id"].as_str().unwrap();
    let local = hex::decode(original_id).unwrap().try_into().unwrap();
    let historical = {
        let client = Arc::new(
            owner
                .wallet
                .runtime_client(
                    &owner.session,
                    &owner.request.directory.join("client.sock"),
                    &owner.request.directory.join("runtime-client"),
                )
                .unwrap(),
        );
        let route = owner
            .network
            .open_original_with_client(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                original_id,
            )
            .unwrap();
        assert_eq!(route.request_sha256_hex(), approved["request_sha256"]);
        let retained = route.load_original().unwrap();
        client.recorded_response(&retained).unwrap().unwrap()
    };
    assert!(historical.status == ResponseStatus::Unknown);
    let guarded = owner
        .wallet
        .fixture_guarded_original_disposition(&owner.session, fixture(), Role::Payer, local)
        .unwrap();
    assert!(guarded.workflow_present);
    let from = guarded.retained_public_height;
    assert!(matches!(from, 2 | 4));
    trust(
        &owner,
        &env,
        from + 1,
        cec_abci::client_trust::GuardMode::Open,
    );
    let origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let config = runtime_config(&owner, &env, workers, origin + 1800, None);
    assert_eq!(
        owner
            .wallet
            .fixture_reconcile_original_history(
                &owner.session,
                fixture(),
                &owner.request,
                &env,
                &config.services,
                local,
                deadline,
            )
            .unwrap(),
        height
    );
    if from != height {
        owner
            .wallet
            .renew_chain_trust(&owner.session, &engine, &blocks, height + 1, deadline)
            .unwrap();
    }
    assert!(owner.wallet.close().unwrap().is_none());
    save(
        "s05-retained-reconciliation.json",
        &json!({
            "historical_transport":historical,"guarded_before":guarded,
            "verified_height":height,"snapshot_reconciliation_only":true,
        }),
    );
    save(
        "s05-financial-final.json",
        &json!({
            "batch":approved["batch"],
            "draft":draft,"revision":revision,"verified_height":height,
            "parts":[{
                "original_id":original_id,"request_sha256":approved["request_sha256"],
                "verified_height":height,"committed_transaction_id":hex::encode(payment.tx_id()),
                "actual_input_nullifiers":payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),
                "actual_output_count":payment.commitments().len(),"actual_collect_fee_atoms":1,
                "independent_successor":height+1,
            }],
            "actual_routes":protected_routes(),
            "actual_cec_fees":"1","same_original_reconciled":true,
        }),
    );
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .arg(selection)
            .args(["--phase", "cold"])
            .status()
            .unwrap()
            .success()
    );
    {
        let state = api.lock().unwrap();
        assert_eq!(state.submit_requests, 0);
        assert_eq!(state.blocked_submissions, 0);
        assert_eq!(state.retained_packet_count(), 1);
        save(
            "s05-api-accounting.json",
            &json!({
                "retained_packets":state.retained_packet_count(),
                "ledger_fee_total":state.ledger().collected_fees().to_string(),
                "cold_http_submissions":state.submit_requests,
                "blocked_cold_http_submissions":state.blocked_submissions,
            }),
        );
    }
    drop(server);
    services.stop().unwrap();
    drop(clock);
}

pub(super) fn cold(selected: &Value, workers: &Workers, helper: &Path) {
    let finality: Value = load("s05-financial-final.json");
    let draft: Id = serde_json::from_value(finality["draft"].clone()).unwrap();
    let revision: Id = serde_json::from_value(finality["revision"].clone()).unwrap();
    let height = finality["verified_height"].as_u64().unwrap();
    let parts = finality["parts"].as_array().unwrap();
    let (genesis, engine, blocks) = retained_genesis(helper);
    let env = SetupEnvironment {
        genesis,
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let mut owner = open_retained_owner(&env);
    let origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    trust(
        &owner,
        &env,
        height + 1,
        cec_abci::client_trust::GuardMode::Open,
    );
    let config = runtime_config(&owner, &env, workers, origin + 1800, None);
    owner
        .wallet
        .start(
            &owner.session,
            config,
            Instant::now() + Duration::from_secs(300),
        )
        .unwrap();
    let proxy = owner.request.directory.join("client.sock");
    let transport = reply_loss::ReplyLoss::observe_only(
        &proxy,
        &owner.request.directory.join("actor.sock"),
        &root().join("s05-unexpected-cold-reply.json"),
    );
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &proxy,
                &owner.request.directory.join("runtime-client"),
            )
            .unwrap(),
    );
    let observation = owner
        .network
        .observe_batch(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            draft,
            revision,
        )
        .unwrap();
    assert_eq!(
        serde_json::to_value(observation.batch).unwrap(),
        finality["batch"]
    );
    assert!(observation.complete);
    assert_eq!(observation.parts.len(), parts.len());
    for (index, (actual, expected)) in observation.parts.iter().zip(parts).enumerate() {
        assert_eq!(actual.original_id, expected["original_id"]);
        assert_eq!(
            actual.request_hash.map(hex::encode).as_deref(),
            expected["request_sha256"].as_str()
        );
        assert_eq!(actual.state, BatchOriginalState::Verified);
        if split() && index == 1 {
            assert!(actual.historical_transport == Some(ResponseStatus::Unknown));
        }
        let operation = actual.operation.as_ref().unwrap();
        assert_eq!(operation.status, NativeOutgoingStatus::Confirmed);
        assert!(operation.initial_protection == InitialProtection::Established);
        assert_eq!(
            operation.fees.approved_fee_cec.exact().unwrap().atomic().0,
            1
        );
        assert_eq!(
            operation.confirmation.as_ref().unwrap().observation.height,
            height
        );
        assert_eq!(
            operation.transaction_id_hex.as_deref(),
            expected["committed_transaction_id"].as_str()
        );
        assert!(expected["verified_height"].as_u64().unwrap() <= height);
    }
    let held = if split() {
        [0, 0]
    } else {
        [atomic_change(), 2]
    };
    let balances = balances(&client, height, held, 2 * parts.len() as u64);
    let dispatches = transport.financial_dispatches();
    assert_eq!(dispatches, [0; 3]);
    drop(client);
    drop(transport);
    let report = owner.wallet.close().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
    assert_eq!(report.unfinished_workers, 0);
    assert!(report.terminal_error.is_none());
    save(
        "s05-cold-final.json",
        &json!({
            "process":std::process::id(),"group":observation,"balances":balances,
            "financial_dispatches":dispatches,"actor":report,"source_head":selected["source_head"],
        }),
    );
}
