//! Independent accounting of the stopped ordinary GUI batch originals with a
//! single full signed replay. The live validator APIs supply counters only.
use super::*;
use cec_abci::observer::BlockEvidence;
use cec_wallet::pndr_api::FeeCut;
use serde::Deserialize;
use std::collections::BTreeSet;

const TOKEN: Id = [1; 32];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopSelection {
    schema: String,
    atomic: Option<DesktopGroup>,
    split: DesktopGroup,
    #[serde(default)]
    signed_through: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopGroup {
    draft: String,
    revision: String,
    group: String,
    parts: Vec<DesktopOriginal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopOriginal {
    original: String,
    request_sha256: Option<String>,
}

#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct FundingEntry {
    asset: String,
    atoms: String,
    nullifier: String,
}

pub(in super::super) fn s05_recipient_preflight(env: &SetupEnvironment<'_>) {
    mixed_recipient_preflight(env, GuiSelection::S05, "cec-wallet-gui-s05-recipient-provider-preflight-v1");
}

pub(in super::super) fn s07_recipient_preflight(env: &SetupEnvironment<'_>) {
    mixed_recipient_preflight(env, GuiSelection::S07, "cec-wallet-gui-s07-recipient-provider-preflight-v1");
}

fn mixed_recipient_preflight(env: &SetupEnvironment<'_>, selection: GuiSelection, schema: &str) {
    let started = Instant::now();
    let manifest = selected_manifest(env, selection);
    let q: Value = load("receiving-evidence.json");
    let r: Value = load("receiving-evidence-r.json");
    assert_ne!(q["contact_root"], r["contact_root"]);
    assert_ne!(q["bundle_id"], r["bundle_id"]);
    let before: Value = load("validator-before.json");
    assert_eq!(monetary_counts(&env.genesis), before);
    let q_providers = preflight_role(env, &manifest, Role::Recipient, &q, false);
    let r_providers = preflight_role(env, &manifest, Role::Onward, &r, false);
    let after = monetary_counts(&env.genesis);
    assert_eq!(after, before);
    println!(
        "{}",
        json!({
            "schema": schema, "passed": true,
            "funded_until": manifest["funded_until"], "q": q_providers, "r": r_providers,
            "validator_counts_before": before, "validator_counts_after": after,
            "elapsed_seconds": started.elapsed().as_secs_f64(),
        })
    );
}

fn canonical_id(text: &str) -> Id {
    let id = cec_api::id(text).unwrap();
    assert_eq!(hex::encode(id), text);
    id
}

fn canonical_original(text: &str) -> [u8; 16] {
    let id: [u8; 16] = hex::decode(text).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(id), text);
    assert_ne!(id, [0; 16]);
    id
}

fn authenticate_group(
    env: &SetupEnvironment<'_>,
    owner: &Owner,
    group: &DesktopGroup,
    split: bool,
) -> Value {
    let record = owner
        .wallet
        .fixture_s05_accounting_group(
            &owner.session,
            env,
            &owner.network,
            &owner.account,
            canonical_id(&group.draft),
            canonical_id(&group.revision),
        )
        .unwrap();
    assert_eq!(record["group"], group.group);
    assert_eq!(record["rows"], 4);
    assert_eq!(record["precision"], json!([0, 2, 0, 2]));
    let actual = record["parts"].as_array().unwrap();
    assert_eq!(actual.len(), if split { 2 } else { 1 });
    assert_eq!(actual.len(), group.parts.len());
    let mut covered = 0;
    for (row, selected) in actual.iter().zip(&group.parts) {
        assert_eq!(row["original"], selected.original);
        assert_eq!(
            row["request_sha256"].as_str(),
            selected.request_sha256.as_deref()
        );
        assert_eq!(row["start"], covered);
        let end = row["end"].as_u64().unwrap();
        assert!(covered < end && end <= 4);
        covered = end;
    }
    assert_eq!(covered, 4);
    record
}

fn checked_cut<'a>(replay: &'a VerifiedReplay, cut: &FeeCut) -> &'a BlockEvidence {
    let signed = &replay.blocks()[usize::try_from(cut.height - 1).unwrap()];
    assert_eq!(signed.height, cut.height);
    assert_eq!(hex::encode(signed.state_hash), cut.state_hash_hex);
    assert_eq!(Some(hex::encode(signed.block_hash)), cut.block_hash_hex);
    signed
}

fn check_balance(
    actual: &OrdinaryBalances,
    expected: &BTreeMap<Id, u128>,
    require_unreserved: bool,
) {
    assert!(actual.valid());
    assert_eq!(
        actual.assets.len(),
        expected.values().filter(|amount| **amount > 0).count()
    );
    for row in &actual.assets {
        let held = expected[&row.asset];
        assert!(held > 0);
        assert_eq!(row.precision, Some(if row.asset == NATIVE { 0 } else { 2 }));
        assert_eq!(row.ordinary_held.atomic().0, held);
        if require_unreserved {
            assert_eq!(row.available_at_cut.atomic().0, held);
            assert_eq!(row.reserved_inputs.atomic().0, 0);
        }
    }
}

fn atomic_totals(totals: &BTreeMap<Id, u128>) -> Value {
    json!(
        totals
            .iter()
            .map(|(asset, atoms)| (hex::encode(asset), atoms.to_string()))
            .collect::<BTreeMap<_, _>>()
    )
}

pub(in super::super) fn s05_accounting(env: &SetupEnvironment<'_>, evidence: &Path, digest: &str) {
    let started = Instant::now();
    let manifest = selected_manifest(env, GuiSelection::S05);
    let selection: DesktopSelection =
        serde_json::from_value(checked_gui_evidence(evidence, digest)).unwrap();
    assert_eq!(
        selection.schema,
        "cec-wallet-gui-s05-accounting-selection-v1"
    );
    assert!(selection.signed_through.is_none());
    let split_only = root().ends_with("gui-s05/r3");
    assert_eq!(selection.atomic.is_none(), split_only);
    assert!(
        selection
            .atomic
            .as_ref()
            .is_none_or(|atomic| atomic.group != selection.split.group)
    );
    let count = if split_only { 2 } else { 3 };
    let q: Value = load("receiving-evidence.json");
    let r: Value = load("receiving-evidence-r.json");
    let q_root = q["contact_root"].as_str().unwrap();
    let r_root = r["contact_root"].as_str().unwrap();
    assert_ne!(q_root, r_root);

    let validator_baseline: Value = load("validator-before.json");
    let validator_start = monetary_counts(&env.genesis);
    check_admission_delta(&validator_baseline, &validator_start, count);
    check_owner_files(&manifest, "p");
    let mut payer = open_retained_owner(env);
    let atomic = selection
        .atomic
        .as_ref()
        .map(|group| authenticate_group(env, &payer, group, false));
    let split = authenticate_group(env, &payer, &selection.split, true);
    let parts = selected_children(&selection);
    assert_eq!(parts.len(), count);
    let originals = parts
        .iter()
        .map(|part| canonical_original(&part.original))
        .collect::<Vec<_>>();
    let payer_status = payer
        .wallet
        .fixture_guarded_gui_s05_accounting(&payer.session, env, &originals)
        .unwrap();
    assert_eq!(payer_status.remaining_locks, 0);
    let socket = payer.request.directory.join("actor.sock");
    assert!(!socket.exists());
    let state = payer.request.directory.join("runtime-client");
    let client = Arc::new(
        payer
            .wallet
            .runtime_client(&payer.session, &socket, &state)
            .unwrap(),
    );
    let durable = check_original_routes(
        &payer,
        &client,
        &state,
        &parts,
        &payer_status.originals,
        [&q, &r],
    );
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(client);
    assert!(payer.wallet.close().unwrap().is_none());

    let candidates = payer_status
        .originals
        .iter()
        .map(|original| original.candidate)
        .collect::<Vec<_>>();
    let recipients = [Role::Recipient, Role::Onward].map(|role| {
        check_owner_files(&manifest, role.name());
        let mut owner = open_retained_role(env, role);
        assert!(!owner.request.directory.join("actor.sock").exists());
        let evidence = owner
            .wallet
            .fixture_guarded_gui_s05_incoming(&owner.session, env, role, &candidates)
            .unwrap();
        assert!(owner.wallet.close().unwrap().is_none());
        evidence
    });

    let height = recipients
        .iter()
        .map(|recipient| recipient.observed.height)
        .chain([payer_status.balances.cut.verified_height])
        .max()
        .unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        height,
    )
    .unwrap();
    let following = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    assert_eq!(following.height, height + 1);
    let expected = expected_legs([q_root, r_root], &split, !split_only, true);
    let signed = check_conservation(env, &replay, &following, &payer_status, &expected, true);
    let recipient_reports = [q_root, r_root]
        .into_iter()
        .zip(recipients)
        .zip(["recipient-before.json", "onward-before.json"])
        .map(|((contact, recipient), baseline)| {
            check_recipient(
                &replay,
                contact,
                recipient,
                baseline,
                &payer_status.originals,
            )
        })
        .collect::<Vec<_>>();
    let validator_end = monetary_counts(&env.genesis);
    assert_eq!(validator_start, validator_end);
    println!(
        "{}",
        json!({
            "schema": "cec-wallet-gui-s05-accounting-v1", "selection_sha256": digest,
            "atomic_group": atomic, "split_group": split, "durable_originals": durable,
            "signed_accounting": signed, "recipients": recipient_reports,
            "validator_counts_before": validator_baseline, "validator_counts_after": validator_end,
            "ordinary_admission_delta": count, "verifier_financial_dispatch_counts": [0, 0],
            "elapsed_seconds": started.elapsed().as_secs_f64(),
        })
    );
}

pub(in super::super) fn s05_stopped_accounting(
    env: &SetupEnvironment<'_>,
    evidence: &Path,
    digest: &str,
) {
    assert_eq!(fixture(), Fixture::GuiS05R2);
    let started = Instant::now();
    let manifest = selected_manifest(env, GuiSelection::S05);
    let selection: DesktopSelection =
        serde_json::from_value(checked_gui_evidence(evidence, digest)).unwrap();
    assert_eq!(
        selection.schema,
        "cec-wallet-gui-s05-stopped-partial-selection-v1"
    );
    let atomic_selection = selection.atomic.as_ref().unwrap();
    assert_ne!(atomic_selection.group, selection.split.group);
    assert!(
        selection.split.parts[0].request_sha256.is_some()
            && selection.split.parts[1].request_sha256.is_none()
    );
    assert!(!root().join("ordinary-batch-split-next-click.json").exists());
    let joined: Value = load("supervisor/joined.json");
    assert_eq!(joined["job_process_joined"], true);
    assert_eq!(joined["setup_returncode"], 0);
    let baseline: Value = load("monetary-counters-before.json");
    let stopped: Value = load("monetary-counters-after.json");
    check_stopped_counters(&baseline, &stopped);
    check_owner_files(&manifest, "p");
    let mut payer = open_retained_owner(env);
    let atomic = authenticate_group(env, &payer, atomic_selection, false);
    let split = authenticate_group(env, &payer, &selection.split, true);
    let parts = selected_children(&selection);
    assert_eq!(parts.len(), 2);
    let originals = std::array::from_fn(|index| canonical_original(&parts[index].original));
    let accounting = payer
        .wallet
        .fixture_guarded_gui_s05_stopped_partial(&payer.session, env, &originals)
        .unwrap();
    let socket = payer.request.directory.join("actor.sock");
    assert!(
        !socket.exists(),
        "use the private stopped copy without a runtime socket"
    );
    let state = payer.request.directory.join("runtime-client");
    let client = Arc::new(
        payer
            .wallet
            .runtime_client(&payer.session, &socket, &state)
            .unwrap(),
    );
    let q: Value = load("receiving-evidence.json");
    let r: Value = load("receiving-evidence-r.json");
    let q_root = q["contact_root"].as_str().unwrap();
    let r_root = r["contact_root"].as_str().unwrap();
    assert_ne!(q_root, r_root);
    let durable = check_original_routes(
        &payer,
        &client,
        &state,
        &parts,
        &accounting.originals,
        [&q, &r],
    );
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(client);
    assert!(payer.wallet.close().unwrap().is_none());
    let height = selection.signed_through.unwrap();
    assert!(height >= accounting.balances.cut.verified_height);
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        height,
    )
    .unwrap();
    let following = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    assert_eq!(following.height, height + 1);
    let expected = expected_legs([q_root, r_root], &split, true, false);
    let signed = check_conservation(env, &replay, &following, &accounting, &expected, false);
    println!(
        "{}",
        json!({
            "schema": "cec-wallet-gui-s05-stopped-partial-accounting-v1", "selection_sha256": digest,
            "atomic_group": atomic, "split_group": split, "durable_originals": durable,
            "signed_accounting": signed, "ordinary_admission_delta": 2,
            "validator_counts_before": baseline, "validator_counts_after": stopped,
            "verifier_financial_dispatch_counts": [0, 0], "runtime_started": false,
            "elapsed_seconds": started.elapsed().as_secs_f64(),
        })
    );
}

fn check_stopped_counters(before: &Value, after: &Value) {
    let before = before.as_object().unwrap();
    let after = after.as_object().unwrap();
    assert!(before.keys().eq(after.keys()));
    let mut ordinary = 0;
    for (validator, row) in before {
        let old = row.as_object().unwrap();
        let new = after[validator].as_object().unwrap();
        assert!(old.keys().eq(new.keys()));
        for (kind, baseline) in old {
            assert_eq!(baseline, 0);
            let value = new[kind].as_u64().unwrap();
            if kind == "ordinary_submissions" {
                ordinary += value;
            } else {
                assert_eq!(value, 0);
            }
        }
    }
    assert_eq!(ordinary, 2);
}

fn selected_children(selection: &DesktopSelection) -> Vec<&DesktopOriginal> {
    selection
        .atomic
        .iter()
        .flat_map(|group| &group.parts)
        .chain(&selection.split.parts)
        .filter(|part| part.request_sha256.is_some())
        .collect()
}

fn expected_legs<'a>(
    [q, r]: [&'a str; 2],
    split: &Value,
    atomic: bool,
    second: bool,
) -> Vec<Vec<(&'a str, Id, u64)>> {
    let boundary = split["parts"][0]["end"].as_u64().unwrap() as usize;
    let split_legs = [
        (q, NATIVE, 10),
        (q, TOKEN, 30),
        (r, NATIVE, 11),
        (r, TOKEN, 31),
    ];
    let mut expected = Vec::new();
    if atomic {
        expected.push(vec![
            (q, NATIVE, 4),
            (q, TOKEN, 10),
            (r, NATIVE, 3),
            (r, TOKEN, 12),
        ]);
    }
    expected.push(split_legs[..boundary].to_vec());
    if second {
        expected.push(split_legs[boundary..].to_vec());
    }
    expected
}

fn check_admission_delta(before: &Value, after: &Value, count: usize) {
    let before = before.as_array().unwrap();
    let after = after.as_array().unwrap();
    assert_eq!(before.len(), after.len());
    let mut admissions = 0;
    for (old, new) in before.iter().zip(after) {
        assert_eq!(old["fee_market"], new["fee_market"]);
        admissions += new["ordinary"]
            .as_u64()
            .unwrap()
            .checked_sub(old["ordinary"].as_u64().unwrap())
            .unwrap();
    }
    assert_eq!(admissions, count as u64);
}

fn check_original_routes(
    payer: &Owner,
    client: &Arc<RuntimeClient>,
    state: &Path,
    parts: &[&DesktopOriginal],
    originals: &[cec_wallet::s03_financial_fixture::GuiS05OriginalAccounting],
    recipients: [&Value; 2],
) -> Vec<Value> {
    let mut attempted = BTreeSet::new();
    for entry in fs::read_dir(state).unwrap() {
        let path = entry.unwrap().path();
        if !path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(".request.json")
        {
            continue;
        }
        let retained = client.load_retained_file(&path).unwrap();
        let money = matches!(
            retained.command(),
            TypedRuntimeCommand::ContactPayment {
                operation: WalletCommand::Confirm { .. }
                    | WalletCommand::Reserve { .. }
                    | WalletCommand::Contribute { .. },
            }
        );
        let id = retained.local_request_id();
        if money {
            assert!(state.join(format!("{id}.delivery.lock")).is_file());
            assert!(attempted.insert(id.to_owned()));
        }
    }
    assert_eq!(
        attempted,
        parts.iter().map(|part| part.original.clone()).collect()
    );

    parts.iter().zip(originals).map(|(part, stored)| {
        let route = payer.network.open_original_with_client(&payer.wallet, &payer.session, &payer.account, client, &part.original).unwrap();
        assert_eq!(route.local_request_id(), part.original);
        let digest = part.request_sha256.as_deref().unwrap();
        assert_eq!(route.request_sha256_hex(), digest);
        assert_eq!(stored.fees.command_id, part.original);
        assert_eq!(stored.fees.original_request_sha256_hex, digest);
        let retained = route.load_original().unwrap();
        let TypedRuntimeCommand::ContactPayment { operation: WalletCommand::Confirm { command_id, quote } } = retained.command() else {
            panic!("desktop-selected child is not a retained Confirm");
        };
        assert_eq!(command_id, &part.original);
        assert_eq!(quote.fee, TARGET_FEE);
        assert_eq!(quote.fee, stored.fees.approved_fee);
        assert!(quote.request_id.is_none() && quote.memo.is_empty());
        for leg in &quote.legs {
            let selected = recipients.iter().find(|recipient| recipient["contact_root"] == leg.payment.root_hex).unwrap();
            assert_eq!(selected["bundle_id"], leg.bundle_id_hex);
            assert_eq!(selected["policy_commitment"], leg.policy_commitment_hex);
            assert_eq!(selected["policy_generation"], leg.bundle_generation);
        }
        let response = route.recorded_response_with_client(client).unwrap().unwrap();
        assert!(matches!(response.status, ResponseStatus::Accepted | ResponseStatus::Unknown));
        assert_eq!(route.delivery_evidence().unwrap(), OriginalDeliveryEvidence::AttemptReceipt);
        json!({
            "original_id": part.original, "request_sha256": digest,
            "historical_transport": response.status, "historical_transport_code": response.error_code,
            "quote_id": quote.quote_id, "policy_bound_legs": quote.legs,
            "protected_request_sha256": hex::encode(sha(&client.request_file(&retained).unwrap())),
            "protected_receipt_sha256": hex::encode(sha(&client.receipt_file(&retained).unwrap())),
            "delivery_lock_sha256": hex::encode(sha(&state.join(format!("{}.delivery.lock", part.original)))),
            "initial_protection": "established", "proof_dispatch_record_present": true, "submission_acknowledged": true,
        })
    }).collect()
}

fn check_conservation(
    env: &SetupEnvironment<'_>,
    replay: &VerifiedReplay,
    following: &BlockEvidence,
    payer: &cec_wallet::s03_financial_fixture::GuiS05Accounting,
    expected: &[Vec<(&str, Id, u64)>],
    require_settled: bool,
) -> Value {
    let ledger = replay.ledger();
    let count = expected.len();
    assert_eq!(ledger.committed_payments().len(), count);
    assert_eq!(payer.originals.len(), count);
    assert!(ledger.registry().tokens() == env.genesis.ledger().registry().tokens());
    assert_eq!(ledger.registry().tokens()[&TOKEN].precision, 2);
    let mut preflight: Vec<FundingEntry> = load("sender-batch-funding.json");
    preflight.sort();
    let mut authenticated = payer
        .genesis_inputs
        .iter()
        .map(|note| FundingEntry {
            asset: hex::encode(note.asset),
            atoms: note.atoms.to_string(),
            nullifier: hex::encode(note.nullifier),
        })
        .collect::<Vec<_>>();
    authenticated.sort();
    assert!(authenticated == preflight);
    let before: OrdinaryBalances = load("sender-before.json");
    let mut available_notes = BTreeMap::new();
    let mut held = BTreeMap::new();
    for note in &payer.genesis_inputs {
        assert_eq!(
            env.genesis.ledger().commitments()[note.position as usize],
            note.commitment
        );
        assert!(
            available_notes
                .insert(
                    note.position,
                    (note.commitment, note.asset, note.atoms, None)
                )
                .is_none()
        );
        *held.entry(note.asset).or_insert(0) += u128::from(note.atoms);
    }
    check_balance(&before, &held, true);
    assert_eq!(before.wallet_id, payer.balances.wallet_id);
    let mut payer_held_at_cut = held.clone();
    let mut spent = BTreeSet::new();
    let mut fees_by_height = BTreeMap::new();
    let mut principal_total = BTreeMap::new();
    let mut rows = Vec::new();
    let mut previous_height = before.cut.verified_height;
    let mut new_change_notes = 0;
    for ((signed, original), legs) in ledger
        .committed_payments()
        .iter()
        .zip(&payer.originals)
        .zip(expected)
    {
        let committed = signed.payment();
        let fee = committed.fee();
        let height = signed.height();
        assert!(height > previous_height);
        previous_height = height;
        let inclusion = &replay.blocks()[height as usize - 1];
        assert_eq!(inclusion.height, height);
        if let Some(collected) = original.fees.collected.as_ref() {
            assert_eq!(collected.fee, fee);
            assert_eq!(checked_cut(replay, &collected.checkpoint).height, height);
        } else {
            assert!(!require_settled);
        }
        let successor = replay.blocks().get(height as usize).unwrap_or(following);
        assert_eq!(successor.height, height + 1);
        assert_eq!(signed.height(), height);
        assert_eq!(committed.tx_id(), &original.candidate);
        assert_eq!(ledger.applied().get(committed.tx_id()).unwrap().0, height);
        assert_eq!(original.fees.approved_fee, fee);
        assert_eq!(fee, TARGET_FEE);
        assert_eq!(
            original.candidate_sha256,
            <Id>::from(Sha256::digest(committed.bytes()))
        );
        let decoded = Candidate::decode(committed.bytes()).unwrap();
        assert_eq!(decoded.identity().unwrap(), original.candidate);
        assert!(matches!(decoded.body.kind, Kind::Transfer));
        assert!(matches!(
            decoded.body.admission,
            AdmissionPolicy::HistoricalNam2
        ));
        assert_eq!(
            original.proof_sha256,
            <Id>::from(Sha256::digest(&decoded.proof))
        );
        assert!(
            committed
                .nullifiers()
                .iter()
                .copied()
                .eq(original.inputs.iter().map(|input| input.nullifier))
        );

        let mut input_atoms = BTreeMap::new();
        let mut out_atoms = BTreeMap::from([(NATIVE, u128::from(fee))]);
        let mut recipient_rows = Vec::new();
        let mut input_lineage = Vec::new();
        for input in &original.inputs {
            assert!(spent.insert(input.nullifier));
            assert_eq!(
                ledger.spends().get(&input.nullifier),
                Some(committed.tx_id())
            );
            assert_eq!(
                ledger.commitments()[input.position as usize],
                input.commitment
            );
            let previous = available_notes.remove(&input.position).unwrap();
            assert_eq!(
                (previous.0, previous.1, previous.2),
                (input.commitment, input.asset, input.atoms)
            );
            if let Some(origin) = previous.3 {
                assert_eq!(input.origin, origin);
            }
            input_lineage
                .push(json!({"note": input, "from_transaction": previous.3.map(hex::encode)}));
            *input_atoms.entry(input.asset).or_insert(0) += u128::from(input.atoms);
        }
        assert_eq!(committed.commitments().len(), original.outputs.len());
        for output in &original.outputs {
            let index = usize::from(output.index);
            let position = signed.first_position() + index as u64;
            assert_eq!(committed.commitments()[index], output.commitment);
            assert_eq!(ledger.commitments()[position as usize], output.commitment);
            *out_atoms.entry(output.asset).or_insert(0) += u128::from(output.atoms);
            if let Some(root) = output.recipient_root.as_deref() {
                recipient_rows.push((root, output.asset, output.atoms));
                *principal_total.entry(output.asset).or_insert(0) += u128::from(output.atoms);
                *held.get_mut(&output.asset).unwrap() -= u128::from(output.atoms);
            } else {
                assert!(
                    available_notes
                        .insert(
                            position,
                            (
                                output.commitment,
                                output.asset,
                                output.atoms,
                                Some(original.candidate)
                            )
                        )
                        .is_none()
                );
                new_change_notes += 1;
            }
        }
        recipient_rows.sort();
        let mut expected_legs = legs.to_vec();
        expected_legs.sort();
        assert_eq!(recipient_rows, expected_legs);
        assert_eq!(input_atoms, out_atoms);
        *held.get_mut(&NATIVE).unwrap() -= u128::from(fee);
        if height <= payer.balances.cut.verified_height {
            payer_held_at_cut = held.clone();
        }
        *fees_by_height.entry(height).or_insert(0) += fee;
        rows.push(json!({
            "original": original, "inputs_with_lineage": input_lineage,
            "signed_inclusion": {"height": height, "state_hash_hex": hex::encode(inclusion.state_hash),
                "block_hash_hex": hex::encode(inclusion.block_hash)},
            "first_output_position": signed.first_position(), "settlement_signed_time": inclusion.consensus_time,
            "signed_successor_height": successor.height, "signed_successor_hash": hex::encode(successor.block_hash),
            "post_settlement_held_atoms_from_replay": atomic_totals(&held),
        }));
    }
    for note in &payer.genesis_inputs {
        assert_eq!(
            ledger.spends().contains_key(&note.nullifier),
            spent.contains(&note.nullifier)
        );
    }
    let mut remaining = BTreeMap::new();
    for (_, asset, atoms, _) in available_notes.values() {
        *remaining.entry(*asset).or_insert(0) += u128::from(*atoms);
    }
    assert_eq!(
        held.iter()
            .filter(|(_, amount)| **amount > 0)
            .collect::<BTreeMap<_, _>>(),
        remaining.iter().collect()
    );
    check_balance(&payer.balances, &payer_held_at_cut, require_settled);
    if require_settled {
        assert_eq!(
            payer.balances.coverage.spent_notes,
            before.coverage.spent_notes + spent.len() as u64
        );
        assert_eq!(
            payer.balances.coverage.enumerated_notes,
            before.coverage.enumerated_notes + new_change_notes
        );
    }
    let observation = &payer.originals[0].fees.observation;
    assert_eq!(payer.balances.cut.verified_height, observation.height);
    checked_cut(replay, observation);
    let staking = ledger.staking().unwrap();
    let summary = fees_by_height
        .iter()
        .map(|(height, amount)| {
            let funded = staking.funding_record(*height).unwrap();
            assert_eq!(funded.fee_atoms, *amount);
            json!({"height": height, "fee_atoms": amount, "subsidy_atoms": funded.reward_atoms})
        })
        .collect::<Vec<_>>();
    let total_fee = fees_by_height.values().copied().sum::<u64>();
    assert_eq!(total_fee, count as u64 * TARGET_FEE);
    assert_eq!(staking.funded_fee_atoms(), u128::from(total_fee));
    assert_eq!(ledger.collected_fees(), 0);
    json!({
        "children": rows, "aggregate_principal_atoms": atomic_totals(&principal_total), "aggregate_fee_cec_atoms": total_fee.to_string(),
        "sender_held_after_signed_operations": atomic_totals(&held),
        "sender_before": before, "sender_after": payer.balances, "sender_reservation_locks_after": payer.remaining_locks,
        "fee_collection_and_separate_staking_subsidy": summary, "residual_fee_holdings_atoms": "0",
        "distinct_consumed_nullifiers": spent.len(), "signed_replay_height": ledger.height(),
        "signed_replay_successor_height": following.height, "signed_replay_successor_hash": hex::encode(following.block_hash),
    })
}

fn check_recipient(
    replay: &VerifiedReplay,
    contact: &str,
    owned: cec_wallet::s03_financial_fixture::GuiS05Incoming,
    baseline_file: &str,
    originals: &[cec_wallet::s03_financial_fixture::GuiS05OriginalAccounting],
) -> Value {
    checked_cut(replay, &owned.observed);
    assert_eq!(owned.observed.height, owned.balances.cut.verified_height);
    let before: OrdinaryBalances = load(baseline_file);
    assert!(before.valid());
    assert_eq!(before.wallet_id, owned.balances.wallet_id);
    let mut expected_held = before
        .assets
        .iter()
        .map(|row| (row.asset, row.ordinary_held.atomic().0))
        .collect::<BTreeMap<_, _>>();
    let mut matched = BTreeSet::new();
    let mut exact = Vec::new();
    assert_eq!(owned.activity.len(), originals.len());
    for (original, activity) in originals.iter().zip(&owned.activity) {
        assert!(activity.observation == owned.observed);
        assert_eq!(activity.transaction_id_hex, hex::encode(original.candidate));
        assert_eq!(activity.context.wallet_id, owned.balances.wallet_id);
        let cut = &owned.balances.cut;
        assert_eq!(activity.context.selection.network, cut.network);
        assert_eq!(activity.context.selection.config, cut.config);
        assert_eq!(activity.context.selection.profile, cut.profile);
        assert_eq!(activity.context.selection.genesis, cut.genesis);
        let signed = replay
            .ledger()
            .committed_payments()
            .iter()
            .find(|payment| payment.payment().tx_id() == &original.candidate)
            .unwrap();
        let expected = original
            .outputs
            .iter()
            .filter(|output| output.recipient_root.as_deref() == Some(contact));
        assert_eq!(activity.outputs.len(), expected.clone().count());
        for output in expected {
            let index = output.index;
            let receipt = activity
                .outputs
                .iter()
                .find(|row| row.output_index == index)
                .unwrap();
            assert_eq!(receipt.received_height, signed.height());
            assert_eq!(receipt.asset, output.asset);
            assert_eq!(receipt.amount.atomic().0, u128::from(output.atoms));
            let note = owned
                .outputs
                .iter()
                .find(|note| note.candidate == original.candidate && note.index == index)
                .unwrap();
            assert_eq!(note.position, signed.first_position() + u64::from(index));
            assert_eq!(note.commitment, output.commitment);
            assert_eq!(
                note.commitment,
                replay.ledger().commitments()[note.position as usize]
            );
            assert_eq!(note.asset, output.asset);
            assert_eq!(note.atoms, output.atoms);
            assert!(!note.spent && matched.insert(note.commitment));
            *expected_held.entry(note.asset).or_insert(0) += u128::from(note.atoms);
            exact.push(json!({"signed_height": signed.height(), "owned_note": note}));
        }
    }
    assert!(!matched.is_empty());
    assert_eq!(owned.outputs.len(), matched.len());
    check_balance(&owned.balances, &expected_held, true);
    assert_eq!(
        owned.balances.coverage.enumerated_notes,
        before.coverage.enumerated_notes + matched.len() as u64
    );
    assert_eq!(
        owned.balances.coverage.spent_notes,
        before.coverage.spent_notes
    );
    json!({
        "contact_root": contact, "signed_cut": owned.observed, "matched_receipts": exact,
        "baseline": before, "own_local_balance_cut": owned.balances,
        "cold_recipient_activity": owned.activity, "runtime_started": false,
    })
}
