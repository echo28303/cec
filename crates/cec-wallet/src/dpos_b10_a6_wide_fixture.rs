//! One separately selected signed-offline native commission right with 65
//! authenticated origins. It uses the ordinary protected owner and four Guards.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;
use cec_nam::dpos::{Action, Class};

pub(super) fn selected(root: &Path) -> bool {
    root == Path::new(a6::WIDE_RUN_ROOT)
}

pub(super) fn remaining_work() -> u64 {
    preflight();
    target_fixture::checked_remaining_work(
        "CEC_B10_A6_WIDE",
        Path::new(a6::WIDE_RUN_ROOT),
        "cec-dpos-b10-a6-wide-invocation-v1",
        a6::WIDE_MAX_HEIGHT,
        u64::try_from(a6::WIDE_MAX_HANDOVERS).unwrap(),
        2,
    )
}

fn shape(height: u64, claims: usize, selectors: usize) -> bool {
    match height {
        19 | 39 | 59 | 79 => claims == 0 && selectors == 1,
        67 | 69 | 74 | 76 | 78 => claims == 1 && selectors == 0,
        _ => claims == 0 && selectors == 0,
    }
}
fn preflight() {
    for height in 1..=79 {
        let claims = usize::from(matches!(height, 67 | 69 | 74 | 76 | 78));
        let selectors = usize::from(matches!(height, 19 | 39 | 59 | 79));
        assert!(shape(height, claims, selectors));
    }
    assert!(!shape(79, 1, 1));
    let capacity = cec_core::handover::Capacity::DposB03Local;
    assert_eq!(capacity.max_local_payments(), 16);
    assert_eq!(capacity.max_origin_dependency_bytes(), 524_288);
    assert!(10 * 22_911 <= capacity.local_dependency_bytes());
    assert!(10 * 22_911 <= capacity.global_dependency_bytes());
    assert!(81 <= a6::WIDE_MAX_HEIGHT);
    assert!(79usize / 5 <= a6::WIDE_MAX_HANDOVERS);
    assert!(5 <= crate::wallet_store::dpos_owner_store::MAX_PLANS);
}
#[test]
fn a6_wide_shape_uses_five_originals_and_singleton_segments() {
    preflight();
}

pub(super) fn retain_execution(root: &Path, init: &Value, app: &[u8]) {
    assert!(selected(root));
    retain(
        &root.join("execution.json"),
        &cec_core::cj::encode(&json!({
            "schema":"cec-dpos-b10-a6-wide-execution-v1", "run_root":root.to_str().unwrap(),
            "source_commit":std::env::var("CEC_B10_A6_WIDE_SOURCE_COMMIT").unwrap(),
            "local_profile_hex":hex::encode(a6::owner_frontier_profile()),
            "init_request_sha256":hex::encode(Sha256::digest(serde_json::to_vec(init).unwrap())),
            "app_state_sha256":hex::encode(Sha256::digest(app)),
            "max_native_height":a6::WIDE_MAX_HEIGHT,"max_fresh_work":2,"max_originals":12,
            "max_admission_markers":8,"max_handovers":a6::WIDE_MAX_HANDOVERS
        }))
        .unwrap(),
    );
}

pub(super) fn prepare_offered(h: &A1History, height: u64, offered: &mut Vec<Vec<u8>>) {
    if matches!(height, 19 | 39 | 59 | 79) {
        assert!(
            offered.is_empty(),
            "retained transition owns its singleton block"
        );
        let cut = h.inner.writers[0].snapshot().unwrap();
        let prior = h.inner.writers[0]
            .checkpoint_record(cut.height())
            .unwrap()
            .unwrap();
        let native = cec_ledger::NativeBlockInput {
            current: powers(&cut, height),
            next: powers(&cut, height + 1),
            evidence_hash: prior.native_input.as_ref().unwrap().evidence_hash,
            evidence: vec![],
        };
        let entry = cec_ledger::retained_lifetime::Transition::prepare(&cut, &native)
            .unwrap()
            .encode()
            .unwrap();
        retain(
            &h.inner
                .root
                .join(format!("requests/segment-{height}.entry")),
            &entry,
        );
        offered.push(entry);
    }
    let selectors = offered
        .iter()
        .filter(|e| {
            e.get(4..)
                .is_some_and(|body| body.starts_with(cec_ledger::retained_lifetime::TAG))
        })
        .count();
    assert!(
        shape(height, offered.len() - selectors, selectors),
        "unselected wide offer H{height}"
    );
}

pub(super) fn check_capacity(h: &A1History, bytes: &[u8], action: Action) {
    let mut quotes = Vec::new();
    for writer in &h.inner.writers {
        let (future, _padding, capacity, refusal, fresh) =
            writer.test_retained_claim_capacity_quote(bytes).unwrap();
        let status = writer.financial_handover_status().unwrap();
        assert_eq!(capacity, 16);
        assert!(refusal.is_none() && status.ready);
        assert!(status.lifetime_known_originals + future <= capacity);
        quotes.push(json!({"known":status.lifetime_known_originals,"future":future,"fresh":fresh,"reserved_bytes":status.reserved_journal_bytes}));
    }
    retain_json(
        &h.inner.root.join(format!(
            "capacity-before-{}-{}.json",
            h.height() + 1,
            action as u8
        )),
        &json!({"action":action as u8,"writers":quotes,"economic_origins":65,"private_originals":5}),
    );
    if action == Action::RequestExit {
        partial_fixture::low_space_refuses(&h.inner, bytes);
    }
}

pub(super) async fn run_trace(
    mut h: A1History,
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    started: Instant,
    api: TcpListener,
) {
    let root = h.inner.root.clone();
    assert!(selected(&root));
    let genesis = h.inner.genesis.clone();
    let deadline = lifetime_work_deadline();
    private_dir(&root.join("owner"));
    let blocks = root.join("public/blocks");
    let (mut wallet, mut view) = crate::pndr_import_history::create_fresh_local_network_until(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        zeroize::Zeroizing::new(seed),
        &genesis,
        &crate::pndr_import_history::HistoryPaths {
            helper: &h.inner.helper,
            engine_genesis: &h.inner.engine,
            blocks: &blocks,
            pages: &root.join("owner/public-pages"),
        },
        9,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        deadline,
    )
    .unwrap();
    wallet
        .provision_nam_authority(crate::NamAuthorityPurpose::Admission, finalizer.to_bytes())
        .unwrap();
    wallet
        .provision_nam_authority(crate::NamAuthorityPurpose::Issuer, issuer.to_bytes())
        .unwrap();
    wallet.refresh_view(&mut view).unwrap();
    let mut owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: api.local_addr().unwrap(),
            native_observer: h.inner.helper.clone(),
            engine_genesis_file: h.inner.engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis,
    };
    resume_owner_trace(h, owner, started).await;
}

/// Continue the existing protected owner; no seed/key provisioning or new
/// genesis is permitted at the stopped H20 boundary.
pub(super) async fn resume_owner_trace(h: A1History, owner: CurrentWallet, started: Instant) {
    resume_trace(h, owner, started, None).await;
}
pub(super) async fn resume_published_owner_trace(
    h: A1History,
    owner: CurrentWallet,
    plan: String,
    started: Instant,
) {
    resume_trace(h, owner, started, Some(plan)).await;
}
async fn resume_trace(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    published_plan: Option<String>,
) {
    let root = h.inner.root.clone();
    assert!(selected(&root));
    assert!(matches!(h.height(), 10 | 20 | 65));
    let deadline = lifetime_work_deadline();
    let genesis = h.inner.genesis.clone();
    let pool = h
        .inner
        .genesis
        .ledger()
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.financial_owner == owner.wallet.nam_owner().unwrap())
        .unwrap()
        .registration
        .pool;
    let mut prior = h.inner.writers[0]
        .snapshot()
        .unwrap()
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap()
        .commission_units;
    while h.height() < 65 {
        h.advance(vec![], false, None);
        let minted = h.inner.writers[0]
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap()
            .commission_units;
        assert!(
            minted > prior,
            "each selected native block must accrue a positive origin"
        );
        prior = minted;
    }
    h.lookahead(vec![], None); // Signed H66 authenticates prefix65 before private work/Commit66.
    owner
        .advance_to_until(&NativeCrypto::new(), 65, None, deadline)
        .unwrap();
    let preview = owner
        .view
        .staking()
        .unwrap()
        .unwrap()
        .commission_credit_through(pool, 65)
        .unwrap();
    assert!(preview.metadata.units.get() > 0);
    let (adopt, _, _) = if let Some(plan) = published_plan {
        assert_eq!(h.height(), 65);
        assert_eq!(owner.view.height(), 65);
        // The same existing signed66 authenticates the already published plan.
        // No preparation, proof, Reserve or Publish is repeated here.
        h.advance(vec![], false, None);
        current_fixture::execute_plan(&mut owner, &mut h, &plan, 67, 0).await
    } else {
        execute(
            &mut owner,
            &mut h,
            Command::Commission {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                pool: hex::encode(pool),
                through_height: 65,
            },
            67,
            0,
        )
        .await
    };
    assert_eq!(adopt.action, Action::Adopt);
    assert_eq!(adopt.entitlement, preview.identity);
    assert!(adopt.outputs[0].1 == preview.metadata);
    let active = adopt.outputs[0].clone();
    assert_eq!(
        owner
            .view
            .staking()
            .unwrap()
            .unwrap()
            .s07_component_economic_portion_count(&active.1),
        Ok(65)
    );
    let (request, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Request {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(active.0.bytes()),
            units: active.1.units.get(),
        },
        69,
        0,
    )
    .await;
    let pending = request.outputs.last().unwrap().clone();
    assert!(pending.1.class == Class::Reserved);
    while h.height() < 72 {
        h.advance(vec![], false, None);
    }
    h.lookahead(vec![], None);
    owner
        .advance_to_until(&NativeCrypto::new(), 72, None, deadline)
        .unwrap();
    resume_applied_owner_trace(h, owner, pending, started).await;
}

/// The two original claims are already applied; only the selected exit tail
/// remains. Preserve the existing unaged73 and age the first unsigned body74.
pub(super) async fn resume_applied_owner_trace(
    mut h: A1History,
    mut owner: CurrentWallet,
    pending: (FieldBytes, cec_nam::dpos::Metadata),
    started: Instant,
) {
    let root = h.inner.root.clone();
    assert!(selected(&root));
    assert_eq!(h.height(), 72);
    assert_eq!(owner.view.height(), 72);
    let deadline = lifetime_work_deadline();
    let at_e = h.inner.writers[0].snapshot().unwrap();
    let result = at_e
        .staking()
        .unwrap()
        .result_checked(pending.1.reservation)
        .unwrap()
        .unwrap();
    assert_eq!(result.effective_height, 72);
    assert!(
        at_e.staking()
            .unwrap()
            .realized_metadata(&pending.1)
            .unwrap()
            == result.metadata
    );
    h.lookahead(vec![], None); // Exact cached unaged73, never an aged replacement.
    let clearance = u64::try_from(result.metadata.maturity_seconds)
        .unwrap()
        .max(result.liability_deadline.checked_add(1).unwrap());
    let age = clearance.saturating_sub(seconds(74, 0));
    retain_json(
        &root.join("effective-and-component-aging.json"),
        &json!({"E":72,"age_offset":age,"first_aged_height":74,"scope":"signed-offline maturity coordinates; not elapsed live time","historical_origins":65}),
    );
    // Realize carries the original future maturity. Its owning reducer only
    // requires the existing E72 result; Close/Redeem enforce maturity later.
    let prepared = command(
        &mut owner,
        Command::Realize {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(pending.0.bytes()),
        },
    );
    let plan = prepared["plan"].as_str().unwrap().to_owned();
    command(&mut owner, Command::Prove { plan: plan.clone() });
    current_fixture::certify_plan(&mut owner, &mut h, &plan).await;
    h.advance(vec![], false, None); // Consume original unaged73 exactly.
    let (exit, _, _) = current_fixture::execute_plan(&mut owner, &mut h, &plan, 74, age).await;
    assert_eq!(exit.action, Action::RealizeExit);
    assert!(exit.outputs[0].1 == result.metadata);
    let (closed, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Close {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(exit.outputs[0].0.bytes()),
        },
        76,
        age,
    )
    .await;
    let (redeem, confirmed, raw) = execute(
        &mut owner,
        &mut h,
        Command::Redeem {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(closed.outputs[0].0.bytes()),
        },
        78,
        age,
    )
    .await;
    assert!(redeem.payout_atoms > 0);
    assert_eq!(confirmed["payout_atoms"], redeem.payout_atoms);
    let carry = redeem.outputs[0].1.units.get();
    assert_eq!(
        u128::from(redeem.payout_atoms) * 4096 + carry,
        result.metadata.units.get()
    );
    h.advance(vec![], false, Some(seconds(79, age))); // Consume the exact cached singleton H79.
    audit_native_payout_with_count(
        &mut h, &mut owner, &redeem, &raw, 74, age, deadline, false, 5,
    );
    owner
        .advance_to_until(&NativeCrypto::new(), 79, None, deadline)
        .unwrap();
    let status = command(&mut owner, Command::Status);
    assert_eq!(status["scope"], "current_work");
    let first = command(
        &mut owner,
        Command::History {
            cursor: None,
            limit: 1,
        },
    );
    let second = command(
        &mut owner,
        Command::History {
            cursor: Some(first["next"].as_str().unwrap().to_owned()),
            limit: 1,
        },
    );
    assert_eq!(first["plans"].as_array().unwrap().len(), 1);
    assert_eq!(second["plans"].as_array().unwrap().len(), 1);
    assert!(first["plans"][0]["plan"] != second["plans"][0]["plan"]);
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 5);
    let saved = plans
        .iter()
        .map(|p| {
            let id = hex::encode(p.id);
            (
                id.clone(),
                command(&mut owner, Command::LookupPlan { plan: id.clone() }),
                candidate(&mut owner, &id),
            )
        })
        .collect::<Vec<_>>();
    owner = move_fixture::reopen_owner(owner, &root);
    assert_eq!(owner.view.height(), 79);
    for (id, plan, bytes) in saved {
        assert_eq!(
            command(&mut owner, Command::LookupPlan { plan: id.clone() }),
            plan
        );
        assert_eq!(candidate(&mut owner, &id), bytes);
    }
    let final_state = h.inner.writers[0].snapshot().unwrap();
    for i in 0..4 {
        let before = h.inner.writers[i].status().unwrap();
        assert_eq!(
            h.inner.writers[i]
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            5
        );
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
        assert_eq!(h.inner.writers[i].status().unwrap(), before);
    }
    h.audit_native_history();
    h.lookahead(vec![], Some(seconds(80, age))); // Fresh actual authority after each guarded reopen.
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A6_WIDE_COMMISSION_NATIVE_PAYOUT_PASS","owner_driver_process_id":std::process::id(),"commission_through":65,"economic_origins":65,"Adopt":67,"Request":69,"E":72,"Realize":74,"Close":76,"Redeem":78,"F":79,"signed_follow_on":80,"next_authority":81,"private_originals":5,"private_intervals":3,"payout_atoms":redeem.payout_atoms,"carry_quanta":carry.to_string(),"component_age_offset":age,"component_time_only":true,"seconds":started.elapsed().as_secs_f64(),"history_cli_pagination":true}),
    );
}
