//! Fresh protected Target lineage across multiple exact retained segments.
//! Signed-offline maturity coordinates are deliberately separate from wall time.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;
use cec_nam::dpos::{Action, Class};
pub(super) fn remaining_work(owner_frontier: bool) -> u64 {
    let prefix = if owner_frontier {
        "CEC_B10_A6_V2"
    } else {
        "CEC_B10_A6"
    };
    let remaining = checked_remaining_work(
        prefix,
        Path::new(if owner_frontier {
            a6::OWNER_FRONTIER_RUN_ROOT
        } else {
            a6::RUN_ROOT
        }),
        if owner_frontier {
            "cec-dpos-b10-a6-owner-frontier-invocation-v2"
        } else {
            "cec-dpos-b10-a6-invocation-v1"
        },
        64,
        8,
        2,
    );
    preflight_shape();
    remaining
}

pub(super) fn checked_remaining_work(
    prefix: &str,
    root: &Path,
    schema: &str,
    maximum: u64,
    handovers: u64,
    fresh: u64,
) -> u64 {
    let path = PathBuf::from(std::env::var_os(format!("{prefix}_INVOCATION_PATH")).unwrap());
    let sequence = 1; // Later invocations need a diagnosed exact-original route.
    assert_eq!(path, root.join(format!("invocations/{sequence:02}.json")));
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    let raw = fs::read(path).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var(format!("{prefix}_INVOCATION_SHA256")).unwrap()
    );
    let value = cec_core::cj::parse(&raw, 8192).unwrap();
    assert_eq!(cec_core::cj::encode(&value).unwrap(), raw);
    let fields = cec_core::cj::exact_fields(
        &value,
        &[
            "schema",
            "run_root",
            "source_commit",
            "sequence",
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "max_handovers",
        ],
    )
    .unwrap();
    assert_eq!(fields["schema"], schema);
    assert_eq!(fields["run_root"], root.to_str().unwrap());
    assert_eq!(
        fields["source_commit"],
        std::env::var(format!("{prefix}_SOURCE_COMMIT")).unwrap()
    );
    assert_eq!(fields["sequence"], sequence);
    for (key, expected) in [
        ("max_native_height", maximum),
        ("max_fresh_work", fresh),
        ("max_originals", 12),
        ("max_admission_markers", 8),
        ("max_handovers", handovers),
    ] {
        assert_eq!(fields[key], expected);
    }
    let start = fields["not_before_unix"].as_u64().unwrap();
    let end = fields["work_expires_unix"].as_u64().unwrap();
    let absolute = fields["expires_unix"].as_u64().unwrap();
    assert!(end > start && end - start <= 1500);
    assert_eq!(end - start, 1500);
    assert_eq!(absolute.checked_sub(end), Some(300));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now >= start && now < end);
    let remaining = end.checked_sub(now).unwrap().saturating_sub(1);
    assert!(remaining > 0);
    remaining
}

#[derive(Clone, Copy)]
pub(super) struct CurrentSelection {
    pub(super) root: &'static str,
    pub(super) prefix: &'static str,
    invocation: &'static str,
    execution: &'static str,
}
pub(super) const V3: CurrentSelection = CurrentSelection {
    root: a6::CURRENT_AUTHORITY_RUN_ROOT,
    prefix: "CEC_B10_A6_V3",
    invocation: "cec-dpos-b10-a6-current-authority-invocation-v3",
    execution: "cec-dpos-b10-a6-current-authority-execution-v3",
};
pub(super) const V4: CurrentSelection = CurrentSelection {
    root: a6::CURRENT_HISTORY_RUN_ROOT,
    prefix: "CEC_B10_A6_V4",
    invocation: "cec-dpos-b10-a6-current-history-invocation-v4",
    execution: "cec-dpos-b10-a6-current-history-execution-v4",
};
pub(super) const V5: CurrentSelection = CurrentSelection {
    root: a6::CURRENT_REPLAY_RUN_ROOT,
    prefix: "CEC_B10_A6_V5",
    invocation: "cec-dpos-b10-a6-current-replay-invocation-v5",
    execution: "cec-dpos-b10-a6-current-replay-execution-v5",
};
pub(super) const V6: CurrentSelection = CurrentSelection {
    root: a6::OWNER_HISTORY_RUN_ROOT,
    prefix: "CEC_B10_A6_V6",
    invocation: "cec-dpos-b10-a6-current-owner-history-invocation-v6",
    execution: "cec-dpos-b10-a6-current-owner-history-execution-v6",
};
pub(super) fn current_spec(root: &Path) -> Option<CurrentSelection> {
    [V3, V4, V5, V6]
        .into_iter()
        .find(|selected| root == Path::new(selected.root))
}
pub(super) fn remaining_selected_work(selected: CurrentSelection) -> u64 {
    preflight_shape();
    checked_remaining_work(
        selected.prefix,
        Path::new(selected.root),
        selected.invocation,
        64,
        8,
        2,
    )
}
pub(super) fn remaining_current_work() -> u64 {
    remaining_selected_work(V3)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Offer {
    Admission,
    Segment,
    Claim,
}

fn offer_shape(height: u64, actual: &[Offer]) -> bool {
    match height {
        18 => actual == [Offer::Admission],
        19 | 39 => actual == [Offer::Segment],
        11 | 20 | 40 | 42 | 44 => actual == [Offer::Claim],
        _ => actual.is_empty(),
    }
}

fn preflight_offer_sequence() {
    // Replay the selected native entry schedule before any key provisioning or
    // signing. In particular, the two selector blocks are strict singletons.
    let planned = [
        (11, Offer::Claim),
        (18, Offer::Admission),
        (19, Offer::Segment),
        (20, Offer::Claim),
        (39, Offer::Segment),
        (40, Offer::Claim),
        (42, Offer::Claim),
        (44, Offer::Claim),
    ];
    for height in 1..=45 {
        let actual = planned
            .iter()
            .filter_map(|(h, kind)| (*h == height).then_some(*kind))
            .collect::<Vec<_>>();
        assert!(offer_shape(height, &actual));
    }
    assert!(!offer_shape(19, &[Offer::Segment, Offer::Admission]));
    assert!(!offer_shape(39, &[Offer::Segment, Offer::Claim]));
    assert!(!offer_shape(18, &[Offer::Segment]));
}

pub(super) fn check_offered_shape(height: u64, entries: &[Vec<u8>]) {
    check_offered_shape_for(Path::new(a6::OWNER_FRONTIER_RUN_ROOT), height, entries);
}
pub(super) fn check_offered_shape_for(root: &Path, height: u64, entries: &[Vec<u8>]) {
    let actual = entries
        .iter()
        .map(|entry| {
            let body = entry.get(4..).expect("framed native entry");
            if cec_ledger::admission::is_body(body) {
                Offer::Admission
            } else if body.starts_with(cec_ledger::retained_lifetime::TAG) {
                cec_ledger::retained_lifetime::Transition::decode_body(body).unwrap();
                Offer::Segment
            } else {
                Offer::Claim
            }
        })
        .collect::<Vec<_>>();
    assert!(
        selected_offer_shape(root, height, &actual),
        "unselected A6 native offer shape H{height}: {actual:?}"
    );
}

fn selected_offer_shape(root: &Path, height: u64, actual: &[Offer]) -> bool {
    if current_spec(root).is_some() && matches!(height, 11 | 12) {
        if height == 12 {
            actual == [Offer::Claim]
        } else {
            actual.is_empty()
        }
    } else {
        offer_shape(height, actual)
    }
}
#[test]
fn a6_current_offer_sequence_respects_successor_gaps() {
    for selected in [V3, V4, V5, V6] {
        let root = Path::new(selected.root);
        for height in 1..=46 {
            let actual = match height {
                12 | 20 | 40 | 42 | 44 => vec![Offer::Claim],
                18 => vec![Offer::Admission],
                19 | 39 => vec![Offer::Segment],
                _ => vec![],
            };
            assert!(selected_offer_shape(root, height, &actual));
        }
        assert!(!selected_offer_shape(root, 11, &[Offer::Claim]));
        assert!(!selected_offer_shape(
            root,
            19,
            &[Offer::Segment, Offer::Claim]
        ));
    }
}

#[test]
fn a6_native_offer_sequence_respects_singleton_transitions() {
    preflight_offer_sequence();
}

fn preflight_shape() {
    preflight_offer_sequence();
    let cap = cec_core::handover::Capacity::DposB03Local;
    // Adoption + original target + two realized branches and their exact exits.
    let facts = 10usize;
    let certificate = 41
        + cec_core::certificate::AuthorityTag::SIZE
        + cap.max_slots().div_ceil(8)
        + cap.max_slots() * 64;
    let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
    assert_eq!(per, 22_911);
    assert!(facts <= cap.max_local_payments() && facts <= cap.max_payments());
    assert!(facts * per <= cap.max_origin_dependency_bytes());
    assert!(facts * per <= cap.local_dependency_bytes());
    assert!(facts * per <= cap.global_dependency_bytes());
    assert_eq!(cap.max_origin_dependency_bytes(), 524_288);
    assert_eq!(cap.max_local_payments(), 16);
    assert!(45 <= a6::PRIMARY_MAX_HEIGHT);
    assert!(6 <= a6::PRIMARY_MAX_ORIGINALS);
    assert!(6 <= crate::wallet_store::dpos_owner_store::MAX_PLANS);
}
#[test]
fn a6_target_shape_fits_unchanged_limits() {
    preflight_shape();
}
pub(super) fn selected(root: &Path) -> bool {
    root == Path::new(a6::RUN_ROOT)
        || root == Path::new(a6::OWNER_FRONTIER_RUN_ROOT)
        || current_spec(root).is_some()
}
pub(super) fn retain_execution(root: &Path, init: &Value, app: &[u8]) {
    let selected = current_spec(root);
    let current = selected.is_some();
    let owner_frontier = root == Path::new(a6::OWNER_FRONTIER_RUN_ROOT) || current;
    let prefix = if let Some(selected) = selected {
        selected.prefix
    } else if owner_frontier {
        "CEC_B10_A6_V2"
    } else {
        "CEC_B10_A6"
    };
    retain(
        &root.join("execution.json"),
        &cec_core::cj::encode(&json!({
            "schema":if let Some(selected)=selected {selected.execution} else if owner_frontier { "cec-dpos-b10-a6-owner-frontier-execution-v2" } else { "cec-dpos-b10-a6-execution-v1" },
            "run_root":root.to_str().unwrap(),
            "source_commit":std::env::var(format!("{prefix}_SOURCE_COMMIT")).unwrap(),
            "local_profile_hex":hex::encode(if owner_frontier { a6::owner_frontier_profile() } else { a1::profile() }),
            "init_request_sha256":hex::encode(Sha256::digest(serde_json::to_vec(init).unwrap())),
            "app_state_sha256":hex::encode(Sha256::digest(app)),
            "max_native_height":64,"max_fresh_work":2,"max_originals":12,
            "max_admission_markers":8,"max_handovers":8
        }))
        .unwrap(),
    );
}
pub(super) fn check_capacity(h: &A1History, bytes: &[u8], action: Action) {
    let completion = !matches!(action, Action::Adopt | Action::RequestTarget);
    let mut quotes = Vec::new();
    for w in &h.inner.writers {
        let (future, padding, cap, refusal, fresh) =
            w.test_retained_claim_capacity_quote(bytes).unwrap();
        assert_eq!(cap, 16);
        assert!(refusal.is_none() && !padding);
        let known = w
            .financial_candidate_status(Candidate::decode(bytes).unwrap().identity().unwrap())
            .unwrap()
            .payment_known;
        assert_eq!(fresh, !completion && !known);
        let status = w.financial_handover_status().unwrap();
        assert!(status.ready && status.lifetime_known_originals + future <= cap);
        quotes.push(json!({"future":future,"fresh":fresh,"known":known,"reserved_bytes":status.reserved_journal_bytes}));
    }
    retain_json(
        &h.inner.root.join(format!(
            "capacity-before-{}-{}.json",
            h.height() + 1,
            action as u8
        )),
        &json!({"action":action as u8,"completion":completion,"writers":quotes}),
    );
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
    admission_fixture::permit_refusals(&h);
    assert!(selected(&root));
    let genesis = h.inner.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = lifetime_work_deadline();
    // This zero-fee staking path has no contacted recipient. Use normal
    // protected creation directly; contact setup cannot grant staking rights.
    private_dir(&root.join("owner"));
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
    let owner = CurrentWallet {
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
    run_owner_trace(h, owner, started).await;
}

pub(super) fn segment_entry(h: &A1History) -> Vec<u8> {
    let cut = h.inner.writers[0].snapshot().unwrap();
    let next = cut.height() + 1;
    let prior = h.inner.writers[0]
        .checkpoint_record(cut.height())
        .unwrap()
        .unwrap();
    let native = cec_ledger::NativeBlockInput {
        current: powers(&cut, next),
        next: powers(&cut, next + 1),
        evidence_hash: prior.native_input.as_ref().unwrap().evidence_hash,
        evidence: vec![],
    };
    let entry = cec_ledger::retained_lifetime::Transition::prepare(&cut, &native)
        .unwrap()
        .encode()
        .unwrap();
    entry
}
fn select_segment(h: &mut A1History) {
    let next = h.height() + 1;
    let entry = segment_entry(h);
    retain(
        &h.inner.root.join(format!("requests/segment-{next}.entry")),
        &entry,
    );
    h.advance(vec![entry], false, None);
}

async fn run_owner_trace(mut h: A1History, mut owner: CurrentWallet, started: Instant) {
    let root = h.inner.root.clone();
    let current = current_fixture::selected(&root);
    let deadline = lifetime_work_deadline();
    let own = owner.wallet.nam_owner().unwrap();
    let initial = h.inner.genesis.ledger();
    let entitlements = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.owner == own && e.role == cec_nam::genesis_partition::Role::Delegation)
        .cloned()
        .collect::<Vec<_>>();
    let entitlement = entitlements.iter().max_by_key(|e| e.amount).unwrap();
    assert_eq!(entitlement.amount, 69);
    let expired_entitlement = entitlements
        .iter()
        .find(|e| e.identity != entitlement.identity)
        .unwrap();
    let (adopted, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Adopt {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            entitlement: hex::encode(entitlement.identity),
        },
        if current { 12 } else { 11 },
        0,
    )
    .await;
    let original = adopted.outputs[0].clone();
    assert!(original.1.class == Class::Active);
    while h.height() < 17 {
        h.advance(vec![], false, None);
    }
    owner
        .advance_to_until(&NativeCrypto::new(), 16, None, deadline)
        .unwrap();
    let checked = owner.view.staking().unwrap().unwrap();
    let assets = checked.owned_assets(&original.1).unwrap().get();
    let target_atoms = (assets / 4096 / 2).max(1);
    let operation = Command::WithdrawAboveTarget {
        admission: WalletAdmissionPolicy::ThroughHeight(18),
        fee: 0,
        claim: hex::encode(original.0.bytes()),
        target_atoms,
    };
    let prepared = command(&mut owner, operation.clone());
    let plan = prepared["plan"].as_str().unwrap().to_owned();
    command(&mut owner, Command::Prove { plan: plan.clone() });
    let expired = command(
        &mut owner,
        Command::Adopt {
            admission: WalletAdmissionPolicy::ThroughHeight(17),
            fee: 0,
            entitlement: hex::encode(expired_entitlement.identity),
        },
    );
    let expired_plan = expired["plan"].as_str().unwrap().to_owned();
    command(
        &mut owner,
        Command::Prove {
            plan: expired_plan.clone(),
        },
    );
    let raw = candidate(&mut owner, &plan);
    run_prepared_tail(
        h,
        owner,
        started,
        original,
        plan,
        expired_plan,
        target_atoms,
        raw,
    )
    .await;
}

pub(super) async fn resume_owner_trace(
    mut h: A1History,
    mut retained: owner_resume::Continuation,
    started: Instant,
) {
    assert_eq!(h.height(), 17);
    assert_eq!(h.inner.root, Path::new(a6::OWNER_HISTORY_RUN_ROOT));
    let marker = cec_ledger::admission::encode(&retained.raw).unwrap();
    // Every original key, private decision, Guard and owner was audited before
    // this first new signature. The marker bytes were already proved at H17.
    h.lookahead(vec![marker], None);
    retained
        .advance_to_head(&h, lifetime_work_deadline())
        .unwrap();
    run_prepared_tail(
        h,
        retained.owner,
        started,
        retained.original,
        retained.plan,
        retained.expired_plan,
        retained.target_atoms,
        retained.raw,
    )
    .await;
}

pub(super) async fn resume_admitted_owner_trace(
    h: A1History,
    mut retained: owner_resume::Continuation,
    started: Instant,
) {
    assert_eq!(h.height(), 18);
    assert_eq!(h.inner.root, Path::new(a6::OWNER_HISTORY_RUN_ROOT));
    assert_eq!(retained.owner.view.height(), 17);
    retained.check_unchanged().unwrap();
    run_admitted_tail(
        h,
        retained.owner,
        started,
        retained.original,
        retained.plan,
        retained.expired_plan,
        retained.target_atoms,
        retained.raw,
    )
    .await;
}

pub(super) async fn resume_published_owner_trace(
    mut h: A1History,
    mut retained: owner_resume::Continuation,
    started: Instant,
    reopen_seconds: f64,
) {
    assert_eq!(h.height(), 19);
    assert_eq!(h.inner.root, Path::new(a6::OWNER_HISTORY_RUN_ROOT));
    assert_eq!(retained.owner.view.height(), 17);
    retained.check_unchanged().unwrap();
    // The real cached20 current checker was bound during the owning recovery.
    // Complete only the same authenticated pending handover, if one remains.
    finish_handover(&h.inner);
    current_fixture::recover_target_reply(&mut retained.owner, &mut h, &retained.plan).await;
    let vote = Vote::decode(&resume::private_file(
        &h.inner.root.join("requests/a6-target-partial.vote"),
        Vote::SIZE,
    ))
    .unwrap();
    let ledger = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(
        vote.tx,
        Candidate::decode(&retained.raw)
            .unwrap()
            .identity()
            .unwrap()
    );
    assert_eq!(vote.phase, Phase::Reserve);
    ledger
        .cec_roster_at(18)
        .unwrap()
        .verify_vote(&ledger.context(), &vote)
        .unwrap();
    run_published_tail(
        h,
        retained.owner,
        started,
        retained.original,
        retained.plan,
        retained.target_atoms,
        vote,
        reopen_seconds,
    )
    .await;
}

async fn run_prepared_tail(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    original: (FieldBytes, cec_nam::dpos::Metadata),
    plan: String,
    expired_plan: String,
    target_atoms: u64,
    raw: Vec<u8>,
) {
    let current = current_fixture::selected(&h.inner.root);
    assert_eq!(h.height(), 17);
    assert_eq!(candidate(&mut owner, &plan), raw);
    if current {
        let marker = cec_ledger::admission::encode(&raw).unwrap();
        h.lookahead(vec![marker], None);
    }
    for writer in &h.inner.writers {
        let before = writer.status().unwrap();
        assert!(matches!(
            writer.test_retained_claim_capacity_quote(&raw),
            Err(cec_store::StoreError::Ledger(
                LedgerError::AdmissionRequired
            ))
        ));
        assert_eq!(writer.status().unwrap(), before);
    }
    let marker = admission_fixture::before_marker(&h, &mut owner, &plan);
    h.advance(vec![marker], false, None); // D18 inclusive permission, sole H18 entry.
    run_admitted_tail(
        h,
        owner,
        started,
        original,
        plan,
        expired_plan,
        target_atoms,
        raw,
    )
    .await;
}
async fn run_admitted_tail(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    original: (FieldBytes, cec_nam::dpos::Metadata),
    plan: String,
    expired_plan: String,
    target_atoms: u64,
    raw: Vec<u8>,
) {
    let root = h.inner.root.clone();
    let current = current_fixture::selected(&root);
    assert_eq!(h.height(), 18);
    assert_eq!(candidate(&mut owner, &plan), raw);
    if current {
        h.lookahead(vec![], None);
    }
    // The owning headroom quote requires committed admission, just like Reserve.
    check_capacity(&h, &raw, Action::RequestTarget);
    let generation = owner.wallet.store.generation();
    partial_fixture::low_space_refuses(&h.inner, &raw);
    assert_eq!(owner.wallet.store.generation(), generation);
    assert_eq!(candidate(&mut owner, &plan), raw);
    let vote = admission_fixture::equality_and_expired(&h, &mut owner, &plan, &expired_plan).await;
    let held_entry = if current {
        Some(current_fixture::suppress_target_reply(&mut owner, &mut h, &plan).await)
    } else {
        None
    };
    // Save once before certification. A stopped actor must reconcile these
    // exact bytes and the existing plan; a replacement is never implicit.
    retain(&root.join(format!("requests/{plan}.candidate")), &raw);
    let prior_plan = command(&mut owner, Command::LookupPlan { plan: plan.clone() });
    let reopened = Instant::now();
    owner = move_fixture::reopen_owner(owner, &root);
    let reopen_seconds = reopened.elapsed().as_secs_f64();
    assert_eq!(
        command(&mut owner, Command::LookupPlan { plan: plan.clone() }),
        prior_plan
    );
    assert_eq!(candidate(&mut owner, &plan), raw);
    select_segment(&mut h); // H19 transition must be the sole native entry.
    if let Some(entry) = held_entry {
        h.lookahead(vec![entry], None);
        current_fixture::recover_target_reply(&mut owner, &mut h, &plan).await;
    }
    run_published_tail(
        h,
        owner,
        started,
        original,
        plan,
        target_atoms,
        vote,
        reopen_seconds,
    )
    .await;
}
async fn run_published_tail(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    original: (FieldBytes, cec_nam::dpos::Metadata),
    plan: String,
    target_atoms: u64,
    vote: Vote,
    reopen_seconds: f64,
) {
    let root = h.inner.root.clone();
    let current = current_fixture::selected(&root);
    let deadline = lifetime_work_deadline();
    assert_eq!(h.height(), 19);
    let (requested, _, _) = execute_plan(&mut owner, &mut h, &plan, 20, 0).await;
    assert_eq!(requested.action, Action::RequestTarget);
    assert_eq!(requested.target_atoms, Some(target_atoms));
    assert_eq!(requested.outputs.len(), 1);
    let pending = requested.outputs[0].clone();
    assert!(pending.1.class == Class::TargetReserved);
    admission_fixture::late_retry(&h, &mut owner, &plan, &vote);
    let mut observed_e = None;
    while h.height() < if current { 38 } else { 39 } {
        if h.height() == 38 {
            select_segment(&mut h);
        } else {
            h.advance(vec![], false, None);
        }
        if h.height() == 22 {
            let live = h.inner.writers[0].snapshot().unwrap();
            let live = live.staking().unwrap();
            observed_e = Some((
                live.authority_snapshot(22).unwrap(),
                live.result_checked(pending.1.reservation).unwrap().unwrap(),
            ));
        }
    }
    if current {
        h.lookahead(vec![], None);
    }
    owner
        .advance_to_until(&NativeCrypto::new(), 38, None, deadline)
        .unwrap();
    let state = h.inner.writers[0].snapshot().unwrap();
    let staking = state.staking().unwrap();
    assert_eq!(
        staking.retained_selected_end(),
        Some(if current { 40 } else { 60 })
    );
    assert_eq!(
        staking.retained_selection().unwrap().transition.generation,
        if current { 1 } else { 2 }
    );
    let selected = staking
        .historical_target_selection(pending.1.reservation)
        .unwrap();
    assert_eq!(selected.height, 20);
    assert!(selected.retained_units.get() > 0 && selected.withdrawn_units.get() > 0);
    assert_eq!(
        selected
            .retained_units
            .checked_add(selected.withdrawn_units)
            .unwrap(),
        original.1.units
    );
    let result = staking
        .result_checked(pending.1.reservation)
        .unwrap()
        .unwrap();
    assert_eq!(result.effective_height, 22);
    let authority_e = staking.authority_snapshot(22).unwrap();
    let (original_authority_e, original_result) = observed_e.unwrap();
    assert_eq!(authority_e.identity, original_authority_e.identity);
    assert_eq!(
        authority_e.effective_height,
        original_authority_e.effective_height
    );
    assert!(authority_e.powers == original_authority_e.powers);
    assert!(result == original_result);
    let clear = u64::try_from(result.metadata.maturity_seconds)
        .unwrap()
        .max(result.liability_deadline + 1);
    let age = clear.saturating_sub(seconds(40, 0));
    let (realized, _, _) = if current {
        let prepared = command(
            &mut owner,
            Command::RealizeTarget {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                claim: hex::encode(pending.0.bytes()),
            },
        );
        let plan = prepared["plan"].as_str().unwrap().to_owned();
        command(&mut owner, Command::Prove { plan: plan.clone() });
        current_fixture::certify_plan(&mut owner, &mut h, &plan).await;
        select_segment(&mut h);
        let after = h.inner.writers[0].snapshot().unwrap();
        let after = after.staking().unwrap();
        assert_eq!(after.retained_selected_end(), Some(60));
        assert_eq!(after.retained_selection().unwrap().transition.generation, 2);
        assert!(
            after
                .result_checked(pending.1.reservation)
                .unwrap()
                .unwrap()
                == result
        );
        execute_plan(&mut owner, &mut h, &plan, 40, age).await
    } else {
        execute(
            &mut owner,
            &mut h,
            Command::RealizeTarget {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                claim: hex::encode(pending.0.bytes()),
            },
            40,
            age,
        )
        .await
    };
    assert_eq!(realized.action, Action::RealizeTarget);
    let active = realized
        .outputs
        .iter()
        .find(|(_, m)| m.class == Class::Active)
        .unwrap()
        .clone();
    let exit = realized
        .outputs
        .iter()
        .find(|(_, m)| m.class == Class::Exit)
        .unwrap()
        .clone();
    assert_eq!(active.1.units, selected.retained_units);
    assert!(exit.1 == result.metadata);
    let (closed, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Close {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(exit.0.bytes()),
        },
        42,
        age,
    )
    .await;
    let (redeem, _, redeem_bytes) = execute(
        &mut owner,
        &mut h,
        Command::Redeem {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(closed.outputs[0].0.bytes()),
        },
        44,
        age,
    )
    .await;
    assert!(redeem.payout_atoms > 0);
    let carry = redeem.outputs[0].1.units.get();
    assert_eq!(
        u128::from(redeem.payout_atoms) * 4096 + carry,
        result.metadata.units.get()
    );
    if current {
        h.advance(vec![], false, Some(seconds(45, age)));
    }
    audit_native_payout_with_count(
        &mut h,
        &mut owner,
        &redeem,
        &redeem_bytes,
        40,
        age,
        deadline,
        false,
        5,
    );
    owner
        .advance_to_until(&NativeCrypto::new(), 45, None, deadline)
        .unwrap();
    let final_state = h.inner.writers[0].snapshot().unwrap();
    let active_opening = owner
        .wallet
        .store
        .dpos_claim(&active.0.bytes())
        .unwrap()
        .opening()
        .unwrap();
    assert!(active_opening.metadata == active.1);
    let nf = active_opening
        .nullifier(
            final_state.staking().unwrap().binding(),
            cec_nam::dpos::Artifacts::profile(),
            owner.wallet.nam_secret().unwrap().field(),
        )
        .unwrap();
    assert!(
        !final_state
            .staking()
            .unwrap()
            .claim_spent_checked(nf.bytes())
            .unwrap()
    );
    assert!(!owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
    let next = crate::dpos_owner::continuation_witness(
        final_state.staking().unwrap(),
        owner.wallet.nam_secret().unwrap(),
        vec![active_opening],
        Action::RequestTarget,
        Some(0),
        final_state.descriptor().nam_context().identity(),
        final_state.root(),
    )
    .unwrap();
    final_state
        .staking()
        .unwrap()
        .check(&next.statement)
        .unwrap();
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 6); // Five applied originals, one refused/locked expiry.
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
    assert_eq!(owner.view.height(), 45);
    for (id, plan, raw) in &saved {
        assert_eq!(
            command(&mut owner, Command::LookupPlan { plan: id.clone() }),
            *plan
        );
        assert_eq!(candidate(&mut owner, id), *raw);
    }
    let mut writer_counts = Vec::new();
    let mut writer_baselines = Vec::new();
    for i in 0..4 {
        let before = h.inner.writers[i].financial_handover_status().unwrap();
        assert_eq!(before.lifetime_known_originals, 5);
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
        assert_eq!(
            h.inner.writers[i]
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            5
        );
        let durable = h.inner.writers[i].status().unwrap();
        writer_baselines.push(json!({"writer":i,"durable_sequence":durable.durable_sequence,"reserve_count":durable.reserve_count,"handovers":before.completed_handovers}));
        writer_counts.push(before.lifetime_known_originals);
    }
    if current {
        h.lookahead(vec![], Some(seconds(46, age)));
    }
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A6_RETAINED_TARGET_NATIVE_PAYOUT_PASS","owner_driver_process_id":std::process::id(),
        "H":20,"E":22,"RealizeTarget":40,"Close":42,"Redeem":44,"F":45,
        "signed_follow_on":46,"next_authority":47,"segment_generations":2,"selected_end":60,
        "target_atoms":target_atoms,"retained_shares":selected.retained_units.get().to_string(),
        "withdrawn_shares":selected.withdrawn_units.get().to_string(),"payout_atoms":redeem.payout_atoms,
        "carry_quanta":carry.to_string(),"component_age_offset":age,"component_time_only":true,
        "owner_plans":6,"writer_original_counts":writer_counts,"writers_cold_baseline":writer_baselines,"selected_owner_frontier_v2":root==Path::new(a6::OWNER_FRONTIER_RUN_ROOT)||current_spec(&root).is_some(),"protected_reopen_seconds":reopen_seconds,
        "active_residual_owned_unspent_unlocked":true,"zero_target_future_witness_checked_only":true,
        "seconds":started.elapsed().as_secs_f64()}),
    );
}
