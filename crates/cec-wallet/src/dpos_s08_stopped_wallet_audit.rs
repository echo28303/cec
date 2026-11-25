//! Test evidence from an independently opened stopped S08 financial head.

use super::{NativeRequest, timing};
use crate::{
    Id, WalletError,
    native_session::{NativeWallet, Session},
    native_staking_public::{self, StakingPublicQuery},
    wallet_store::{
        WalletStore, dpos_owner_store::OwnerStakeAssociation,
        pndr_recovery::collect_staking_inventory,
    },
};
use cec_abci::{
    client_trust::{
        ClientTrustProfile, GuardMode, GuardedClientTrust, IndependentHeaderPin,
        StoppedStakingInventory, SystemClock,
    },
    genesis::ApplicationGenesis,
};
use cec_nam::{
    dpos::{Claim, MAX_CLAIM_BYTES},
    operation::{Candidate, MAX_CANDIDATE},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, time::Instant};

pub(super) fn read(
    wallet: &NativeWallet,
    session: &Session,
    genesis: &ApplicationGenesis,
    request: &NativeRequest,
    root: &Path,
    evidence: &Path,
    deadline: Instant,
) -> Value {
    let start = Instant::now();
    let selected = wallet
        .selected(session)
        .expect("same enrolled protected owner");
    let permit = genesis
        .ledger()
        .descriptor()
        .local_pndr_authorization()
        .unwrap();
    let (owner_key, owner_root) = permit.b10_owner().unwrap();
    assert_eq!(selected.directory(), Path::new(owner_root));
    assert_eq!(selected.public_owner().unwrap(), owner_key);
    let _setup = selected
        .setup_lease()
        .expect("exclusive stopped owner setup lease");
    let mut store = selected
        .open_local_staking_read_store(genesis)
        .expect("authenticated non-writable stopped owner store");
    assert!(matches!(
        store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ));
    let head = store.joint_head().unwrap();
    let height = head.replay_height().unwrap();
    let selection = head
        .stopped_staking_selection()
        .expect("held exact stopped head lease");
    let wallet_id = head.wallet_identity().unwrap();
    assert!(height >= request.history_height);

    let pin_path = root.join(format!("s08-gui/independent-header-{}.json", height + 1));
    let pin_bytes = crate::secret_store::read_private(&pin_path, 4096).unwrap();
    let pin = IndependentHeaderPin::from_json(&pin_bytes).unwrap();
    assert_eq!(pin.header_height(), height + 1);
    let mut clock = SystemClock;
    let mut trust = GuardedClientTrust::bootstrap(
        ClientTrustProfile::DposS01Candidate,
        genesis,
        &request.history_helper,
        &request.engine_genesis,
        &root.join("history"),
        pin,
        &mut clock,
        deadline,
        &evidence.join("independent-client-guard"),
        GuardMode::Create,
    )
    .expect("independently authenticate stopped owner's exact signed history");
    let public = trust
        .with_current(&mut clock, |ledger| {
            assert_eq!(ledger.height(), height);
            native_staking_public::project(ledger, &StakingPublicQuery::default())
                .unwrap()
                .unwrap()
                .into_display(false, false)
        })
        .unwrap();
    let owner = trust.with_stopped_staking_inventory(&mut clock, &selection, |view| {
        let inventory = collect_staking_inventory(&mut store, view, genesis.ledger())
            .expect("owning inventory, exact funding, original and claim history audit")
            .expect("supported S01 owner inventory");
        let plans = stopped_originals(&mut store, view);
        let groups = stopped_groups(&mut store);
        let positions = inventory.positions.iter().map(|item| {
            json!({"commitment":hex::encode(item.claim), "position":item})
        }).collect::<Vec<_>>();
        json!({"inventory":inventory, "claim_commitments":positions, "originals":plans, "groups":groups})
    }).unwrap().expect("public and private heads agree at the same stopped cut");
    store
        .check_joint_selection(selection.selection_hash())
        .unwrap();
    wallet
        .selected(session)
        .expect("same owner remains current");
    timing("independent_stopped_s08_owner_audit", start);
    json!({
        "height":height, "wallet":hex::encode(wallet_id),
        "protected_selection_sha256":hex::encode(selection.selection_hash()),
        "signed_successor_sha256":hex::encode(Sha256::digest(&pin_bytes)), "public":public, "owner":owner,
    })
}

fn stopped_originals(store: &mut WalletStore, view: &mut StoppedStakingInventory<'_>) -> Value {
    let payment_count = view.payment_count().unwrap();
    let plans = store.dpos_plans().unwrap();
    assert_eq!(payment_count as usize, plans.len());
    let signed = (0..payment_count)
        .map(|index| {
            let row = view.payment(index).unwrap();
            (row.tx, row)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(signed.len(), plans.len());
    let secret = crate::nam_spending_secret(&*store.seed_copy().unwrap()).unwrap();
    let records = plans.into_iter().map(|plan| {
        let status = store.dpos_status(&plan.id).unwrap();
        assert!(status.proof_started);
        let (tx, inclusion) = (status.tx.unwrap(), status.confirmed.unwrap());
        let signed = &signed[&tx];
        assert_eq!(view.applied(&tx).unwrap(), Some(inclusion));
        assert_eq!(inclusion, (signed.height, signed.index));
        assert_eq!(store.dpos_transaction_plan(tx).unwrap().unwrap().id, plan.id);
        let candidate = store.dpos_candidate(&plan.id).unwrap().unwrap();
        assert_eq!(candidate.id, tx);
        let bytes = cec_api::decode(&candidate.bytes, MAX_CANDIDATE).unwrap();
        assert!(bytes == signed.payment);
        plan.check_candidate(&Candidate::decode(&bytes).unwrap()).unwrap();
        let statement = plan.public().unwrap();
        let funding = plan.funding.iter().map(|id| {
            let note = store.nam_note(id).unwrap().unwrap();
            assert!(store.lock_data(id).unwrap().is_none());
            assert_eq!(view.spend(id).unwrap(), Some(tx));
            json!({"nullifier":hex::encode(id), "commitment":hex::encode(note.commitment),
                   "atoms":note.opening().unwrap().amount.to_string()})
        }).collect::<Vec<_>>();
        let change = plan.fee_change_opening().unwrap().map(|opening| {
            let commitment = opening.commitment().unwrap().bytes();
            let id = opening.nullifier(secret.field()).unwrap().bytes();
            let note = store.nam_note(&id).unwrap().unwrap();
            assert_eq!(note.commitment, commitment);
            assert_eq!(note.origin, tx);
            assert_eq!(note.opening().unwrap().amount, opening.amount);
            json!({"commitment":hex::encode(commitment), "atoms":opening.amount.to_string()})
        });
        let claims_in = statement.nullifiers.iter().zip(&plan.inputs).map(|(id, raw)| {
            let claim = Claim::decode(&cec_api::decode(raw, MAX_CLAIM_BYTES).unwrap()).unwrap();
            let commitment = claim.commitment(statement.binding, statement.profile).unwrap().bytes();
            assert!(store.dpos_claim(&commitment).unwrap().claim == *raw);
            assert_eq!(store.dpos_claim_successor(id.bytes()).unwrap().unwrap().id, plan.id);
            json!({"commitment":hex::encode(commitment), "nullifier":hex::encode(id.bytes())})
        }).collect::<Vec<_>>();
        let claims_out = statement.outputs.iter().zip(&plan.outputs).map(|((id, entry), raw)| {
            let retained = store.dpos_claim(&id.bytes()).unwrap();
            assert_eq!(retained.plan, plan.id);
            assert!(retained.claim == *raw);
            json!({"commitment":hex::encode(id.bytes()), "class":entry.class as u8,
                   "pool":hex::encode(entry.pool), "units":entry.units.get().to_string()})
        }).collect::<Vec<_>>();
        (hex::encode(plan.id), json!({
            "transaction":hex::encode(tx), "height":inclusion.0, "index":inclusion.1,
            "candidate_sha256":hex::encode(Sha256::digest(&bytes)), "funding":funding, "change":change,
            "fee":plan.fee, "principal":statement.principal_atoms().unwrap(),
            "claim_inputs":claims_in, "claim_outputs":claims_out,
        }))
    }).collect::<BTreeMap<_, _>>();
    json!(records)
}

fn stopped_groups(store: &mut WalletStore) -> Value {
    let mut groups = BTreeMap::new();
    for group in store.staking_group_ids(32).unwrap() {
        let record = store.read_staking_group(group).unwrap().unwrap();
        let children = record.children.iter().enumerate().map(|(index, child)| {
            let original = store.read_staking_group_child(OwnerStakeAssociation { group, index }).unwrap();
            json!({"index":index, "claim":hex::encode(child.claim), "pool":hex::encode(child.pool),
                   "units":child.units.to_string(), "original":original.map(hex::encode)})
        }).collect::<Vec<_>>();
        assert!(
            groups
                .insert(
                    hex::encode(group),
                    json!({"children":children, "fee":record.fee,
            "manifest_sha256":hex::encode(Sha256::digest(&record.manifest[..]))})
                )
                .is_none()
        );
    }
    json!(groups)
}
