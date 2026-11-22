//! V2 inactive owner retention. Immutable private history is never retired.
//! Only the checked current work projection is bounded; its rows are rederived
//! from complete authenticated private history whenever an owning handle opens.
use super::*;
use cec_nam::dpos::{Action, Class};
use cec_nam::note::FieldBytes;
use std::collections::BTreeMap;

const FORMAT: &[u8] = b"p/dpos-owner-format-v2/";
const FORMAT_SCHEMA: &str = "cec-dpos-owner-frontier-v2";
const FRONTIER: &[u8] = b"dpos-frontier/";
const ORIGINAL: &[u8] = b"p/dpos-original-index/";
const RESULT_PLAN: &[u8] = b"p/dpos-result-plan/";
const TRANSACTION_PLAN: &[u8] = b"p/dpos-transaction-plan/";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct OwnerFormat {
    schema: String,
    authorization: Id,
    network: Id,
    config: Id,
    genesis: Id,
    profile: Id,
    owner: Id,
    staking: Id,
    nam_context: Id,
}

#[cfg(test)]
mod tests {
    use super::super::target_capacity_tests::{
        move_capacity_adoption, move_capacity_share_tail, move_capacity_store, plan,
    };
    use super::*;

    fn context() -> cec_nam::operation::Context {
        cec_nam::operation::Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        }
    }
    fn format() -> OwnerFormat {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        OwnerFormat {
            schema: FORMAT_SCHEMA.into(),
            authorization: [5; 32],
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
            owner: FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap()).bytes(),
            staking: [3; 32],
            nam_context: context().identity(),
        }
    }
    fn enroll(store: &mut WalletStore) {
        // DATA seam only: production enrollment requires a fully verified fresh
        // v2 ApplicationGenesis and never accepts this test constructor.
        let mut batch = store.batch();
        batch.retained(FORMAT.to_vec(), &format()).unwrap();
        store.commit(batch).unwrap();
        store.audit_dpos_owner().unwrap();
    }
    #[test]
    fn v2_owner_selection_and_missing_enrollment_never_fall_back_to_legacy() {
        let root = crate::tests::scratch();
        let mut store = move_capacity_store(&root.join("v2-owner-selection"));
        let expected = format();
        let generation = store.engine.generation();
        // The production selector receives these pins only from the complete
        // verified descriptor/capability. Exercise its refusal with the actual
        // unlocked component owner, without constructing signing authority.
        assert!(matches!(
            store.selected_owner_authorization(true, Some(expected.authorization), Some([99; 32])),
            Err(WalletError::Network)
        ));
        assert!(matches!(
            store.selected_owner_authorization(true, None, Some(expected.owner)),
            Err(WalletError::Network)
        ));
        assert!(matches!(
            store.selected_owner_authorization(true, Some(expected.authorization), None),
            Err(WalletError::Network)
        ));
        assert!(
            store
                .selected_owner_authorization(false, None, None)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store.check_expected_owner_format(Some(expected.clone())),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(store.engine.generation(), generation);
        assert!(!store.dpos_owner_frontier_enabled().unwrap());
        enroll(&mut store);
        store
            .check_expected_owner_format(Some(expected.clone()))
            .unwrap();
        let mut crossed = expected;
        crossed.authorization[0] ^= 1;
        assert!(matches!(
            store.check_expected_owner_format(Some(crossed)),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(matches!(
            store.check_expected_owner_format(None),
            Err(WalletError::RecoveryGuarded)
        ));
    }
    fn prepared(mut witness: Witness) -> PlanData {
        witness.statement.nam_context = context().identity();
        plan(&witness)
    }
    fn candidate(store: &mut WalletStore, plan: &PlanData) -> Id {
        // Syntactic candidate DATA, not a valid proof, native acceptance or money.
        store.dpos_begin_proof(plan.id).unwrap();
        let candidate = cec_nam::operation::Candidate {
            body: plan.candidate_body(&context()).unwrap(),
            proof: vec![1],
            signature: None,
        };
        let tx = candidate.identity().unwrap();
        store.dpos_retain_candidate(plan, &candidate).unwrap();
        tx
    }
    fn capture(predecessor: u64) -> PlanData {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        prepared(
            Witness::reserve_capture(
                [3; 32],
                [8; 32],
                cec_nam::dpos::ReserveSelection {
                    pool: [1; 32],
                    predecessor,
                },
                secret.field(),
                context().identity(),
                FieldBytes::new({
                    let mut b = [0; 32];
                    b[0] = 9;
                    b
                })
                .unwrap(),
            )
            .unwrap(),
        )
    }
    fn empty(store: &mut WalletStore, p: &PlanData, height: u64) {
        let tx = candidate(store, p);
        let s = p.public().unwrap();
        let selection = s.reserve_selection.unwrap();
        let r = ResultData {
            plan: p.id,
            transaction: tx,
            index: 0,
            binding: s.binding,
            profile: s.profile,
            nam_context: s.nam_context,
            identity: cec_nam::digest(b"capacity-result", &[&height.to_le_bytes()]),
            source: s.entitlement,
            statement: cec_nam::digest(
                b"CEC/DPoS/reserve-owner-request/v1",
                &[&s.encode().unwrap()],
            ),
            pool: selection.pool,
            predecessor: selection.predecessor,
            applied_height: height,
            applied_seconds: height,
            applied_nanos: 0,
            block: [12; 32],
            origin: [13; 32],
            origin_height: height,
            amount: 0,
        };
        store
            .dpos_confirm_rows(p, tx, (height, 0), None, Some(&r))
            .unwrap();
    }
    #[test]
    fn v2_guided_reservation_commits_only_approved_original_and_association() {
        let root = crate::tests::scratch();
        let mut store = move_capacity_store(&root.join("draft-reservation"));
        enroll(&mut store);
        let adoption = move_capacity_adoption(7);
        let input = adoption.output_claims()[0].clone();
        let adopted = prepared(adoption);
        store.dpos_reserve(&adopted).unwrap();
        let tx = candidate(&mut store, &adopted);
        store
            .dpos_confirm_rows(&adopted, tx, (2, 0), None, None)
            .unwrap();
        let claim = input
            .commitment([3; 32], cec_nam::dpos::Artifacts::profile())
            .unwrap()
            .bytes();
        let child = OwnerStakeGroupChild {
            claim,
            pool: input.metadata.pool,
            units: input.metadata.units.get(),
        };
        let plan = prepared(move_capacity_share_tail(input, 19).remove(0));
        let association = OwnerStakeAssociation {
            group: [21; 32],
            index: 0,
        };
        store
            .retain_staking_group(
                association.group,
                b"approved group fixture",
                vec![child],
                0,
                crate::WalletAdmissionPolicy::NoExpiration,
                || Ok(()),
            )
            .unwrap();
        let generation = store.generation();

        store.check_new_dpos_reservation(&plan).unwrap();
        assert_eq!(store.generation(), generation);
        assert!(matches!(
            store.reserve_new_dpos_action(&plan, Some(association), || {
                Err(WalletError::RecoveryGuarded)
            }),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(store.generation(), generation);
        assert!(
            store
                .read_staking_group_child(association)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store.dpos_plan(&plan.id),
            Err(WalletError::UnknownOperation)
        ));

        store
            .reserve_new_dpos_action(&plan, Some(association), || Ok(()))
            .unwrap();
        assert!(store.dpos_plan(&plan.id).unwrap() == plan);
        assert_eq!(
            store.read_staking_group_child(association).unwrap(),
            Some(plan.id)
        );
        store.dpos_owner_checked_generation = None;
        store.audit_dpos_owner().unwrap();
        assert_eq!(
            store.read_staking_group_child(association).unwrap(),
            Some(plan.id)
        );
        let committed = store.generation();
        assert!(matches!(
            store.reserve_new_dpos_action(&plan, Some(association), || {
                panic!("repeat reached the grant guard")
            }),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(store.generation(), committed);

        let orphan = OwnerStakeAssociation {
            group: [22; 32],
            index: 0,
        };
        let mut corrupt = store.batch();
        corrupt
            .retained(
                orphan.key(),
                &StakeGroupOriginal {
                    association: orphan,
                    plan: plan.id,
                },
            )
            .unwrap();
        store.commit(corrupt).unwrap();
        assert!(matches!(
            store.audit_dpos_owner(),
            Err(WalletError::Artifact)
        ));
    }
    #[test]
    fn v2_retains_more_than32_originals_and_rebuilds_exact_unknown_carry_frontier() {
        let root = crate::tests::scratch();
        let path = root.join("owner-frontier");
        let mut store = move_capacity_store(&path);
        enroll(&mut store);
        let mut ids = Vec::new();
        for h in 1..=40 {
            let p = capture(h);
            store.dpos_reserve(&p).unwrap();
            empty(&mut store, &p, h);
            ids.push(p.id);
        }
        assert!(store.frontier().unwrap().is_empty());
        let mut cursor = None;
        let mut count = 0;
        loop {
            let page = store.dpos_history_page(cursor.as_ref(), 7).unwrap();
            count += page.plans.len();
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(count, 40);
        for id in &ids {
            assert!(store.dpos_status(id).unwrap().confirmed.is_some());
            let tx = store.dpos_candidate(id).unwrap().unwrap().id;
            assert!(
                store
                    .dpos_transaction_plan(tx)
                    .unwrap()
                    .is_some_and(|plan| plan.id == *id)
            );
        }
        // A complete private Active/carry chain remains charged after history
        // retirement. This exercises openings and encrypted mutations only.
        let adoption = move_capacity_adoption(90);
        let output = adoption.output_claims()[0].clone();
        let p = prepared(adoption);
        store.dpos_reserve(&p).unwrap();
        let tx = candidate(&mut store, &p);
        store
            .dpos_confirm_rows(&p, tx, (41, 0), None, None)
            .unwrap();
        assert!(
            store
                .frontier()
                .unwrap()
                .values()
                .any(|row| matches!(row, Frontier::Claim { .. }) && row.debt().unwrap() >= 5)
        );
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let consumed = output
            .nullifier([3; 32], cec_nam::dpos::Artifacts::profile(), secret.field())
            .unwrap()
            .bytes();
        assert!(store.dpos_claim_successor(consumed).unwrap().is_none());
        let mut successor = None;
        for (i, w) in move_capacity_share_tail(output, 19).into_iter().enumerate() {
            let p = prepared(w);
            if i == 0 {
                successor = Some(p.id);
            }
            store.dpos_reserve(&p).unwrap();
            let tx = candidate(&mut store, &p);
            store
                .dpos_confirm_rows(&p, tx, (42 + i as u64, 0), None, None)
                .unwrap();
        }
        assert!(
            store
                .dpos_claim_successor(consumed)
                .unwrap()
                .is_some_and(|plan| Some(plan.id) == successor)
        );
        assert!(
            store
                .frontier()
                .unwrap()
                .values()
                .any(|r| matches!(r, Frontier::Claim { .. }) && r.debt().unwrap() == 1)
        );
        let unknown = capture(100);
        store.dpos_reserve(&unknown).unwrap();
        let exact = store.dpos_plan(&unknown.id).unwrap();
        let expected = store.frontier().unwrap();
        let generation = store.engine.generation();
        drop(store);
        let mut engine = IndexedStore::component_reopen(
            &path,
            cec_abci::joint_head::Context {
                network: [1; 32],
                config: [2; 32],
                genesis: [3; 32],
                profile: [4; 32],
            },
            [5; 32],
        )
        .unwrap();
        let metadata: Metadata = decode(engine.metadata().unwrap()).unwrap();
        let reopened_generation = engine.generation();
        let mut store = WalletStore {
            engine,
            metadata,
            committed_metadata: None,
            dpos_owner_checked_generation: None,
            committed_generation: reopened_generation,
            final_operation_failure: None,
            intent_reservation_failure: None,
        };
        store.audit_dpos_owner().unwrap();
        assert!(store.frontier().unwrap() == expected);
        assert_eq!(store.generation(), generation);
        assert!(store.dpos_plan(&unknown.id).unwrap() == exact);
        assert!(store.dpos_status(&unknown.id).unwrap().confirmed.is_none());
        let before = store.frontier().unwrap();
        store.dpos_reserve(&unknown).unwrap();
        assert!(store.frontier().unwrap() == before);
        let carry_key = before
            .iter()
            .find(|(_, r)| matches!(r, Frontier::Claim { .. }))
            .unwrap()
            .0
            .clone();
        let mut bad = store.batch();
        bad.removed.push(current_frontier_key(&carry_key).unwrap());
        store.commit(bad).unwrap();
        assert!(store.audit_dpos_owner().is_err());
    }
    #[test]
    fn v2_pending_promises_refuse_before_effect_and_cursor_rejects_new_generation() {
        let root = crate::tests::scratch();
        let mut store = move_capacity_store(&root.join("pending-frontier"));
        enroll(&mut store);
        for i in 0..4 {
            store.dpos_reserve(&capture(i)).unwrap();
        }
        let first = store.dpos_history_page(None, 1).unwrap();
        let cursor = first.next.unwrap();
        let encoded = crate::dpos_owner::encode_history_cursor(&cursor).unwrap();
        assert!(
            crate::dpos_owner::Command::History {
                cursor: Some(encoded.clone()),
                limit: 1
            }
            .valid()
        );
        let roundtrip = crate::dpos_owner::decode_history_cursor(&encoded).unwrap();
        assert!(store.dpos_history_page(Some(&roundtrip), 1).is_ok());
        assert!(crate::dpos_owner::decode_history_cursor("not a cursor").is_err());
        let before = store.engine.generation();
        let frontier = store.frontier().unwrap();
        assert!(matches!(
            store.dpos_reserve(&capture(5)),
            Err(WalletError::Limit)
        ));
        assert_eq!(store.engine.generation(), before);
        assert!(store.frontier().unwrap() == frontier);
        let p = first.plans.first().unwrap();
        empty(&mut store, p, 10);
        assert!(matches!(
            store.dpos_history_page(Some(&cursor), 1),
            Err(WalletError::JournalRollback)
        ));
        assert!(store.dpos_history_page(None, 1).is_ok());
    }
    #[test]
    fn v2_transaction_index_is_atomic_exact_and_rejects_orphan_backlinks() {
        let root = crate::tests::scratch();
        let mut store = move_capacity_store(&root.join("transaction-index"));
        enroll(&mut store);
        let plan = capture(7);
        store.dpos_reserve(&plan).unwrap();
        let tx = candidate(&mut store, &plan);
        assert!(
            store
                .dpos_transaction_plan(tx)
                .unwrap()
                .is_some_and(|p| p.id == plan.id)
        );
        assert!(store.dpos_transaction_plan([99; 32]).unwrap().is_none());
        store.dpos_owner_checked_generation = None;
        store.audit_dpos_owner().unwrap();
        let generation = store.engine.generation();
        let same = cec_nam::operation::Candidate {
            body: plan.candidate_body(&context()).unwrap(),
            proof: vec![1],
            signature: None,
        };
        store.dpos_retain_candidate(&plan, &same).unwrap();
        assert_eq!(store.engine.generation(), generation);
        let mut batch = store.batch();
        batch
            .retained(key(TRANSACTION_PLAN, &[99; 32]), &plan.id)
            .unwrap();
        store.commit(batch).unwrap();
        assert!(matches!(
            store.dpos_transaction_plan([99; 32]),
            Err(WalletError::Artifact)
        ));
        assert!(store.audit_dpos_owner().is_err());
        assert!(store.dpos_plan(&plan.id).unwrap() == plan);
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Frontier {
    Pending { plan: Id },
    Claim { plan: Id, claim: String },
    Reserve { plan: Id, result: Option<Id> },
}
impl Frontier {
    fn plan(&self) -> Id {
        match self {
            Self::Pending { plan } | Self::Claim { plan, .. } | Self::Reserve { plan, .. } => *plan,
        }
    }
    fn debt(&self) -> Result<usize> {
        Ok(match self {
            Self::Pending { .. } => 1,
            // Materialization + Request + Realize + Settle + Redeem + carry.
            Self::Reserve { .. } => 6,
            Self::Claim { claim, .. } => {
                let c = Claim::decode(&decode_bytes(claim, cec_nam::dpos::MAX_CLAIM_BYTES)?)
                    .map_err(|_| WalletError::Artifact)?;
                if c.metadata.class == Class::Mature
                    && c.metadata.units == cec_nam::dpos::Units::ZERO
                {
                    0
                } else {
                    c.metadata.reserved_slots() as usize
                }
            }
        })
    }
}
type Projection = BTreeMap<Vec<u8>, Frontier>;
fn frontier_key(kind: u8, id: Id) -> Result<CurrentIndexKey> {
    let mut suffix = FRONTIER.to_vec();
    suffix.push(kind);
    suffix.extend(id);
    CurrentIndexKey::new(&suffix)
}
fn request_hash(command: &str) -> Id {
    cec_nam::digest(b"CEC/DPoS/private-original-index/v2", &[command.as_bytes()])
}
fn request_key(plan: &PlanData) -> Vec<u8> {
    let mut k = ORIGINAL.to_vec();
    k.extend(request_hash(&plan.owner_command));
    k.extend(plan.id);
    k
}
fn id_after(key: &[u8], prefix: &[u8]) -> Result<Id> {
    key.strip_prefix(prefix)
        .ok_or(WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)
}
fn current_frontier_key(key: &[u8]) -> Result<CurrentIndexKey> {
    let prefix = CurrentIndexKey::new(FRONTIER)?;
    let tail = key
        .strip_prefix(prefix.as_bytes())
        .ok_or(WalletError::Artifact)?;
    if tail.len() != 33 || tail[0] > 2 {
        return Err(WalletError::Artifact);
    }
    let mut suffix = FRONTIER.to_vec();
    suffix.extend(tail);
    CurrentIndexKey::new(&suffix)
}
fn bounded(projection: &Projection) -> Result<()> {
    let mut debt = 0usize;
    if projection.len() > MAX_PLANS {
        return Err(WalletError::Limit);
    }
    for row in projection.values() {
        debt = debt.checked_add(row.debt()?).ok_or(WalletError::Limit)?;
    }
    check_plan_capacity(0, debt)
}
fn put(projection: &mut Projection, key: CurrentIndexKey, value: Frontier) -> Result<()> {
    if projection.insert(key.as_bytes().to_vec(), value).is_some() {
        return Err(WalletError::Artifact);
    }
    bounded(projection)
}

pub(crate) struct OwnerHistoryPage {
    pub plans: Vec<PlanData>,
    pub next: Option<Cursor>,
}
impl WalletStore {
    fn selected_owner_authorization(
        &self,
        selected_v2: bool,
        authorization: Option<Id>,
        authorized_owner: Option<Id>,
    ) -> Result<Option<(Id, Id)>> {
        if !selected_v2 {
            return Ok(None);
        }
        let authorization = authorization
            .filter(|id| *id != [0; 32])
            .ok_or(WalletError::Network)?;
        let secret = crate::nam_spending_secret(&self.metadata.seed)?;
        let owner = cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?;
        let owner = FieldBytes::from_field(owner).bytes();
        if authorized_owner != Some(owner) {
            return Err(WalletError::Network);
        }
        Ok(Some((authorization, owner)))
    }
    fn expected_owner_ledger_format(
        &self,
        ledger: &cec_ledger::Ledger,
    ) -> Result<Option<OwnerFormat>> {
        let permit = ledger.descriptor().local_pndr_authorization();
        let Some((authorization, owner)) = self.selected_owner_authorization(
            ledger.descriptor().dpos_b10_retained_frontier_local(),
            permit.and_then(|a| a.retained_owner_frontier_authorization()),
            permit.and_then(|a| a.b10_owner()).map(|(id, _)| id),
        )?
        else {
            return Ok(None);
        };
        Ok(Some(OwnerFormat {
            schema: FORMAT_SCHEMA.into(),
            authorization,
            network: ledger.context().network,
            config: ledger.context().config,
            genesis: ledger.genesis_hash(),
            profile: ledger.context().profile,
            owner,
            staking: ledger.staking().ok_or(WalletError::Network)?.binding(),
            nam_context: ledger.descriptor().nam_context().identity(),
        }))
    }
    pub(crate) fn initialize_dpos_owner_frontier(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<()> {
        let Some(format) = self.expected_owner_ledger_format(genesis.ledger())? else {
            return Ok(());
        };
        if genesis.ledger().height() != 0 || self.engine.read(FORMAT)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        for prefix in [
            b"p/dpos-".to_vec(),
            CurrentIndexKey::new(b"dpos-")?.as_bytes().to_vec(),
        ] {
            if !self
                .engine
                .prefix(&prefix, None, 1, indexed_store::MAX_PAGE_BYTES)?
                .rows
                .is_empty()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        batch.retained(FORMAT.to_vec(), &format)?;
        self.commit(batch)?;
        self.dpos_frontier_format()?.ok_or(WalletError::Artifact)?;
        Ok(())
    }
    pub(crate) fn check_dpos_owner_format(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<()> {
        self.check_dpos_owner_ledger_format(genesis.ledger())
    }
    pub(crate) fn check_dpos_owner_ledger_format(
        &mut self,
        ledger: &cec_ledger::Ledger,
    ) -> Result<()> {
        let expected = self.expected_owner_ledger_format(ledger)?;
        self.check_expected_owner_format(expected)
    }
    fn check_expected_owner_format(&mut self, expected: Option<OwnerFormat>) -> Result<()> {
        if expected != self.dpos_frontier_format()? {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(super) fn dpos_frontier_format(&mut self) -> Result<Option<OwnerFormat>> {
        let Some(format): Option<OwnerFormat> = self.optional(FORMAT)? else {
            return Ok(None);
        };
        let binding = self.metadata.binding.as_ref().ok_or(WalletError::Network)?;
        let secret = crate::nam_spending_secret(&self.metadata.seed)?;
        if format.schema != FORMAT_SCHEMA
            || format.authorization == [0; 32]
            || format.network != self.metadata.network
            || format.profile != self.metadata.profile
            || format.config != binding.config
            || format.genesis != binding.genesis
            || format.owner
                != FieldBytes::from_field(
                    cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
                )
                .bytes()
            || format.staking == [0; 32]
            || format.nam_context == [0; 32]
        {
            return Err(WalletError::Artifact);
        }
        Ok(Some(format))
    }
    pub(crate) fn dpos_owner_frontier_enabled(&mut self) -> Result<bool> {
        Ok(self.dpos_frontier_format()?.is_some())
    }
    pub(crate) fn dpos_history_page(
        &mut self,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<OwnerHistoryPage> {
        if !(1..=MAX_PLANS).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let page = self
            .engine
            .prefix(PLAN, cursor, limit, indexed_store::MAX_PAGE_BYTES)?;
        let plans = page
            .rows
            .into_iter()
            .map(|(k, raw)| {
                let plan: PlanData = decode(&raw)?;
                if id_after(&k, PLAN)? != plan.id {
                    return Err(WalletError::Artifact);
                }
                Ok(plan)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(OwnerHistoryPage {
            plans,
            next: page.next,
        })
    }
    pub(crate) fn dpos_results_page(
        &mut self,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<(Vec<ResultData>, Option<Cursor>)> {
        if !(1..=MAX_PLANS).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let page = self
            .engine
            .prefix(RESULT, cursor, limit, indexed_store::MAX_PAGE_BYTES)?;
        let rows = page
            .rows
            .into_iter()
            .map(|(k, raw)| {
                let row: ResultData = decode(&raw)?;
                if id_after(&k, RESULT)? != row.identity {
                    return Err(WalletError::Artifact);
                }
                Ok(row)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((rows, page.next))
    }
    pub(crate) fn dpos_claims_page(
        &mut self,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<(Vec<ClaimData>, Option<Cursor>)> {
        if !(1..=MAX_PLANS).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let page = self
            .engine
            .prefix(CLAIM, cursor, limit, indexed_store::MAX_PAGE_BYTES)?;
        let rows = page
            .rows
            .into_iter()
            .map(|(k, raw)| {
                let row: ClaimData = decode(&raw)?;
                if id_after(&k, CLAIM)?
                    != row
                        .opening()?
                        .commitment(row.binding, row.profile)
                        .map_err(|_| WalletError::Artifact)?
                        .bytes()
                {
                    return Err(WalletError::Artifact);
                }
                Ok(row)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((rows, page.next))
    }
    pub(crate) fn dpos_original_plans(&mut self, command: &str) -> Result<Vec<PlanData>> {
        if self.dpos_frontier_format()?.is_none() {
            return self.dpos_plans();
        }
        let mut prefix = ORIGINAL.to_vec();
        prefix.extend(request_hash(command));
        let page = self
            .engine
            .prefix(&prefix, None, 2, indexed_store::MAX_PAGE_BYTES)?;
        if page.next.is_some() || page.rows.len() > 1 {
            return Err(WalletError::RecoveryGuarded);
        }
        page.rows
            .into_iter()
            .map(|(k, raw)| {
                let id: Id = decode(&raw)?;
                if id_after(&k, &prefix)? != id {
                    return Err(WalletError::Artifact);
                }
                let p = self.dpos_plan(&id)?;
                if p.owner_command != command {
                    return Err(WalletError::Artifact);
                }
                Ok(p)
            })
            .collect()
    }
    pub(crate) fn dpos_source_plans(&mut self, source: Id) -> Result<Vec<PlanData>> {
        if self.dpos_frontier_format()?.is_none() {
            return self.dpos_plans();
        }
        let id: Option<Id> = self.optional(current_key(ADOPT, &source)?.as_bytes())?;
        id.map(|id| self.dpos_plan(&id))
            .transpose()
            .map(|p| p.into_iter().collect())
    }
    /// Indexed retained DATA only. The caller still owns current native
    /// inclusion, ownership and writable-context checks.
    pub(crate) fn dpos_transaction_plan(&mut self, transaction: Id) -> Result<Option<PlanData>> {
        if self.dpos_frontier_format()?.is_none() {
            return Err(WalletError::Network);
        }
        let Some(id): Option<Id> = self.optional(&key(TRANSACTION_PLAN, &transaction))? else {
            return Ok(None);
        };
        let plan = self.dpos_plan(&id)?;
        if self
            .dpos_candidate(&id)?
            .is_none_or(|candidate| candidate.id != transaction)
            || self.dpos_status(&id)?.tx != Some(transaction)
        {
            return Err(WalletError::Artifact);
        }
        Ok(Some(plan))
    }
    /// The immutable input lock selects its exact original consumer, including
    /// an unresolved or unsigned consumer. It never releases the input.
    pub(crate) fn dpos_claim_successor(&mut self, nullifier: Id) -> Result<Option<PlanData>> {
        if self.dpos_frontier_format()?.is_none() {
            return Err(WalletError::Network);
        }
        let Some(id): Option<Id> = self.optional(current_key(LOCK, &nullifier)?.as_bytes())? else {
            return Ok(None);
        };
        let plan = self.dpos_plan(&id)?;
        if !plan
            .public()?
            .nullifiers
            .iter()
            .any(|nf| nf.bytes() == nullifier)
        {
            return Err(WalletError::Artifact);
        }
        Ok(Some(plan))
    }
    pub(super) fn dpos_retain_transaction_index(
        &mut self,
        batch: &mut Batch,
        plan: Id,
        transaction: Id,
    ) -> Result<()> {
        if self.dpos_frontier_format()?.is_some() {
            if self
                .optional::<Id>(&key(TRANSACTION_PLAN, &transaction))?
                .is_some_and(|id| id != plan)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            batch.retained(key(TRANSACTION_PLAN, &transaction), &plan)?;
        }
        Ok(())
    }
    fn frontier(&mut self) -> Result<Projection> {
        let prefix = CurrentIndexKey::new(FRONTIER)?;
        let page = self.engine.prefix(
            prefix.as_bytes(),
            None,
            MAX_PLANS + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if page.next.is_some() || page.rows.len() > MAX_PLANS {
            return Err(WalletError::Limit);
        }
        let rows = page
            .rows
            .into_iter()
            .map(|(k, v)| Ok((k, decode(&v)?)))
            .collect::<Result<Projection>>()?;
        bounded(&rows)?;
        Ok(rows)
    }
    fn frontier_delta(batch: &mut Batch, before: &Projection, after: &Projection) -> Result<()> {
        bounded(after)?;
        for (k, _) in before {
            if !after.contains_key(k) {
                batch.removed.push(current_frontier_key(k)?);
            }
        }
        for (k, v) in after {
            if before.get(k) != Some(v) {
                batch.current(current_frontier_key(k)?, v)?;
            }
        }
        Ok(())
    }
    pub(super) fn commit_dpos_checked(&mut self, batch: Batch) -> Result<()> {
        if self.dpos_frontier_format()?.is_some() {
            self.audit_dpos_owner()?;
        }
        let checked = self.dpos_owner_checked_generation == Some(self.engine.generation());
        self.commit(batch)?;
        if checked {
            self.dpos_owner_checked_generation = Some(self.engine.generation());
        }
        Ok(())
    }
    fn check_frontier_statement(format: &OwnerFormat, s: &Statement) -> Result<()> {
        if s.binding != format.staking
            || s.profile != cec_nam::dpos::Artifacts::profile()
            || s.nam_context != format.nam_context
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    fn add_outputs(projection: &mut Projection, plan: &PlanData, s: &Statement) -> Result<()> {
        for ((cm, _), claim) in s.outputs.iter().zip(&plan.outputs) {
            let row = Frontier::Claim {
                plan: plan.id,
                claim: claim.clone(),
            };
            if row.debt()? > 0 {
                put(projection, frontier_key(1, cm.bytes())?, row)?;
            }
        }
        Ok(())
    }
    pub(super) fn dpos_frontier_reservation(&mut self, plan: &PlanData) -> Result<Option<Batch>> {
        self.audit_dpos_owner()?;
        if let Some(retained) = self.optional::<PlanData>(&key(PLAN, &plan.id))? {
            return if retained == *plan {
                Ok(None)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let format = self.dpos_frontier_format()?.ok_or(WalletError::Network)?;
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let witness = plan.witness(secret)?;
        let s = &witness.statement;
        Self::check_frontier_statement(&format, s)?;
        self.dpos_funding_witnesses(plan)?;
        let before = self.frontier()?;
        let mut after = before.clone();
        for input in &plan.inputs {
            let claim = Claim::decode(&decode_bytes(input, cec_nam::dpos::MAX_CLAIM_BYTES)?)
                .map_err(|_| WalletError::Artifact)?;
            let cm = claim
                .commitment(s.binding, s.profile)
                .map_err(|_| WalletError::Artifact)?
                .bytes();
            let retained = self.dpos_claim(&cm)?;
            if retained.claim != *input
                || retained.binding != s.binding
                || retained.profile != s.profile
                || self.dpos_status(&retained.plan)?.confirmed.is_none()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let row = Frontier::Claim {
                plan: retained.plan,
                claim: input.clone(),
            };
            let removed = after.remove(frontier_key(1, cm)?.as_bytes());
            if row.debt()? > 0 && removed != Some(row) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for nf in &s.nullifiers {
            if self.dpos_claim_locked(&nf.bytes())? {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let source = financial_source(s)?;
        if let Some(id) = source {
            if self
                .engine
                .read(current_key(ADOPT, &id)?.as_bytes())?
                .is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if s.action == Action::RealizeReserve {
            let result = self.dpos_result(&s.entitlement)?;
            let capture = self.dpos_plan(&result.plan)?;
            let captured = capture.public()?;
            let expected = cec_ledger::staking::ReserveResult {
                identity: result.identity,
                source: result.source,
                statement: result.statement,
                pool: result.pool,
                predecessor: result.predecessor,
                applied_height: result.applied_height,
                applied_seconds: result.applied_seconds,
                applied_nanos: result.applied_nanos,
                block: result.block,
                origin: result.origin,
                origin_height: result.origin_height,
                amount: cec_nam::dpos::Units::new(result.amount)
                    .map_err(|_| WalletError::Artifact)?,
                realized_height: None,
            }
            .metadata()
            .map_err(|_| WalletError::Artifact)?;
            if s.genesis_owner != captured.genesis_owner
                || s.outputs.len() != 1
                || s.outputs[0].1 != expected
            {
                return Err(WalletError::Artifact);
            }
            if result.amount == 0
                || after.remove(frontier_key(2, result.plan)?.as_bytes())
                    != Some(Frontier::Reserve {
                        plan: result.plan,
                        result: Some(result.identity),
                    })
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Self::add_outputs(&mut after, plan, s)?;
        put(
            &mut after,
            frontier_key(0, plan.id)?,
            Frontier::Pending { plan: plan.id },
        )?;
        if s.action == Action::CaptureReserve {
            put(
                &mut after,
                frontier_key(2, plan.id)?,
                Frontier::Reserve {
                    plan: plan.id,
                    result: None,
                },
            )?;
        }
        bounded(&after)?;
        for nf in &plan.funding {
            if self.lock_data(nf)?.is_some() || self.nam_note(nf)?.is_none() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        for nf in &plan.funding {
            batch.current(lock_key(nf)?, &LockData { original: plan.id })?;
        }
        batch.retained(key(PLAN, &plan.id), plan)?;
        batch.retained(request_key(plan), &plan.id)?;
        batch.current(
            current_key(STATUS, &plan.id)?,
            &StatusData {
                proof_started: false,
                tx: None,
                confirmed: None,
            },
        )?;
        for nf in &s.nullifiers {
            batch.current(current_key(LOCK, &nf.bytes())?, &plan.id)?;
        }
        if let Some(source) = source {
            batch.current(current_key(ADOPT, &source)?, &plan.id)?;
        }
        Self::frontier_delta(&mut batch, &before, &after)?;
        Ok(Some(batch))
    }

    pub(super) fn dpos_frontier_confirm(
        &mut self,
        batch: &mut Batch,
        plan: &PlanData,
        result: Option<&ResultData>,
    ) -> Result<()> {
        if self.dpos_frontier_format()?.is_none() {
            return Ok(());
        }
        self.audit_dpos_owner()?;
        let before = self.frontier()?;
        let mut after = before.clone();
        if after.remove(frontier_key(0, plan.id)?.as_bytes())
            != Some(Frontier::Pending { plan: plan.id })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(result) = result {
            let s = plan.public()?;
            let selection = s.reserve_selection.ok_or(WalletError::Artifact)?;
            if result.binding != s.binding
                || result.profile != s.profile
                || result.nam_context != s.nam_context
                || result.pool != selection.pool
                || result.predecessor != selection.predecessor
                || result.source != s.entitlement
                || result.statement
                    != cec_nam::digest(
                        b"CEC/DPoS/reserve-owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    )
                || result.identity == [0; 32]
                || result.origin == [0; 32]
                || result.block == [0; 32]
                || result.origin_height > result.applied_height
                || result.applied_nanos >= 1_000_000_000
            {
                return Err(WalletError::Artifact);
            }
            if after.remove(frontier_key(2, plan.id)?.as_bytes())
                != Some(Frontier::Reserve {
                    plan: plan.id,
                    result: None,
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if result.amount > 0 {
                put(
                    &mut after,
                    frontier_key(2, plan.id)?,
                    Frontier::Reserve {
                        plan: plan.id,
                        result: Some(result.identity),
                    },
                )?;
            }
            batch.retained(key(RESULT_PLAN, &plan.id), &result.identity)?;
        }
        Self::frontier_delta(batch, &before, &after)
    }

    pub(crate) fn dpos_current_plans(&mut self) -> Result<Vec<PlanData>> {
        if self.dpos_frontier_format()?.is_none() {
            return self.dpos_plans();
        }
        let ids = self
            .frontier()?
            .values()
            .map(Frontier::plan)
            .collect::<std::collections::BTreeSet<_>>();
        ids.into_iter().map(|id| self.dpos_plan(&id)).collect()
    }
    pub(crate) fn dpos_current_claims(&mut self) -> Result<Vec<ClaimData>> {
        if self.dpos_frontier_format()?.is_none() {
            return self.dpos_claims();
        }
        let mut rows = Vec::new();
        for entry in self.frontier()?.values() {
            if let Frontier::Claim { plan, claim } = entry {
                if self.dpos_status(plan)?.confirmed.is_some() {
                    let opening =
                        Claim::decode(&decode_bytes(claim, cec_nam::dpos::MAX_CLAIM_BYTES)?)
                            .map_err(|_| WalletError::Artifact)?;
                    let p = self.dpos_plan(plan)?;
                    let s = p.public()?;
                    rows.push(
                        self.dpos_claim(
                            &opening
                                .commitment(s.binding, s.profile)
                                .map_err(|_| WalletError::Artifact)?
                                .bytes(),
                        )?,
                    );
                }
            }
        }
        Ok(rows)
    }
    pub(crate) fn dpos_current_results(&mut self) -> Result<Vec<ResultData>> {
        if self.dpos_frontier_format()?.is_none() {
            return self.dpos_results();
        }
        let mut rows = Vec::new();
        for entry in self.frontier()?.values() {
            if let Frontier::Reserve {
                result: Some(id), ..
            } = entry
            {
                rows.push(self.dpos_result(id)?);
            }
        }
        Ok(rows)
    }

    fn audit_frontier_plan(
        &mut self,
        format: &OwnerFormat,
        plan: &PlanData,
        expected: &mut Projection,
    ) -> Result<()> {
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let witness = plan.witness(secret)?;
        let s = &witness.statement;
        Self::check_frontier_statement(format, s)?;
        let status = self.dpos_status(&plan.id)?;
        self.dpos_funding_witnesses(plan)?;
        for nf in &plan.funding {
            match (status.confirmed, self.lock_data(nf)?) {
                (None, Some(lock)) if lock.original == plan.id => (),
                (Some(_), None) => (),
                _ => return Err(WalletError::RecoveryGuarded),
            }
        }
        for (encoded, nf) in plan.inputs.iter().zip(&s.nullifiers) {
            let input = Claim::decode(&decode_bytes(encoded, cec_nam::dpos::MAX_CLAIM_BYTES)?)
                .map_err(|_| WalletError::Artifact)?;
            let cm = input
                .commitment(s.binding, s.profile)
                .map_err(|_| WalletError::Artifact)?
                .bytes();
            let producer = self.dpos_claim(&cm)?;
            let prior = self
                .dpos_status(&producer.plan)?
                .confirmed
                .ok_or(WalletError::Artifact)?;
            let parent = self.dpos_plan(&producer.plan)?;
            let ps = parent.public()?;
            if producer.claim != *encoded
                || producer.binding != s.binding
                || producer.profile != s.profile
                || ps.nam_context != s.nam_context
                || status.confirmed.is_some_and(|next| next <= prior)
                || self.optional::<Id>(current_key(LOCK, &nf.bytes())?.as_bytes())? != Some(plan.id)
            {
                return Err(WalletError::Artifact);
            }
        }
        if let Some(source) = financial_source(s)? {
            if self.optional::<Id>(current_key(ADOPT, &source)?.as_bytes())? != Some(plan.id) {
                return Err(WalletError::Artifact);
            }
        }
        if self.optional::<Id>(&request_key(plan))? != Some(plan.id) {
            return Err(WalletError::Artifact);
        }
        match self.dpos_candidate(&plan.id)? {
            Some(candidate) => {
                let c = cec_nam::operation::Candidate::decode(&decode_bytes(
                    &candidate.bytes,
                    cec_nam::operation::MAX_CANDIDATE,
                )?)
                .map_err(|_| WalletError::Artifact)?;
                plan.check_candidate(&c)?;
                if !status.proof_started
                    || status.tx != Some(candidate.id)
                    || self.optional::<Id>(&key(TRANSACTION_PLAN, &candidate.id))? != Some(plan.id)
                    || c.identity().map_err(|_| WalletError::Artifact)? != candidate.id
                {
                    return Err(WalletError::Artifact);
                }
            }
            None if status.tx.is_some() || status.confirmed.is_some() => {
                return Err(WalletError::Artifact);
            }
            None => (),
        }
        if status.confirmed.is_none() {
            put(
                expected,
                frontier_key(0, plan.id)?,
                Frontier::Pending { plan: plan.id },
            )?;
        }
        for ((cm, metadata), encoded) in s.outputs.iter().zip(&plan.outputs) {
            let output = Claim::decode(&decode_bytes(encoded, cec_nam::dpos::MAX_CLAIM_BYTES)?)
                .map_err(|_| WalletError::Artifact)?;
            if status.confirmed.is_some() {
                let retained = self.dpos_claim(&cm.bytes())?;
                if retained.claim != *encoded
                    || retained.plan != plan.id
                    || retained.binding != s.binding
                    || retained.profile != s.profile
                {
                    return Err(WalletError::Artifact);
                }
            }
            let nf = output
                .nullifier(s.binding, s.profile, secret.field())
                .map_err(|_| WalletError::Artifact)?
                .bytes();
            let consumer: Option<Id> = self.optional(current_key(LOCK, &nf)?.as_bytes())?;
            if let Some(id) = consumer {
                let child = self.dpos_plan(&id)?;
                let cs = child.public()?;
                if status.confirmed.is_none()
                    || cs.binding != s.binding
                    || cs.profile != s.profile
                    || cs.nam_context != s.nam_context
                    || !child.inputs.iter().any(|input| input == encoded)
                {
                    return Err(WalletError::Artifact);
                }
            } else {
                let row = Frontier::Claim {
                    plan: plan.id,
                    claim: encoded.clone(),
                };
                if row.debt()? > 0 {
                    put(expected, frontier_key(1, cm.bytes())?, row)?;
                }
            }
            if output.metadata != *metadata {
                return Err(WalletError::Artifact);
            }
        }
        if s.action == Action::CaptureReserve {
            if status.confirmed.is_none() {
                put(
                    expected,
                    frontier_key(2, plan.id)?,
                    Frontier::Reserve {
                        plan: plan.id,
                        result: None,
                    },
                )?;
            } else {
                let identity: Id = self.required(&key(RESULT_PLAN, &plan.id))?;
                let result = self.dpos_result(&identity)?;
                self.audit_frontier_result(&result)?;
                if result.amount > 0 && !self.dpos_source_locked(&identity)? {
                    put(
                        expected,
                        frontier_key(2, plan.id)?,
                        Frontier::Reserve {
                            plan: plan.id,
                            result: Some(identity),
                        },
                    )?;
                }
            }
        }
        // Native notes, provenance and payout amounts remain independently
        // checked, including for already confirmed old archived originals.
        if let Some(inclusion) = status.confirmed {
            for (opening, output_index) in [
                witness.payout_opening().cloned().map(|o| (o, 0)),
                plan.fee_change_opening()?
                    .map(|o| (o, u16::from(witness.payout_opening().is_some()))),
            ]
            .into_iter()
            .flatten()
            {
                let nf = opening
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes();
                let note = self.nam_note(&nf)?.ok_or(WalletError::Note)?;
                let association = self.pndr_association(&nf)?.ok_or(WalletError::Note)?;
                if note.opening()? != opening
                    || note.nullifier != nf
                    || note.commitment
                        != opening.commitment().map_err(|_| WalletError::Note)?.bytes()
                    || Some(note.origin) != status.tx
                    || note.output_index != output_index
                    || association.output_index != output_index
                    || association.tid != note.origin
                    || association.nullifier != nf
                    || association.commitment != note.commitment
                    || association.position != note.position
                    || association.accepted_height != inclusion.0
                    || association.network != format.network
                    || association.genesis != format.genesis
                    || association.profile != format.profile
                {
                    return Err(WalletError::Note);
                }
            }
        }
        Ok(())
    }
    fn audit_frontier_result(&mut self, row: &ResultData) -> Result<()> {
        let plan = self.dpos_plan(&row.plan)?;
        let s = plan.public()?;
        let status = self.dpos_status(&row.plan)?;
        let selection = s.reserve_selection.ok_or(WalletError::Artifact)?;
        if s.action != Action::CaptureReserve
            || status.tx != Some(row.transaction)
            || status.confirmed != Some((row.applied_height, row.index))
            || row.binding != s.binding
            || row.profile != s.profile
            || row.nam_context != s.nam_context
            || row.pool != selection.pool
            || row.source != s.entitlement
            || row.predecessor != selection.predecessor
            || row.statement
                != cec_nam::digest(
                    b"CEC/DPoS/reserve-owner-request/v1",
                    &[&s.encode().map_err(|_| WalletError::Artifact)?],
                )
            || row.identity == [0; 32]
            || row.origin == [0; 32]
            || row.block == [0; 32]
            || row.origin_height > row.applied_height
            || row.applied_nanos >= 1_000_000_000
            || self.optional::<Id>(&key(RESULT_PLAN, &row.plan))? != Some(row.identity)
        {
            return Err(WalletError::Artifact);
        }
        if let Some(realizer) =
            self.optional::<Id>(current_key(ADOPT, &row.identity)?.as_bytes())?
        {
            let p = self.dpos_plan(&realizer)?;
            let s = p.public()?;
            if s.action != Action::RealizeReserve
                || s.entitlement != row.identity
                || s.binding != row.binding
                || s.profile != row.profile
                || s.nam_context != row.nam_context
                || row.amount == 0
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }

    pub(super) fn audit_dpos_frontier(&mut self) -> Result<()> {
        let format = self.dpos_frontier_format()?.ok_or(WalletError::Network)?;
        if self.dpos_owner_checked_generation == Some(self.engine.generation()) {
            return Ok(());
        }
        self.dpos_owner_checked_generation = None;
        let mut expected = Projection::new();
        // Each namespace row has an indexed, checked owner. This rejects
        // orphans without building a lifetime-sized expected-key RAM set.
        let current = CurrentIndexKey::new(b"dpos-")?;
        for prefix in [b"p/dpos-".to_vec(), current.as_bytes().to_vec()] {
            let mut cursor = None;
            loop {
                let page = self.engine.prefix(
                    &prefix,
                    cursor.as_ref(),
                    MAX_PLANS,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (k, raw) in page.rows {
                    if k.starts_with(PLAN) {
                        let plan: PlanData = decode(&raw)?;
                        if id_after(&k, PLAN)? != plan.id {
                            return Err(WalletError::Artifact);
                        }
                        self.audit_frontier_plan(&format, &plan, &mut expected)?;
                    } else {
                        self.audit_frontier_row(&k, &raw)?;
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        if self.frontier()? != expected {
            return Err(WalletError::Artifact);
        }
        self.dpos_owner_checked_generation = Some(self.engine.generation());
        Ok(())
    }

    fn audit_frontier_row(&mut self, k: &[u8], raw: &[u8]) -> Result<()> {
        if k == FORMAT {
            let _: OwnerFormat = decode(raw)?;
            return Ok(());
        }
        if k.starts_with(STAKE_GROUP) {
            let group = id_after(k, STAKE_GROUP)?;
            let row: StakeGroupRecord = decode(raw)?;
            row.checked_manifest(group)?;
            for child in &row.children {
                let retained = self.dpos_claim(&child.claim)?;
                let claim = retained.opening()?;
                if self.dpos_status(&retained.plan)?.confirmed.is_none()
                    || claim.metadata.class != Class::Active
                    || claim.metadata.role != cec_nam::genesis_partition::Role::Delegation
                    || claim.metadata.pool != child.pool
                    || claim.metadata.units.get() != child.units
                {
                    return Err(WalletError::Artifact);
                }
            }
            return Ok(());
        }
        if k.starts_with(STAKE_GROUP_ORIGINAL) {
            let row: StakeGroupOriginal = decode(raw)?;
            if k != row.association.key() {
                return Err(WalletError::Artifact);
            }
            let group = self
                .staking_group_record(row.association.group)?
                .ok_or(WalletError::Artifact)?;
            let plan = self.dpos_plan(&row.plan)?;
            return Self::check_staking_group_child(&group, row.association.index, &plan);
        }
        for prefix in [
            PLAN,
            CLAIM,
            CANDIDATE,
            RESULT,
            RESULT_PLAN,
            TRANSACTION_PLAN,
        ] {
            if !k.starts_with(prefix) {
                continue;
            }
            let id = id_after(k, prefix)?;
            if prefix == PLAN {
                let p: PlanData = decode(raw)?;
                if p.id != id {
                    return Err(WalletError::Artifact);
                }
            } else if prefix == CLAIM {
                let row: ClaimData = decode(raw)?;
                let p = self.dpos_plan(&row.plan)?;
                let s = p.public()?;
                if self.dpos_status(&row.plan)?.confirmed.is_none()
                    || row.binding != s.binding
                    || row.profile != s.profile
                    || !s
                        .outputs
                        .iter()
                        .zip(&p.outputs)
                        .any(|((cm, _), encoded)| cm.bytes() == id && *encoded == row.claim)
                {
                    return Err(WalletError::Artifact);
                }
            } else if prefix == CANDIDATE {
                self.dpos_plan(&id)?;
                let _: CandidateData = decode(raw)?;
            } else if prefix == RESULT {
                let row: ResultData = decode(raw)?;
                if row.identity != id {
                    return Err(WalletError::Artifact);
                }
                self.audit_frontier_result(&row)?;
            } else if prefix == RESULT_PLAN {
                let result: Id = decode(raw)?;
                if self.dpos_result(&result)?.plan != id {
                    return Err(WalletError::Artifact);
                }
            } else {
                let plan: Id = decode(raw)?;
                if self.dpos_transaction_plan(id)?.is_none_or(|p| p.id != plan) {
                    return Err(WalletError::Artifact);
                }
            }
            return Ok(());
        }
        if let Some(tail) = k.strip_prefix(ORIGINAL) {
            if tail.len() != 64 {
                return Err(WalletError::Artifact);
            }
            let id: Id = decode(raw)?;
            let p = self.dpos_plan(&id)?;
            if k != request_key(&p) {
                return Err(WalletError::Artifact);
            }
            return Ok(());
        }
        for prefix in [STATUS, LOCK, ADOPT] {
            let prefix_key = CurrentIndexKey::new(prefix)?;
            if let Some(tail) = k.strip_prefix(prefix_key.as_bytes()) {
                let id: Id = tail.try_into().map_err(|_| WalletError::Artifact)?;
                if prefix == STATUS {
                    self.dpos_plan(&id)?;
                    let _: StatusData = decode(raw)?;
                } else {
                    let plan: Id = decode(raw)?;
                    let p = self.dpos_plan(&plan)?;
                    let s = p.public()?;
                    if (prefix == LOCK && !s.nullifiers.iter().any(|nf| nf.bytes() == id))
                        || (prefix == ADOPT && financial_source(&s)? != Some(id))
                    {
                        return Err(WalletError::Artifact);
                    }
                }
                return Ok(());
            }
        }
        if k.starts_with(CurrentIndexKey::new(FRONTIER)?.as_bytes()) {
            current_frontier_key(k)?;
            let _: Frontier = decode(raw)?;
            return Ok(());
        }
        Err(WalletError::Artifact)
    }
}
