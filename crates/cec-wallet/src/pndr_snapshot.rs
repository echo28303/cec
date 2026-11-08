//! One frozen explicit SelectedRecords inventory. No financial or persistent state.
use crate::pndr_control::{CONTROL_LIFETIME, ControlMode, ControlPlan};
use crate::pndr_disclosure::{DisclosurePreview, DisclosureRole, DisclosureSelector};
use crate::runtime_actor::{JobTicket, TicketScope, WorkerError};
use crate::{Id, Result, WalletError};
use cec_disclosure::control::{self, Attachment};
use cec_disclosure::snapshot::{self, Bundle, Coverage, Manifest, Mode, Role, Row};
use cec_nam::note::FieldBytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotMode {
    ReceiptOnly,
    ControlOnly,
    Nullifier,
}
impl SnapshotMode {
    pub(crate) fn mode(self) -> Mode {
        match self {
            Self::ReceiptOnly => Mode::ReceiptOnly,
            Self::ControlOnly => Mode::ControlOnly,
            Self::Nullifier => Mode::Nullifier,
        }
    }
    pub(crate) fn control(self) -> ControlMode {
        if self == Self::Nullifier {
            ControlMode::Nullifier
        } else {
            ControlMode::ControlOnly
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRequest {
    pub selectors: Vec<DisclosureSelector>,
    pub assets: Vec<Id>,
    pub creation_start: u64,
    pub creation_end: u64,
    pub cut_height: u64,
    pub mode: SnapshotMode,
    pub challenge: Option<Id>,
    pub owner_asserted: bool,
}
impl SnapshotRequest {
    pub fn valid(&self) -> bool {
        !self.selectors.is_empty()
            && self.selectors.len() <= snapshot::MAX_ROWS
            && self.selectors.iter().all(DisclosureSelector::valid)
            && !self.assets.is_empty()
            && self.assets.len() <= snapshot::MAX_ASSETS
            && self.assets.windows(2).all(|a| a[0] < a[1])
            && self.creation_start > 0
            && self.creation_start <= self.creation_end
            && self.creation_end <= self.cut_height
            && self.cut_height.checked_add(1).is_some()
            && ((self.mode == SnapshotMode::ReceiptOnly
                && self.challenge.is_none()
                && !self.owner_asserted)
                || (self.mode != SnapshotMode::ReceiptOnly && self.challenge.is_some()))
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPreview {
    pub request: SnapshotRequest,
    pub selections: Vec<DisclosurePreview>,
    pub cuts: Vec<crate::pndr_control::ControlCut>,
    pub manifest_digest: Id,
    pub preview_digest: Id,
    pub permanent_spend_link_disclosed: bool,
    pub disclosure_notice: String,
    pub max_rows: usize,
    pub max_assets: usize,
    pub max_bundle_bytes: usize,
}
pub(crate) fn consent(manifest: Id, request: &SnapshotRequest) -> Id {
    cec_nam::digest(
        b"CEC-VIEW/snapshot-owner-consent/v1",
        &[
            &manifest,
            &request.challenge.unwrap_or([0; 32]),
            &[request.mode.mode().byte()],
            &[u8::from(request.owner_asserted)],
        ],
    )
}
fn notice(mode: SnapshotMode) -> &'static str {
    match mode {
        SnapshotMode::ReceiptOnly => {
            "Selected records only: full asset, amount, owner and rho; ownership and spent status unchecked. Selected output totals are not income or wallet holdings."
        }
        SnapshotMode::ControlOnly => {
            "Selected records only: full asset, amount, owner and rho plus owner knowledge at proof generation; spent status unchecked. Coverage is never independently complete-wallet verified."
        }
        SnapshotMode::Nullifier => {
            "Selected records only: full asset, amount, owner, rho and nullifiers. Nullifiers permit lasting spend linkage, potentially indefinitely; a historical cut cannot revoke this. Unspent-at-cut is not available-to-spend. Coverage is never independently complete-wallet verified."
        }
    }
}
impl SnapshotPreview {
    pub fn valid_for(&self, r: &SnapshotRequest) -> bool {
        self.request == *r
            && r.valid()
            && self.selections.len() == r.selectors.len()
            && self.cuts.len() == self.selections.len()
            && self.selections.iter().all(DisclosurePreview::valid)
            && self.selections.iter().all(|s| {
                r.selectors.iter().any(|sel| s.matches_selector(sel))
                    && r.assets.contains(&s.asset_id)
            })
            && self.cuts.iter().all(|c| {
                c.cut_height == r.cut_height
                    && c.anchor_height == r.cut_height + 1
                    && (r.creation_start..=r.creation_end).contains(&c.committed_height)
            })
            && self.preview_digest == consent(self.manifest_digest, r)
            && self.permanent_spend_link_disclosed == (r.mode == SnapshotMode::Nullifier)
            && self.disclosure_notice == notice(r.mode)
            && self.max_rows == snapshot::MAX_ROWS
            && self.max_assets == snapshot::MAX_ASSETS
            && self.max_bundle_bytes == snapshot::MAX_BUNDLE_BYTES
    }
}
#[derive(Clone)]
pub(crate) struct SnapshotPlan {
    pub request: SnapshotRequest,
    pub rows: Vec<ControlPlan>,
    pub manifest: Manifest,
    pub preview: SnapshotPreview,
}
impl SnapshotPlan {
    pub(crate) fn new(request: SnapshotRequest, mut rows: Vec<ControlPlan>) -> Result<Self> {
        if !request.valid() || rows.len() != request.selectors.len() {
            return Err(WalletError::Request);
        }
        rows.sort_by_key(|r| (r.record.transaction, r.record.output_index));
        let first = rows.first().ok_or(WalletError::Request)?;
        let b = &first.binding;
        if rows.iter().any(|r| {
            r.binding.context != b.context
                || r.binding.engine_genesis_sha256 != b.engine_genesis_sha256
                || r.binding.cut_height != b.cut_height
                || r.binding.cut_state_hash != b.cut_state_hash
                || r.binding.anchor_height != b.anchor_height
                || r.binding.anchor_block_hash != b.anchor_block_hash
                || !request.assets.contains(&r.record.opening.asset)
                || !(request.creation_start..=request.creation_end)
                    .contains(&r.binding.committed_height)
        }) {
            return Err(WalletError::History);
        }
        if rows.iter().enumerate().any(|(i, r)| {
            rows[..i]
                .iter()
                .any(|x| x.binding.position == r.binding.position)
        }) {
            return Err(WalletError::Request);
        }
        let manifest = Manifest {
            mode: request.mode.mode(),
            coverage: if request.owner_asserted {
                Coverage::OwnerAssertedSnapshot
            } else {
                Coverage::SelectedRecords
            },
            context: b.context,
            nam_context: first.record.context.clone(),
            engine_genesis_sha256: b.engine_genesis_sha256,
            cut_height: b.cut_height,
            cut_state_hash: b.cut_state_hash,
            anchor_height: b.anchor_height,
            anchor_block_hash: b.anchor_block_hash,
            creation_start: request.creation_start,
            creation_end: request.creation_end,
            assets: request.assets.clone(),
            control_profile: if request.mode == SnapshotMode::ReceiptOnly {
                None
            } else {
                Some(control::profile_identity().map_err(|_| WalletError::Crypto)?)
            },
            rows: rows
                .iter()
                .map(|r| Row {
                    disclosure: r.record.clone(),
                    role: match r.preview.selection.role {
                        DisclosureRole::OutgoingRecipient => Role::OutgoingRecipient,
                        DisclosureRole::IncomingOutput => Role::IncomingOutput,
                        DisclosureRole::Change => Role::Change,
                    },
                })
                .collect(),
        };
        let digest = manifest.digest().map_err(|_| WalletError::Request)?;
        // Prove each exact S04 statement against the complete canonical inventory.
        for (i, row) in rows.iter_mut().enumerate() {
            row.request.challenge =
                snapshot::row_challenge(request.challenge.unwrap_or([0; 32]), digest, i as u32);
            *row = ControlPlan::new(
                row.request.clone(),
                row.preview.selection.clone(),
                row.record.clone(),
                row.binding.clone(),
            )?;
        }
        let preview = SnapshotPreview {
            request: request.clone(),
            selections: rows.iter().map(|r| r.preview.selection.clone()).collect(),
            cuts: rows.iter().map(|r| r.preview.cut.clone()).collect(),
            manifest_digest: digest,
            preview_digest: consent(digest, &request),
            permanent_spend_link_disclosed: request.mode == SnapshotMode::Nullifier,
            disclosure_notice: notice(request.mode).into(),
            max_rows: snapshot::MAX_ROWS,
            max_assets: snapshot::MAX_ASSETS,
            max_bundle_bytes: snapshot::MAX_BUNDLE_BYTES,
        };
        if !preview.valid_for(&request) {
            return Err(WalletError::Request);
        }
        Ok(Self {
            request,
            rows,
            manifest,
            preview,
        })
    }
    fn check_bundle(&self, b: &Bundle) -> Result<()> {
        if b.manifest.digest().ok() != Some(self.preview.manifest_digest) {
            return Err(WalletError::Request);
        }
        if self.request.mode != SnapshotMode::ReceiptOnly {
            for (bytes, row) in b.attachments.iter().zip(&self.rows) {
                let a = Attachment::decode(bytes).map_err(|_| WalletError::Crypto)?;
                if a.statement_digest() != row.preview.statement_digest
                    || a.profile_identity() != row.preview.proof_profile
                    || a.mode() != row.request.mode.proof_mode()
                {
                    return Err(WalletError::Crypto);
                }
            }
        }
        Ok(())
    }
}
pub(crate) struct SnapshotProofJob {
    plan: SnapshotPlan,
    secrets: Vec<Zeroizing<FieldBytes>>,
}
pub(crate) struct SnapshotProofOutput {
    pub bundle: Zeroizing<Vec<u8>>,
}
impl SnapshotProofJob {
    #[cfg(test)]
    pub(crate) fn replace_secret_for_test(&mut self, index: usize, secret: FieldBytes) {
        self.secrets[index] = Zeroizing::new(secret);
    }
    pub(crate) fn run(self) -> std::result::Result<SnapshotProofOutput, WorkerError> {
        let mut attachments = Vec::new();
        if self.plan.request.mode != SnapshotMode::ReceiptOnly {
            if self.secrets.len() != self.plan.rows.len() {
                return Err(WorkerError::Failed);
            }
            for (row, secret) in self.plan.rows.iter().zip(self.secrets) {
                attachments.push(
                    control::prove(
                        &row.record,
                        &row.binding,
                        row.request.mode.proof_mode(),
                        row.request.challenge,
                        secret,
                    )
                    .and_then(|a| a.encode())
                    .map_err(|_| WorkerError::Failed)?,
                );
            }
        } else if !self.secrets.is_empty() {
            return Err(WorkerError::Failed);
        }
        Bundle {
            manifest: self.plan.manifest,
            attachments,
        }
        .encode()
        .map(|bundle| SnapshotProofOutput { bundle })
        .map_err(|_| WorkerError::Failed)
    }
}
pub use crate::pndr_control::ControlJobState as SnapshotJobState;
#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotJobResponse {
    pub token: Id,
    pub preview_digest: Id,
    pub state: SnapshotJobState,
    pub bundle: Vec<u8>,
}
impl Drop for SnapshotJobResponse {
    fn drop(&mut self) {
        self.bundle.zeroize();
        self.token.zeroize();
    }
}
impl<'de> Deserialize<'de> for SnapshotJobResponse {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            token: Id,
            preview_digest: Id,
            state: SnapshotJobState,
            #[serde(deserialize_with = "bundle_bytes")]
            bundle: Zeroizing<Vec<u8>>,
        }
        let mut w = Wire::deserialize(d)?;
        Ok(Self {
            token: w.token,
            preview_digest: w.preview_digest,
            state: w.state,
            bundle: std::mem::take(&mut *w.bundle),
        })
    }
}
fn bundle_bytes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Zeroizing<Vec<u8>>, D::Error> {
    struct Bounded;
    impl<'de> serde::de::Visitor<'de> for Bounded {
        type Value = Zeroizing<Vec<u8>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded snapshot bundle")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut b = Zeroizing::new(Vec::new());
            while let Some(x) = seq.next_element::<u8>()? {
                if b.len() == snapshot::MAX_BUNDLE_BYTES {
                    return Err(serde::de::Error::custom("snapshot length"));
                }
                b.push(x)
            }
            Ok(b)
        }
    }
    d.deserialize_seq(Bounded)
}
impl SnapshotJobResponse {
    pub fn valid_for(&self, t: &Id) -> bool {
        self.token == *t
            && match self.state {
                SnapshotJobState::Ready => Bundle::decode(&self.bundle).is_ok(),
                _ => self.bundle.is_empty(),
            }
    }
}

/// Selection/history data only. This does not construct receipt authority.
pub(crate) struct SnapshotObservation {
    pub record: Zeroizing<Vec<u8>>,
    pub selection_digest: Id,
    pub applied: Option<(u64, u32)>,
    pub position: u64,
    pub context: cec_core::wire::Context,
    pub engine_genesis_sha256: Id,
    pub cut_state_hash: Id,
    pub anchor_block_hash: Id,
}
pub(crate) fn check_frozen_row(plan: &ControlPlan, observed: SnapshotObservation) -> Result<()> {
    if observed.record.as_slice()
        != plan
            .record
            .encode()
            .map_err(|_| WalletError::Note)?
            .as_slice()
        || observed.selection_digest != plan.preview.selection.preview_digest
        || observed.applied
            != Some((
                plan.binding.committed_height,
                plan.binding.transaction_index,
            ))
        || observed.position != plan.binding.position
        || observed.context != plan.binding.context
        || observed.engine_genesis_sha256 != plan.binding.engine_genesis_sha256
        || observed.cut_state_hash != plan.binding.cut_state_hash
        || observed.anchor_block_hash != plan.binding.anchor_block_hash
    {
        return Err(WalletError::History);
    }
    Ok(())
}
pub(crate) trait SnapshotSource {
    fn prepare(&mut self, request: SnapshotRequest) -> Result<SnapshotPlan>;
    fn recheck(&mut self, plan: &SnapshotPlan) -> Result<Vec<Zeroizing<FieldBytes>>>;
}
struct Active {
    token: Id,
    plan: SnapshotPlan,
    expires: Instant,
    result: Option<SnapshotProofOutput>,
    reachable: Arc<AtomicBool>,
}
impl Drop for Active {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
#[derive(Default)]
pub(crate) struct SnapshotJobs {
    preview: Option<(SnapshotPlan, Instant)>,
    active: Option<Active>,
    queued: Option<SnapshotProofJob>,
    inflight: Option<JobTicket>,
}
impl SnapshotJobs {
    /// Shared production command dispatcher; the data source cannot publish or
    /// retain a partial response, create financial work or choose ticket scope.
    pub(crate) fn execute<S: SnapshotSource>(
        &mut self,
        command: crate::runtime_ipc::TypedRuntimeCommand,
        source: &mut S,
    ) -> Result<crate::runtime_ipc::RuntimeResponse> {
        use crate::runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand as C};
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        match command {
            C::SnapshotPreview { request } => {
                let p = source.prepare(request)?;
                let _ = source.recheck(&p)?;
                response.snapshot_preview = Some(self.preview(p));
            }
            C::SnapshotStart {
                request,
                preview_digest,
                token,
            } => {
                let p = self.prepared(&request, &preview_digest)?;
                let secrets = source.recheck(&p)?;
                response.snapshot_job = Some(self.start(p, secrets, token)?);
                response.private_control_delivery = self.delivery_guard(&token);
            }
            C::SnapshotCollect { token } => {
                if let Some(p) = self.collect_plan(&token)? {
                    if let Err(e) = source.recheck(&p) {
                        let _ = self.cancel(&token);
                        return Err(e);
                    }
                }
                response.private_control_delivery = self.delivery_guard(&token);
                response.snapshot_job = Some(self.collect(&token)?);
            }
            C::SnapshotCancel { token } => {
                response.snapshot_job = Some(self.cancel(&token)?);
            }
            _ => return Err(WalletError::Request),
        }
        Ok(response)
    }
    pub(crate) fn apply_worker<S: SnapshotSource>(
        &mut self,
        ticket: JobTicket,
        result: crate::runtime_actor::WorkerResult<
            crate::pndr_owner_backend::OwnerProofResult,
            crate::pndr_owner_backend::OwnerNetworkResult,
        >,
        source: &mut S,
    ) {
        use crate::{pndr_owner_backend::OwnerProofResult, runtime_actor::WorkerResult};
        if ticket.scope != TicketScope::Snapshot {
            return;
        }
        let checked = self
            .active_plan()
            .is_some_and(|p| source.recheck(&p).is_ok());
        let output = match result {
            WorkerResult::Proof(Ok(OwnerProofResult::Snapshot(o))) if checked => Some(o),
            _ => None,
        };
        self.complete(ticket, output);
    }
    pub(crate) fn expire(&mut self) {
        let now = Instant::now();
        if self.preview.as_ref().is_some_and(|(_, end)| *end <= now) {
            self.preview = None;
        }
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.expires <= now || !a.reachable.load(Ordering::Acquire))
        {
            self.active = None;
            self.queued = None;
        }
    }
    pub(crate) fn preview(&mut self, plan: SnapshotPlan) -> SnapshotPreview {
        self.expire();
        let preview = plan.preview.clone();
        self.preview = Some((plan, Instant::now() + CONTROL_LIFETIME));
        preview
    }
    pub(crate) fn prepared(
        &mut self,
        request: &SnapshotRequest,
        digest: &Id,
    ) -> Result<SnapshotPlan> {
        self.expire();
        self.preview
            .as_ref()
            .filter(|(p, _)| p.request == *request && p.preview.preview_digest == *digest)
            .map(|(p, _)| p.clone())
            .ok_or(WalletError::Request)
    }
    pub(crate) fn start(
        &mut self,
        plan: SnapshotPlan,
        secrets: Vec<Zeroizing<FieldBytes>>,
        token: Id,
    ) -> Result<SnapshotJobResponse> {
        self.expire();
        if token == [0; 32]
            || self.active.is_some()
            || self.queued.is_some()
            || self.inflight.is_some()
        {
            return Err(WalletError::Request);
        }
        let preview_digest = plan.preview.preview_digest;
        self.preview = None;
        self.active = Some(Active {
            token,
            plan: plan.clone(),
            expires: Instant::now() + CONTROL_LIFETIME,
            result: None,
            reachable: Arc::new(AtomicBool::new(true)),
        });
        self.queued = Some(SnapshotProofJob { plan, secrets });
        Ok(SnapshotJobResponse {
            token,
            preview_digest,
            state: SnapshotJobState::Pending,
            bundle: vec![],
        })
    }
    pub(crate) fn take_work(&mut self) -> Option<(JobTicket, SnapshotProofJob)> {
        self.expire();
        let job = self.queued.take()?;
        let active = self.active.as_ref()?;
        let mut h = Sha256::new();
        h.update(b"CEC-OWNER-SNAPSHOT-JOB-v1\0");
        h.update(active.token);
        let ticket = JobTicket {
            scope: TicketScope::Snapshot,
            id: h.finalize().into(),
            generation: 0,
        };
        self.inflight = Some(ticket);
        Some((ticket, job))
    }
    pub(crate) fn delivery_guard(&self, token: &Id) -> Option<Arc<AtomicBool>> {
        self.active
            .as_ref()
            .filter(|a| a.token == *token)
            .map(|a| a.reachable.clone())
    }
    pub(crate) fn owns(&self, ticket: JobTicket) -> bool {
        self.inflight == Some(ticket)
    }
    pub(crate) fn active_plan(&mut self) -> Option<SnapshotPlan> {
        self.expire();
        self.active.as_ref().map(|a| a.plan.clone())
    }
    pub(crate) fn complete(
        &mut self,
        ticket: JobTicket,
        result: Option<SnapshotProofOutput>,
    ) -> bool {
        self.expire();
        if !self.owns(ticket) {
            return false;
        }
        self.inflight = None;
        let valid = result.as_ref().is_some_and(|r| {
            Bundle::decode(&r.bundle).is_ok_and(|b| {
                self.active.as_ref().is_some_and(|a| {
                    b.manifest.digest().ok() == Some(a.plan.preview.manifest_digest)
                        && a.plan.check_bundle(&b).is_ok()
                })
            })
        });
        if valid {
            if let Some(active) = self.active.as_mut() {
                active.result = result;
            }
        } else {
            self.active = None;
        }
        true
    }
    pub(crate) fn collect_plan(&mut self, token: &Id) -> Result<Option<SnapshotPlan>> {
        self.expire();
        let active = self
            .active
            .as_ref()
            .filter(|a| a.token == *token)
            .ok_or(WalletError::Request)?;
        Ok(active.result.as_ref().map(|_| active.plan.clone()))
    }
    pub(crate) fn collect(&mut self, token: &Id) -> Result<SnapshotJobResponse> {
        self.expire();
        let active = self
            .active
            .as_mut()
            .filter(|a| a.token == *token)
            .ok_or(WalletError::Request)?;
        let preview_digest = active.plan.preview.preview_digest;
        if let Some(mut result) = active.result.take() {
            let response = SnapshotJobResponse {
                token: *token,
                preview_digest,
                state: SnapshotJobState::Ready,
                bundle: std::mem::take(&mut *result.bundle),
            };
            self.active = None;
            Ok(response)
        } else {
            Ok(SnapshotJobResponse {
                token: *token,
                preview_digest,
                state: SnapshotJobState::Pending,
                bundle: vec![],
            })
        }
    }
    pub(crate) fn cancel(&mut self, token: &Id) -> Result<SnapshotJobResponse> {
        self.expire();
        let active = self
            .active
            .as_ref()
            .filter(|a| a.token == *token)
            .ok_or(WalletError::Request)?;
        let preview_digest = active.plan.preview.preview_digest;
        self.active = None;
        self.queued = None;
        Ok(SnapshotJobResponse {
            token: *token,
            preview_digest,
            state: SnapshotJobState::Cancelled,
            bundle: vec![],
        })
    }
    pub(crate) fn clear(&mut self) {
        self.preview = None;
        self.active = None;
        self.queued = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_request_and_private_response_are_strict_and_bounded() {
        let selector = DisclosureSelector::Incoming {
            transaction_id: [9; 32],
            output_index: 0,
            include_change: false,
        };
        let request = SnapshotRequest {
            selectors: vec![selector.clone()],
            assets: vec![[1; 32]],
            creation_start: 1,
            creation_end: 1,
            cut_height: 1,
            mode: SnapshotMode::ReceiptOnly,
            challenge: None,
            owner_asserted: false,
        };
        assert!(request.valid());
        for change in 0..7 {
            let mut bad = request.clone();
            match change {
                0 => bad.selectors.clear(),
                1 => bad.selectors = vec![selector.clone(); snapshot::MAX_ROWS + 1],
                2 => bad.assets.push([1; 32]),
                3 => bad.creation_start = 0,
                4 => bad.cut_height = u64::MAX,
                5 => bad.challenge = Some([2; 32]),
                6 => bad.owner_asserted = true,
                _ => unreachable!(),
            }
            assert!(!bad.valid());
        }
        let mut raw = serde_json::to_value(crate::runtime_ipc::RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: crate::runtime_ipc::TypedRuntimeCommand::SnapshotPreview { request },
        })
        .unwrap();
        raw["command"]["request"]["secret"] = serde_json::json!([1, 2, 3]);
        assert!(crate::runtime_ipc::decode_request(&serde_json::to_vec(&raw).unwrap()).is_err());
        let response = SnapshotJobResponse {
            token: [3; 32],
            preview_digest: [4; 32],
            state: SnapshotJobState::Pending,
            bundle: vec![],
        };
        assert!(response.valid_for(&[3; 32]));
        assert!(!response.valid_for(&[4; 32]));
        let mut raw = serde_json::to_value(&response).unwrap();
        raw["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SnapshotJobResponse>(raw).is_err());
        let mut raw = serde_json::to_value(&response).unwrap();
        raw["bundle"] = serde_json::json!(vec![0; snapshot::MAX_BUNDLE_BYTES + 1]);
        assert!(serde_json::from_value::<SnapshotJobResponse>(raw).is_err());
    }
}
