//! V3 request originals in the existing encrypted workflow index. There is no
//! second ledger or conversion; incoming payer approval uses the same atomic
//! request/operation/native-command association as v2.
use super::*;
use cec_crypto::pndr_contacts::{FixedRequestBody, SignedFixedRequest};

pub(super) const FIXED_DISPATCH: &[u8] = b"s08-fixed-request-dispatch/";
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkflowFixedRequest {
    pub identity: Id,
    pub signed: Vec<u8>,
    pub creation_command: Option<[u8; 16]>,
    pub disposition: RequestDisposition,
}
impl WorkflowFixedRequest {
    pub(crate) fn parsed(&self) -> Result<SignedFixedRequest> {
        let request = SignedFixedRequest::parse(&self.signed).map_err(|_| WalletError::Artifact)?;
        request
            .body()
            .requester
            .verify_fixed_request(&request)
            .map_err(|_| WalletError::Artifact)?;
        if fixed_identity(request.body()) != self.identity {
            return Err(WalletError::Artifact);
        }
        Ok(request)
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixedDispatch {
    command: [u8; 16],
    content: Id,
}
// Same identity namespace as v2: changing signed format with the same original
// requester/context/ID is a conflict, never a second request or an upgrade.
fn fixed_identity(b: &FixedRequestBody) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-REQUEST-IDENTITY\x01");
    hash.update(b.requester.contact_exchange_bytes());
    for id in [
        b.context.network,
        b.context.config,
        b.context.profile,
        b.context.genesis,
        b.request_id,
    ] {
        hash.update(id);
    }
    hash.finalize().into()
}
impl WalletStore {
    /// Actor checks the actual payer and current accepted receiving policy first.
    pub(crate) fn pndr_workflow_receive_fixed_request(
        &mut self,
        request: &SignedFixedRequest,
    ) -> Result<(WorkflowFixedRequest, bool)> {
        self.ensure_committed()?;
        let value = WorkflowFixedRequest {
            identity: fixed_identity(request.body()),
            signed: request.encode().map_err(|_| WalletError::Request)?.to_vec(),
            creation_command: None,
            disposition: RequestDisposition::Pending,
        };
        value.parsed()?;
        if request.body().context != self.workflow_context()? {
            return Err(WalletError::Network);
        }
        if let Some(old) = self.fixed_request_identity(&value.identity)? {
            if !old
                .parsed()?
                .check_duplicate(request)
                .map_err(|_| WalletError::Request)?
            {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        let mut index = self
            .workflow_request_index(&request.body().request_id)?
            .unwrap_or(RequestIndex {
                request_id: request.body().request_id,
                identities: vec![],
            });
        if index.identities.len() >= 128 {
            return Err(WalletError::Limit);
        }
        if index.identities.contains(&value.identity) {
            return Err(WalletError::Artifact);
        }
        index.identities.push(value.identity);
        index.identities.sort_unstable();
        let mut batch = self.batch();
        put(&mut batch, current_key(REQUEST, &value.identity)?, &value)?;
        put(
            &mut batch,
            current_key(REQUEST_IDS, &request.body().request_id)?,
            &index,
        )?;
        self.commit(batch)?;
        Ok((value, true))
    }

    fn fixed_creation(&mut self, command: &[u8; 16]) -> Result<Option<RequestCreation>> {
        let value: Option<RequestCreation> =
            self.optional(command_key(CREATION, command)?.as_bytes())?;
        if value
            .as_ref()
            .is_some_and(|v| v.body.starts_with(b"PNDRS25R\x02"))
        {
            return Ok(None);
        }
        if let Some(v) = &value {
            if v.command != *command {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(v)?;
            let body = FixedRequestBody::parse(&v.body).map_err(|_| WalletError::Artifact)?;
            if body.context != self.workflow_context()? {
                return Err(WalletError::Network);
            }
        }
        Ok(value)
    }
    pub(crate) fn pndr_workflow_fixed_request_draft(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<FixedRequestBody>> {
        self.ensure_committed()?;
        self.fixed_creation(command)?
            .map(|v| FixedRequestBody::parse(&v.body).map_err(|_| WalletError::Artifact))
            .transpose()
    }
    /// Page the existing creation index. V2 rows advance the cursor but only
    /// v3 creation IDs leave this reader. Query checks the matching body,
    /// encrypted observation and dispatch/result before exposing any terms.
    pub(crate) fn fixed_request_creation_page(
        &mut self,
        after: Option<[u8; 16]>,
        limit: u16,
    ) -> Result<(Vec<[u8; 16]>, Option<[u8; 16]>)> {
        self.ensure_committed()?;
        if !(1..=crate::pndr_api::FIXED_REQUEST_PAGE_LIMIT).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let prefix = CurrentIndexKey::new(CREATION)?;
        let mut lower = match after {
            Some(id) => command_key(CREATION, &id)?.as_bytes().to_vec(),
            None => prefix.as_bytes().to_vec(),
        };
        if after.is_some() {
            lower.push(0);
        }
        let mut upper = prefix.as_bytes().to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let page = self.engine.range(
            Some(&lower),
            Some(&upper),
            None,
            usize::from(limit),
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let mut commands = Vec::with_capacity(page.rows.len());
        let mut last = None;
        for (key, raw) in page.rows {
            let row: RequestCreation = decode(&raw)?;
            if key != command_key(CREATION, &row.command)?.as_bytes() {
                return Err(WalletError::Artifact);
            }
            if !row.body.starts_with(b"PNDRS25R\x02") {
                commands.push(row.command);
            }
            last = Some(row.command);
        }
        Ok((commands, last.filter(|_| page.next.is_some())))
    }
    pub(crate) fn pndr_workflow_begin_fixed_request(
        &mut self,
        command: [u8; 16],
        body: &FixedRequestBody,
    ) -> Result<(FixedRequestBody, bool)> {
        self.ensure_committed()?;
        let bytes = body.encode().map_err(|_| WalletError::Request)?;
        if command == [0; 16] || body.context != self.workflow_context()? {
            return Err(WalletError::Request);
        }
        if self.pndr_workflow_operation(&command)?.is_some() {
            return Err(WalletError::Request);
        }
        if let Some(old) = self.pndr_workflow_fixed_request_draft(&command)? {
            if old.context != body.context
                || old.requester != body.requester
                || old.payer_rule != body.payer_rule
                || old.asset != body.asset
                || old.amount != body.amount
                || old.memo != body.memo
                || old.expires_at != body.expires_at
            {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        if self
            .engine
            .read(command_key(CREATION, &command)?.as_bytes())?
            .is_some()
        {
            return Err(WalletError::Request);
        }
        // A vanished draft may not be replaced when any dispatch/history remains.
        if self
            .engine
            .read(command_key(FIXED_DISPATCH, &command)?.as_bytes())?
            .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let identity = fixed_identity(body);
        if self
            .engine
            .read(current_key(REQUEST, &identity)?.as_bytes())?
            .is_some()
        {
            return Err(WalletError::Request);
        }
        let value = RequestCreation {
            command,
            body: bytes.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(CREATION, &command)?, &value)?;
        self.commit(batch)?;
        Ok((body.clone(), true))
    }
    pub(super) fn fixed_request_identity(
        &mut self,
        identity: &Id,
    ) -> Result<Option<WorkflowFixedRequest>> {
        let value: Option<WorkflowFixedRequest> =
            self.optional(current_key(REQUEST, identity)?.as_bytes())?;
        if let Some(v) = &value {
            let request = v.parsed()?;
            if v.identity != *identity || request.body().context != self.workflow_context()? {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(v)?;
        }
        Ok(value)
    }
    pub(crate) fn pndr_workflow_fixed_request(
        &mut self,
        id: &Id,
    ) -> Result<Option<WorkflowFixedRequest>> {
        self.ensure_committed()?;
        let Some(index) = self.workflow_request_index(id)? else {
            return Ok(None);
        };
        if index.identities.len() != 1 {
            return Err(WalletError::Request);
        }
        let row = self
            .fixed_request_identity(&index.identities[0])?
            .ok_or(WalletError::Artifact)?;
        if row.parsed()?.body().request_id != *id {
            return Err(WalletError::Artifact);
        }
        self.audit_fixed_request(&row)?;
        Ok(Some(row))
    }
    pub(crate) fn pndr_workflow_created_fixed_request(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<WorkflowFixedRequest>> {
        self.ensure_committed()?;
        let Some(draft) = self.pndr_workflow_fixed_request_draft(command)? else {
            return Ok(None);
        };
        let row = self.fixed_request_identity(&fixed_identity(&draft))?;
        if let Some(row) = &row {
            let index = self
                .workflow_request_index(&draft.request_id)?
                .ok_or(WalletError::Artifact)?;
            if !index.identities.contains(&row.identity) {
                return Err(WalletError::Artifact);
            }
            if row.creation_command != Some(*command)
                || row.parsed()?.body() != &draft
                || !self.pndr_workflow_fixed_request_dispatched(command)?
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(row)
    }
    /// Commit exact intent before the secret worker can be dispatched. Once this
    /// marker exists, a missing signed result is UNKNOWN, never a new signature.
    pub(crate) fn pndr_workflow_dispatch_fixed_request(&mut self, command: [u8; 16]) -> Result<()> {
        self.ensure_committed()?;
        let draft = self
            .pndr_workflow_fixed_request_draft(&command)?
            .ok_or(WalletError::Request)?;
        if self.pndr_workflow_fixed_request_dispatched(&command)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let value = FixedDispatch {
            command,
            content: draft.content_id().map_err(|_| WalletError::Artifact)?,
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(FIXED_DISPATCH, &command)?, &value)?;
        self.commit(batch)
    }
    pub(crate) fn pndr_workflow_fixed_request_dispatched(
        &mut self,
        command: &[u8; 16],
    ) -> Result<bool> {
        self.ensure_committed()?;
        let value: Option<FixedDispatch> =
            self.optional(command_key(FIXED_DISPATCH, command)?.as_bytes())?;
        let Some(value) = value else { return Ok(false) };
        let draft = self
            .pndr_workflow_fixed_request_draft(command)?
            .ok_or(WalletError::Artifact)?;
        if value.command != *command
            || value.content != draft.content_id().map_err(|_| WalletError::Artifact)?
        {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        Ok(true)
    }
    pub(crate) fn pndr_workflow_create_fixed_request(
        &mut self,
        command: [u8; 16],
        request: &SignedFixedRequest,
    ) -> Result<(WorkflowFixedRequest, bool)> {
        self.ensure_committed()?;
        let draft = self
            .pndr_workflow_fixed_request_draft(&command)?
            .ok_or(WalletError::Request)?;
        if &draft != request.body() || !self.pndr_workflow_fixed_request_dispatched(&command)? {
            return Err(WalletError::Request);
        }
        let value = WorkflowFixedRequest {
            identity: fixed_identity(&draft),
            signed: request.encode().map_err(|_| WalletError::Request)?.to_vec(),
            creation_command: Some(command),
            disposition: RequestDisposition::Pending,
        };
        value.parsed()?;
        if let Some(old) = self.fixed_request_identity(&value.identity)? {
            if old.creation_command != Some(command)
                || !old
                    .parsed()?
                    .check_duplicate(request)
                    .map_err(|_| WalletError::Request)?
            {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        let mut index = self
            .workflow_request_index(&draft.request_id)?
            .unwrap_or(RequestIndex {
                request_id: draft.request_id,
                identities: vec![],
            });
        if index.identities.len() >= 128 {
            return Err(WalletError::Limit);
        }
        if index.identities.contains(&value.identity) {
            return Err(WalletError::Artifact);
        }
        index.identities.push(value.identity);
        index.identities.sort_unstable();
        let mut batch = self.batch();
        put(&mut batch, current_key(REQUEST, &value.identity)?, &value)?;
        put(
            &mut batch,
            current_key(REQUEST_IDS, &draft.request_id)?,
            &index,
        )?;
        self.commit(batch)?;
        Ok((value, true))
    }
    pub(super) fn audit_fixed_request(&mut self, value: &WorkflowFixedRequest) -> Result<()> {
        let request = value.parsed()?;
        if request.body().context != self.workflow_context()? {
            return Err(WalletError::Network);
        }
        self.check_workflow_retained(value)?;
        let index = self
            .workflow_request_index(&request.body().request_id)?
            .ok_or(WalletError::Artifact)?;
        if !index.identities.contains(&value.identity) {
            return Err(WalletError::Artifact);
        }
        if let Some(command) = value.creation_command {
            let created = self
                .pndr_workflow_created_fixed_request(&command)?
                .ok_or(WalletError::Artifact)?;
            if created != *value {
                return Err(WalletError::Artifact);
            }
        }
        if let RequestDisposition::Approved { command } = value.disposition {
            let operation = self
                .pndr_workflow_operation(&command)?
                .ok_or(WalletError::Artifact)?;
            WorkflowPaymentRequest::Fixed(value.clone())
                .matches_quote(operation.payment_quote()?)?;
        }
        Ok(())
    }
    pub(super) fn audit_fixed_dispatch(&mut self, k: &[u8], raw: &[u8]) -> Result<()> {
        let value: FixedDispatch = decode(raw)?;
        if k != command_key(FIXED_DISPATCH, &value.command)?.as_bytes()
            || !self.pndr_workflow_fixed_request_dispatched(&value.command)?
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "local-fault-tests"))]
mod tests {
    use super::*;
    use cec_crypto::pndr_contacts::{ContactIssuer, PayerRule};

    type Rows = Vec<(Vec<u8>, Vec<u8>)>;

    // DATA-only encrypted snapshots. No native owner, signer custody, journal
    // writer, financial history or retained historical root is created/opened.
    fn snapshot(rows: Rows, check: impl FnOnce(&mut WalletStore)) {
        let context = cec_abci::joint_head::Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let metadata = Metadata {
            schema: DOMAIN.into(),
            seed: [0; 32],
            network: context.network,
            profile: context.profile,
            binding: Some(BindingData {
                config: context.config,
                genesis: context.genesis,
            }),
            seed_only_guard: true,
            contradiction_guard: false,
            contradiction: None,
            observed_floor: None,
            private_floor: None,
            operation_count: 0,
            receipt_count: 0,
            event_count: 0,
            intent_count: 0,
            public_scan_count: 0,
            active_ordinary: 0,
            admission: Admission { ordinary_active: 4 },
            completion: CompletionBudget::default(),
        };
        let (directory, reader) = indexed_store::tests::workflow_audit_snapshot(
            encode(&metadata).unwrap().to_vec(),
            [5; 32],
            Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
            rows,
        );
        struct Disposable(std::path::PathBuf);
        impl Drop for Disposable {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let cleanup = Disposable(directory);
        let mut data =
            crate::wallet_store::pndr_recovery::retained_projection_store(reader).unwrap();
        assert!(matches!(
            data.check_native_writable(),
            Err(WalletError::Permissions)
        ));
        assert!(data.joint_head().is_err());
        let before = data.engine.count();
        check(&mut data);
        assert_eq!(data.engine.count(), before);
        drop(data);
        drop(cleanup);
    }

    fn row<T: Serialize>(rows: &mut Rows, current: CurrentIndexKey, value: &T) {
        let bytes = encode(value).unwrap().to_vec();
        rows.push((current.as_bytes().to_vec(), bytes.clone()));
        rows.push((retained_key(value).unwrap(), bytes));
    }

    struct Fixture {
        issuer: ContactIssuer,
        body: FixedRequestBody,
        command: [u8; 16],
        creation: RequestCreation,
        dispatch: FixedDispatch,
        request: WorkflowFixedRequest,
        index: RequestIndex,
    }
    impl Fixture {
        fn new() -> Self {
            let issuer = ContactIssuer::generate().unwrap();
            let body = FixedRequestBody {
                context: RequestContext {
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32],
                },
                requester: issuer.public_key(),
                payer_rule: PayerRule::AnyPayer,
                receiving_bundle_id: [6; 32],
                receiving_bundle_generation: 1,
                receiving_policy_commitment: [7; 32],
                destination: {
                    let mut owner = [0; 32];
                    owner[0] = 8;
                    owner
                },
                asset: [9; 32],
                amount: 23,
                memo: b"public signed fixture terms".to_vec(),
                request_id: FixedRequestBody::unpredictable_id().unwrap(),
                issued_at: 100,
                expires_at: 200,
            };
            let command = [11; 16];
            let creation = RequestCreation {
                command,
                body: body.encode().unwrap().to_vec(),
            };
            let dispatch = FixedDispatch {
                command,
                content: body.content_id().unwrap(),
            };
            let signed = issuer.sign_fixed_request(body.clone()).unwrap();
            let request = WorkflowFixedRequest {
                identity: fixed_identity(&body),
                signed: signed.encode().unwrap().to_vec(),
                creation_command: Some(command),
                disposition: RequestDisposition::Pending,
            };
            let index = RequestIndex {
                request_id: body.request_id,
                identities: vec![request.identity],
            };
            Self {
                issuer,
                body,
                command,
                creation,
                dispatch,
                request,
                index,
            }
        }
        fn rows(&self) -> Rows {
            let mut rows = Vec::new();
            row(
                &mut rows,
                command_key(CREATION, &self.command).unwrap(),
                &self.creation,
            );
            row(
                &mut rows,
                command_key(FIXED_DISPATCH, &self.command).unwrap(),
                &self.dispatch,
            );
            row(
                &mut rows,
                current_key(REQUEST, &self.request.identity).unwrap(),
                &self.request,
            );
            row(
                &mut rows,
                current_key(REQUEST_IDS, &self.body.request_id).unwrap(),
                &self.index,
            );
            rows
        }
        fn replace_request(&self, rows: &mut Rows, changed: &WorkflowFixedRequest) {
            let current = current_key(REQUEST, &self.request.identity).unwrap();
            let retained = retained_key(&self.request).unwrap();
            rows.retain(|(key, _)| key != current.as_bytes() && key != &retained);
            row(rows, current, changed);
        }
    }

    #[test]
    fn fixed_request_encrypted_retained_reader_requires_exact_original_and_observations() {
        let fixture = Fixture::new();
        snapshot(fixture.rows(), |data| {
            assert_eq!(
                data.fixed_request_creation_page(None, 1).unwrap(),
                (vec![fixture.command], None)
            );
            assert_eq!(
                data.fixed_request_creation_page(Some(fixture.command), 1)
                    .unwrap(),
                (vec![], None)
            );
            assert_eq!(
                data.pndr_workflow_fixed_request_draft(&fixture.command)
                    .unwrap()
                    .unwrap(),
                fixture.body
            );
            assert!(
                data.pndr_workflow_fixed_request_dispatched(&fixture.command)
                    .unwrap()
            );
            let created = data
                .pndr_workflow_created_fixed_request(&fixture.command)
                .unwrap()
                .unwrap();
            assert!(created == fixture.request);
            assert_eq!(created.signed, fixture.request.signed);
            assert!(
                data.pndr_workflow_fixed_request(&fixture.body.request_id)
                    .unwrap()
                    .unwrap()
                    == fixture.request
            );
            data.audit_fixed_request(&fixture.request).unwrap();
        });
        let required = [
            command_key(CREATION, &fixture.command)
                .unwrap()
                .as_bytes()
                .to_vec(),
            command_key(FIXED_DISPATCH, &fixture.command)
                .unwrap()
                .as_bytes()
                .to_vec(),
            current_key(REQUEST, &fixture.request.identity)
                .unwrap()
                .as_bytes()
                .to_vec(),
            current_key(REQUEST_IDS, &fixture.body.request_id)
                .unwrap()
                .as_bytes()
                .to_vec(),
            retained_key(&fixture.request).unwrap(),
        ];
        for absent in required {
            let mut rows = fixture.rows();
            rows.retain(|(key, _)| *key != absent);
            snapshot(rows, |data| {
                assert!(data.audit_fixed_request(&fixture.request).is_err());
            });
        }
        // A fresh valid issuer signature on changed terms still conflicts with
        // the exact persisted draft under the original requester/context/ID.
        let mut changed_body = fixture.body.clone();
        changed_body.amount += 1;
        let signed = fixture.issuer.sign_fixed_request(changed_body).unwrap();
        let mut changed = fixture.request.clone();
        changed.signed = signed.encode().unwrap().to_vec();
        let mut rows = fixture.rows();
        fixture.replace_request(&mut rows, &changed);
        snapshot(rows, |data| {
            assert!(
                data.pndr_workflow_created_fixed_request(&fixture.command)
                    .is_err()
            );
            assert!(data.audit_fixed_request(&changed).is_err());
        });
        let mut changed = fixture.request.clone();
        *changed.signed.last_mut().unwrap() ^= 1;
        let mut rows = fixture.rows();
        fixture.replace_request(&mut rows, &changed);
        snapshot(rows, |data| {
            assert!(
                data.pndr_workflow_fixed_request(&fixture.body.request_id)
                    .is_err()
            );
            assert!(data.audit_fixed_request(&changed).is_err());
        });
        let mut crossed = fixture.request.clone();
        crossed.creation_command = Some([12; 16]);
        let mut rows = fixture.rows();
        fixture.replace_request(&mut rows, &crossed);
        snapshot(rows, |data| {
            assert!(
                data.pndr_workflow_created_fixed_request(&fixture.command)
                    .is_err()
            );
            assert!(data.audit_fixed_request(&crossed).is_err());
        });
        let mut rows = fixture.rows();
        let mut dispatch = fixture.dispatch.clone();
        dispatch.content[0] ^= 1;
        let current = command_key(FIXED_DISPATCH, &fixture.command).unwrap();
        let retained = retained_key(&fixture.dispatch).unwrap();
        rows.retain(|(key, _)| key != current.as_bytes() && key != &retained);
        row(&mut rows, current, &dispatch);
        snapshot(rows, |data| {
            assert!(
                data.pndr_workflow_fixed_request_dispatched(&fixture.command)
                    .is_err()
            );
            assert!(data.audit_fixed_request(&fixture.request).is_err());
        });
        // The request-ID lookup refuses an ambiguous namespace rather than
        // choosing one identity by ordering or accepting a collision as replay.
        let mut rows = fixture.rows();
        let mut index = fixture.index.clone();
        index.identities.push([13; 32]);
        index.identities.sort_unstable();
        let current = current_key(REQUEST_IDS, &fixture.body.request_id).unwrap();
        let retained = retained_key(&fixture.index).unwrap();
        rows.retain(|(key, _)| key != current.as_bytes() && key != &retained);
        row(&mut rows, current, &index);
        snapshot(rows, |data| {
            assert!(matches!(
                data.pndr_workflow_fixed_request(&fixture.body.request_id),
                Err(WalletError::Request)
            ));
        });
    }

    #[test]
    fn fixed_request_encrypted_reader_preserves_exact_payer_bound_v2_original() {
        let fixture = Fixture::new();
        let payer = ContactIssuer::generate().unwrap().public_key();
        let body = PaymentRequestBody {
            context: fixture.body.context.clone(),
            requester: fixture.body.requester,
            intended_payer: payer,
            receiving_bundle_id: fixture.body.receiving_bundle_id,
            receiving_bundle_generation: fixture.body.receiving_bundle_generation,
            receiving_policy_commitment: fixture.body.receiving_policy_commitment,
            destination: fixture.body.destination,
            asset: fixture.body.asset,
            amount: fixture.body.amount,
            memo: fixture.body.memo.clone(),
            request_id: fixture.body.request_id,
            issued_at: fixture.body.issued_at,
            expires_at: fixture.body.expires_at,
        };
        let signed = fixture.issuer.sign_payment_request(body.clone()).unwrap();
        let request = WorkflowRequest {
            identity: request_identity(&signed),
            signed: signed.encode().unwrap().to_vec(),
            creation_command: Some(fixture.command),
            disposition: RequestDisposition::Pending,
        };
        // v2 and v3 deliberately share the collision namespace, never conversion.
        assert_eq!(request.identity, fixture.request.identity);
        let creation = RequestCreation {
            command: fixture.command,
            body: body.encode().unwrap().to_vec(),
        };
        let index = RequestIndex {
            request_id: body.request_id,
            identities: vec![request.identity],
        };
        let mut rows = Vec::new();
        row(
            &mut rows,
            command_key(CREATION, &fixture.command).unwrap(),
            &creation,
        );
        row(
            &mut rows,
            current_key(REQUEST, &request.identity).unwrap(),
            &request,
        );
        row(
            &mut rows,
            current_key(REQUEST_IDS, &body.request_id).unwrap(),
            &index,
        );
        snapshot(rows, |data| {
            assert!(
                data.pndr_workflow_fixed_request_draft(&fixture.command)
                    .unwrap()
                    .is_none()
            );
            assert!(
                data.pndr_workflow_created_fixed_request(&fixture.command)
                    .unwrap()
                    .is_none()
            );
            assert!(data.pndr_workflow_fixed_request(&body.request_id).is_err());
            assert!(matches!(
                data.pndr_workflow_begin_fixed_request(fixture.command, &fixture.body),
                Err(WalletError::Request)
            ));
            assert!(
                data.pndr_workflow_request_draft(&fixture.command)
                    .unwrap()
                    .unwrap()
                    == body
            );
            let old = data
                .pndr_workflow_created_request(&fixture.command)
                .unwrap()
                .unwrap();
            assert_eq!(old.signed, request.signed);
            old.parsed()
                .unwrap()
                .verify_for(body.requester, &body.context, payer, 150)
                .unwrap();
            assert_eq!(
                data.pndr_workflow_request(&body.request_id)
                    .unwrap()
                    .unwrap()
                    .signed,
                request.signed
            );
        });
    }
}
