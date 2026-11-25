//! One protected negotiation key and durable one-fill signing intents. All rows
//! use the existing encrypted retained `p/` namespace and archive recovery.
use super::swap_owner_store::ApprovalData;
use super::*;
use crate::swap_offer::Command;
use cec_swap_core::{
    nam_offer::*,
    nam_terms::{ExpectedTerms, NativeContext, Role, SignedTerms, Terms},
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

const KEY: &[u8] = b"p/swap-offer-key/";
const AD: &[u8] = b"p/swap-offer-ad/";
const MUTATION: &[u8] = b"p/swap-offer-mutation/";
const RESULT: &[u8] = b"p/swap-offer-result/";
const SELECTED: &[u8] = b"p/swap-offer-selected/";
const TERMS: &[u8] = b"p/swap-offer-terms/";
const COMPLETE: &[u8] = b"p/swap-offer-complete/";
const CANCEL: &[u8] = b"p/swap-offer-cancel/";
const CANCELLING: &[u8] = b"p/swap-offer-cancelling/";
#[cfg(test)]
thread_local! { pub(crate) static PAUSE_BEFORE_SIGN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
const LIMIT: usize = 64;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyData {
    owner: Id,
    native: NativeContext,
    secret: Id,
    identity: Id,
}
impl Drop for KeyData {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct S09Origin {
    pub offer: Id,
    pub ad_digest: Id,
    pub request: Id,
    pub terms: Id,
    pub issuer: Id,
    pub peer: Id,
    pub issuer_role: Role,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    origin: S09Origin,
    mutation: Id,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    command: Command,
    digest: Id,
    owner: Id,
    native: NativeContext,
    // In-memory projection only. Signing intent is immutable; a separate
    // append-only RESULT row owns the exact committed final response.
    #[serde(skip)]
    result: Option<Value>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MutationResult {
    mutation: Id,
    digest: Id,
    result: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    origin: S09Origin,
    mutation: Id,
    acceptance_b64: String,
}
fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2
        || s.bytes()
            .any(|v| !v.is_ascii_digit() && !(b'a'..=b'f').contains(&v))
    {
        return Err(WalletError::Request);
    }
    hex::decode(s)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}
fn mutation_id(s: &str) -> Result<Id> {
    let n = unhex::<16>(s)?;
    if n == [0; 16] {
        return Err(WalletError::Request);
    }
    let mut out = [0; 32];
    out[..16].copy_from_slice(&n);
    Ok(out)
}
fn b64(s: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    cec_api::decode(s, max)
        .map(Zeroizing::new)
        .map_err(|_| WalletError::Request)
}
fn draft(s: &str) -> Result<Advertisement> {
    let raw = b64(s, MAX_PUBLIC_ENVELOPE)?;
    let ad: Advertisement = serde_json::from_slice(&raw).map_err(|_| WalletError::Request)?;
    bad(ad.validate())?;
    Ok(ad)
}
fn bad<T>(r: cec_swap_core::Result<T>) -> Result<T> {
    r.map_err(|_| WalletError::Request)
}
fn digest(command: &Command) -> Result<Id> {
    Ok(Sha256::digest(serde_json::to_vec(command).map_err(|_| WalletError::Request)?).into())
}
fn origin(proposal: &Proposal) -> S09Origin {
    let b = &proposal.binding;
    S09Origin {
        offer: proposal.ad.advertisement.offer_id,
        ad_digest: b.ad_digest,
        request: b.request_id,
        terms: b.terms_digest,
        issuer: b.issuer,
        peer: b.peer,
        issuer_role: b.issuer_role,
    }
}
fn command_id(c: &Command) -> Option<&str> {
    match c {
        Command::Identity { command_id }
        | Command::Publish { command_id, .. }
        | Command::Propose { command_id, .. }
        | Command::Accept { command_id, .. }
        | Command::Finalize { command_id, .. }
        | Command::Cancel { command_id, .. } => Some(command_id),
        _ => None,
    }
}
fn wrapper(row: &Mutation) -> Result<Value> {
    Ok(
        json!({"command_id":command_id(&row.command).ok_or(WalletError::History)?,"request_digest_hex":hex::encode(row.digest),"state":if row.result.is_some(){"COMPLETED"}else{"PENDING"},"result":row.result.clone().unwrap_or_else(||json!({}))}),
    )
}

impl WalletStore {
    fn load_offer_mutation(&mut self, id: Id) -> Result<Option<Mutation>> {
        let Some(mut row) = self.optional::<Mutation>(&key(MUTATION, &id))? else {
            return Ok(None);
        };
        if let Some(completed) = self.optional::<MutationResult>(&key(RESULT, &id))? {
            if completed.mutation != id
                || completed.digest != row.digest
                || !completed.result.is_object()
            {
                return Err(WalletError::History);
            }
            row.result = Some(completed.result);
        }
        Ok(Some(row))
    }
    fn retained_offer_mutation(&mut self, id: Id) -> Result<Mutation> {
        self.load_offer_mutation(id)?.ok_or(WalletError::History)
    }
    fn offer_key(&mut self, native: &NativeContext) -> Result<KeyData> {
        let owner = crate::nam_owner_from_seed(&self.metadata.seed)?;
        let row: KeyData = self.required(&key(KEY, &owner))?;
        if row.owner != owner
            || &row.native != native
            || SigningKey::from_bytes(&row.secret)
                .verifying_key()
                .to_bytes()
                != row.identity
            || row.secret == self.metadata.seed
        {
            return Err(WalletError::History);
        }
        self.check_offer_context(native)?;
        Ok(row)
    }
    fn check_offer_context(&self, native: &NativeContext) -> Result<()> {
        let binding = self.metadata.binding.as_ref().ok_or(WalletError::Network)?;
        if native.network != self.metadata.network
            || native.nam.proof != self.metadata.profile
            || native.configuration != binding.config
            || native.nam.genesis != binding.genesis
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    pub(crate) fn swap_offer_query(&mut self, id: &str) -> Result<Value> {
        self.ensure_committed()?;
        match self.load_offer_mutation(mutation_id(id)?)? {
            Some(row) => wrapper(&row),
            None => {
                Ok(json!({"command_id":id,"request_digest_hex":"","state":"NOT_FOUND","result":{}}))
            }
        }
    }
    pub(crate) fn swap_offer_status(&mut self, id: Option<&str>) -> Result<Value> {
        self.ensure_committed()?;
        if self.audit_swap_offers().is_err() {
            return Ok(
                json!({"state":"S09_HISTORY_INCOMPLETE","new_exposure_refused":true,"protective_resolution":"USE_ORIGINAL_RETAINED_SWAP","offer_id_hex":id}),
            );
        }
        if let Some(id) = id {
            return self.offer_status_one(unhex(id)?, true);
        }
        let rows = self.offer_rows(AD)?;
        let mut result = Vec::new();
        for (k, _) in rows {
            let id: Id = k
                .strip_prefix(AD)
                .ok_or(WalletError::History)?
                .try_into()
                .map_err(|_| WalletError::History)?;
            result.push(self.offer_status_one(id, false)?)
        }
        Ok(json!({"offers":result}))
    }

    /// Return stable handles from the audited protected offer store.
    pub(crate) fn swap_offer_roster(
        &mut self,
        native: &NativeContext,
        role: Role,
        external: &cec_swap_core::nam_terms::External,
    ) -> Result<Vec<crate::native_swap_timeline::SwapOfferHandle>> {
        self.check_offer_context(native)?;
        self.audit_swap_offers()?;
        let rows = self.offer_rows(AD)?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let identity = self.offer_key(native)?.identity;
        let mut result = Vec::new();
        for (k, raw) in rows {
            let ad: SignedAdvertisement = decode(&raw)?;
            let offer = ad.advertisement.offer_id;
            if k != key(AD, &offer) {
                return Err(WalletError::History);
            }
            let own_role = if ad.advertisement.issuer == identity {
                ad.advertisement.issuer_role
            } else {
                match ad.advertisement.issuer_role {
                    Role::NativeContributor => Role::ExternalContributor,
                    Role::ExternalContributor => Role::NativeContributor,
                }
            };
            let market = matches!(
                (&ad.advertisement.external, external),
                (PublicExternal::Bitcoin { genesis, .. },
                 cec_swap_core::nam_terms::External::Bitcoin { genesis: selected, .. })
                    if genesis == selected
            );
            if &ad.advertisement.context != native || !market || own_role != role {
                continue;
            }
            let selected = self.optional::<Selection>(&key(SELECTED, &offer))?;
            let terms = selected.as_ref().map(|row| row.origin.terms);
            let (agreement_complete, approval) = if selected.is_some() {
                // The existing offer projection independently authenticates
                // the completed association before saying it was approved.
                let status = self.offer_status_one(offer, true)?;
                let review: crate::swap_presentation::Review =
                    serde_json::from_value(status["review"].clone())
                        .map_err(|_| WalletError::Artifact)?;
                let private = review.private.as_ref().ok_or(WalletError::History)?;
                if Some(private.terms) != terms || private.role != role {
                    return Err(WalletError::History);
                }
                if &private.external != external {
                    continue;
                }
                (review.state == "AGREED", review.approval)
            } else {
                (false, None)
            };
            result.push(crate::native_swap_timeline::SwapOfferHandle {
                offer,
                advertisement: bad(ad.digest())?,
                terms,
                agreement_complete,
                approval,
            });
        }
        Ok(result)
    }

    fn offer_status_one(&mut self, id: Id, include_review: bool) -> Result<Value> {
        let ad: SignedAdvertisement = self.required(&key(AD, &id))?;
        bad(ad.verify())?;
        let selected = self.optional::<Selection>(&key(SELECTED, &id))?;
        let cancelled = self
            .optional::<SignedCancellation>(&key(CANCEL, &id))?
            .is_some();
        let completed = match &selected {
            Some(s) => self.optional::<Completion>(&key(COMPLETE, &s.origin.terms))?,
            None => None,
        };
        let mut approval_state = "NOT_APPROVED";
        let mut fee_budgets = Value::Null;
        let mut review = crate::swap_presentation::Review::from_ad(&ad.advertisement, "OFFERED");
        if let Some(s) = &selected {
            // The retained LOCAL request supplies the independently selected
            // Terms and role; an incoming proposal cannot appoint either.
            let m = self.retained_offer_mutation(s.mutation)?;
            let (encoded, role) = match &m.command {
                Command::Propose {
                    terms_b64, role, ..
                }
                | Command::Accept {
                    terms_b64, role, ..
                } => (terms_b64, *role),
                _ => return Err(WalletError::History),
            };
            let t = bad(Terms::from_canonical(&b64(
                encoded,
                cec_swap_core::nam_terms::MAX_ENVELOPE,
            )?))?;
            if t.digest().map_err(|_| WalletError::History)? != s.origin.terms {
                return Err(WalletError::History);
            }
            review.private = Some(crate::swap_presentation::PrivateReview::from_terms(
                &t, role,
            )?);
            review.original = Some(crate::swap_presentation::OriginalRequest {
                command_id: command_id(&m.command).ok_or(WalletError::History)?.into(),
                request_digest_hex: hex::encode(m.digest),
                state: if m.result.is_some() {
                    "COMPLETED"
                } else {
                    "PENDING"
                }
                .into(),
            });
            fee_budgets = serde_json::to_value(&t.fees).map_err(|_| WalletError::Artifact)?;
        }
        if let Some(c) = &completed {
            let a = bad(Acceptance::from_json(&b64(
                &c.acceptance_b64,
                MAX_PRIVATE_ENVELOPE,
            )?))?;
            bad(a.verify())?;
            fee_budgets = serde_json::to_value(&a.agreement.offer.terms.fees)
                .map_err(|_| WalletError::Artifact)?;
            let intent = bad(cec_swap_core::nam_intent::native_intent(
                &a.agreement.offer.terms,
            ))?;
            let id = intent.digest().map_err(|_| WalletError::History)?;
            if let Some(approval) = self.optional::<ApprovalData>(&key(b"p/swap-approval/", &id))? {
                approval.restore(
                    &ad.advertisement.context,
                    crate::nam_owner_from_seed(&self.metadata.seed)?,
                )?;
                if approval.id != id || approval.s09_origin.as_ref() != Some(&c.origin) {
                    return Err(WalletError::History);
                }
                review.approval = Some(id);
                approval_state = "APPROVED";
            }
        }
        if include_review && let Some(s) = &selected {
            // Existing bounded owning getters authenticate exact reciprocal
            // approval/trade/context/owner associations. Never join by amount.
            for id in self.swap_trade_ids()? {
                let trade = self.swap_trade(&id)?;
                if trade.s09_origin.as_ref() == Some(&s.origin) {
                    if review.approval != Some(trade.approval) || review.trade.replace(id).is_some()
                    {
                        return Err(WalletError::History);
                    }
                }
            }
        }
        let cancelling = self.optional::<Id>(&key(CANCELLING, &id))?.is_some();
        let mut value = json!({"offer_id_hex":hex::encode(id),"state":if completed.is_some(){"AGREED"}else if selected.is_some(){"RESERVED"}else if cancelled{"CANCELLED"}else if cancelling{"CANCELLATION_PENDING"}else{"OFFERED"},"cancelled":cancelled,"cancellation_pending":cancelling && !cancelled,"expires_at":ad.advertisement.expires_at,"native_principal_atoms":ad.advertisement.native_atoms.to_string(),"external_principal_atoms":ad.advertisement.external_atoms.to_string(),"native_fee_currency":"CEC","fee_funding":"independent CEC fee inputs required","fee_budgets":fee_budgets,"approval_state":approval_state,"next_action":if completed.is_some(){if approval_state=="APPROVED"{"EXISTING_SWAP_FLOW"}else{"APPROVE_EXACT_TERMS"}}else if selected.is_some(){if cancelling{"QUERY_ORIGINAL_RETAIN_RESERVATION"}else{"QUERY_OR_RESUME_ORIGINAL"}}else if cancelling{"QUERY_OR_RESUME_CANCELLATION"}else{"NEW_TARGETED_PROPOSAL"},"funding_state":"NOT_OBSERVED_BY_NEGOTIATION_STATUS","route_context":ad.advertisement.context,"native_asset":hex::encode(ad.advertisement.native_asset),"external_asset":ad.advertisement.external});
        review.state = value["state"].as_str().ok_or(WalletError::Artifact)?.into();
        if include_review {
            value["review"] = serde_json::to_value(review).map_err(|_| WalletError::Artifact)?;
        }
        Ok(value)
    }

    fn offer_rows(&mut self, p: &[u8]) -> Result<Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>> {
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            let page =
                self.engine
                    .prefix(p, cursor.as_ref(), LIMIT + 1, indexed_store::MAX_PAGE_BYTES)?;
            rows.extend(page.rows);
            if rows.len() > LIMIT {
                return Err(WalletError::Limit);
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(rows);
            }
        }
    }
    fn reserve_selection(&mut self, proposal: &Proposal, mid: Id, batch: &mut Batch) -> Result<()> {
        let o = origin(proposal);
        if self.optional::<Id>(&key(CANCELLING, &o.offer))?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(old) = self.optional::<Selection>(&key(SELECTED, &o.offer))? {
            if old.origin != o || old.mutation != mid {
                return Err(WalletError::RecoveryGuarded);
            }
        } else {
            if self.optional::<Selection>(&key(TERMS, &o.terms))?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let selection = Selection {
                origin: o.clone(),
                mutation: mid,
            };
            batch.retained(key(SELECTED, &o.offer), &selection)?;
            batch.retained(key(TERMS, &o.terms), &selection)?;
        }
        if let Some(old) = self.optional::<SignedAdvertisement>(&key(AD, &o.offer))? {
            if old != proposal.ad {
                return Err(WalletError::History);
            }
        } else {
            batch.retained(key(AD, &o.offer), &proposal.ad)?;
        }
        Ok(())
    }
    /// Current writer and current native/time authority are required for every
    /// new signature, including an exact resume. Query never enters this path.
    pub(crate) fn swap_offer_execute(
        &mut self,
        command: &Command,
        native: &NativeContext,
        now: u64,
    ) -> Result<Value> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        self.metadata()?;
        if self.metadata.seed_only_guard || self.metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_offer_context(native)?;
        if !command.valid() {
            return Err(WalletError::Request);
        }
        self.audit_swap_offers()?;
        if let Command::Resume {
            command_id,
            request_digest_hex,
        } = command
        {
            let mid = mutation_id(command_id)?;
            let row: Mutation = self.retained_offer_mutation(mid)?;
            if row.digest != unhex(request_digest_hex)? || &row.native != native {
                return Err(WalletError::History);
            }
            if row.result.is_some() {
                return wrapper(&row);
            }
            return self.finish_offer_mutation(mid, row, native, now);
        }
        let cid = command_id(command).ok_or(WalletError::Request)?;
        let mid = mutation_id(cid)?;
        let request_digest = digest(command)?;
        if let Some(row) = self.load_offer_mutation(mid)? {
            if row.digest != request_digest || &row.native != native {
                return Err(WalletError::History);
            }
            return wrapper(&row); // only explicit Resume can sign a pending intent
        }
        if self.offer_rows(MUTATION)?.len() >= LIMIT {
            return Err(WalletError::Limit);
        }
        let owner = crate::nam_owner_from_seed(&self.metadata.seed)?;
        if let Command::Identity { .. } = command {
            let row = if self.optional::<KeyData>(&key(KEY, &owner))?.is_some() {
                self.offer_key(native)?
            } else {
                let mut secret = [0; 32];
                OsRng.fill_bytes(&mut secret);
                if secret == self.metadata.seed {
                    secret.zeroize();
                    return Err(WalletError::Artifact);
                }
                KeyData {
                    owner,
                    native: native.clone(),
                    identity: SigningKey::from_bytes(&secret).verifying_key().to_bytes(),
                    secret,
                }
            };
            if row.native != *native {
                return Err(WalletError::History);
            }
            let mutation = Mutation {
                command: command.clone(),
                digest: request_digest,
                owner,
                native: native.clone(),
                result: Some(json!({"identity_hex":hex::encode(row.identity)})),
            };
            let mut batch = self.batch();
            batch.retained(key(KEY, &owner), &row)?;
            batch.retained(key(MUTATION, &mid), &mutation)?;
            batch.retained(
                key(RESULT, &mid),
                &MutationResult {
                    mutation: mid,
                    digest: mutation.digest,
                    result: mutation.result.clone().ok_or(WalletError::Artifact)?,
                },
            )?;
            self.commit(batch)?;
            return wrapper(&mutation);
        }
        let k = self.offer_key(native)?;
        let mut batch = self.batch();
        match command {
            Command::Publish {
                advertisement_b64, ..
            } => {
                let advertisement = draft(advertisement_b64)?;
                bad(advertisement.check_current(native, now))?;
                if advertisement.issuer != k.identity
                    || self
                        .optional::<SignedAdvertisement>(&key(AD, &advertisement.offer_id))?
                        .is_some()
                {
                    return Err(WalletError::Request);
                }
                for (_, raw) in self.offer_rows(MUTATION)? {
                    let previous: Mutation = decode(&raw)?;
                    if let Command::Publish {
                        advertisement_b64, ..
                    } = &previous.command
                    {
                        if draft(advertisement_b64)?.offer_id == advertisement.offer_id {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    }
                }
            }
            Command::Propose {
                advertisement_b64,
                request_id_hex,
                terms_b64,
                role,
                ..
            } => {
                let ad = bad(SignedAdvertisement::from_json(&b64(
                    advertisement_b64,
                    MAX_PUBLIC_ENVELOPE,
                )?))?;
                bad(ad.verify_current(native, now))?;
                if ad.advertisement.issuer != k.identity {
                    return Err(WalletError::Request);
                }
                let terms = bad(Terms::from_canonical(&b64(
                    terms_b64,
                    cec_swap_core::nam_terms::MAX_ENVELOPE,
                )?))?;
                let expected = bad(ExpectedTerms::new(&terms, *role, k.identity))?;
                // Construct only unsigned binding for reservation. No signer is
                // invoked until the complete command and selection are durable.
                let peer = match role {
                    Role::NativeContributor => terms.external_identity,
                    Role::ExternalContributor => terms.native_identity,
                };
                bad(ad.advertisement.check_terms(&terms, peer))?;
                bad(terms.check_negotiation_time(now))?;
                let o = S09Origin {
                    offer: ad.advertisement.offer_id,
                    ad_digest: bad(ad.digest())?,
                    request: unhex(request_id_hex)?,
                    terms: expected.digest(),
                    issuer: k.identity,
                    peer,
                    issuer_role: *role,
                };
                if o.request == [0; 32] || *role != ad.advertisement.issuer_role {
                    return Err(WalletError::Request);
                }
                self.reserve_origin(&ad, o, mid, &mut batch)?;
            }
            Command::Accept {
                proposal_b64,
                terms_b64,
                role,
                ..
            } => {
                let proposal = bad(Proposal::from_json(&b64(
                    proposal_b64,
                    MAX_PRIVATE_ENVELOPE,
                )?))?;
                bad(proposal.ad.verify_current(native, now))?;
                let terms = bad(Terms::from_canonical(&b64(
                    terms_b64,
                    cec_swap_core::nam_terms::MAX_ENVELOPE,
                )?))?;
                let expected = bad(ExpectedTerms::new(&terms, *role, k.identity))?;
                if expected.digest() != proposal.binding.terms_digest
                    || proposal.binding.peer != k.identity
                    || *role == proposal.binding.issuer_role
                {
                    return Err(WalletError::Request);
                }
                bad(proposal.verify())?;
                bad(terms.check_negotiation_time(now))?;
                self.reserve_selection(&proposal, mid, &mut batch)?;
            }
            Command::Finalize { acceptance_b64, .. } => {
                let a = bad(Acceptance::from_json(&b64(
                    acceptance_b64,
                    MAX_PRIVATE_ENVELOPE,
                )?))?;
                bad(a.verify())?;
                bad(a.proposal.ad.verify_current(native, now))?;
                if a.proposal.binding.issuer != k.identity {
                    return Err(WalletError::Request);
                }
                let selection: Selection =
                    self.required(&key(SELECTED, &a.proposal.ad.advertisement.offer_id))?;
                if selection.origin != origin(&a.proposal) {
                    return Err(WalletError::History);
                }
                let original: Mutation = self.retained_offer_mutation(selection.mutation)?;
                if original
                    .result
                    .as_ref()
                    .and_then(|r| r.get("proposal_b64"))
                    .and_then(Value::as_str)
                    != Some(cec_api::encode(&bad(a.proposal.to_json())?).as_str())
                {
                    return Err(WalletError::History);
                }
                if self
                    .optional::<Completion>(&key(COMPLETE, &selection.origin.terms))?
                    .is_some()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            Command::Cancel { offer_id_hex, .. } => {
                let id = unhex(offer_id_hex)?;
                let ad: SignedAdvertisement = self.required(&key(AD, &id))?;
                bad(ad.verify())?;
                if ad.advertisement.issuer != k.identity
                    || self.optional::<Id>(&key(CANCELLING, &id))?.is_some()
                {
                    return Err(WalletError::Request);
                }
                batch.retained(key(CANCELLING, &id), &mid)?;
            }
            _ => return Err(WalletError::Request),
        }
        let row = Mutation {
            command: command.clone(),
            digest: request_digest,
            owner,
            native: native.clone(),
            result: None,
        };
        batch.retained(key(MUTATION, &mid), &row)?;
        self.commit(batch)?;
        #[cfg(test)]
        if PAUSE_BEFORE_SIGN.with(|pause| pause.replace(false)) {
            return wrapper(&row);
        }
        self.finish_offer_mutation(mid, row, native, now)
    }
    fn reserve_origin(
        &mut self,
        ad: &SignedAdvertisement,
        o: S09Origin,
        mid: Id,
        batch: &mut Batch,
    ) -> Result<()> {
        if self.optional::<Id>(&key(CANCELLING, &o.offer))?.is_some()
            || self
                .optional::<Selection>(&key(SELECTED, &o.offer))?
                .is_some()
            || self.optional::<Selection>(&key(TERMS, &o.terms))?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let stored: SignedAdvertisement = self.required(&key(AD, &o.offer))?;
        if stored != *ad {
            return Err(WalletError::History);
        }
        let s = Selection {
            origin: o.clone(),
            mutation: mid,
        };
        batch.retained(key(SELECTED, &o.offer), &s)?;
        batch.retained(key(TERMS, &o.terms), &s)?;
        Ok(())
    }
    fn finish_offer_mutation(
        &mut self,
        mid: Id,
        mut row: Mutation,
        native: &NativeContext,
        now: u64,
    ) -> Result<Value> {
        if row.owner != crate::nam_owner_from_seed(&self.metadata.seed)?
            || row.native != *native
            || digest(&row.command)? != row.digest
        {
            return Err(WalletError::History);
        }
        let k = self.offer_key(native)?;
        let signing = SigningKey::from_bytes(&k.secret);
        let mut batch = self.batch();
        let result = match &row.command {
            Command::Publish {
                advertisement_b64, ..
            } => {
                let advertisement = draft(advertisement_b64)?;
                bad(advertisement.check_current(native, now))?;
                if self
                    .optional::<SignedAdvertisement>(&key(AD, &advertisement.offer_id))?
                    .is_some()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let ad = bad(SignedAdvertisement::create(
                    advertisement.clone(),
                    &signing,
                    now,
                ))?;
                batch.retained(key(AD, &advertisement.offer_id), &ad)?;
                json!({"advertisement_b64":cec_api::encode(&bad(ad.to_json())?),"offer_id_hex":hex::encode(advertisement.offer_id)})
            }
            Command::Propose {
                advertisement_b64,
                request_id_hex,
                terms_b64,
                role,
                ..
            } => {
                let ad = bad(SignedAdvertisement::from_json(&b64(
                    advertisement_b64,
                    MAX_PUBLIC_ENVELOPE,
                )?))?;
                bad(ad.verify_current(native, now))?;
                if self
                    .optional::<Id>(&key(CANCELLING, &ad.advertisement.offer_id))?
                    .is_some()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let t = bad(Terms::from_canonical(&b64(
                    terms_b64,
                    cec_swap_core::nam_terms::MAX_ENVELOPE,
                )?))?;
                let e = bad(ExpectedTerms::new(&t, *role, k.identity))?;
                let selection: Selection =
                    self.required(&key(SELECTED, &ad.advertisement.offer_id))?;
                let peer = match role {
                    Role::NativeContributor => t.external_identity,
                    Role::ExternalContributor => t.native_identity,
                };
                let expected_origin = S09Origin {
                    offer: ad.advertisement.offer_id,
                    ad_digest: bad(ad.digest())?,
                    request: unhex(request_id_hex)?,
                    terms: e.digest(),
                    issuer: k.identity,
                    peer,
                    issuer_role: *role,
                };
                if selection.mutation != mid || selection.origin != expected_origin {
                    return Err(WalletError::History);
                }
                let p = bad(Proposal::create(
                    ad,
                    unhex(request_id_hex)?,
                    t,
                    &signing,
                    &e,
                    now,
                ))?;
                self.require_selected(&p, mid)?;
                json!({"proposal_b64":cec_api::encode(&bad(p.to_json())?),"state":"RESERVED","fee_budgets":p.offer.terms.fees})
            }
            Command::Accept {
                proposal_b64,
                terms_b64,
                role,
                ..
            } => {
                let p = bad(Proposal::from_json(&b64(
                    proposal_b64,
                    MAX_PRIVATE_ENVELOPE,
                )?))?;
                bad(p.ad.verify_current(native, now))?;
                self.require_selected(&p, mid)?;
                if self
                    .optional::<Id>(&key(CANCELLING, &p.ad.advertisement.offer_id))?
                    .is_some()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let t = bad(Terms::from_canonical(&b64(
                    terms_b64,
                    cec_swap_core::nam_terms::MAX_ENVELOPE,
                )?))?;
                let e = bad(ExpectedTerms::new(&t, *role, k.identity))?;
                let a = bad(p.accept(&signing, &e, now))?;
                let encoded = cec_api::encode(&bad(a.to_json())?);
                batch.retained(
                    key(COMPLETE, &a.proposal.binding.terms_digest),
                    &Completion {
                        origin: origin(&a.proposal),
                        mutation: mid,
                        acceptance_b64: encoded.clone(),
                    },
                )?;
                json!({"acceptance_b64":encoded,"signed_terms_b64":cec_api::encode(&bad(a.agreement.canonical())?),"state":"AGREED","fee_budgets":a.agreement.offer.terms.fees})
            }
            Command::Finalize { acceptance_b64, .. } => {
                let a = bad(Acceptance::from_json(&b64(
                    acceptance_b64,
                    MAX_PRIVATE_ENVELOPE,
                )?))?;
                bad(a.verify())?;
                bad(a.proposal.ad.verify_current(native, now))?;
                bad(a.agreement.offer.terms.check_negotiation_time(now))?;
                let selected: Selection =
                    self.required(&key(SELECTED, &a.proposal.ad.advertisement.offer_id))?;
                if selected.origin != origin(&a.proposal) || k.identity != a.proposal.binding.issuer
                {
                    return Err(WalletError::History);
                }
                batch.retained(
                    key(COMPLETE, &selected.origin.terms),
                    &Completion {
                        origin: selected.origin,
                        mutation: mid,
                        acceptance_b64: acceptance_b64.clone(),
                    },
                )?;
                json!({"acceptance_b64":acceptance_b64,"signed_terms_b64":cec_api::encode(&bad(a.agreement.canonical())?),"state":"AGREED","fee_budgets":a.agreement.offer.terms.fees})
            }
            Command::Cancel { offer_id_hex, .. } => {
                let id = unhex(offer_id_hex)?;
                let ad: SignedAdvertisement = self.required(&key(AD, &id))?;
                let cancellation = bad(SignedCancellation::create(&ad, &signing))?;
                batch.retained(key(CANCEL, &id), &cancellation)?;
                json!({"cancellation_b64":cec_api::encode(&bad(cancellation.to_json())?),"offer_id_hex":offer_id_hex})
            }
            _ => return Err(WalletError::History),
        };
        batch.retained(
            key(RESULT, &mid),
            &MutationResult {
                mutation: mid,
                digest: row.digest,
                result: result.clone(),
            },
        )?;
        row.result = Some(result);
        self.commit(batch)?;
        wrapper(&row)
    }
    fn require_selected(&mut self, p: &Proposal, mid: Id) -> Result<()> {
        let s: Selection = self.required(&key(SELECTED, &p.ad.advertisement.offer_id))?;
        if s.origin != origin(p) || s.mutation != mid {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub(crate) fn bind_s09_approval(&mut self, approval: &mut ApprovalData) -> Result<()> {
        let signed = bad(SignedTerms::from_canonical(&b64(
            &approval.agreement,
            2 * cec_swap_core::nam_terms::MAX_ENVELOPE,
        )?))?;
        let terms = bad(signed.offer.terms.digest())?;
        if let Some(s) = self.optional::<Selection>(&key(TERMS, &terms))? {
            if approval
                .s09_origin
                .as_ref()
                .is_some_and(|old| *old != s.origin)
            {
                return Err(WalletError::History);
            }
            approval.schema = "cec-swap-owner-approval-v2".into();
            approval.s09_origin = Some(s.origin);
        }
        self.require_s09_funding(approval)
    }
    pub(crate) fn require_s09_funding(&mut self, approval: &ApprovalData) -> Result<()> {
        let signed = bad(SignedTerms::from_canonical(&b64(
            &approval.agreement,
            2 * cec_swap_core::nam_terms::MAX_ENVELOPE,
        )?))?;
        let terms = bad(signed.offer.terms.digest())?;
        let selected = self.optional::<Selection>(&key(TERMS, &terms))?;
        // The protected key exists exclusively for S09. It is an independent
        // required-origin marker, so removing the optional terms index cannot
        // reclassify an S09 agreement as an ordinary legacy approval.
        let owner = crate::nam_owner_from_seed(&self.metadata.seed)?;
        let key_row = self.optional::<KeyData>(&key(KEY, &owner))?;
        let protected_identity = key_row
            .as_ref()
            .is_some_and(|k| k.identity == approval.identity);
        let prior = self.optional::<ApprovalData>(&key(b"p/swap-approval/", &approval.id))?;
        let required = protected_identity
            || prior.as_ref().is_some_and(|p| p.s09_origin.is_some())
            || (selected.is_none()
                && self
                    .offer_rows(SELECTED)?
                    .iter()
                    .try_fold(false, |found, (_, raw)| {
                        let s: Selection = decode(raw)?;
                        Ok::<bool, WalletError>(found || s.origin.terms == terms)
                    })?);
        if approval.s09_origin.is_none() {
            return if !required
                && selected.is_none()
                && approval.schema == "cec-swap-owner-approval-v1"
            {
                Ok(())
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        // Strict ancillary closure gates new exposure, while monetary/protective
        // restoration only needs the approval's self-contained signed origin.
        self.audit_swap_offers()?;
        match (&approval.s09_origin, selected) {
            (None, None) if approval.schema == "cec-swap-owner-approval-v1" => Ok(()),
            (Some(o), Some(s))
                if approval.schema == "cec-swap-owner-approval-v2" && *o == s.origin =>
            {
                let retained_key = self.offer_key(&approval.native)?;
                if retained_key.identity != approval.identity {
                    return Err(WalletError::History);
                }
                let by_offer: Selection = self.required(&key(SELECTED, &o.offer))?;
                let c: Completion = self.required(&key(COMPLETE, &terms))?;
                let a = bad(Acceptance::from_json(&b64(
                    &c.acceptance_b64,
                    MAX_PRIVATE_ENVELOPE,
                )?))?;
                bad(a.verify())?;
                if by_offer.origin != *o
                    || by_offer.mutation != s.mutation
                    || c.origin != *o
                    || origin(&a.proposal) != *o
                    || a.agreement != signed
                    || ![o.issuer, o.peer].contains(&approval.identity)
                {
                    return Err(WalletError::History);
                }
                Ok(())
            }
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    pub(crate) fn audit_swap_offers(&mut self) -> Result<()> {
        let owner = crate::nam_owner_from_seed(&self.metadata.seed)?;
        let keys = self.offer_rows(KEY)?;
        if keys.len() > 1 {
            return Err(WalletError::History);
        }
        for (k, raw) in keys {
            let row: KeyData = decode(&raw)?;
            if k != key(KEY, &owner) {
                return Err(WalletError::History);
            }
            self.offer_key(&row.native)?;
            let mut has_identity = false;
            for (_, raw) in self.offer_rows(MUTATION)? {
                let m: Mutation = decode(&raw)?;
                if matches!(m.command, Command::Identity { .. }) && m.owner == owner {
                    has_identity = true;
                }
            }
            if !has_identity {
                return Err(WalletError::History);
            }
        }
        for (k, raw) in self.offer_rows(AD)? {
            let ad: SignedAdvertisement = decode(&raw)?;
            bad(ad.verify())?;
            if k != key(AD, &ad.advertisement.offer_id) {
                return Err(WalletError::History);
            }
            let protected = self.offer_key(&ad.advertisement.context)?;
            if ad.advertisement.issuer == protected.identity {
                let mut published = None;
                for (_, raw) in self.offer_rows(MUTATION)? {
                    let m: Mutation = decode(&raw)?;
                    if let Command::Publish {
                        advertisement_b64, ..
                    } = &m.command
                    {
                        let original = draft(advertisement_b64)?;
                        if original.offer_id == ad.advertisement.offer_id {
                            if original != ad.advertisement || published.is_some() {
                                return Err(WalletError::History);
                            }
                            published = Some(mutation_id(
                                command_id(&m.command).ok_or(WalletError::History)?,
                            )?);
                        }
                    }
                }
                let m = self.retained_offer_mutation(published.ok_or(WalletError::History)?)?;
                let encoded = cec_api::encode(&bad(ad.to_json())?);
                if m.result
                    .as_ref()
                    .and_then(|r| r.get("advertisement_b64"))
                    .and_then(Value::as_str)
                    != Some(encoded.as_str())
                {
                    return Err(WalletError::History);
                }
            } else {
                let selected: Selection =
                    self.required(&key(SELECTED, &ad.advertisement.offer_id))?;
                if selected.origin.ad_digest != bad(ad.digest())? {
                    return Err(WalletError::History);
                }
            }
        }
        for (k, raw) in self.offer_rows(MUTATION)? {
            let m: Mutation = decode(&raw)?;
            let id = mutation_id(command_id(&m.command).ok_or(WalletError::History)?)?;
            if k != key(MUTATION, &id) || m.digest != digest(&m.command)? || m.owner != owner {
                return Err(WalletError::History);
            }
            self.offer_key(&m.native)?;
            let m = self.retained_offer_mutation(id)?;
            self.audit_offer_mutation(id, &m)?;
        }
        for (k, raw) in self.offer_rows(RESULT)? {
            let completed: MutationResult = decode(&raw)?;
            if k != key(RESULT, &completed.mutation) {
                return Err(WalletError::History);
            }
            let m = self.retained_offer_mutation(completed.mutation)?;
            if completed.digest != m.digest || m.result.as_ref() != Some(&completed.result) {
                return Err(WalletError::History);
            }
        }
        for prefix in [SELECTED, TERMS] {
            for (k, raw) in self.offer_rows(prefix)? {
                let s: Selection = decode(&raw)?;
                let other: Selection = self.required(&key(
                    if prefix == SELECTED { TERMS } else { SELECTED },
                    &if prefix == SELECTED {
                        s.origin.terms
                    } else {
                        s.origin.offer
                    },
                ))?;
                if k != key(
                    prefix,
                    &if prefix == SELECTED {
                        s.origin.offer
                    } else {
                        s.origin.terms
                    },
                ) || s.origin != other.origin
                    || s.mutation != other.mutation
                {
                    return Err(WalletError::History);
                }
                let m: Mutation = self.retained_offer_mutation(s.mutation)?;
                let ad: SignedAdvertisement = self.required(&key(AD, &s.origin.offer))?;
                if bad(ad.digest())? != s.origin.ad_digest {
                    return Err(WalletError::History);
                }
                match &m.command {
                    Command::Propose {
                        advertisement_b64,
                        request_id_hex,
                        terms_b64,
                        role,
                        ..
                    } => {
                        let terms = bad(Terms::from_canonical(&b64(
                            terms_b64,
                            cec_swap_core::nam_terms::MAX_ENVELOPE,
                        )?))?;
                        bad(ad.advertisement.check_terms(&terms, s.origin.peer))?;
                        let key = self.offer_key(&m.native)?;
                        if s.origin.issuer != ad.advertisement.issuer
                            || s.origin.issuer != key.identity
                            || s.origin.issuer_role != *role
                            || *role != ad.advertisement.issuer_role
                        {
                            return Err(WalletError::History);
                        }
                        if bad(SignedAdvertisement::from_json(&b64(
                            advertisement_b64,
                            MAX_PUBLIC_ENVELOPE,
                        )?))?
                            != ad
                            || unhex::<32>(request_id_hex)? != s.origin.request
                            || bad(terms.digest())? != s.origin.terms
                        {
                            return Err(WalletError::History);
                        }
                    }
                    Command::Accept { proposal_b64, .. } => {
                        let p = bad(Proposal::from_json(&b64(
                            proposal_b64,
                            MAX_PRIVATE_ENVELOPE,
                        )?))?;
                        bad(p.verify())?;
                        if origin(&p) != s.origin {
                            return Err(WalletError::History);
                        }
                    }
                    _ => return Err(WalletError::History),
                }
            }
        }
        for (k, raw) in self.offer_rows(COMPLETE)? {
            let c: Completion = decode(&raw)?;
            let a = bad(Acceptance::from_json(&b64(
                &c.acceptance_b64,
                MAX_PRIVATE_ENVELOPE,
            )?))?;
            bad(a.verify())?;
            let s: Selection = self.required(&key(TERMS, &c.origin.terms))?;
            let m: Mutation = self.retained_offer_mutation(c.mutation)?;
            if k != key(COMPLETE, &c.origin.terms)
                || origin(&a.proposal) != c.origin
                || s.origin != c.origin
                || m.result
                    .as_ref()
                    .and_then(|r| r.get("acceptance_b64"))
                    .and_then(Value::as_str)
                    != Some(c.acceptance_b64.as_str())
            {
                return Err(WalletError::History);
            }
        }
        for (k, raw) in self.offer_rows(CANCELLING)? {
            let mid: Id = decode(&raw)?;
            let m: Mutation = self.retained_offer_mutation(mid)?;
            match &m.command {
                Command::Cancel { offer_id_hex, .. }
                    if k == key(CANCELLING, &unhex(offer_id_hex)?) => {}
                _ => return Err(WalletError::History),
            }
        }
        for (k, raw) in self.offer_rows(CANCEL)? {
            let c: SignedCancellation = decode(&raw)?;
            let id: Id = k
                .strip_prefix(CANCEL)
                .ok_or(WalletError::History)?
                .try_into()
                .map_err(|_| WalletError::History)?;
            let ad: SignedAdvertisement = self.required(&key(AD, &id))?;
            bad(c.verify(&ad))?;
            let mid: Id = self.required(&key(CANCELLING, &id))?;
            let m = self.retained_offer_mutation(mid)?;
            let encoded = cec_api::encode(&bad(c.to_json())?);
            if m.result
                .as_ref()
                .and_then(|r| r.get("cancellation_b64"))
                .and_then(Value::as_str)
                != Some(encoded.as_str())
            {
                return Err(WalletError::History);
            }
        }
        Ok(())
    }
    fn audit_offer_mutation(&mut self, id: Id, m: &Mutation) -> Result<()> {
        match &m.command {
            Command::Propose {
                advertisement_b64, ..
            } => {
                let ad = bad(SignedAdvertisement::from_json(&b64(
                    advertisement_b64,
                    MAX_PUBLIC_ENVELOPE,
                )?))?;
                let s: Selection = self.required(&key(SELECTED, &ad.advertisement.offer_id))?;
                if s.mutation != id {
                    return Err(WalletError::History);
                }
                if let Some(r) = &m.result {
                    let p = bad(Proposal::from_json(&b64(
                        r.get("proposal_b64")
                            .and_then(Value::as_str)
                            .ok_or(WalletError::History)?,
                        MAX_PRIVATE_ENVELOPE,
                    )?))?;
                    bad(p.verify())?;
                    if origin(&p) != s.origin {
                        return Err(WalletError::History);
                    }
                }
            }
            Command::Accept { proposal_b64, .. } => {
                let p = bad(Proposal::from_json(&b64(
                    proposal_b64,
                    MAX_PRIVATE_ENVELOPE,
                )?))?;
                self.require_selected(&p, id)?;
                if m.result.is_some() {
                    self.required::<Completion>(&key(COMPLETE, &p.binding.terms_digest))?;
                }
            }
            Command::Finalize { acceptance_b64, .. } => {
                let a = bad(Acceptance::from_json(&b64(
                    acceptance_b64,
                    MAX_PRIVATE_ENVELOPE,
                )?))?;
                bad(a.verify())?;
                self.required::<Selection>(&key(TERMS, &a.proposal.binding.terms_digest))?;
                if m.result.is_some() {
                    self.required::<Completion>(&key(COMPLETE, &a.proposal.binding.terms_digest))?;
                }
            }
            Command::Publish {
                advertisement_b64, ..
            } => {
                let advertisement = draft(advertisement_b64)?;
                let protected = self.offer_key(&m.native)?;
                if advertisement.context != m.native || advertisement.issuer != protected.identity {
                    return Err(WalletError::History);
                }
                if m.result.is_some() {
                    let ad: SignedAdvertisement =
                        self.required(&key(AD, &advertisement.offer_id))?;
                    if ad.advertisement != advertisement {
                        return Err(WalletError::History);
                    }
                }
            }
            Command::Cancel { offer_id_hex, .. } => {
                let offer = unhex(offer_id_hex)?;
                let mid: Id = self.required(&key(CANCELLING, &offer))?;
                if mid != id {
                    return Err(WalletError::History);
                }
                let id = offer;
                let ad: SignedAdvertisement = self.required(&key(AD, &id))?;
                if ad.advertisement.issuer != self.offer_key(&m.native)?.identity {
                    return Err(WalletError::History);
                }
                if m.result.is_some() {
                    self.required::<SignedCancellation>(&key(CANCEL, &id))?;
                }
            }
            Command::Identity { .. } => {
                let key = self.offer_key(&m.native)?;
                if m.result
                    .as_ref()
                    .and_then(|r| r.get("identity_hex"))
                    .and_then(Value::as_str)
                    != Some(hex::encode(key.identity).as_str())
                {
                    return Err(WalletError::History);
                }
            }
            _ => return Err(WalletError::History),
        }
        Ok(())
    }
}
