//! Durable owner request workflow. Every outward step is selected from encrypted
//! state and its exact input is retained before the next network action.
use crate::{
    Id, Result, WalletError,
    pndr_api::*,
    pndr_contact_runtime::ContactRuntime,
    pndr_request_mailbox::{self as mailbox, *},
    pndr_request_worker::{self as crypto, *},
    wallet_store::pndr_workflow_store::{RequestDisposition, WorkflowRequest},
    wallet_v2::WalletV2,
};
use cec_abci::incremental::VerifiedIncremental;
use cec_crypto::{
    NativeCrypto,
    pndr_contacts::{
        ContactPublicKey, FixedRequestBody, OwnerRecoveryMaterial, PaymentRequestBody,
        SignedFixedRequest, SignedPaymentRequest,
    },
    pndr_nd1::{Context, Purpose},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Payer-addressed v2 mailbox capability. Portable v3 signing has no mailbox.
pub(crate) struct RequestMailboxConfig {
    pub(crate) worker: Arc<PinnedRequestMailboxWorker>,
    pub(crate) incoming_kit: PathBuf,
    pub(crate) outgoing_kits: BTreeMap<Id, PathBuf>,
    pub(crate) incoming_floor: RequestCatalogFloor,
}
pub(crate) struct RequestRuntimeConfig {
    pub(crate) signer: Arc<PinnedRequestWorker>,
    pub(crate) authority_file: PathBuf,
    pub(crate) authority_sha256: Id,
    pub(crate) mailbox: Option<RequestMailboxConfig>,
    pub(crate) timeout: Duration,
}
pub(crate) struct RequestRuntime {
    pub(crate) config: RequestRuntimeConfig,
}
pub(crate) enum RequestJob {
    SignFixed {
        worker: Arc<PinnedRequestWorker>,
        authority: OwnerRecoveryMaterial,
        body: FixedRequestBody,
        timeout: Duration,
    },
    Sign {
        worker: Arc<PinnedRequestWorker>,
        authority: OwnerRecoveryMaterial,
        body: PaymentRequestBody,
        public: Box<[u8; 1216]>,
        generation: u64,
        timeout: Duration,
    },
    Seal {
        worker: Arc<PinnedRequestWorker>,
        signed: SignedPaymentRequest,
        public: Box<[u8; 1216]>,
        generation: u64,
        timeout: Duration,
    },
    Prepare {
        worker: Arc<PinnedRequestMailboxWorker>,
        kit: PathBuf,
        frame: Zeroizing<Vec<u8>>,
        expires: u64,
        timeout: Duration,
    },
    Reserve {
        worker: Arc<PinnedRequestMailboxWorker>,
        kit: PathBuf,
        upload: RetainedRequestUpload,
        timeout: Duration,
    },
    Put {
        worker: Arc<PinnedRequestMailboxWorker>,
        kit: PathBuf,
        upload: RetainedRequestUpload,
        timeout: Duration,
    },
    Discover {
        worker: Arc<PinnedRequestMailboxWorker>,
        crypto: Arc<PinnedRequestWorker>,
        kit: PathBuf,
        floor: RequestCatalogFloor,
        known: Vec<Id>,
        grants: Vec<(Zeroizing<[u8; 32]>, RequestEnvelopeContext)>,
        now: u64,
        timeout: Duration,
    },
}
pub(crate) enum RequestResult {
    FixedSigned(SignedFixedRequest),
    Signed(SignedSealedRequest),
    Sealed(Zeroizing<Vec<u8>>),
    Upload(RetainedRequestUpload),
    Stored(RequestStoredReceipt),
    Discovered {
        mail: DiscoveredRequests,
        requests: Vec<(Id, SignedPaymentRequest)>,
        known: Vec<Id>,
    },
}
fn error<T>(result: std::result::Result<T, impl Sized>) -> Result<T> {
    result.map_err(|_| WalletError::RecoveryGuarded)
}
fn parse_id<const N: usize>(s: &str) -> Result<[u8; N]> {
    if !crate::pndr_api::hex_id(s, N * 2) {
        return Err(WalletError::Request);
    }
    hex::decode(s)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}

fn s04_fixed_request_term(services: &crate::pndr_owner_services::PndrOwnerServices) -> Option<u64> {
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        use cec_core::pndr_dpos_s06_binding::GUI_S04_R1_BINDING_SCHEMA;
        let descriptor = services.genesis.ledger().descriptor();
        if descriptor.local_pndr_authorization().is_some_and(|permit| {
            permit.manifest()["pndr_binding"]["schema_version"] == GUI_S04_R1_BINDING_SCHEMA
        }) {
            return Some(services.config.required_until);
        }
    }
    let _ = services;
    None
}

fn valid_s04_fixed_terms(term: Option<u64>, asset: Id, expires: u64) -> bool {
    term.is_none_or(|term| asset == cec_nam::note::NATIVE && expires <= term)
}

impl RequestRuntime {
    pub(crate) fn new(config: RequestRuntimeConfig) -> Result<Self> {
        if config.timeout.is_zero()
            || config.timeout > Duration::from_secs(120)
            || !config.authority_file.is_absolute()
            || config.mailbox.as_ref().is_some_and(|mailbox| {
                mailbox.outgoing_kits.len() > 128
                    || !mailbox.incoming_kit.is_absolute()
                    || mailbox.outgoing_kits.values().any(|p| !p.is_absolute())
            })
        {
            return Err(WalletError::Request);
        }
        Ok(Self { config })
    }
    pub(crate) fn create(
        &self,
        wallet: &mut WalletV2,
        contact: &ContactRuntime,
        command: &str,
        payer: &str,
        asset: Id,
        amount: u64,
        memo: &str,
        until: u64,
        now: u64,
    ) -> Result<RequestView> {
        let mailbox = self.config.mailbox.as_ref().ok_or(WalletError::Request)?;
        let cmd = parse_id(command)?;
        let payer_root = parse_id(payer)?;
        if !(Command::CreateRequest {
            command_id: command.into(),
            root_hex: payer.into(),
            asset_hex: hex::encode(asset),
            amount,
            memo: memo.into(),
            valid_until: until,
        })
        .valid()
            || !mailbox.outgoing_kits.contains_key(&payer_root)
        {
            return Err(WalletError::Request);
        }
        // Repeat the original creation payload without manufacturing a new ID.
        if let Some(body) = wallet.store.pndr_workflow_request_draft(&cmd)? {
            if body.intended_payer.contact_exchange_bytes() != payer_root
                || body.asset != asset
                || body.amount != amount
                || body.memo != memo.as_bytes()
                || body.expires_at != until
            {
                return Err(WalletError::Request);
            }
            return Ok(body_view(
                &body,
                Some(command.into()),
                RequestState::Pending,
            ));
        }
        contact.selected(wallet, payer_root, 1, now)?;
        let own = contact.selected(wallet, contact.own_root, 1, now)?;
        if now >= until || until > own.valid_until() {
            return Err(WalletError::Request);
        }
        let body = PaymentRequestBody {
            context: contact.context.clone(),
            requester: error(ContactPublicKey::parse(contact.own_root))?,
            intended_payer: error(ContactPublicKey::parse(payer_root))?,
            receiving_bundle_id: own.bundle_id(),
            receiving_bundle_generation: own.generation(),
            receiving_policy_commitment: own.policy_commitment(),
            destination: own.destination(),
            asset,
            amount,
            memo: memo.as_bytes().to_vec(),
            request_id: error(PaymentRequestBody::unpredictable_id())?,
            issued_at: now,
            expires_at: until,
        };
        let (retained, _) = wallet.store.pndr_workflow_begin_request(cmd, &body)?;
        Ok(body_view(
            &retained,
            Some(command.into()),
            RequestState::Pending,
        ))
    }
    pub(crate) fn create_fixed(
        &self,
        wallet: &mut WalletV2,
        contact: &ContactRuntime,
        services: &crate::pndr_owner_services::PndrOwnerServices,
        command: &str,
        payer_rule: &FixedPayerRule,
        asset: Id,
        amount: u64,
        memo: &str,
        until: u64,
        expected_bundle_id: Option<Id>,
        now: u64,
    ) -> Result<FixedRequestView> {
        let cmd = parse_id(command)?;
        if !(Command::CreateFixedRequest {
            command_id: command.into(),
            payer_rule: payer_rule.clone(),
            asset_hex: hex::encode(asset),
            amount,
            memo: memo.into(),
            valid_until: until,
            receiving_bundle_id_hex: expected_bundle_id.map(hex::encode),
        })
        .valid()
        {
            return Err(WalletError::Request);
        }
        let term = s04_fixed_request_term(services);
        if !valid_s04_fixed_terms(term, asset, until)
            || term.is_some() && expected_bundle_id.is_none()
        {
            return Err(WalletError::Request);
        }
        let rule = payer_rule.to_native().ok_or(WalletError::Request)?;
        if let Some(body) = wallet.store.pndr_workflow_fixed_request_draft(&cmd)? {
            if body.payer_rule != rule
                || body.asset != asset
                || body.amount != amount
                || body.memo != memo.as_bytes()
                || body.expires_at != until
                || expected_bundle_id.is_some_and(|bundle_id| body.receiving_bundle_id != bundle_id)
            {
                return Err(WalletError::Request);
            }
            return self.query_fixed(wallet, command);
        }
        // No payer kit/contact selection exists for portable signing. The signed
        // rule authenticates a restriction, not trust in an eventual sender.
        let own = contact
            .native_own_receiving_for_request(wallet, services, now)
            .inspect_err(|_| {
                eprintln!("PNDR_FIXED_REQUEST_DEFER stage=OWN_POLICY");
            })?;
        if now >= until
            || until > own.valid_until()
            || expected_bundle_id.is_some_and(|bundle_id| own.bundle_id() != bundle_id)
        {
            eprintln!("PNDR_FIXED_REQUEST_DEFER stage=VALIDITY_WINDOW");
            return Err(WalletError::Request);
        }
        if term.is_some() {
            // The actor knows originals even when the local reconnect record
            // is unavailable. A possibly dispatched request cannot be replaced
            // by changing its exact terms or generating a different command ID.
            let mut after = None;
            loop {
                let (commands, next) = wallet
                    .store
                    .fixed_request_creation_page(after, FIXED_REQUEST_PAGE_LIMIT)?;
                for original in commands {
                    let previous = self.query_fixed(wallet, &hex::encode(original))?;
                    if previous.state != FixedRequestState::Retained
                        && !(previous.state == FixedRequestState::Pending
                            && now >= previous.valid_until)
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                let Some(next) = next else { break };
                after = Some(next);
            }
        }
        let body = FixedRequestBody {
            context: contact.context.clone(),
            requester: error(ContactPublicKey::parse(contact.own_root))?,
            payer_rule: rule,
            receiving_bundle_id: own.bundle_id(),
            receiving_bundle_generation: own.generation(),
            receiving_policy_commitment: own.policy_commitment(),
            destination: own.destination(),
            asset,
            amount,
            memo: memo.as_bytes().to_vec(),
            request_id: error(FixedRequestBody::unpredictable_id())?,
            issued_at: now,
            expires_at: until,
        };
        let (retained, _) = wallet
            .store
            .pndr_workflow_begin_fixed_request(cmd, &body)
            .inspect_err(|_| {
                eprintln!("PNDR_FIXED_REQUEST_DEFER stage=STORE_BEGIN");
            })?;
        Ok(FixedRequestView::from_body(
            &retained,
            command.into(),
            FixedRequestState::Pending,
        ))
    }
    pub(crate) fn query_fixed(
        &self,
        wallet: &mut WalletV2,
        command: &str,
    ) -> Result<FixedRequestView> {
        let cmd = parse_id(command)?;
        if let Some(row) = wallet.store.pndr_workflow_created_fixed_request(&cmd)? {
            let signed = row.parsed()?;
            return Ok(FixedRequestView::from_body(
                signed.body(),
                command.into(),
                FixedRequestState::Retained,
            ));
        }
        let body = wallet
            .store
            .pndr_workflow_fixed_request_draft(&cmd)?
            .ok_or(WalletError::UnknownOperation)?;
        let state = if wallet.store.pndr_workflow_fixed_request_dispatched(&cmd)? {
            FixedRequestState::SigningUnknown
        } else {
            FixedRequestState::Pending
        };
        Ok(FixedRequestView::from_body(&body, command.into(), state))
    }
    pub(crate) fn inspect_fixed(
        &self,
        wallet: &mut WalletV2,
        request_id: &str,
    ) -> Result<FixedRequestView> {
        let row = wallet
            .store
            .pndr_workflow_fixed_request(&parse_id(request_id)?)?
            .ok_or(WalletError::UnknownOperation)?;
        let command = row.creation_command.ok_or(WalletError::Artifact)?;
        let signed = row.parsed()?;
        Ok(FixedRequestView::from_body(
            signed.body(),
            hex::encode(command),
            FixedRequestState::Retained,
        ))
    }
    pub(crate) fn fixed_history(
        &self,
        wallet: &mut WalletV2,
        after: Option<&str>,
        limit: u16,
    ) -> Result<Response> {
        let (commands, next) = wallet
            .store
            .fixed_request_creation_page(after.map(parse_id).transpose()?, limit)?;
        let requests = commands
            .into_iter()
            .map(|command| self.query_fixed(wallet, &hex::encode(command)))
            .collect::<Result<_>>()?;
        Ok(Response::FixedRequestHistory {
            requests,
            next: next.map(hex::encode),
        })
    }
    pub(crate) fn export_fixed(&self, wallet: &mut WalletV2, command: &str) -> Result<Response> {
        let row = wallet
            .store
            .pndr_workflow_created_fixed_request(&parse_id(command)?)?
            .ok_or(WalletError::UnknownOperation)?;
        let signed = row.parsed()?;
        let request =
            FixedRequestView::from_body(signed.body(), command.into(), FixedRequestState::Retained);
        let signed_request_b64 = cec_api::encode(&row.signed);
        Ok(Response::FixedRequestExport {
            request,
            signed_request_b64,
        })
    }
    pub(crate) fn outgoing(
        &self,
        wallet: &mut WalletV2,
        contact: &ContactRuntime,
        services: &crate::pndr_owner_services::PndrOwnerServices,
        cmd: [u8; 16],
        now: u64,
    ) -> Result<Option<RequestJob>> {
        // A signed portable request is the terminal outgoing step. In
        // particular, it must never enter the payer-addressed v2 mailbox path.
        if wallet
            .store
            .pndr_workflow_created_fixed_request(&cmd)?
            .is_some()
        {
            return Ok(None);
        }
        if let Some(body) = wallet.store.pndr_workflow_fixed_request_draft(&cmd)? {
            if now >= body.expires_at
                || body.context != contact.context
                || !valid_s04_fixed_terms(
                    s04_fixed_request_term(services),
                    body.asset,
                    body.expires_at,
                )
            {
                return Err(WalletError::Request);
            }
            let own = contact.native_own_receiving_for_request(wallet, services, now)?;
            if body.requester.contact_exchange_bytes() != contact.own_root
                || body.receiving_bundle_id != own.bundle_id()
                || body.receiving_bundle_generation != own.generation()
                || body.receiving_policy_commitment != own.policy_commitment()
                || body.destination != own.destination()
                || body.expires_at > own.valid_until()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let raw = Zeroizing::new(crate::secret_store::read_private(
                &self.config.authority_file,
                32,
            )?);
            if <Id>::from(Sha256::digest(raw.as_slice())) != self.config.authority_sha256 {
                return Err(WalletError::Artifact);
            }
            let authority = OwnerRecoveryMaterial::from_owner_recovery_bytes(
                raw.as_slice()
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            );
            // Durable unknown-signing state precedes releasing this job. A lost
            // response must never authorize another signature or replacement ID.
            wallet.store.pndr_workflow_dispatch_fixed_request(cmd)?;
            return Ok(Some(RequestJob::SignFixed {
                worker: self.config.signer.clone(),
                authority,
                body,
                timeout: self.config.timeout,
            }));
        }
        let mailbox = self.config.mailbox.as_ref().ok_or(WalletError::Request)?;
        if wallet.store.pndr_workflow_receipt(&cmd)?.is_some() {
            return Ok(None);
        }
        let body = wallet
            .store
            .pndr_workflow_request_draft(&cmd)?
            .ok_or(WalletError::UnknownOperation)?;
        // Once signed, later expiry may stop dispatch, never create a new request.
        if now >= body.expires_at {
            return Err(WalletError::Request);
        }
        let own = contact.selected(wallet, contact.own_root, 1, now)?;
        if body.requester.contact_exchange_bytes() != contact.own_root
            || body.receiving_bundle_id != own.bundle_id()
            || body.receiving_bundle_generation != own.generation()
            || body.receiving_policy_commitment != own.policy_commitment()
            || body.destination != own.destination()
            || body.expires_at > own.valid_until()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let payer =
            contact.selected(wallet, body.intended_payer.contact_exchange_bytes(), 1, now)?;
        let kit = mailbox
            .outgoing_kits
            .get(&body.intended_payer.contact_exchange_bytes())
            .ok_or(WalletError::RecoveryGuarded)?
            .clone();
        let timeout = self.config.timeout;
        let frame = wallet.store.pndr_workflow_retained_request_envelope(&cmd)?;
        if frame.is_none() {
            let public = Box::new(*payer.delivery_key());
            let generation = payer.context().generation();
            if let Some(retained) = wallet.store.pndr_workflow_created_request(&cmd)? {
                return Ok(Some(RequestJob::Seal {
                    worker: self.config.signer.clone(),
                    signed: retained.parsed()?,
                    public,
                    generation,
                    timeout,
                }));
            }
            let raw = Zeroizing::new(crate::secret_store::read_private(
                &self.config.authority_file,
                32,
            )?);
            let authority = OwnerRecoveryMaterial::from_owner_recovery_bytes(
                raw.as_slice()
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            );
            // Worker also requires issuer key equality to the typed request body.
            return Ok(Some(RequestJob::Sign {
                worker: self.config.signer.clone(),
                authority,
                body,
                public,
                generation,
                timeout,
            }));
        }
        let Some(raw) = wallet.store.pndr_workflow_upload(&cmd)? else {
            return Ok(Some(RequestJob::Prepare {
                worker: mailbox.worker.clone(),
                kit,
                frame: Zeroizing::new(frame.unwrap()),
                expires: body.expires_at,
                timeout,
            }));
        };
        let upload = error(RetainedRequestUpload::from_retained(&raw))?;
        Ok(Some(if upload.has_ticket() {
            RequestJob::Put {
                worker: mailbox.worker.clone(),
                kit,
                upload,
                timeout,
            }
        } else {
            RequestJob::Reserve {
                worker: mailbox.worker.clone(),
                kit,
                upload,
                timeout,
            }
        }))
    }
    pub(crate) fn discovery(
        &self,
        wallet: &mut WalletV2,
        contact: &ContactRuntime,
        now: u64,
    ) -> Result<RequestJob> {
        let mailbox = self.config.mailbox.as_ref().ok_or(WalletError::Request)?;
        let previous = wallet
            .store
            .pndr_workflow_discovery(&mailbox.incoming_floor)?;
        let floor = previous
            .as_ref()
            .map(|p| p.floor())
            .unwrap_or(mailbox.incoming_floor.clone());
        let known = previous.map(|p| p.known).unwrap_or_default();
        let ring = wallet.store.pndr_ring()?;
        let mut grants = Vec::new();
        for root in wallet.pndr_contact_roots()? {
            if wallet.store.pndr_workflow_contact(&root)?.is_none() {
                continue;
            }
            for grant in &ring {
                let c = error(Context::decode(&grant.context))?;
                if c.purpose() != Purpose::Delivery
                    || c.role() != 1
                    || c.network() != contact.context.network
                    || c.config() != contact.context.config
                    || c.profile() != contact.context.profile
                    || c.genesis() != contact.context.genesis
                {
                    continue;
                }
                if let Some(seed) = grant.seed {
                    grants.push((
                        Zeroizing::new(seed),
                        RequestEnvelopeContext {
                            context: contact.context.clone(),
                            requester: error(ContactPublicKey::parse(root))?,
                            payer: error(ContactPublicKey::parse(contact.own_root))?,
                            delivery_generation: c.generation(),
                        },
                    ));
                }
            }
        }
        if grants.len() > 128 {
            return Err(WalletError::Limit);
        }
        Ok(RequestJob::Discover {
            worker: mailbox.worker.clone(),
            crypto: self.config.signer.clone(),
            kit: mailbox.incoming_kit.clone(),
            floor,
            known,
            grants,
            now,
            timeout: self.config.timeout,
        })
    }
    pub(crate) fn run(job: RequestJob) -> Result<RequestResult> {
        Ok(match job {
            RequestJob::SignFixed {
                worker,
                authority,
                body,
                timeout,
            } => {
                // This branch runs only after the owner durably admitted the
                // exact dispatch. Diagnostics contain no request or key data.
                eprintln!("PNDR_FIXED_REQUEST_SIGNER stage=DISPATCH");
                RequestResult::FixedSigned(crypto::sign_fixed(&worker, &authority, &body, timeout).map_err(|error| {
                    // Closed error categories only; never emit captured worker
                    // bytes, secrets, request terms or private paths.
                    eprintln!(
                        "PNDR_FIXED_REQUEST_DEFER stage=SIGN kind={:?} transport={:?} exit={:?} signal={:?}",
                        error.kind(), error.transport_kind(), error.exit_code(), error.signal()
                    );
                    WalletError::RecoveryGuarded
                })?)
            }
            RequestJob::Sign {
                worker,
                authority,
                body,
                public,
                generation,
                timeout,
            } => RequestResult::Signed(error(crypto::sign_and_seal(
                &worker, &authority, &body, &public, generation, timeout,
            ))?),
            RequestJob::Seal {
                worker,
                signed,
                public,
                generation,
                timeout,
            } => RequestResult::Sealed(error(crypto::seal_retained(
                &worker, &signed, &public, generation, timeout,
            ))?),
            RequestJob::Prepare {
                worker,
                kit,
                frame,
                expires,
                timeout,
            } => RequestResult::Upload(error(mailbox::prepare(
                &worker, &kit, &frame, expires, timeout,
            ))?),
            RequestJob::Reserve {
                worker,
                kit,
                upload,
                timeout,
            } => RequestResult::Upload(error(mailbox::reserve(&worker, &kit, &upload, timeout))?),
            RequestJob::Put {
                worker,
                kit,
                upload,
                timeout,
            } => RequestResult::Stored(error(mailbox::put(&worker, &kit, &upload, timeout))?),
            RequestJob::Discover {
                worker,
                crypto,
                kit,
                floor,
                known,
                grants,
                now,
                timeout,
            } => {
                #[cfg(test)]
                eprintln!("S25_REQUEST_DISCOVERY BEGIN grants={}", grants.len());
                let deadline = Instant::now()
                    .checked_add(timeout)
                    .ok_or(WalletError::Limit)?;
                // Scanning an opaque object is not a durable authenticated
                // request association. Keep the original known set unchanged;
                // a missing current contact/key must be recoverable on discovery
                // after the owner verifies that contact or restores its grant.
                let mut scanned = known.clone();
                let mut scan_floor = floor;
                let mut last_mail = None;
                let mut requests = Vec::new();
                // The separately enrolled request service holds at most eight
                // objects. Three inherited <=3-object exchanges cover that
                // complete finite set without widening child/stdout deadlines.
                for _ in 0..3 {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|d| !d.is_zero())
                        .ok_or(WalletError::RecoveryGuarded)?;
                    let mail = error(mailbox::discover(
                        &worker,
                        &kit,
                        Some(&scan_floor),
                        mailbox::MAX_DISCOVERY,
                        &scanned,
                        remaining,
                    ))?;
                    let returned = mail.objects.len();
                    #[cfg(test)]
                    eprintln!("S25_REQUEST_DISCOVERY MAILBOX objects={returned}");
                    for object in &mail.objects {
                        let mut found = None;
                        for (seed, context) in &grants {
                            let remaining = deadline
                                .checked_duration_since(Instant::now())
                                .filter(|d| !d.is_zero())
                                .ok_or(WalletError::RecoveryGuarded)?;
                            match crypto::open(
                                &crypto,
                                seed,
                                &object.envelope,
                                context,
                                now,
                                remaining,
                            ) {
                                Ok(request) => {
                                    #[cfg(test)]
                                    eprintln!("S25_REQUEST_DISCOVERY OPEN_ACCEPTED");
                                    found = Some(request);
                                    break;
                                }
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        crypto::ErrorKind::Rejected | crypto::ErrorKind::Input
                                    ) =>
                                {
                                    #[cfg(test)]
                                    eprintln!("S25_REQUEST_DISCOVERY OPEN_REJECTED");
                                }
                                Err(_) => {
                                    #[cfg(test)]
                                    eprintln!("S25_REQUEST_DISCOVERY OPEN_SYSTEM_FAILED");
                                    return Err(WalletError::RecoveryGuarded);
                                }
                            }
                        }
                        if let Some(request) = found {
                            requests.push((object.object, request));
                        }
                        // This set exists only for this bounded job, avoiding
                        // starvation behind an unopened first page. It never
                        // replaces the actor's durable authenticated known set.
                        scanned.push(object.object);
                    }
                    scanned.sort_unstable();
                    scanned.dedup();
                    if scanned.len() > 8 {
                        return Err(WalletError::Limit);
                    }
                    scan_floor = mail.floor.clone();
                    let complete = returned < mailbox::MAX_DISCOVERY
                        || scanned.len() as u64 >= mail.floor.count;
                    last_mail = Some(mail);
                    if complete {
                        break;
                    }
                }
                let mail = last_mail.ok_or(WalletError::Artifact)?;
                RequestResult::Discovered {
                    mail,
                    requests,
                    known,
                }
            }
        })
    }
    pub(crate) fn apply(
        &self,
        wallet: &mut WalletV2,
        contact: &ContactRuntime,
        cmd: Option<[u8; 16]>,
        result: RequestResult,
        now: u64,
    ) -> Result<u16> {
        match result {
            RequestResult::FixedSigned(signed) => {
                let (_, fresh) = wallet.store.pndr_workflow_create_fixed_request(
                    cmd.ok_or(WalletError::Artifact)?,
                    &signed,
                )?;
                if fresh {
                    eprintln!("PNDR_FIXED_REQUEST_SIGNER stage=RETAIN");
                }
            }
            RequestResult::Signed(value) => {
                let cmd = cmd.ok_or(WalletError::Artifact)?;
                wallet
                    .store
                    .pndr_workflow_create_request(cmd, value.signed())?;
                wallet
                    .store
                    .pndr_workflow_request_envelope(cmd, value.envelope())?;
            }
            RequestResult::Sealed(frame) => {
                wallet
                    .store
                    .pndr_workflow_request_envelope(cmd.ok_or(WalletError::Artifact)?, &frame)?;
            }
            RequestResult::Upload(upload) => {
                wallet.store.pndr_workflow_save_upload(
                    cmd.ok_or(WalletError::Artifact)?,
                    upload.encoded(),
                )?;
            }
            RequestResult::Stored(receipt) => {
                wallet
                    .store
                    .pndr_workflow_save_receipt(cmd.ok_or(WalletError::Artifact)?, &receipt)?;
            }
            RequestResult::Discovered {
                mail,
                requests,
                mut known,
            } => {
                if cmd.is_some() {
                    return Err(WalletError::Artifact);
                }
                let mut accepted = Vec::new();
                let mut fresh = 0u16;
                for (object, request) in requests {
                    let Ok(policy) = contact.selected(
                        wallet,
                        request.body().requester.contact_exchange_bytes(),
                        1,
                        now,
                    ) else {
                        #[cfg(test)]
                        eprintln!("S25_REQUEST_DISCOVERY CONTACT_SELECTION_FAILED");
                        continue;
                    };
                    if contact.verify_request(&request, &policy, now).is_err() {
                        #[cfg(test)]
                        eprintln!("S25_REQUEST_DISCOVERY CONTACT_BINDING_FAILED");
                        continue;
                    }
                    // Only currently authenticated/accepted objects become
                    // durable known. Canonical duplicate delivery can add an
                    // object association, but cannot inflate new-request counts.
                    let mut duplicate = false;
                    for previous in &accepted {
                        if request
                            .check_duplicate(previous)
                            .map_err(|_| WalletError::Request)?
                        {
                            duplicate = true;
                            break;
                        }
                    }
                    known.push(object);
                    if !duplicate {
                        if wallet
                            .store
                            .pndr_workflow_request(&request.body().request_id)?
                            .is_none()
                        {
                            fresh = fresh.checked_add(1).ok_or(WalletError::Limit)?;
                        }
                        accepted.push(request);
                    }
                }
                known.sort_unstable();
                known.dedup();
                wallet
                    .store
                    .pndr_workflow_save_discovery(&mail.floor, &known, &accepted)?;
                #[cfg(test)]
                eprintln!("S25_REQUEST_DISCOVERY APPLIED fresh={fresh}");
                return Ok(fresh);
            }
        }
        Ok(0)
    }
    pub(crate) fn inspect(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        contact: &ContactRuntime,
        crypto: &NativeCrypto,
        request_id: &str,
    ) -> Result<RequestView> {
        let row = wallet
            .store
            .pndr_workflow_request(&parse_id(request_id)?)?
            .ok_or(WalletError::UnknownOperation)?;
        request_view(wallet, view, contact, crypto, &row)
    }
    pub(crate) fn query(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        contact: &ContactRuntime,
        crypto: &NativeCrypto,
        command: &str,
    ) -> Result<RequestView> {
        let cmd = parse_id(command)?;
        if let Some(row) = wallet.store.pndr_workflow_created_request(&cmd)? {
            return request_view(wallet, view, contact, crypto, &row);
        }
        let body = wallet
            .store
            .pndr_workflow_request_draft(&cmd)?
            .ok_or(WalletError::UnknownOperation)?;
        Ok(body_view(
            &body,
            Some(command.into()),
            RequestState::Pending,
        ))
    }
}
fn body_view(
    body: &PaymentRequestBody,
    command: Option<String>,
    state: RequestState,
) -> RequestView {
    RequestView {
        request_id: hex::encode(body.request_id),
        creation_command_id: command,
        issuer_root_hex: hex::encode(body.requester.contact_exchange_bytes()),
        payer_root_hex: hex::encode(body.intended_payer.contact_exchange_bytes()),
        asset_hex: hex::encode(body.asset),
        amount: body.amount,
        memo: String::from_utf8_lossy(&body.memo).into_owned(),
        valid_until: body.expires_at,
        state,
        sender_identity: SenderIdentity::Unverified,
    }
}
fn request_view(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    contact: &ContactRuntime,
    crypto: &NativeCrypto,
    row: &WorkflowRequest,
) -> Result<RequestView> {
    let request = row.parsed()?;
    let state = match row.disposition {
        RequestDisposition::Pending => RequestState::Pending,
        RequestDisposition::Dismissed => RequestState::Dismissed,
        RequestDisposition::Approved { command } => {
            let op = wallet
                .store
                .pndr_workflow_operation(&command)?
                .ok_or(WalletError::Artifact)?;
            let activity = contact.activity(wallet, view, crypto, &op)?;
            if activity.financial == FinancialState::VerifiedFinal {
                RequestState::Paid {
                    command_id: hex::encode(command),
                }
            } else {
                RequestState::Approved {
                    command_id: hex::encode(command),
                }
            }
        }
    };
    Ok(body_view(
        request.body(),
        row.creation_command.map(hex::encode),
        state,
    ))
}
