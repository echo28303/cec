//! P4 owner preparation through the existing semantic consent and encrypted
//! wallet. These helpers stop at signed local outbox/frame retention. They do
//! not establish provider protection, publication, admission or settlement.
pub(crate) use crate::dpos_b10_p3_caller::{Caller, History, Role, Workers};
use crate::{
    Id, WalletAdmissionPolicy,
    dpos_b10_p3_caller::private,
    interactive_authority::InteractiveAuthority,
    pndr_api as api,
    pndr_contact_runtime::digest_quote,
    pndr_envelope::PinnedWorker,
    pndr_seal::{self, PinnedSealWorker},
    pndr_send_contact::CheckedReceivingPolicy,
    runtime_ipc::TypedRuntimeCommand,
    wallet_store::{pndr_send_store::RetainedOutput, pndr_workflow_store::WorkflowOperation},
    wallet_v2::{WalletV2, pndr_send::PndrBegin},
};
use cec_crypto::{NativeCrypto, pndr_nd1::Purpose};
use cec_nam::{note::Opening, operation::Candidate, private::Payload};
use std::{
    fs,
    time::{Duration, Instant},
};

/// Owner-private exact retained bytes, never a public export or receipt.
pub(crate) struct Prepared {
    pub command: [u8; 16],
    pub native: Id,
    pub tx: Id,
    pub bytes: Vec<u8>,
    pub outputs: Vec<RetainedOutput>,
    pub request: api::ContributionRequest,
    pub approval: api::ContributionApproval,
}
impl Prepared {
    pub fn candidate(&self) -> Candidate {
        Candidate::decode(&self.bytes).unwrap()
    }
    pub fn openings(&self) -> Vec<Opening> {
        self.outputs
            .iter()
            .map(|o| Payload::decode(&o.payload).unwrap().opening.clone())
            .collect()
    }
    pub fn assert_same(&self, other: &Self) {
        assert_eq!(self.command, other.command);
        assert_eq!(self.native, other.native);
        assert_eq!(self.tx, other.tx);
        assert_eq!(self.bytes, other.bytes);
        assert!(self.outputs == other.outputs);
        assert!(self.request == other.request);
        assert!(self.approval == other.approval);
    }
}
pub(crate) struct TransferPrepared {
    pub command: [u8; 16],
    pub native: Id,
    pub tx: Id,
    pub bytes: Vec<u8>,
    pub outputs: Vec<RetainedOutput>,
    pub quote: api::Quote,
}
impl TransferPrepared {
    pub fn candidate(&self) -> Candidate {
        Candidate::decode(&self.bytes).unwrap()
    }
    pub fn openings(&self) -> Vec<Opening> {
        self.outputs
            .iter()
            .map(|o| Payload::decode(&o.payload).unwrap().opening.clone())
            .collect()
    }
    pub fn assert_same(&self, other: &Self) {
        assert_eq!(self.command, other.command);
        assert_eq!(self.native, other.native);
        assert_eq!(self.tx, other.tx);
        assert_eq!(self.bytes, other.bytes);
        assert!(self.outputs == other.outputs);
        assert!(self.quote == other.quote);
    }
}
fn crossed(policy: WalletAdmissionPolicy) -> WalletAdmissionPolicy {
    match policy {
        WalletAdmissionPolicy::NoExpiration => WalletAdmissionPolicy::ThroughHeight(1),
        WalletAdmissionPolicy::ThroughHeight(_) => WalletAdmissionPolicy::NoExpiration,
    }
}
impl Caller {
    /// Called only after real committed history advancement. The native
    /// inclusion verifier and actual authenticated frame opener own imports;
    /// no local signing result is itself a credit.
    pub fn complete_p4_self_outputs(&mut self, command: [u8; 16]) -> Vec<Id> {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&command)
            .unwrap()
            .unwrap();
        let open = PinnedWorker::pin(&self.workers.open.path, self.workers.open.sha256)
            .ok()
            .unwrap();
        self.wallet
            .pndr_complete_with_self_recipients(
                &mut self.view,
                &NativeCrypto::new(),
                operation.native_command,
                &open,
            )
            .unwrap()
    }
    /// Creation already imports all seed-owned public genesis allocations via
    /// stage_nam_genesis_notes and their exact authenticated append positions.
    /// This selects those rows and rechecks current eligibility; it imports no
    /// arbitrary opening and creates no monetary credit.
    pub fn genesis_funding(&mut self) -> Vec<Id> {
        let genesis = self.view.genesis_hash();
        self.wallet
            .store
            .nam_notes(None, 128)
            .unwrap()
            .into_iter()
            .filter(|note| note.origin == genesis)
            .map(|note| {
                self.wallet
                    .pndr_nam_eligible_data(&mut self.view, note.nullifier)
                    .unwrap();
                note.nullifier
            })
            .collect()
    }
    fn retain_p4_request(&self, command: [u8; 16], typed: &TypedRuntimeCommand) {
        let path = self
            .root
            .join(format!("p4-{}.request.json", hex::encode(command)));
        let bytes = serde_json::to_vec(typed).unwrap();
        if path.exists() {
            assert_eq!(fs::read(path).unwrap(), bytes);
        } else {
            private(&path, &bytes);
        }
    }
    fn p4_consent(&mut self, typed: &TypedRuntimeCommand, changed: &TypedRuntimeCommand) {
        let gate =
            InteractiveAuthority::new(self.view.genesis_hash(), false, self.view.selection_hash())
                .unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let grant = if let TypedRuntimeCommand::ContactPayment {
            operation: api::Command::Contribute { request, .. },
        } = typed
        {
            let terms = api::ContributionTerms {
                target_id_hex: hex::encode(
                    WalletV2::pndr_check_contribution_target(&mut self.view, request).unwrap(),
                ),
                added_fee_atoms: request.fee,
                profile_hex: hex::encode(self.view.context().profile),
            };
            let preview = gate
                .preview_contribution(&session, typed, terms.clone())
                .unwrap();
            gate.approve_contribution(&session, &preview, &terms)
                .unwrap()
        } else {
            let preview = gate.preview_runtime(&session, typed).unwrap();
            gate.approve_ordinary(&session, &preview).unwrap()
        };
        assert!(gate.check_runtime_grant(&grant, changed).is_err());
        gate.admit_runtime(Some(&grant), typed).unwrap();
        assert!(gate.admit_runtime(Some(&grant), typed).is_err());
    }
    fn p4_prove(&mut self, operation: &WorkflowOperation, begun: PndrBegin, deadline: Instant) {
        if let PndrBegin::Proof(mut intent) = begun {
            self.wallet.refresh_view(&mut self.view).unwrap();
            self.wallet
                .pndr_prepare_current_proof(&mut self.view, &mut intent, self.now, deadline)
                .unwrap();
            self.wallet
                .pndr_mark_owner_proof_dispatch(operation.command, operation.native_command)
                .unwrap();
            self.wallet.refresh_view(&mut self.view).unwrap();
            let started = Instant::now();
            let result = intent.prove_current(&NativeCrypto::new()).unwrap();
            println!(
                "B10_P4_OWNER_PROOF command={} job_seconds={:.6}",
                hex::encode(operation.command),
                started.elapsed().as_secs_f64()
            );
            self.wallet
                .pndr_commit_signed(&mut self.view, &NativeCrypto::new(), result)
                .unwrap();
        }
    }
    fn p4_seal(
        &mut self,
        native: Id,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
    ) {
        let outbox = self.wallet.store.pndr_outbox(&native).unwrap().unwrap();
        let seal = PinnedSealWorker::pin(&self.workers.seal.path, self.workers.seal.sha256)
            .ok()
            .unwrap();
        for (index, output) in outbox.outputs.iter().enumerate() {
            if self
                .wallet
                .store
                .pndr_frame(&native, index, Purpose::Delivery)
                .unwrap()
                .is_some()
            {
                continue;
            }
            let policy = if output.role == 1 {
                &recipients[output.leg.unwrap()]
            } else {
                sender
            };
            let frame = pndr_seal::seal(
                &seal,
                policy.delivery_key(),
                &output.payload,
                policy.context(),
                Duration::from_secs(30),
            )
            .ok()
            .unwrap();
            self.wallet
                .store
                .pndr_retain_frame(native, index, Purpose::Delivery, frame.frame())
                .unwrap();
        }
        self.wallet.refresh_view(&mut self.view).unwrap();
    }
    pub fn prepare_contribution(
        &mut self,
        command: [u8; 16],
        request: api::ContributionRequest,
        deadline: Instant,
    ) -> Prepared {
        let typed = TypedRuntimeCommand::ContactPayment {
            operation: api::Command::Contribute {
                command_id: hex::encode(command),
                request: request.clone(),
            },
        };
        self.retain_p4_request(command, &typed);
        let mut changed = request.clone();
        changed.admission = crossed(request.admission);
        self.p4_consent(
            &typed,
            &TypedRuntimeCommand::ContactPayment {
                operation: api::Command::Contribute {
                    command_id: hex::encode(command),
                    request: changed,
                },
            },
        );
        let (operation, _) = self
            .contact
            .confirm_contribution(
                &mut self.wallet,
                &mut self.view,
                &hex::encode(command),
                &request,
                self.now,
                None,
                None,
            )
            .unwrap();
        self.wallet.refresh_view(&mut self.view).unwrap();
        let sender = self
            .contact
            .contribution_policy(
                &mut self.wallet,
                &mut self.view,
                operation.contribution().unwrap(),
                self.now,
                None,
            )
            .unwrap();
        let begun = self
            .wallet
            .pndr_begin_contribution(&mut self.view, &operation, &sender, self.now)
            .unwrap();
        self.p4_prove(&operation, begun, deadline);
        self.p4_seal(operation.native_command, &[], &sender);
        self.lookup_contribution(command)
    }
    /// Exact lookup deliberately skips live target revalidation: authenticated
    /// terminality or elapsed height cannot rewrite the original owner approval.
    pub fn lookup_contribution(&mut self, command: [u8; 16]) -> Prepared {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&command)
            .unwrap()
            .unwrap();
        let approval = operation.contribution().unwrap().clone();
        let (same, fresh) = self
            .contact
            .confirm_contribution(
                &mut self.wallet,
                &mut self.view,
                &hex::encode(command),
                &approval.request,
                self.now,
                None,
                None,
            )
            .unwrap();
        assert!(!fresh);
        assert!(same == operation);
        let mut changed = approval.request.clone();
        changed.admission = crossed(changed.admission);
        assert!(
            self.contact
                .confirm_contribution(
                    &mut self.wallet,
                    &mut self.view,
                    &hex::encode(command),
                    &changed,
                    self.now,
                    None,
                    None,
                )
                .is_err()
        );
        let outbox = self
            .wallet
            .store
            .pndr_outbox(&operation.native_command)
            .unwrap()
            .unwrap();
        Prepared {
            command,
            native: operation.native_command,
            tx: outbox.tx,
            bytes: outbox.bytes.clone(),
            outputs: outbox.outputs.clone(),
            request: approval.request.clone(),
            approval,
        }
    }
    /// Actual ordinary owner command, suitable for the target or the later fresh
    /// spend of a normally retired uncharged input. Funding is selected by the
    /// existing wallet, so the parent asserts the resulting nullifier identity.
    pub fn prepare_transfer(
        &mut self,
        command: [u8; 16],
        legs: Vec<api::PaymentLeg>,
        fee: u64,
        admission: WalletAdmissionPolicy,
        deadline: Instant,
    ) -> TransferPrepared {
        let mut quote = self
            .contact
            .quote(&mut self.wallet, &self.view, &legs, fee, "", None, self.now)
            .unwrap();
        quote.admission = Some(admission);
        quote.quote_id = digest_quote(&quote).unwrap();
        let typed = TypedRuntimeCommand::ContactPayment {
            operation: api::Command::Confirm {
                command_id: hex::encode(command),
                quote: quote.clone(),
            },
        };
        self.retain_p4_request(command, &typed);
        let mut changed = quote.clone();
        changed.admission = Some(crossed(admission));
        changed.quote_id = digest_quote(&changed).unwrap();
        self.p4_consent(
            &typed,
            &TypedRuntimeCommand::ContactPayment {
                operation: api::Command::Confirm {
                    command_id: hex::encode(command),
                    quote: changed,
                },
            },
        );
        let (operation, _) = self
            .contact
            .confirm(
                &mut self.wallet,
                &self.view,
                &hex::encode(command),
                &quote,
                self.now,
            )
            .unwrap();
        self.wallet.refresh_view(&mut self.view).unwrap();
        let (recipients, sender) = self
            .contact
            .revalidate_current_policy(&mut self.wallet, &self.view, &quote, self.now)
            .unwrap();
        let begun = self
            .contact
            .begin_confirmed(&mut self.wallet, &mut self.view, &operation, self.now)
            .unwrap();
        self.p4_prove(&operation, begun, deadline);
        self.p4_seal(operation.native_command, &recipients, &sender);
        self.lookup_transfer(command)
    }
    pub fn lookup_transfer(&mut self, command: [u8; 16]) -> TransferPrepared {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&command)
            .unwrap()
            .unwrap();
        let quote = operation.payment_quote().unwrap().clone();
        let (same, fresh) = self
            .contact
            .confirm(
                &mut self.wallet,
                &self.view,
                &hex::encode(command),
                &quote,
                self.now,
            )
            .unwrap();
        assert!(!fresh);
        assert!(same == operation);
        let mut changed = quote.clone();
        changed.admission = Some(crossed(quote.admission.unwrap()));
        changed.quote_id = digest_quote(&changed).unwrap();
        assert!(
            self.contact
                .confirm(
                    &mut self.wallet,
                    &self.view,
                    &hex::encode(command),
                    &changed,
                    self.now,
                )
                .is_err()
        );
        let outbox = self
            .wallet
            .store
            .pndr_outbox(&operation.native_command)
            .unwrap()
            .unwrap();
        TransferPrepared {
            command,
            native: operation.native_command,
            tx: outbox.tx,
            bytes: outbox.bytes.clone(),
            outputs: outbox.outputs.clone(),
            quote,
        }
    }
}
