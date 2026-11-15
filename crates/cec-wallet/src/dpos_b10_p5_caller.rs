//! Bounded native-only caller adapter through shared production owner dispatch.
//! Signed terms and encrypted handoff are real; no external or provider success
//! is inferred from this local retained-frame boundary.
pub(crate) use crate::dpos_b10_p3_caller::{Caller, History, Role, Workers};
use crate::{
    Id, WalletAdmissionPolicy,
    dpos_b10_p3_caller::private,
    interactive_authority::InteractiveAuthority,
    pndr_api as api,
    pndr_envelope::PinnedWorker,
    pndr_request_worker::{PinnedRequestWorker, RequestEnvelopeContext},
    pndr_seal::{self, PinnedSealWorker},
    runtime_ipc::TypedRuntimeCommand,
    swap_owner::{self, Command},
    wallet_store::{
        pndr_send_store::RetainedOutput,
        pndr_workflow_store::WorkflowOperation,
        swap_owner_store::{ApprovalData, TradeData},
    },
    wallet_v2::pndr_send::PndrBegin,
};
use cec_crypto::{
    NativeCrypto,
    pndr_contacts::{ContactPublicKey, OwnerRecoveryMaterial},
    pndr_nd1::{self as nd1, Purpose},
};
use cec_nam::{note::Opening, operation::Candidate, private::Payload};
use cec_swap_core::nam_terms::*;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

pub(crate) struct Prepared {
    pub command: [u8; 16],
    pub native: Id,
    pub tx: Id,
    pub bytes: Vec<u8>,
    pub outputs: Vec<RetainedOutput>,
    pub trade: Id,
}
impl Prepared {
    pub fn candidate(&self) -> Candidate {
        Candidate::decode(&self.bytes).unwrap()
    }
    pub fn openings(&self) -> Vec<Opening> {
        self.outputs
            .iter()
            .filter(|o| o.role != 3)
            .map(|o| Payload::decode(&o.payload).unwrap().opening.clone())
            .collect()
    }
    pub fn assert_same(&self, other: &Self) {
        assert_eq!(
            (self.command, self.native, self.tx, self.trade),
            (other.command, other.native, other.tx, other.trade)
        );
        assert_eq!(self.bytes, other.bytes);
        assert!(self.outputs == other.outputs);
    }
}
fn escrow_worker(caller: &Caller) -> PinnedRequestWorker {
    let roles: serde_json::Value = serde_json::from_slice(
        &fs::read(
            caller
                .root
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("worker-roles.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let role = &roles["pndr-payment-request-worker"];
    PinnedRequestWorker::pin(
        std::path::Path::new(role["path"].as_str().unwrap()),
        hex::decode(role["sha256"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .ok()
    .unwrap()
}
// Exact-command continuation reuses the original durable custody. Missing
// files are provisioned once; malformed or inaccessible retained files refuse.
fn retained_signing_key(path: &Path) -> SigningKey {
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(mut file) => {
            let metadata = file.metadata().expect("retained signing seed metadata");
            assert!(
                metadata.is_file()
                    && metadata.len() == 32
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o077 == 0,
                "invalid retained signing seed"
            );
            file.read_exact(seed.as_mut())
                .expect("retained signing seed read");
            assert_eq!(
                file.read(&mut [0; 1])
                    .expect("retained signing seed length"),
                0
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            OsRng.fill_bytes(seed.as_mut());
            private(path, seed.as_ref());
        }
        Err(_) => panic!("retained signing seed unavailable"),
    }
    SigningKey::from_bytes(&seed)
}

fn crossed(policy: WalletAdmissionPolicy) -> WalletAdmissionPolicy {
    match policy {
        WalletAdmissionPolicy::NoExpiration => WalletAdmissionPolicy::ThroughHeight(1),
        WalletAdmissionPolicy::ThroughHeight(_) => WalletAdmissionPolicy::NoExpiration,
    }
}
impl Caller {
    fn p5_trust_peer(&mut self, peer: &Caller) {
        if self
            .wallet
            .store
            .pndr_workflow_contact(&peer.contact.own_root)
            .unwrap()
            .is_some()
        {
            return;
        }
        let bundle = fs::read(peer.root.join("contact-1-bundle")).unwrap();
        let typed = TypedRuntimeCommand::ContactPayment {
            operation: api::Command::VerifyContact {
                root_hex: peer.receive_root_hex(),
                label: "P5 explicit native-only participant".into(),
                history_b64: vec![cec_api::encode(&bundle)],
            },
        };
        let gate =
            InteractiveAuthority::new(self.view.genesis_hash(), false, self.view.selection_hash())
                .unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let preview = gate.preview_runtime(&session, &typed).unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        gate.admit_runtime(Some(&grant), &typed).unwrap();
        self.contact
            .verify_contact(
                &mut self.wallet,
                &peer.receive_root_hex(),
                "P5 explicit native-only participant",
                &[cec_api::encode(&bundle)],
                self.now,
            )
            .unwrap();
        self.wallet.refresh_view(&mut self.view).unwrap();
    }
    fn p5_dispatch(&mut self, command: &Command) -> WorkflowOperation {
        let typed = TypedRuntimeCommand::Swap {
            operation: command.clone(),
        };
        let gate =
            InteractiveAuthority::new(self.view.genesis_hash(), false, self.view.selection_hash())
                .unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let preview = gate.preview_runtime(&session, &typed).unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        let local: [u8; 16] = hex::decode(command.command_id().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let native = swap_owner::native_command_id(&self.contact, &local);
        let before = self.wallet.store.pndr_workflow_operation(&local).unwrap();
        let had_outbox = self
            .wallet
            .store
            .pndr_outbox(&native)
            .unwrap()
            .map(|r| r.tx);
        let had_exposure = self.wallet.store.swap_exposed(&native).unwrap();
        // Actual production entrypoint refuses missing, foreign and stale grants
        // before retaining any operation or candidate/preimage release.
        assert!(
            swap_owner::dispatch_native(
                &mut self.wallet,
                &mut self.view,
                &self.contact,
                &gate,
                None,
                command,
                self.now
            )
            .is_err()
        );
        let foreign =
            InteractiveAuthority::new(self.view.genesis_hash(), false, self.view.selection_hash())
                .unwrap();
        assert!(
            swap_owner::dispatch_native(
                &mut self.wallet,
                &mut self.view,
                &self.contact,
                &foreign,
                Some(&grant),
                command,
                self.now
            )
            .is_err()
        );
        let stale =
            InteractiveAuthority::new(self.view.genesis_hash(), false, self.view.selection_hash())
                .unwrap();
        let ss = stale
            .open_session_if(&stale.authentication_stamp().unwrap())
            .unwrap();
        let sp = stale.preview_runtime(&ss, &typed).unwrap();
        let sg = stale.approve_ordinary(&ss, &sp).unwrap();
        stale.admit_runtime(Some(&sg), &typed).unwrap();
        assert!(
            swap_owner::dispatch_native(
                &mut self.wallet,
                &mut self.view,
                &self.contact,
                &stale,
                Some(&sg),
                command,
                self.now
            )
            .is_err()
        );
        if command.admission().is_some() {
            let mut changed = command.clone();
            match &mut changed {
                Command::Fund { admission, .. }
                | Command::Claim { admission, .. }
                | Command::Refund { admission, .. }
                | Command::ProtectiveClaim { admission, .. } => {
                    *admission = Some(crossed(admission.unwrap()))
                }
                _ => {}
            }
            assert!(
                gate.check_runtime_grant(&grant, &TypedRuntimeCommand::Swap { operation: changed })
                    .is_err()
            );
        }
        assert!(self.wallet.store.pndr_workflow_operation(&local).unwrap() == before);
        assert_eq!(
            self.wallet
                .store
                .pndr_outbox(&native)
                .unwrap()
                .map(|r| r.tx),
            had_outbox
        );
        assert_eq!(
            self.wallet.store.swap_exposed(&native).unwrap(),
            had_exposure
        );
        let operation = swap_owner::dispatch_native(
            &mut self.wallet,
            &mut self.view,
            &self.contact,
            &gate,
            Some(&grant),
            command,
            self.now,
        )
        .unwrap();
        assert!(
            swap_owner::dispatch_native(
                &mut self.wallet,
                &mut self.view,
                &self.contact,
                &gate,
                Some(&grant),
                command,
                self.now
            )
            .is_err()
        );
        self.wallet.refresh_view(&mut self.view).unwrap();
        operation
    }
    fn p5_finish_preparation(
        &mut self,
        operation: &WorkflowOperation,
        deadline: Instant,
    ) -> Prepared {
        let approval = operation.swap().unwrap();
        let (recipients, sender) = self
            .contact
            .revalidate_swap_policy(&mut self.wallet, &self.view, &approval.delivery, self.now)
            .unwrap();
        let begun = self
            .wallet
            .pndr_begin_swap(&mut self.view, operation, &recipients, &sender, self.now)
            .unwrap();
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
                "B10_P5_OWNER_PROOF command={} job_seconds={:.6}",
                hex::encode(operation.command),
                started.elapsed().as_secs_f64()
            );
            self.wallet
                .pndr_commit_signed(&mut self.view, &NativeCrypto::new(), result)
                .unwrap();
        }
        let outbox = self
            .wallet
            .store
            .pndr_outbox(&operation.native_command)
            .unwrap()
            .unwrap();
        let seal = PinnedSealWorker::pin(&self.workers.seal.path, self.workers.seal.sha256)
            .ok()
            .unwrap();
        for (index, output) in outbox.outputs.iter().enumerate() {
            if self
                .wallet
                .store
                .pndr_frame(&operation.native_command, index, Purpose::Delivery)
                .unwrap()
                .is_some()
            {
                continue;
            }
            let policy = if matches!(output.role, 1 | 3) {
                &recipients[output.leg.unwrap()]
            } else {
                &sender
            };
            let frame = if output.role == 3 {
                let package =
                    cec_crypto::pndr_escrow::ParticipantPackage::decode(&output.payload).unwrap();
                let expectation = crate::pndr_escrow::ParticipantExpectation {
                    intent: package.opening().intent(),
                    commitment: package.commitment(),
                    consumption: package.consumption(),
                    candidate: outbox.tx,
                    output_index: index as u16,
                    association: package.association(),
                };
                let authority = OwnerRecoveryMaterial::from_owner_recovery_bytes(
                    fs::read(self.root.join("contact-1-issuer"))
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                crate::pndr_escrow::seal(
                    &escrow_worker(self),
                    &authority,
                    &package,
                    &expectation,
                    policy.delivery_key().try_into().unwrap(),
                    &RequestEnvelopeContext {
                        context: self.contact.context.clone(),
                        requester: ContactPublicKey::parse(self.contact.own_root).unwrap(),
                        payer: ContactPublicKey::parse(policy.root()).unwrap(),
                        delivery_generation: package.association().generation,
                    },
                    Duration::from_secs(30),
                )
                .ok()
                .unwrap()
                .to_vec()
            } else {
                pndr_seal::seal(
                    &seal,
                    policy.delivery_key(),
                    &output.payload,
                    policy.context(),
                    Duration::from_secs(30),
                )
                .ok()
                .unwrap()
                .frame()
                .to_vec()
            };
            self.wallet
                .store
                .pndr_retain_frame(operation.native_command, index, Purpose::Delivery, &frame)
                .unwrap();
        }
        self.wallet.refresh_view(&mut self.view).unwrap();
        self.lookup_p5_swap(operation.command)
    }
    pub fn prepare_p5_fund(
        &mut self,
        command: [u8; 16],
        claimant: &mut Caller,
        principal: u64,
        preimage: Id,
        refund_after: u64,
        admission: WalletAdmissionPolicy,
        deadline: Instant,
    ) -> Prepared {
        self.p5_trust_peer(claimant);
        claimant.p5_trust_peer(self);
        let native = retained_signing_key(
            &self
                .root
                .join(format!("p5-{}-native-signing", hex::encode(command))),
        );
        let external = retained_signing_key(
            &claimant
                .root
                .join(format!("p5-{}-external-signing", hex::encode(command))),
        );
        let actual = swap_owner::native_context(&self.view).unwrap();
        assert_eq!(actual, swap_owner::native_context(&claimant.view).unwrap());
        // This unsigned native-only fixture budgets the extra 12-second
        // admission round in native_claim (1 + 12). At native refund280:
        // earliest278 > external256 + lag1 + resolution1 + observation1
        // + claim13 + recovery1 + safety1 = 274; reveal cutoff is252.
        let external_refund = refund_after.checked_sub(24).unwrap();
        let terms = Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: actual.clone(),
            native_asset: cec_nam::note::NATIVE,
            native_atoms: principal,
            external: External::Evm {
                chain_id: 31337,
                genesis: [91; 32],
                asset: EvmAsset::NativeCoin {},
                escrow: [92; 20],
                escrow_code_hash: [93; 32],
                template: [94; 32],
            },
            external_atoms: 1,
            external_minimum: 1,
            native_identity: native.verifying_key().to_bytes(),
            external_identity: external.verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: claimant.wallet.nam_owner().unwrap().bytes(),
                native_refund: self.wallet.nam_owner().unwrap().bytes(),
                external_claim: ExternalDestination::EvmAddress([95; 20]),
                external_refund: ExternalDestination::EvmAddress([96; 20]),
            },
            fees: Fees {
                native_funding: NativeFee {
                    ceiling: 2,
                    payer: cec_swap_core::nam_terms::Role::NativeContributor,
                },
                native_claim: NativeFee {
                    ceiling: 0,
                    payer: cec_swap_core::nam_terms::Role::ExternalContributor,
                },
                native_refund: NativeFee {
                    ceiling: 0,
                    payer: cec_swap_core::nam_terms::Role::NativeContributor,
                },
                external_funding: ExternalFee {
                    ceiling: 1,
                    payer: cec_swap_core::nam_terms::Role::ExternalContributor,
                },
                external_claim: ExternalFee {
                    ceiling: 1,
                    payer: cec_swap_core::nam_terms::Role::NativeContributor,
                },
                external_refund: ExternalFee {
                    ceiling: 1,
                    payer: cec_swap_core::nam_terms::Role::ExternalContributor,
                },
                external_withdrawal: ExternalFee {
                    // Required NativeCoin metadata; P5 has no external effects.
                    ceiling: 1,
                    payer: cec_swap_core::nam_terms::Role::NativeContributor,
                },
            },
            timing: Timing {
                quote_expiry: external_refund - 5,
                last_new_exposure: external_refund - 5,
                native_refund: refund_after,
                external_refund,
                native_clock_lag: 1,
                external_clock_lag: 1,
                clock_uncertainty: 1,
                max_observation_age: 1,
                external_resolution: 1,
                secret_observation: 1,
                native_claim: 13,
                native_recovery: 1,
                external_claim: 1,
                safety_margin: 1,
            },
            hashlock: Sha256::digest(preimage).into(),
            nonce: Sha256::digest(
                [
                    command.as_slice(),
                    self.wallet.nam_owner().unwrap().bytes().as_slice(),
                ]
                .concat(),
            )
            .into(),
            execution_policy: [97; 32],
            finality_policy: [98; 32],
            asset_behavior_policy: [99; 32],
        };
        let ne = ExpectedTerms::new(
            &terms,
            cec_swap_core::nam_terms::Role::NativeContributor,
            native.verifying_key().to_bytes(),
        )
        .unwrap();
        let ee = ExpectedTerms::new(
            &terms,
            cec_swap_core::nam_terms::Role::ExternalContributor,
            external.verifying_key().to_bytes(),
        )
        .unwrap();
        let signed = SignedOffer::create(terms, &native, &ne, self.now)
            .unwrap()
            .countersign(&external, &ee, self.now)
            .unwrap();
        let fa = ApprovalData::approved(
            &signed,
            &ne,
            &actual,
            self.wallet.nam_owner().unwrap().bytes(),
            self.now,
        )
        .unwrap();
        let ca = ApprovalData::approved(
            &signed,
            &ee,
            &actual,
            claimant.wallet.nam_owner().unwrap().bytes(),
            claimant.now,
        )
        .unwrap();
        self.wallet.store.retain_swap_approval(&fa).unwrap();
        claimant.wallet.store.retain_swap_approval(&ca).unwrap();
        self.wallet.refresh_view(&mut self.view).unwrap();
        claimant.wallet.refresh_view(&mut claimant.view).unwrap();
        let operation = self.p5_dispatch(&Command::Fund {
            admission: Some(admission),
            command_id: hex::encode(command),
            approval_id_hex: hex::encode(fa.id),
            claimant_root_hex: claimant.receive_root_hex(),
            fee: 2,
        });
        self.p5_finish_preparation(&operation, deadline)
    }
    pub fn import_p5_funding(&mut self, funder: &mut Caller, funded: &Prepared) {
        let output = &funded.outputs[0];
        assert_eq!(output.role, 3);
        let package = cec_crypto::pndr_escrow::ParticipantPackage::decode(&output.payload).unwrap();
        let approval = self
            .wallet
            .store
            .swap_approval(&package.opening().intent().digest().unwrap())
            .unwrap();
        let frame = funder
            .wallet
            .store
            .pndr_frame(&funded.native, 0, Purpose::Delivery)
            .unwrap()
            .unwrap();
        let seed: [u8; 32] = fs::read(self.root.join("contact-1-delivery")).unwrap()[..32]
            .try_into()
            .unwrap();
        let authenticated = crate::pndr_escrow::open_authenticated_for_approved_participant(
            &escrow_worker(self),
            &seed,
            &frame,
            package.opening().intent(),
            package.association(),
            &RequestEnvelopeContext {
                context: self.contact.context.clone(),
                requester: ContactPublicKey::parse(funder.contact.own_root).unwrap(),
                payer: ContactPublicKey::parse(self.contact.own_root).unwrap(),
                delivery_generation: package.association().generation,
            },
            Duration::from_secs(30),
        )
        .ok()
        .unwrap();
        let trade = TradeData::from_approval(
            &approval,
            authenticated.package().opening(),
            &swap_owner::native_context(&self.view).unwrap(),
            self.wallet.nam_owner().unwrap().bytes(),
        )
        .unwrap();
        assert_eq!(trade.id, funded.trade);
        let mut funding = None;
        for i in 0..self.view.payment_count() {
            let row = self.view.payment(i).unwrap();
            if row.tx == funded.tx {
                funding = Some(row);
                break;
            }
        }
        self.wallet
            .store
            .retain_swap_handoff(
                &trade,
                &frame,
                &funding.unwrap(),
                authenticated.package(),
                authenticated.signature(),
                funder.contact.own_root,
            )
            .unwrap();
        self.wallet.refresh_view(&mut self.view).unwrap();
    }
    pub fn prepare_p5_resolution(
        &mut self,
        command: [u8; 16],
        trade: Id,
        claim: bool,
        preimage: Option<Id>,
        admission: WalletAdmissionPolicy,
        deadline: Instant,
    ) -> Prepared {
        let command = if claim {
            Command::Claim {
                admission: Some(admission),
                command_id: hex::encode(command),
                trade_id_hex: hex::encode(trade),
                fee: 0,
                preimage_hex: hex::encode(preimage.unwrap()),
                native_only_test: false,
            }
        } else {
            Command::Refund {
                admission: Some(admission),
                command_id: hex::encode(command),
                trade_id_hex: hex::encode(trade),
                fee: 0,
            }
        };
        let operation = self.p5_dispatch(&command);
        self.p5_finish_preparation(&operation, deadline)
    }
    pub fn continue_p5_swap(&mut self, command: [u8; 16]) -> Prepared {
        let before = self.lookup_p5_swap(command);
        let operation = self.p5_dispatch(&Command::Continue {
            command_id: hex::encode(command),
        });
        assert_eq!(operation.native_command, before.native);
        let after = self.lookup_p5_swap(command);
        before.assert_same(&after);
        after
    }
    pub fn lookup_p5_swap(&mut self, command: [u8; 16]) -> Prepared {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&command)
            .unwrap()
            .unwrap();
        let approval = operation.swap().unwrap();
        let outbox = self
            .wallet
            .store
            .pndr_outbox(&operation.native_command)
            .unwrap()
            .unwrap();
        let request = self
            .wallet
            .store
            .pndr_send_request(&operation.native_command)
            .unwrap()
            .unwrap();
        assert_eq!(approval.admission, request.admission);
        assert_eq!(request.admission, request.swap.as_ref().unwrap().admission);
        Prepared {
            command,
            native: operation.native_command,
            tx: outbox.tx,
            bytes: outbox.bytes.clone(),
            outputs: outbox.outputs.clone(),
            trade: approval.trade,
        }
    }
    pub fn release_p5_swap<T>(
        &mut self,
        command: [u8; 16],
        emit: impl FnOnce(&[u8]) -> crate::Result<T>,
    ) -> crate::Result<T> {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&command)?
            .ok_or(crate::WalletError::UnknownOperation)?;
        if operation.swap().is_some_and(|s| s.branch == 2)
            && !self
                .wallet
                .store
                .swap_admission_exposed(operation.native_command)?
        {
            let before = self.lookup_p5_swap(command);
            for mutation in 0..3 {
                let mut wrong = operation.clone();
                if mutation == 0 {
                    wrong.command[0] ^= 0x80;
                } else if mutation == 1 {
                    wrong.native_command[0] ^= 0x80;
                } else if let crate::wallet_store::pndr_workflow_store::WorkflowIntent::Swap(s) =
                    &mut wrong.intent
                {
                    s.admission = Some(crossed(s.admission.unwrap()));
                    s.delivery.admission = s.admission;
                }
                let mut emitted = false;
                let result = self.wallet.pndr_release_native_swap_admission(
                    &mut self.view,
                    &wrong,
                    self.now,
                    |_| {
                        emitted = true;
                        Ok(())
                    },
                );
                assert!(result.is_err());
                assert!(!emitted);
                assert!(
                    !self
                        .wallet
                        .store
                        .swap_admission_exposed(operation.native_command)?
                );
                before.assert_same(&self.lookup_p5_swap(command));
            }
        }
        self.wallet
            .pndr_release_native_swap_admission(&mut self.view, &operation, self.now, emit)
    }
    pub fn submit_p5_swap(
        &mut self,
        command: [u8; 16],
        submit: impl FnOnce(cec_api::Request) -> crate::Result<cec_api::Response>,
    ) -> crate::Result<cec_api::Response> {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&command)?
            .ok_or(crate::WalletError::UnknownOperation)?;
        self.wallet
            .pndr_submit_native_swap(&mut self.view, &operation, self.now, submit)
    }
    pub fn complete_p5_swap(&mut self, command: [u8; 16]) -> Vec<Id> {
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
}
