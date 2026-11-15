//! P3 signed-offline caller fixture. This exercises semantic consent, checked
//! contacts and the real encrypted supply producer. It stops at the retained
//! signed outbox: no protection, publication or provider success is asserted.
use crate::{
    Id, NamAuthorityPurpose,
    interactive_authority::InteractiveAuthority,
    pndr_api as api,
    pndr_contact_runtime::ContactRuntime,
    pndr_envelope::{DeliveryGrant, PinnedWorker},
    pndr_import_history::{self, HistoryPaths},
    pndr_seal::{self, PinnedSealWorker},
    pndr_send_contact::PinnedContactWorker,
    runtime_ipc::TypedRuntimeCommand,
    wallet_store::{pndr_recovery, pndr_send_store::RetainedOutput},
    wallet_v2::{WalletV2, pndr_send::PndrBegin},
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_crypto::{
    NativeCrypto,
    pndr_contacts::{ContactIssuer, RequestContext},
    pndr_nd1::{self as nd1, Association, Context, KeyPurpose, Purpose},
};
use cec_nam::{note::Opening, operation::Candidate, private::Payload};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct Role {
    pub path: PathBuf,
    pub sha256: Id,
}
#[derive(Clone)]
pub(crate) struct Workers {
    pub fixture: Role,
    pub contact: Role,
    pub seal: Role,
    pub open: Role,
}
pub(crate) struct History<'a> {
    pub helper: &'a Path,
    pub engine_genesis: &'a Path,
    pub blocks: &'a Path,
}
impl History<'_> {
    fn paths<'a>(&'a self, pages: &'a Path) -> HistoryPaths<'a> {
        HistoryPaths {
            helper: self.helper,
            engine_genesis: self.engine_genesis,
            blocks: self.blocks,
            pages,
        }
    }
}

/// Owner-private result, never a public export. Exact payload bytes and the
/// candidate are read back from the ordinary encrypted outbox.
pub(crate) struct Prepared {
    pub command: [u8; 16],
    pub native: Id,
    pub tx: Id,
    pub bytes: Vec<u8>,
    pub outputs: Vec<RetainedOutput>,
    pub request: api::SupplyRequest,
    pub approval: api::SupplyApproval,
}
impl Prepared {
    pub fn candidate(&self) -> Candidate {
        Candidate::decode(&self.bytes).unwrap()
    }
    pub fn openings(&self) -> Vec<Opening> {
        self.outputs
            .iter()
            .map(|output| Payload::decode(&output.payload).unwrap().opening.clone())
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

pub(crate) struct Caller {
    pub wallet: WalletV2,
    pub view: VerifiedIncremental,
    pub(crate) root: PathBuf,
    pub(crate) workers: Workers,
    pub(crate) contact: ContactRuntime,
    pub(crate) now: u64,
}
pub(crate) fn private(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn context(view: &VerifiedIncremental, role: u8) -> Context {
    let c = view.context();
    Context::new(
        c.network,
        c.config,
        c.profile,
        view.genesis_hash(),
        Purpose::Delivery,
        role,
        1,
    )
    .unwrap()
}
fn contact_runtime(view: &VerifiedIncremental, roots: [Id; 2], role: &Role) -> ContactRuntime {
    let c = view.context();
    ContactRuntime {
        own_root: roots[0],
        change_root: roots[1],
        context: RequestContext {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: view.genesis_hash(),
        },
        worker: PinnedContactWorker::pin(&role.path, role.sha256).unwrap(),
    }
}
fn crossed_policy(request: &api::SupplyRequest) -> api::SupplyRequest {
    let mut changed = request.clone();
    let admission = match &mut changed {
        api::SupplyRequest::Register { admission, .. }
        | api::SupplyRequest::Mint { admission, .. }
        | api::SupplyRequest::Burn { admission, .. }
        | api::SupplyRequest::Rotate { admission, .. } => admission,
    };
    *admission = match admission {
        crate::WalletAdmissionPolicy::NoExpiration => {
            crate::WalletAdmissionPolicy::ThroughHeight(1)
        }
        crate::WalletAdmissionPolicy::ThroughHeight(_) => {
            crate::WalletAdmissionPolicy::NoExpiration
        }
    };
    changed
}
impl Caller {
    /// All supplied role digests must already belong to the parent's reviewed
    /// source/role selection. This method never discovers trusted hashes.
    pub fn create(
        root: &Path,
        genesis: &ApplicationGenesis,
        history: &History<'_>,
        workers: Workers,
        seed: [u8; 32],
        admission_seed: [u8; 32],
        issuer_seed: [u8; 32],
        height: u64,
        now: u64,
        until: u64,
    ) -> Self {
        fs::DirBuilder::new().mode(0o700).create(root).unwrap();
        // Fresh test-only custody is durable before any corresponding use.
        private(&root.join("wallet-seed"), &seed);
        private(&root.join("admission-seed"), &admission_seed);
        private(&root.join("issuer-seed"), &issuer_seed);
        let pages = root.join("public-pages");
        let (mut wallet, mut view) = pndr_import_history::create_fresh_local_network_until(
            &root.join("wallet"),
            &root.join("keyring"),
            Zeroizing::new(seed),
            genesis,
            &history.paths(&pages),
            height,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
        wallet
            .provision_nam_authority(NamAuthorityPurpose::Admission, admission_seed)
            .unwrap();
        wallet
            .provision_nam_authority(NamAuthorityPurpose::Issuer, issuer_seed)
            .unwrap();
        wallet.refresh_view(&mut view).unwrap();
        let fixture = PinnedSealWorker::pin(&workers.fixture.path, workers.fixture.sha256)
            .ok()
            .unwrap();
        let contact_worker =
            PinnedContactWorker::pin(&workers.contact.path, workers.contact.sha256).unwrap();
        let original = pndr_recovery::joint_enrollment(&mut wallet.store).unwrap();
        let mut roots = Vec::new();
        for role in [1, 2] {
            let issuer = ContactIssuer::generate().unwrap();
            private(
                &root.join(format!("contact-{role}-issuer")),
                issuer.export_owner_recovery().owner_recovery_bytes(),
            );
            let delivery =
                pndr_seal::exchange_bounded(&fixture, b"PNDRNAMF\x01\x01", Duration::from_secs(10))
                    .ok()
                    .unwrap();
            let recovery =
                pndr_seal::exchange_bounded(&fixture, b"PNDRNAMF\x01\x01", Duration::from_secs(10))
                    .ok()
                    .unwrap();
            assert_eq!(delivery.len(), 1248);
            assert_eq!(recovery.len(), 1248);
            private(&root.join(format!("contact-{role}-delivery")), &delivery);
            private(&root.join(format!("contact-{role}-recovery")), &recovery);
            let c = context(&view, role);
            let association = Association {
                recipient: wallet.nam_owner().unwrap().bytes(),
                delivery_key: nd1::key_id(&delivery[32..]).unwrap(),
                recovery_key: nd1::key_id(&recovery[32..]).unwrap(),
                generation: 1,
                purpose: KeyPurpose::Delivery,
            };
            wallet
                .pndr_enroll_delivery(
                    &mut view,
                    &DeliveryGrant::new(delivery[..32].try_into().unwrap(), c.clone(), association),
                )
                .unwrap();
            // These context-only component references assert no actual provider
            // enrollment or protection. No publication path consumes them here.
            let reference = |label: &[u8]| -> Id {
                Sha256::digest(
                    [
                        b"CEC-B10-P3-OFFLINE-CONTACT".as_slice(),
                        &c.encode()[..],
                        label,
                    ]
                    .concat(),
                )
                .into()
            };
            let raw = crate::pndr_owner_setup::receiving_bundle(
                &original,
                &seed,
                &issuer,
                role,
                &delivery[32..],
                &recovery[32..],
                reference(b"locator"),
                crate::pndr_send_protection::EnrolledContactReferences {
                    directory: reference(b"directory"),
                    arrangement: reference(b"arrangement"),
                    policy: reference(b"policy"),
                },
                now,
                until,
            )
            .unwrap();
            private(&root.join(format!("contact-{role}-bundle")), &raw);
            let contact_root = issuer.public_key().contact_exchange_bytes();
            wallet
                .pndr_check_contact_history(&contact_worker, contact_root, &c, &[raw], now)
                .unwrap();
            wallet.refresh_view(&mut view).unwrap();
            roots.push(contact_root);
        }
        let roots: [Id; 2] = roots.try_into().unwrap();
        private(&root.join("contact-roots"), &roots.concat());
        let contact = contact_runtime(&view, roots, &workers.contact);
        let mut caller = Self {
            wallet,
            view,
            root: root.into(),
            workers,
            contact,
            now,
        };
        caller.finish_self_contact();
        caller
    }
    /// Synthetic self-contact setup is explicit owner trust, separate from
    /// cryptographic history authentication. Reentry finishes only a missing
    /// trust event from the exact original signed bundle and existing keys.
    fn finish_self_contact(&mut self) {
        if self
            .wallet
            .store
            .pndr_workflow_contact(&self.contact.own_root)
            .unwrap()
            .is_some()
        {
            return;
        }
        let root_hex = self.receive_root_hex();
        let history_b64 = vec![cec_api::encode(
            &fs::read(self.root.join("contact-1-bundle")).unwrap(),
        )];
        let label = "P3 explicit synthetic self-contact";
        let typed = TypedRuntimeCommand::ContactPayment {
            operation: api::Command::VerifyContact {
                root_hex: root_hex.clone(),
                label: label.into(),
                history_b64: history_b64.clone(),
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
            .verify_contact(&mut self.wallet, &root_hex, label, &history_b64, self.now)
            .unwrap();
        self.wallet.refresh_view(&mut self.view).unwrap();
    }
    pub fn receive_root_hex(&self) -> String {
        hex::encode(self.contact.own_root)
    }
    pub fn advance(&mut self, genesis: &ApplicationGenesis, history: &History<'_>, height: u64) {
        self.view = pndr_import_history::advance_until(
            &mut self.wallet,
            genesis,
            &history.paths(&self.root.join("public-pages")),
            height,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    }
    pub fn prepare_supply(
        &mut self,
        command: [u8; 16],
        request: api::SupplyRequest,
        deadline: Instant,
    ) -> Prepared {
        let preparation_started = Instant::now();
        let typed = TypedRuntimeCommand::ContactPayment {
            operation: api::Command::Supply {
                command_id: hex::encode(command),
                request: request.clone(),
            },
        };
        let request_path = self
            .root
            .join(format!("supply-{}.request.json", hex::encode(command)));
        let request_bytes = serde_json::to_vec(&typed).unwrap();
        if request_path.exists() {
            assert_eq!(fs::read(&request_path).unwrap(), request_bytes);
        } else {
            private(&request_path, &request_bytes);
        }
        // Explicit unprotected local ceremony is sufficient for ordinary supply
        // consent. The encrypted wallet separately owns signing authority.
        let gate =
            InteractiveAuthority::new(self.view.genesis_hash(), false, self.view.selection_hash())
                .unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let preview = gate.preview_runtime(&session, &typed).unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        let crossed = TypedRuntimeCommand::ContactPayment {
            operation: api::Command::Supply {
                command_id: hex::encode(command),
                request: crossed_policy(&request),
            },
        };
        assert!(gate.check_runtime_grant(&grant, &crossed).is_err());
        gate.admit_runtime(Some(&grant), &typed).unwrap();
        assert!(gate.admit_runtime(Some(&grant), &typed).is_err());
        // Same preflights and current handler composition as the owner actor.
        if self
            .wallet
            .store
            .pndr_workflow_operation(&command)
            .unwrap()
            .is_none()
        {
            self.wallet
                .pndr_preflight_supply_funding(&mut self.view, &request)
                .unwrap();
        }
        let (operation, _) = self
            .contact
            .confirm_supply(
                &mut self.wallet,
                &self.view,
                &hex::encode(command),
                &request,
                self.now,
            )
            .unwrap();
        // Confirmation commits private approval/sequence rows. Rebase the
        // protected read lease before asking current registry/policy owners.
        self.wallet.refresh_view(&mut self.view).unwrap();
        let approval = operation.supply().unwrap();
        let (recipients, sender) = self
            .contact
            .supply_policies(&mut self.wallet, &self.view, approval, self.now)
            .unwrap();
        match self
            .wallet
            .pndr_begin_supply(&mut self.view, &operation, &recipients, &sender, self.now)
            .unwrap()
        {
            PndrBegin::Retained => {}
            PndrBegin::Proof(mut intent) => {
                // The normal owner actor refreshes after durable reservation
                // before entering its ProofReady phase.
                self.wallet.refresh_view(&mut self.view).unwrap();
                self.wallet
                    .pndr_prepare_current_proof(&mut self.view, &mut intent, self.now, deadline)
                    .unwrap();
                self.wallet
                    .pndr_mark_owner_proof_dispatch(operation.command, operation.native_command)
                    .unwrap();
                self.wallet.refresh_view(&mut self.view).unwrap();
                let proof_started = Instant::now();
                let result = intent.prove_current(&NativeCrypto::new()).unwrap();
                println!(
                    "B10_P3_SUPPLY_PROOF command={} job_seconds={:.6}",
                    hex::encode(command),
                    proof_started.elapsed().as_secs_f64()
                );
                self.wallet
                    .pndr_commit_signed(&mut self.view, &NativeCrypto::new(), result)
                    .unwrap();
            }
        }
        let prepared = self.lookup(command);
        let seal = PinnedSealWorker::pin(&self.workers.seal.path, self.workers.seal.sha256)
            .ok()
            .unwrap();
        for (index, output) in prepared.outputs.iter().enumerate() {
            if self
                .wallet
                .store
                .pndr_frame(&prepared.native, index, Purpose::Delivery)
                .unwrap()
                .is_some()
            {
                continue;
            }
            let policy = if output.role == 1 {
                &recipients[output.leg.unwrap()]
            } else {
                &sender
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
                .pndr_retain_frame(prepared.native, index, Purpose::Delivery, frame.frame())
                .unwrap();
        }
        self.wallet.refresh_view(&mut self.view).unwrap();
        println!(
            "B10_P3_SUPPLY_PREPARE command={} total_seconds={:.6}",
            hex::encode(command),
            preparation_started.elapsed().as_secs_f64()
        );
        prepared
    }
    /// Lookup never regenerates a plan, proof, authority signature or output.
    pub fn lookup(&mut self, command: [u8; 16]) -> Prepared {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&command)
            .unwrap()
            .unwrap();
        let approval = operation.supply().unwrap().clone();
        let (same, fresh) = self
            .contact
            .confirm_supply(
                &mut self.wallet,
                &self.view,
                &hex::encode(command),
                &approval.request,
                self.now,
            )
            .unwrap();
        assert!(!fresh);
        assert!(same == operation);
        assert!(
            self.contact
                .confirm_supply(
                    &mut self.wallet,
                    &self.view,
                    &hex::encode(command),
                    &crossed_policy(&approval.request),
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
    pub fn reopen(self, genesis: &ApplicationGenesis) -> Self {
        let Self {
            wallet,
            view,
            root,
            workers,
            contact: _,
            now,
        } = self;
        drop(view);
        drop(wallet);
        Self::open(&root, genesis, workers, now)
    }
    /// Ordinary exact-owner reopen. Existing custody, keyring, contacts and
    /// encrypted requests remain authoritative; no setup or signing is run.
    pub fn open(root: &Path, genesis: &ApplicationGenesis, workers: Workers, now: u64) -> Self {
        let (wallet, view) = pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            genesis,
            &root.join("public-pages"),
        )
        .unwrap();
        let raw = fs::read(root.join("contact-roots")).unwrap();
        assert_eq!(raw.len(), 64);
        let roots = [raw[..32].try_into().unwrap(), raw[32..].try_into().unwrap()];
        let contact = contact_runtime(&view, roots, &workers.contact);
        let mut caller = Self {
            wallet,
            view,
            root: root.into(),
            workers,
            contact,
            now,
        };
        caller.finish_self_contact();
        caller
    }
    /// Called only after the parent's genuine financial application and signed
    /// history advance. Opener, membership and normal wallet import own credit.
    pub fn complete_self_outputs(&mut self, command: [u8; 16]) -> Vec<Id> {
        let prepared = self.lookup(command);
        let open = PinnedWorker::pin(&self.workers.open.path, self.workers.open.sha256)
            .ok()
            .unwrap();
        self.wallet
            .pndr_complete_with_self_recipients(
                &mut self.view,
                &NativeCrypto::new(),
                prepared.native,
                &open,
            )
            .unwrap()
    }
}
