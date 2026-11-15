//! Thin QN01 component orchestration. All capabilities, publication, proof,
//! protection and intake verdicts come from the maintained implementations.
use super::Core;
use crate::{
    Id, NamPaymentLeg, NamPaymentRequest,
    pndr_send_contact::CheckedReceivingPolicy,
    wallet_store::{
        NamNoteData,
        pndr_recovery::{self, Original, PinnedArchiveWorker},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    incremental::VerifiedIncremental,
    pndr_publication::{Authority, Floor},
    pndr_transport::{ArchiveCodec, UnixTransport},
};
use cec_core::{
    pndr_in_process::ComponentScope,
    pndr_publication::{Capacity, S28Local},
};
use cec_crypto::{
    NativeCrypto,
    pndr_contacts::ContactIssuer,
    pndr_nd1::{Context, Purpose},
};
use cec_nam::{
    note::{NATIVE, Opening},
    operation::Candidate,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(serde::Deserialize)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
impl Pin {
    fn hash(&self) -> Id {
        hex::decode(&self.sha256).unwrap().try_into().unwrap()
    }
}
#[derive(serde::Deserialize)]
struct Pins {
    coordinator: Pin,
    archive: Pin,
    open: Pin,
    seal: Pin,
    verifier: Pin,
}
pub fn private(path: &Path, bytes: &[u8]) {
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
fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
pub fn fresh_root() -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("CEC_QN01_COMPONENT_ROOT").expect("explicit authorized absent root"),
    );
    assert!(root.is_absolute());
    assert_eq!(
        root.parent().unwrap().canonicalize().unwrap(),
        root.parent().unwrap()
    );
    directory(&root);
    root
}
fn confirmed_input(wallet: &mut WalletV2, view: &mut VerifiedIncremental, command: Id, input: Id) {
    let tx = confirmed_sender_records(&mut wallet.store, command, input);
    assert_eq!(view.spend(&input).unwrap(), Some(tx));
}
fn confirmed_sender_records(
    store: &mut crate::wallet_store::WalletStore,
    command: Id,
    input: Id,
) -> Id {
    let outbox = store.pndr_outbox(&command).unwrap().unwrap();
    assert_eq!(store.intent_data(&command).unwrap().inputs, vec![input]);
    assert_eq!(
        store
            .operation(&outbox.tx)
            .unwrap()
            .unwrap()
            .owned_real_inputs,
        vec![input]
    );
    assert!(matches!(
        store.state_data(&outbox.tx).unwrap().unwrap().state,
        crate::wallet_store::CurrentState::Checkpointed
    ));
    assert!(store.lock_data(&input).unwrap().is_none());
    assert!(store.nam_note(&input).unwrap().is_some());
    outbox.tx
}

pub struct Sender {
    pub wallet: WalletV2,
    pub view: VerifiedIncremental,
    root: PathBuf,
    scope: ComponentScope,
    coordinator: Arc<crate::pndr_in_process::Coordinator>,
    archive: PinnedArchiveWorker,
    open: crate::pndr_envelope::PinnedWorker,
    seal: crate::pndr_seal::PinnedSealWorker,
    authority: Arc<Authority>,
    original: Original,
    recipient: CheckedReceivingPolicy,
    sender: CheckedReceivingPolicy,
    now: u64,
    until: u64,
    command: Id,
}
impl Sender {
    pub fn new(core: &Core, root: &Path, seed: [u8; 32]) -> Self {
        let pins: Pins = serde_json::from_slice(
            &fs::read(std::env::var("CEC_QN01_COMPONENT_PINS").unwrap()).unwrap(),
        )
        .unwrap();
        directory(root);
        let (mut wallet, mut view) = core.protected_owner(root, seed);
        let original = pndr_recovery::joint_enrollment(&mut wallet.store).unwrap();
        let mut session = [0; 32];
        OsRng.fill_bytes(&mut session);
        let scope = ComponentScope::create(&root.join("protection"), session, original.0).unwrap();
        let work = scope.root();
        private(&work.join("original"), &original.0);
        let archive = PinnedArchiveWorker::pin_in_process(
            &pins.archive.path,
            pins.archive.hash(),
            scope.clone(),
        )
        .unwrap();
        archive
            .enroll_original(&original, &work.join("owner-backend"), work)
            .unwrap();
        let owner = wallet.nam_owner().unwrap();
        let nc = core.initial.context();
        let contexts = [1, 2].map(|role| {
            Context::new(
                nc.network,
                nc.config,
                nc.profile,
                core.initial.genesis_hash(),
                Purpose::Delivery,
                role,
                1,
            )
            .unwrap()
        });
        let mut keys = Vec::new();
        for (index, context) in contexts.iter().enumerate() {
            let mut key_seed = [0; 32];
            OsRng.fill_bytes(&mut key_seed);
            let key = archive
                .protect_delivery_key(
                    &original,
                    &work.join("owner-backend"),
                    context,
                    owner.bytes(),
                    &key_seed,
                    work,
                )
                .unwrap();
            let recovered = archive
                .recover_delivery_key(
                    &original,
                    &work.join("owner-backend"),
                    key.ciphertext(),
                    work,
                )
                .unwrap();
            wallet
                .pndr_enroll_delivery(&mut view, &recovered.grant())
                .unwrap();
            private(
                &work.join(if index == 0 {
                    "original-receive-key-cipher"
                } else {
                    "original-change-key-cipher"
                }),
                key.ciphertext(),
            );
            keys.push(key);
        }
        // Fixed policy time belongs only to this offline provider component;
        // consensus retains its existing scripted five-block epoch profile.
        let now = 1000;
        // The ordinary capacity preflight requires the authenticated policy's
        // full completion window. This is a fresh fixture term, not a change
        // to provider policy, consensus time or any retained operation.
        let until = now + S28Local::COMPLETION_SECONDS;
        let coordinator = crate::pndr_in_process::Coordinator::create(
            &pins.coordinator.path,
            pins.coordinator.hash(),
            scope.clone(),
            &pins.archive.path,
            pins.archive.hash(),
            now,
            now,
        )
        .unwrap();
        let route = coordinator.route().unwrap();
        let (pair, recipient_refs, sender_refs) =
            crate::pndr_send_protection::enrollment_context(coordinator.enrollment()).unwrap();
        let policies = contexts
            .iter()
            .zip(keys.iter())
            .zip([recipient_refs, sender_refs])
            .map(|((context, key), refs)| {
                let issuer = ContactIssuer::generate().unwrap();
                let bytes = crate::pndr_owner_setup::receiving_bundle(
                    &original,
                    &seed,
                    &issuer,
                    context.role(),
                    key.delivery_public(),
                    key.recovery_public(),
                    key.digest(),
                    refs,
                    now,
                    until,
                )
                .unwrap();
                let checked = CheckedReceivingPolicy::verify(
                    &bytes,
                    issuer.public_key().contact_exchange_bytes(),
                    context,
                    now,
                )
                .unwrap();
                let mut foreign_genesis = core.initial.genesis_hash();
                foreign_genesis[0] ^= 1;
                let wrong = Context::new(
                    nc.network,
                    nc.config,
                    nc.profile,
                    foreign_genesis,
                    Purpose::Delivery,
                    context.role(),
                    1,
                )
                .unwrap();
                assert!(
                    CheckedReceivingPolicy::verify(
                        &bytes,
                        issuer.public_key().contact_exchange_bytes(),
                        &wrong,
                        now
                    )
                    .is_err()
                );
                checked
            })
            .collect::<Vec<_>>();
        let [recipient, sender]: [CheckedReceivingPolicy; 2] = policies.try_into().ok().unwrap();
        directory(&work.join("verifier"));
        let verifier = Arc::new(
            cec_abci::pndr_archive::Verifier::pin(
                &pins.verifier.path,
                pins.verifier.hash(),
                &work.join("verifier"),
                120,
            )
            .unwrap(),
        );
        let transport = Arc::new(
            UnixTransport::new_for_capacity_with_archive_codec(
                &work.join("p/c.sock"),
                Capacity::DposI5LocalV1,
                ArchiveCodec::DposI5LocalV1,
            )
            .unwrap(),
        );
        let authority = Arc::new(
            Authority::connect(
                pair.clone(),
                1,
                session,
                [Floor::genesis(&pair).unwrap(); 2],
                transport,
                verifier,
            )
            .unwrap(),
        );
        drop(route);
        let mut command = [0; 32];
        OsRng.fill_bytes(&mut command);
        Self {
            wallet,
            view,
            root: root.into(),
            scope,
            coordinator,
            archive,
            open: crate::pndr_envelope::PinnedWorker::pin(&pins.open.path, pins.open.hash())
                .ok()
                .unwrap(),
            seal: crate::pndr_seal::PinnedSealWorker::pin(&pins.seal.path, pins.seal.hash())
                .ok()
                .unwrap(),
            authority,
            original,
            recipient,
            sender,
            now,
            until,
            command,
        }
    }
    pub fn bootstrap(&mut self, core: &Core) {
        if core.ledger.height() > 0 {
            self.view = core.advance_protected_owner(&self.root, &mut self.wallet);
        }
        let _route = self.coordinator.route().unwrap();
        self.wallet
            .store
            .install_local_capacity(&self.authority, Capacity::DposI5LocalV1)
            .unwrap();
        let path = self.scope.root().join("initial-wallet-archive");
        let (export, stage) =
            pndr_recovery::diagnose_joint_export(&mut self.wallet.store, &self.original, &path);
        eprintln!(
            "S07_QN01_BOOTSTRAP_EXPORT stage={stage} ok={}",
            export.is_ok()
        );
        export.unwrap();
        self.wallet
            .store
            .bootstrap_pndr_publication(self.authority.clone(), fs::read(path).unwrap())
            .unwrap();
        self.wallet
            .store
            .install_local_capacity(&self.authority, Capacity::DposI5LocalV1)
            .unwrap();
        self.view = core.restore_protected_owner(&self.root, &self.wallet);
    }
    pub fn checkpoint_h5(&mut self, core: &Core, input: &NamNoteData, fee: u64) {
        assert_eq!(core.ledger.height(), 5);
        assert_eq!(self.view.height(), 5);
        assert_eq!(self.view.state_hash(), core.ledger.state_hash());
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())
            .unwrap();
        assert!(
            self.wallet
                .store
                .nam_note(&input.nullifier)
                .unwrap()
                .as_ref()
                == Some(input)
        );
        assert!(self.view.spend(&input.nullifier).unwrap().is_none());
        let amount = input.opening().unwrap().amount;
        assert_eq!(fee, 100_000_000_000_000);
        assert_eq!(amount.checked_sub(fee), Some(999_599_999_999));
        private(&self.root.join("h5-protected-selection.json"), &serde_json::to_vec(&serde_json::json!({
            "height":5,"state_hash":hex::encode(self.view.state_hash()),
            "selection":hex::encode(self.view.selection_hash()),"private_generation":self.wallet.store.generation(),
            "input":hex::encode(input.nullifier),"commitment":hex::encode(input.commitment),
            "input_atoms":amount,"fee_atoms":fee,"self_output_atoms":amount-fee
        })).unwrap());
        eprintln!("S07_QN01_H5_PROTECTED_SELECTION saved before H6 preparation");
    }
    fn protect(
        &mut self,
        core: &Core,
    ) -> (
        pndr_recovery::CheckedSenderArchive,
        crate::pndr_send_protection::CheckedProtection,
    ) {
        let root = self.scope.root();
        crate::pndr_owner_services::prepare_scalar_protection(
            &mut self.wallet,
            self.command,
            crate::pndr_owner_services::ScalarProtectionInputs {
                genesis: core.signed_genesis(),
                original: &self.original,
                enrollment: &root.join("p/enrollment"),
                endpoint: &root.join("p/c.sock"),
                recipient_key_cipher: &root.join("original-receive-key-cipher"),
                sender_key_cipher: &root.join("original-change-key-cipher"),
                archive_worker: &self.archive,
                recovery_backend: &root.join("owner-backend"),
                owner_root: root,
                archive_codec: ArchiveCodec::DposI5LocalV1,
                clock: &root.join("clock"),
                required_until: self.until,
            },
        )
        .unwrap()
    }
    pub fn preflight_payment(
        &mut self,
        core: &Core,
        input: &NamNoteData,
        fee: u64,
    ) -> crate::wallet_v2::pndr_send::PndrProofIntent {
        let _route = self.coordinator.route().unwrap();
        let started = Instant::now();
        let amount = input.opening().unwrap().amount.checked_sub(fee).unwrap();
        let request = NamPaymentRequest {
            admission: None,
            network: core.initial.context().network,
            legs: vec![NamPaymentLeg {
                asset: NATIVE,
                receiver: self.wallet.nam_owner().unwrap(),
                amount,
            }],
            fee,
        };
        let crate::wallet_v2::pndr_send::PndrBegin::Proof(intent) = self
            .wallet
            .pndr_begin_contact_send(
                &mut self.view,
                self.command,
                &request,
                std::slice::from_ref(&self.recipient),
                &self.sender,
                self.now,
                b"",
            )
            .unwrap()
        else {
            panic!("fresh intent required")
        };
        assert_eq!(
            self.wallet.store.intent_data(&self.command).unwrap().inputs,
            vec![input.nullifier]
        );
        eprintln!(
            "S07_QN01_STAGE intent_reservation_ms={}",
            started.elapsed().as_millis()
        );
        let started = Instant::now();
        let root = self.scope.root();
        crate::pndr_owner_services::preflight_scalar_capacity(
            &mut self.wallet,
            self.command,
            &self.authority,
            crate::pndr_owner_services::ScalarProtectionInputs {
                genesis: core.signed_genesis(),
                original: &self.original,
                enrollment: &root.join("p/enrollment"),
                endpoint: &root.join("p/c.sock"),
                recipient_key_cipher: &root.join("original-receive-key-cipher"),
                sender_key_cipher: &root.join("original-change-key-cipher"),
                archive_worker: &self.archive,
                recovery_backend: &root.join("owner-backend"),
                owner_root: root,
                archive_codec: ArchiveCodec::DposI5LocalV1,
                clock: &root.join("clock"),
                required_until: self.until,
            },
        )
        .unwrap();
        eprintln!(
            "S07_QN01_STAGE capacity_ms={}",
            started.elapsed().as_millis()
        );
        intent
    }
    pub fn payment(&mut self, core: &Core, input: &NamNoteData, fee: u64) -> (Candidate, Opening) {
        assert_eq!(fee, 100_000_000_000_000);
        assert_eq!(
            input.opening().unwrap().amount.checked_sub(fee),
            Some(999_599_999_999)
        );
        self.release(core, input, fee)
    }
    pub fn release(&mut self, core: &Core, input: &NamNoteData, fee: u64) -> (Candidate, Opening) {
        let amount = input.opening().unwrap().amount.checked_sub(fee).unwrap();
        let mut intent = self.preflight_payment(core, input, fee);
        let _route = self.coordinator.route().unwrap();
        let crypto = NativeCrypto::new();
        let started = Instant::now();
        self.wallet.refresh_view(&mut self.view).unwrap();
        self.wallet
            .pndr_prepare_current_proof(
                &mut self.view,
                &mut intent,
                self.now,
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap();
        eprintln!(
            "S07_QN01_STAGE proof_preparation_ms={}",
            started.elapsed().as_millis()
        );
        let started = Instant::now();
        let result = intent.prove_current(&crypto).unwrap();
        eprintln!("S07_QN01_STAGE proof_ms={}", started.elapsed().as_millis());
        let started = Instant::now();
        self.wallet
            .pndr_commit_signed(&mut self.view, &crypto, result)
            .unwrap();
        let outbox = self
            .wallet
            .store
            .pndr_outbox(&self.command)
            .unwrap()
            .unwrap();
        assert_eq!(outbox.outputs.len(), 1);
        assert_eq!(outbox.outputs[0].role, 1);
        let payload = cec_nam::private::Payload::decode(&outbox.outputs[0].payload).unwrap();
        assert_eq!(payload.opening.amount, amount);
        let retained = self
            .wallet
            .store
            .pndr_send_request(&self.command)
            .unwrap()
            .unwrap();
        let recipient = &retained.legs[0].recipient;
        let frame = crate::pndr_seal::seal(
            &self.seal,
            &recipient.key,
            &outbox.outputs[0].payload,
            &Context::decode(&recipient.context).unwrap(),
            Duration::from_secs(30),
        )
        .ok()
        .unwrap();
        self.wallet
            .store
            .pndr_retain_frame(self.command, 0, Purpose::Delivery, frame.frame())
            .unwrap();
        self.wallet.refresh_view(&mut self.view).unwrap();
        eprintln!(
            "S07_QN01_STAGE candidate_frame_retention_ms={}",
            started.elapsed().as_millis()
        );
        let started = Instant::now();
        let (archive, protection) = self.protect(core);
        eprintln!(
            "S07_QN01_STAGE protection_ms={}",
            started.elapsed().as_millis()
        );
        let started = Instant::now();
        let mut bytes = Vec::new();
        self.wallet
            .pndr_release_to(
                &mut self.view,
                &crypto,
                self.command,
                &protection,
                &archive,
                &self.authority,
                &mut crate::pndr_send_protection::NativeEscapeAuthority {
                    authority: &self.authority,
                },
                &mut bytes,
                &|| Ok(self.now),
            )
            .unwrap();
        eprintln!(
            "S07_QN01_STAGE wallet_release_ms={}",
            started.elapsed().as_millis()
        );
        assert_eq!(bytes, outbox.bytes);
        let candidate = Candidate::decode(&bytes).unwrap();
        assert_eq!(candidate.body.fee, fee);
        let candidate_digest: Id = Sha256::digest(&bytes).into();
        let decisions = self
            .authority
            .lookup_escapes(self.command, candidate_digest)
            .unwrap();
        assert_eq!(decisions.len(), 1);
        let (publication, generation, session) = self
            .authority
            .escape_context(self.view.selection_hash())
            .unwrap();
        let expected = protection
            .escape_intent(self.view.selection_hash(), publication, generation, session)
            .unwrap();
        assert!(decisions[0].intent() == &expected);
        assert!(self.view.applied(&outbox.tx).unwrap().is_none());
        assert!(self.view.spend(&input.nullifier).unwrap().is_none());
        // Save release evidence before any subsequent observation/reopen. It is
        // an external obligation, not inclusion, settlement or a spendable output.
        private(&self.root.join("release-result.json"), &serde_json::to_vec(&serde_json::json!({
            "status":"RELEASED_UNCONFIRMED","height":self.view.height(),
            "command":hex::encode(self.command),"candidate_sha256":hex::encode(candidate_digest),
            "transaction":hex::encode(outbox.tx),"escape":hex::encode(expected.identity().unwrap()),
            "fee":fee,"self_output":amount,"required_until":self.until,
            "exact_released_candidate":true,"authenticated_escape_lookup":true
        })).unwrap());
        (candidate, payload.opening.clone())
    }
    pub fn reopen_released(mut self, core: &Core) -> Self {
        let _route = self.coordinator.route().unwrap();
        let before = pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap();
        let outbox = self
            .wallet
            .store
            .pndr_outbox(&self.command)
            .unwrap()
            .unwrap();
        let identity: Id = self.original.0[128..].try_into().unwrap();
        let started = Instant::now();
        drop(self.view);
        drop(self.wallet);
        let (mut wallet, mut view) =
            core.reopen_published_owner(&self.root, identity, self.authority.clone());
        assert!(before == pndr_recovery::selected_financial_data(&mut wallet.store).unwrap());
        assert_eq!(
            wallet
                .store
                .pndr_outbox(&self.command)
                .unwrap()
                .unwrap()
                .bytes,
            outbox.bytes
        );
        assert!(view.applied(&outbox.tx).unwrap().is_none());
        assert_eq!(
            self.authority
                .lookup_escapes(self.command, Sha256::digest(&outbox.bytes).into())
                .unwrap()
                .len(),
            1
        );
        eprintln!(
            "S07_QN01_STAGE released_reopen_ms={}",
            started.elapsed().as_millis()
        );
        self.wallet = wallet;
        self.view = view;
        self
    }
    pub fn confirm_and_reopen(
        mut self,
        core: &Core,
        input: &NamNoteData,
        expected: &Opening,
    ) -> Self {
        let _route = self.coordinator.route().unwrap();
        let started = Instant::now();
        self.view = core.advance_protected_owner(&self.root, &mut self.wallet);
        eprintln!(
            "S07_QN01_STAGE confirmation_history_ms={}",
            started.elapsed().as_millis()
        );
        let started = Instant::now();
        let stale_inclusion = self
            .wallet
            .pndr_inspect_inclusion(&mut self.view, &NativeCrypto::new(), self.command)
            .unwrap();
        eprintln!(
            "S07_QN01_STAGE inclusion_check_ms={}",
            started.elapsed().as_millis()
        );
        let missing = self
            .wallet
            .pndr_inspect_inclusion(&mut self.view, &NativeCrypto::new(), self.command)
            .unwrap();
        let before_refusal =
            pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap();
        assert!(
            self.wallet
                .pndr_test_complete_with_frames(
                    &mut self.view,
                    missing,
                    self.command,
                    &[],
                    &self.open
                )
                .is_err()
        );
        assert!(
            before_refusal
                == pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap()
        );
        let started = Instant::now();
        let notes = self
            .wallet
            .pndr_complete_with_self_recipients(
                &mut self.view,
                &NativeCrypto::new(),
                self.command,
                &self.open,
            )
            .unwrap();
        eprintln!(
            "S07_QN01_STAGE confirmation_self_intake_ms={}",
            started.elapsed().as_millis()
        );
        assert_eq!(notes.len(), 1);
        assert!(matches!(
            self.wallet.pndr_complete_nam_changes(
                &mut self.view,
                stale_inclusion,
                self.command,
                &self.open
            ),
            Err(crate::WalletError::JournalRollback)
        ));
        let actual = self.wallet.store.nam_note(&notes[0]).unwrap().unwrap();
        assert!(!actual.internal);
        assert!(&actual.opening().unwrap() == expected);
        let mut wrong_frame = self
            .wallet
            .store
            .pndr_frames(&self.command)
            .unwrap()
            .unwrap()[0]
            .note
            .clone();
        *wrong_frame.last_mut().unwrap() ^= 1;
        let before_wrong_frame =
            pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap();
        assert!(
            !self
                .wallet
                .pndr_test_authenticates_frame(&mut self.view, &wrong_frame, &self.open)
                .unwrap_or(false)
        );
        assert!(
            before_wrong_frame
                == pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap()
        );
        assert!(core.ledger.spends().contains_key(&input.nullifier));
        // Ordinary sender completion records Checkpointed plus the exact owned
        // inputs; p/nam-note-spent is the distinct already-spent intake path.
        confirmed_input(
            &mut self.wallet,
            &mut self.view,
            self.command,
            input.nullifier,
        );
        // Exact retry must neither consume the input twice nor credit a second note.
        let before = pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap();
        let retried = self
            .wallet
            .pndr_complete_with_self_recipients(
                &mut self.view,
                &NativeCrypto::new(),
                self.command,
                &self.open,
            )
            .unwrap();
        assert_eq!(retried, notes);
        assert!(before == pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap());
        let identity: Id = self.original.0[128..].try_into().unwrap();
        drop(self.view);
        drop(self.wallet);
        let started = Instant::now();
        let (mut wallet, mut view) =
            core.reopen_published_owner(&self.root, identity, self.authority.clone());
        assert!(before == pndr_recovery::selected_financial_data(&mut wallet.store).unwrap());
        assert!(
            wallet
                .store
                .nam_note(&notes[0])
                .unwrap()
                .unwrap()
                .opening()
                .unwrap()
                == *expected
        );
        assert_eq!(
            wallet
                .store
                .pndr_outbox(&self.command)
                .unwrap()
                .unwrap()
                .outputs
                .len(),
            1
        );
        assert_eq!(
            wallet
                .store
                .pndr_frames(&self.command)
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            wallet
                .store
                .pndr_send_request(&self.command)
                .unwrap()
                .unwrap()
                .fee,
            100_000_000_000_000
        );
        confirmed_input(&mut wallet, &mut view, self.command, input.nullifier);
        eprintln!(
            "S07_QN01_STAGE confirmed_reopen_ms={}",
            started.elapsed().as_millis()
        );
        private(
            &self.root.join("h6-durable.json"),
            &serde_json::to_vec(&serde_json::json!({
            "height":core.ledger.height(),"fee":100_000_000_000_000u64,"remaining":expected.amount,
            "sender_history":true,"exact_candidate_and_frame":true,"input_spent":true,
            "self_recipient_intake":true,"reopen":true,"exact_retry":true,
            "stale_generation_refused":true,"wrong_frame_refused":true,"missing_frame_refused":true}))
            .unwrap(),
        );
        self.wallet = wallet;
        self.view = view;
        self
    }
    pub fn complete_archive(&mut self, core: &Core) {
        let _route = self.coordinator.route().unwrap();
        let started = Instant::now();
        self.view = core.advance_protected_owner(&self.root, &mut self.wallet);
        eprintln!(
            "S07_QN01_STAGE archive_history_ms={}",
            started.elapsed().as_millis()
        );
        let before = pndr_recovery::selected_financial_data(&mut self.wallet.store).unwrap();
        let root = self.root.join("complete-archive");
        directory(&root);
        let path = root.join("inventory");
        let started = Instant::now();
        let descriptor = pndr_recovery::export_joint(&mut self.wallet.store, &self.original, &path)
            .unwrap()
            .encode()
            .unwrap();
        private(&root.join("descriptor"), &descriptor);
        eprintln!(
            "S07_QN01_STAGE archive_export_ms={}",
            started.elapsed().as_millis()
        );
        let started = Instant::now();
        let guarded = pndr_recovery::import_joint(
            &self.original,
            &descriptor,
            &path,
            &root.join("imported"),
            None,
        )
        .unwrap();
        let mut verified = core.verify_guarded_owner(guarded, &root.join("audit"));
        assert_eq!(verified.height(), core.ledger.height());
        assert!(
            before
                == pndr_recovery::selected_financial_data(verified.guarded_data().unwrap())
                    .unwrap()
        );
        assert!(
            verified
                .guarded_data()
                .unwrap()
                .check_native_writable()
                .is_err()
        );
        eprintln!(
            "S07_QN01_STAGE independent_import_audit_ms={}",
            started.elapsed().as_millis()
        );
        let missing = verified
            .missing_dependency_data(&self.original, &descriptor, &fs::read(&path).unwrap())
            .unwrap();
        let bad = root.join("missing-inventory");
        private(&bad, &missing.archive);
        assert!(
            pndr_recovery::import_joint(
                &self.original,
                &missing.descriptor,
                &bad,
                &root.join("refused"),
                None
            )
            .is_err()
        );
        drop(verified);
        let started = Instant::now();
        let reopened = pndr_recovery::reopen_guarded_joint(
            &self.original,
            &descriptor,
            &path,
            &root.join("imported"),
        )
        .unwrap();
        let mut verified = core.verify_guarded_owner(reopened, &root.join("reopened-audit"));
        assert!(
            before
                == pndr_recovery::selected_financial_data(verified.guarded_data().unwrap())
                    .unwrap()
        );
        assert!(
            verified
                .guarded_data()
                .unwrap()
                .check_native_writable()
                .is_err()
        );
        eprintln!(
            "S07_QN01_STAGE independent_reopen_audit_ms={}",
            started.elapsed().as_millis()
        );
        private(&root.join("result.json"),br#"{"complete_ordinary_and_staking_inventory":true,"independent_archive_history":true,"reopened_guarded":true,"missing_dependency_refused":true}"#);
    }
}

/// Read only the exact completed H7 sender/intake records. Public replay does
/// not supply private authority, and no writer/proof/payment is resumed.
#[test]
#[ignore = "explicit retained H7 observation only"]
fn retained_h7_sender_intake_observation() {
    let source = PathBuf::from(std::env::var("CEC_QN01_OBSERVATION_SOURCE").unwrap());
    let output = PathBuf::from(std::env::var("CEC_QN01_OBSERVATION_ROOT").unwrap());
    directory(&output);
    let core = Core::observe_s07_qn01_sender_confirmation(&source, &output);
    // Observe the already materialized publication verifier archive. Its exact
    // retained descriptor is DATA, never current authority. Ordinary import
    // and independent history verification authenticate it again below.
    // The source wallet remains unopened and its enrolled marker unchanged.
    let retained = PathBuf::from(std::env::var("CEC_QN01_OBSERVATION_ARCHIVE").unwrap());
    assert!(retained.starts_with(source.join("later/protection/verifier")));
    let receipt = PathBuf::from(std::env::var("CEC_QN01_OBSERVATION_RECEIPT").unwrap());
    assert!(receipt.starts_with(source.join("later/protection/verifier")));
    let raw = zeroize::Zeroizing::new(fs::read(&receipt).unwrap());
    let raw = raw
        .strip_prefix(b"PNDR-NATIVE-ARCHIVE-VERIFIED-v1\n")
        .unwrap();
    let original = Original(
        fs::read(source.join("later/protection/original"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let nc = core.initial.context();
    let context = cec_abci::joint_head::Context {
        network: nc.network,
        config: nc.config,
        profile: nc.profile,
        genesis: core.initial.genesis_hash(),
    };
    assert_eq!(&original.0[..32], context.network);
    assert_eq!(&original.0[32..64], context.config);
    assert_eq!(&original.0[64..96], context.profile);
    assert_eq!(&original.0[96..128], context.genesis);
    assert_eq!(&raw[..160], original.0);
    let length = u32::from_be_bytes(raw[361..365].try_into().unwrap()) as usize;
    assert_eq!(raw.len(), 365 + length);
    let descriptor = &raw[365..];
    let decoded = pndr_recovery::JointDescriptor::decode(descriptor, &original).unwrap();
    assert_eq!(
        decoded.selected_head_data(),
        fs::read(source.join("later/keyring/current-head")).unwrap()
    );
    assert_eq!(
        &raw[192..224],
        &Sha256::digest(decoded.selected_head_data())[..]
    );
    let archive = retained.join("input.native");
    let guarded = pndr_recovery::import_joint(
        &original,
        &descriptor,
        &archive,
        &output.join("imported"),
        None,
    )
    .unwrap();
    let mut verified = core.verify_guarded_owner(guarded, &output.join("audit"));
    assert_eq!(verified.height(), 7);
    let store = verified.guarded_data().unwrap();
    assert!(store.check_native_writable().is_err());
    let before = pndr_recovery::selected_financial_data(store).unwrap();
    let release: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("later/release-result.json")).unwrap())
            .unwrap();
    let command: Id = hex::decode(release["command"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let intent = store.intent_data(&command).unwrap();
    assert_eq!(intent.inputs.len(), 1);
    let tx = confirmed_sender_records(store, command, intent.inputs[0]);
    assert_eq!(core.ledger.spends().get(&intent.inputs[0]), Some(&tx));
    let outbox = store.pndr_outbox(&command).unwrap().unwrap();
    assert_eq!(outbox.outputs.len(), 1);
    assert_eq!(outbox.outputs[0].role, 1);
    let payload = cec_nam::private::Payload::decode(&outbox.outputs[0].payload).unwrap();
    assert_eq!(payload.opening.amount, 999_599_999_999);
    let frames = store.pndr_frames(&command).unwrap().unwrap();
    assert_eq!(frames.len(), 1);
    assert!(store.pndr_find_delivery(&frames[0].note).unwrap().is_some());
    let notes = store.nam_notes(None, 32).unwrap();
    let matching: Vec<_> = notes
        .iter()
        .filter(|note| note.origin == outbox.tx && note.opening().unwrap() == payload.opening)
        .collect();
    assert_eq!(matching.len(), 1);
    let note = matching[0];
    assert!(
        !note.internal && note.origin == outbox.tx && note.opening().unwrap() == payload.opening
    );
    assert!(store.pndr_association(&note.nullifier).unwrap().is_some());
    pndr_recovery::audit_sender_frame_inventory(store, &[command].into()).unwrap();
    assert!(pndr_recovery::audit_sender_frame_inventory(store, &Default::default()).is_err());
    assert!(before == pndr_recovery::selected_financial_data(store).unwrap());
    private(&output.join("result.json"), br#"{"height":7,"sender_checkpointed":true,"exact_input_consumed":true,"self_output_authenticated":true,"original_opening":true,"private_state_unchanged":true,"new_proofs":0,"new_signatures":0,"new_payments":0}"#);
}

#[test]
fn scope_refuses_wrong_session_replaced_marker_and_external_path() {
    let parent = std::env::temp_dir().join(format!(
        "cec-qn01-scope-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    directory(&parent);
    let root = parent.join("scope");
    let scope = ComponentScope::create(&root, [1; 32], [2; 160]).unwrap();
    assert!(ComponentScope::open(&root, [3; 32]).is_err());
    assert!(!scope.contains(&parent.join("outside")));
    assert!(!scope.contains(&root.join("sub/../secret")));
    assert!(!scope.contains(&PathBuf::from(format!("{}/./secret", root.display()))));
    let retained = root.join("component-scope");
    let original = fs::read(&retained).unwrap();
    let mut bad = original.clone();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(&retained, &bad).unwrap();
    assert!(scope.check_current().is_err());
    fs::write(&retained, &original).unwrap();
    scope.check_current().unwrap();
    // This marker is a filesystem boundary only, never provider authority.
    fs::remove_dir_all(parent).unwrap();
}

/// Reconcile only the consumed attempt's existing H1-H5 history. No driver,
/// owner proof, payment, provider or replacement signing identity is opened.
#[test]
#[ignore = "explicit retained H5 observation; never a signed-history retry"]
fn retained_h5_protected_replay_observation() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/s07-qn01-integration")
        .canonicalize()
        .unwrap();
    let source = PathBuf::from(
        String::from_utf8(fs::read(parent.join("signing-allowance")).unwrap()).unwrap(),
    );
    let output = PathBuf::from(std::env::var("CEC_QN01_OBSERVATION_ROOT").unwrap());
    directory(&output);
    let core = Core::observe_s07_qn01_sender_prefix(&source, &output);
    assert_eq!(core.ledger.height(), 5);
    let owner_root = source.join("later");
    let (mut wallet, view) = core.reopen_protected_owner(&owner_root);
    assert_eq!(view.height(), 0);
    let before = pndr_recovery::selected_financial_data(&mut wallet.store).unwrap();
    let selected = view.selection_hash();
    drop(view);
    let completed = cec_abci::incremental::begin_suffix(
        core.signed_genesis(),
        wallet.store.joint_head().unwrap(),
        &owner_root.join("public-pages"),
    )
    .unwrap()
    .replay_with_cancel(
        core.signed_genesis(),
        &owner_root.join("public-pages"),
        &PathBuf::from(std::env::var("CEC_S07_OBSERVER").unwrap()),
        &source.join("signed-public/engine-genesis.json"),
        &source.join("signed-public/blocks"),
        5,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    assert_eq!(completed.height(), 5);
    assert_eq!(completed.app_hash(), core.ledger.state_hash());
    // Leave the failed attempt's selected wallet and private money untouched.
    assert!(before == pndr_recovery::selected_financial_data(&mut wallet.store).unwrap());
    drop(completed);
    drop(wallet);
    let (mut wallet, view) = core.reopen_protected_owner(&owner_root);
    assert_eq!(view.height(), 0);
    assert_eq!(view.selection_hash(), selected);
    assert!(before == pndr_recovery::selected_financial_data(&mut wallet.store).unwrap());
    private(&output.join("result.json"), br#"{"replayed_height":5,"unselected_completion":true,"selected_wallet_and_private_data_unchanged":true,"new_signatures":0,"new_payments":0}"#);
}

/// The binding fix must also survive an actual historical offense and an
/// selected-originals-only replay. Read the old public closure, never its owner or writer.
#[test]
#[ignore = "explicit retained H15 public observation; no financial repetition"]
fn retained_evidence_protected_suffix_and_originals_observation() {
    let source = PathBuf::from(std::env::var("CEC_QN01_PUBLIC_SOURCE").unwrap());
    let output = PathBuf::from(std::env::var("CEC_QN01_OBSERVATION_ROOT").unwrap());
    directory(&output);
    let core = Core::observe_s07_qn01(&source, &output);
    let owner_root = output.join("observer-wallet");
    directory(&owner_root);
    let mut seed = [0; 32];
    OsRng.fill_bytes(&mut seed);
    let (mut wallet, view) = core.protected_owner_at(&owner_root, seed, 0);
    drop(view);
    let paths = crate::pndr_import_history::HistoryPaths {
        helper: &PathBuf::from(std::env::var("CEC_S07_OBSERVER").unwrap()),
        engine_genesis: &source.join("signed-public/engine-genesis.json"),
        blocks: &source.join("signed-public/blocks"),
        pages: &owner_root.join("public-pages"),
    };
    for height in [5, 10, 15] {
        if height == 10 {
            let changed = output.join("changed-prefix");
            directory(&changed);
            for entry in fs::read_dir(paths.blocks).unwrap() {
                let entry = entry.unwrap();
                fs::copy(entry.path(), changed.join(entry.file_name())).unwrap();
            }
            // Equal decoded JSON/signatures are insufficient: the selected
            // original commit bytes are part of the retained history binding.
            let commit = changed.join("commit-1.json");
            let mut bytes = fs::read(&commit).unwrap();
            bytes.push(b' ');
            fs::write(&commit, bytes).unwrap();
            let before = pndr_recovery::selected_financial_data(&mut wallet.store).unwrap();
            let refused = cec_abci::incremental::begin_suffix(
                core.signed_genesis(),
                wallet.store.joint_head().unwrap(),
                paths.pages,
            )
            .unwrap()
            .replay_with_cancel(
                core.signed_genesis(),
                paths.pages,
                paths.helper,
                paths.engine_genesis,
                &changed,
                10,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(120),
            );
            assert!(refused.is_err());
            assert!(before == pndr_recovery::selected_financial_data(&mut wallet.store).unwrap());
        }
        let view = crate::pndr_import_history::advance_until(
            &mut wallet,
            core.signed_genesis(),
            &paths,
            height,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
        assert_eq!(view.height(), height);
    }
    let view = core.restore_protected_owner(&owner_root, &wallet);
    assert_eq!(view.state_hash(), core.ledger.state_hash());
    // No source owner material: this new observer owns no financial interest.
    assert!(wallet.store.nam_notes(None, 16).unwrap().is_empty());
    let mut verified = cec_abci::incremental::recover_joint_with_cancel(
        core.signed_genesis(),
        wallet.store.joint_head().unwrap(),
        &output.join("independent-history"),
        paths.helper,
        paths.engine_genesis,
        &output.join("absent-external-blocks"),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap_or_else(|_| panic!("selected-originals-only replay failed"));
    assert_eq!(verified.height(), 15);
    assert_eq!(
        verified.state_hash_at(15).unwrap(),
        core.ledger.state_hash()
    );
    private(&output.join("result.json"), br#"{"height":15,"protected_suffixes":true,"historical_evidence":true,"changed_prefix_refused":true,"selected_originals_only_history":true,"empty_observer_inventory_only":true,"new_signatures":0,"new_payments":0}"#);
}
