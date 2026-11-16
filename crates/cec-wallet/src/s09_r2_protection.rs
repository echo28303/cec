//! Test-only composition of the ordinary paired protection and release path.
//! The supplied wallets retain their own protected custody and originals. The
//! pinned in-process coordinator owns real independent provider stores; its
//! replies cross the usual publication, archive and protection validators.
use crate::{
    Id,
    pndr_send_contact::CheckedReceivingPolicy,
    wallet_store::pndr_recovery::{self, Original, PinnedArchiveWorker},
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    pndr_publication::{Authority, Floor},
    pndr_transport::{ArchiveCodec, InProcessScope, UnixTransport},
};
use cec_core::{pndr_in_process::ComponentScope, pndr_publication::Capacity};
use cec_crypto::{
    NativeCrypto,
    pndr_contacts::ContactIssuer,
    pndr_nd1::{Context, Purpose},
};
use rand_core::{OsRng, RngCore};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(serde::Deserialize)]
pub(crate) struct R2Pin {
    pub(crate) path: PathBuf,
    pub(crate) sha256: String,
}
impl R2Pin {
    fn hash(&self) -> Id {
        hex::decode(&self.sha256).unwrap().try_into().unwrap()
    }
}
#[derive(serde::Deserialize)]
pub(crate) struct R2Pins {
    pub(crate) coordinator: R2Pin,
    pub(crate) archive: R2Pin,
    pub(crate) open: R2Pin,
    pub(crate) seal: R2Pin,
    pub(crate) verifier: R2Pin,
    pub(crate) contact: R2Pin,
}
fn private(path: &Path, raw: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(raw).unwrap();
    file.sync_all().unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn nonce() -> Id {
    let mut id = [0; 32];
    OsRng.fill_bytes(&mut id);
    assert!(id != [0; 32]);
    id
}

// Protected enrollment retains generation one. This fresh, initially unpublished
// policy selects separate generation-two delivery/recovery keys without replacing
// those originals. Sign the canonical body once, after both key fields are set.
#[allow(clippy::too_many_arguments)]
fn bundle(
    original: &Original,
    seed: &[u8],
    issuer: &ContactIssuer,
    role: u8,
    delivery: &[u8],
    recovery: &[u8],
    locator: Id,
    refs: crate::pndr_send_protection::EnrolledContactReferences,
    now: u64,
    until: u64,
) -> Vec<u8> {
    let mut body = crate::pndr_owner_setup::receiving_bundle_body(
        original, seed, issuer, role, delivery, recovery, locator, refs, now, until,
    )
    .unwrap();
    let delivery_at = cec_crypto::pndr_contacts::BUNDLE_DELIVERY_GENERATION_OFFSET;
    let recovery_at = delivery_at + 8 + 1216;
    body[delivery_at..delivery_at + 8].copy_from_slice(&2u64.to_be_bytes());
    body[recovery_at..recovery_at + 8].copy_from_slice(&2u64.to_be_bytes());
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    body
}
fn scope(path: &Path, original: &Original) -> ComponentScope {
    if path.exists() {
        ComponentScope::open_bound_original(path, original.0).unwrap()
    } else {
        ComponentScope::create(path, nonce(), original.0).unwrap()
    }
}
fn enrolled_issuers(original: &Original, secrets: &[u8]) -> [ContactIssuer; 2] {
    assert_eq!(secrets.len(), 224);
    let mut authorities = zeroize::Zeroizing::new(b"CEC-S26-OWNER-AUTHORITIES\x01".to_vec());
    authorities.extend(original.0);
    authorities.extend_from_slice(&secrets[96..]);
    crate::pndr_owner_setup::contact_issuers(original, &authorities).unwrap()
}

pub(crate) struct R2Protection {
    payer_scope: ComponentScope,
    // Retain the recipient's separate original/key workspace for this run.
    _recipient_scope: ComponentScope,
    coordinator: Arc<crate::pndr_in_process::Coordinator>,
    archive: PinnedArchiveWorker,
    authority: Arc<Authority>,
    original: Original,
    seal: crate::pndr_seal::PinnedSealWorker,
    pub(crate) open: crate::pndr_envelope::PinnedWorker,
    pub(crate) issuer: ContactIssuer,
    pub(crate) recipient: CheckedReceivingPolicy,
    pub(crate) sender: CheckedReceivingPolicy,
    pub(crate) recipient_bundle: Vec<u8>,
    pub(crate) sender_bundle: Vec<u8>,
    until: u64,
}
impl R2Protection {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        genesis: &ApplicationGenesis,
        payer_scope: &Path,
        receiver_scope: &Path,
        pins: &R2Pins,
        payer: &mut WalletV2,
        payer_view: &mut VerifiedIncremental,
        payer_secrets: &[u8],
        receiver: &mut WalletV2,
        receiver_view: &mut VerifiedIncremental,
        receiver_secrets: &[u8],
        now: u64,
        until: u64,
    ) -> Self {
        let original = pndr_recovery::joint_enrollment(&mut payer.store).unwrap();
        let recipient_original = pndr_recovery::joint_enrollment(&mut receiver.store).unwrap();
        assert!(original.0[..128] == recipient_original.0[..128]);
        assert!(original.0[128..] != recipient_original.0[128..]);
        // The outer registered scopes belong to the protected worker dialect.
        // A nested generic scope owns this separate in-process coordinator and
        // archive backend; it authenticates the same original without mixing
        // either worker's filesystem namespace or message dialect.
        let payer_scope = scope(&payer_scope.join("protection"), &original);
        let recipient_scope = scope(&receiver_scope.join("protection"), &recipient_original);
        let work = payer_scope.root();
        let recipient_work = recipient_scope.root();
        private(&work.join("original"), &original.0);
        private(&recipient_work.join("original"), &recipient_original.0);
        let archive = PinnedArchiveWorker::pin_in_process(
            &pins.archive.path,
            pins.archive.hash(),
            payer_scope.clone(),
        )
        .unwrap();
        let recipient_archive = PinnedArchiveWorker::pin_in_process(
            &pins.archive.path,
            pins.archive.hash(),
            recipient_scope.clone(),
        )
        .unwrap();
        archive
            .enroll_original(&original, &work.join("owner-backend"), work)
            .unwrap();
        recipient_archive
            .enroll_original(
                &recipient_original,
                &recipient_work.join("owner-backend"),
                recipient_work,
            )
            .unwrap();
        let context = genesis.ledger().context();
        let contexts = [1, 2].map(|role| {
            Context::new(
                context.network,
                context.config,
                context.profile,
                genesis.ledger().genesis_hash(),
                Purpose::Delivery,
                role,
                2,
            )
            .unwrap()
        });
        let recipient_key = recipient_archive
            .protect_delivery_key(
                &recipient_original,
                &recipient_work.join("owner-backend"),
                &contexts[0],
                receiver.nam_owner().unwrap().bytes(),
                &nonce(),
                recipient_work,
            )
            .unwrap();
        let recipient_grant = recipient_archive
            .recover_delivery_key(
                &recipient_original,
                &recipient_work.join("owner-backend"),
                recipient_key.ciphertext(),
                recipient_work,
            )
            .unwrap();
        receiver
            .pndr_enroll_delivery(receiver_view, &recipient_grant.grant())
            .unwrap();
        let sender_key = archive
            .protect_delivery_key(
                &original,
                &work.join("owner-backend"),
                &contexts[1],
                payer.nam_owner().unwrap().bytes(),
                &nonce(),
                work,
            )
            .unwrap();
        let sender_grant = archive
            .recover_delivery_key(
                &original,
                &work.join("owner-backend"),
                sender_key.ciphertext(),
                work,
            )
            .unwrap();
        payer
            .pndr_enroll_delivery(payer_view, &sender_grant.grant())
            .unwrap();
        private(
            &work.join("original-receive-key-cipher"),
            recipient_key.ciphertext(),
        );
        private(
            &work.join("original-change-key-cipher"),
            sender_key.ciphertext(),
        );
        let coordinator = crate::pndr_in_process::Coordinator::create(
            &pins.coordinator.path,
            pins.coordinator.hash(),
            payer_scope.clone(),
            &pins.archive.path,
            pins.archive.hash(),
            now,
            now,
        )
        .unwrap();
        let route = coordinator.route().unwrap();
        let (pair, recipient_refs, sender_refs) =
            crate::pndr_send_protection::enrollment_context(coordinator.enrollment()).unwrap();
        // Reuse the identities already durably protected by account enrollment.
        // A fresh unrelated signer would not establish this receiver's request.
        let [issuer, _receiver_sender] = enrolled_issuers(&recipient_original, receiver_secrets);
        let [_payer_recipient, sender_issuer] = enrolled_issuers(&original, payer_secrets);
        let recipient_bundle = bundle(
            &recipient_original,
            &receiver_secrets[..32],
            &issuer,
            1,
            recipient_key.delivery_public(),
            recipient_key.recovery_public(),
            recipient_key.digest(),
            recipient_refs,
            now,
            until,
        );
        let sender_bundle = bundle(
            &original,
            &payer_secrets[..32],
            &sender_issuer,
            2,
            sender_key.delivery_public(),
            sender_key.recovery_public(),
            sender_key.digest(),
            sender_refs,
            now,
            until,
        );
        let recipient = CheckedReceivingPolicy::verify(
            &recipient_bundle,
            issuer.public_key().contact_exchange_bytes(),
            &contexts[0],
            now,
        )
        .unwrap();
        let sender = CheckedReceivingPolicy::verify(
            &sender_bundle,
            sender_issuer.public_key().contact_exchange_bytes(),
            &contexts[1],
            now,
        )
        .unwrap();
        assert!(recipient.destination() == receiver.nam_owner().unwrap().bytes());
        assert!(sender.destination() == payer.nam_owner().unwrap().bytes());
        fs::DirBuilder::new()
            .mode(0o700)
            .create(work.join("verifier"))
            .unwrap();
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
                payer_scope.session(),
                [Floor::genesis(&pair).unwrap(); 2],
                transport,
                verifier,
            )
            .unwrap(),
        );
        drop(route);
        Self {
            payer_scope,
            _recipient_scope: recipient_scope,
            coordinator,
            archive,
            authority,
            original,
            seal: crate::pndr_seal::PinnedSealWorker::pin(&pins.seal.path, pins.seal.hash())
                .ok()
                .unwrap(),
            open: crate::pndr_envelope::PinnedWorker::pin(&pins.open.path, pins.open.hash())
                .ok()
                .unwrap(),
            issuer,
            recipient,
            sender,
            recipient_bundle,
            sender_bundle,
            until,
        }
    }
    pub(crate) fn route(&self) -> InProcessScope {
        self.coordinator.route().unwrap()
    }
    pub(crate) fn bootstrap(&self, payer: &mut WalletV2, view: &mut VerifiedIncremental) {
        let _route = self.route();
        payer
            .store
            .install_local_capacity(&self.authority, Capacity::DposI5LocalV1)
            .unwrap();
        let path = self.payer_scope.root().join("initial-wallet-archive");
        pndr_recovery::export_joint(&mut payer.store, &self.original, &path).unwrap();
        payer
            .store
            .bootstrap_pndr_publication(self.authority.clone(), fs::read(path).unwrap())
            .unwrap();
        payer
            .store
            .install_local_capacity(&self.authority, Capacity::DposI5LocalV1)
            .unwrap();
        // Refreshing reuses the authenticated public cut and selects the newly
        // published private generation; callers own the actual history advance.
        payer.refresh_view(view).unwrap();
    }
    pub(crate) fn seal_payload(&self, payload: &cec_nam::private::Payload) -> Vec<u8> {
        let raw = payload.encode().unwrap();
        let frame = crate::pndr_seal::seal(
            &self.seal,
            self.recipient.delivery_key(),
            &raw,
            self.recipient.context(),
            Duration::from_secs(30),
        )
        .ok()
        .unwrap();
        frame.frame().to_vec()
    }
    pub(crate) fn recipient_frame(&self, payer: &mut WalletV2, command: Id) -> Vec<u8> {
        let _route = self.route();
        payer.store.pndr_frames(&command).unwrap().unwrap()[0]
            .note
            .clone()
    }
    pub(crate) fn preflight(
        &self,
        genesis: &ApplicationGenesis,
        payer: &mut WalletV2,
        command: Id,
    ) {
        let _route = self.route();
        let work = self.payer_scope.root();
        crate::pndr_owner_services::preflight_scalar_capacity(
            payer,
            command,
            &self.authority,
            crate::pndr_owner_services::ScalarProtectionInputs {
                genesis,
                original: &self.original,
                enrollment: &work.join("p/enrollment"),
                endpoint: &work.join("p/c.sock"),
                recipient_key_cipher: &work.join("original-receive-key-cipher"),
                sender_key_cipher: &work.join("original-change-key-cipher"),
                archive_worker: &self.archive,
                recovery_backend: &work.join("owner-backend"),
                owner_root: work,
                archive_codec: ArchiveCodec::DposI5LocalV1,
                clock: &work.join("clock"),
                required_until: self.until,
            },
        )
        .unwrap();
    }
    pub(crate) fn release(
        &self,
        genesis: &ApplicationGenesis,
        payer: &mut WalletV2,
        view: &mut VerifiedIncremental,
        command: Id,
        now: u64,
    ) -> Vec<u8> {
        let _route = self.route();
        let outbox = payer.store.pndr_outbox(&command).unwrap().unwrap();
        let saved = payer.store.pndr_send_request(&command).unwrap().unwrap();
        for (index, output) in outbox.outputs.iter().enumerate() {
            let (key, context) = match (output.role, output.leg) {
                (1, Some(leg)) => (
                    &saved.legs[leg].recipient.key,
                    &saved.legs[leg].recipient.context,
                ),
                (2, None) => (&saved.sender_key, &saved.change_context),
                _ => panic!("ordinary R2 output role"),
            };
            let frame = crate::pndr_seal::seal(
                &self.seal,
                key,
                &output.payload,
                &Context::decode(context).unwrap(),
                Duration::from_secs(30),
            )
            .ok()
            .unwrap();
            payer
                .store
                .pndr_retain_frame(command, index, Purpose::Delivery, frame.frame())
                .unwrap();
        }
        payer.refresh_view(view).unwrap();
        let work = self.payer_scope.root();
        let (archive, protection) = crate::pndr_owner_services::prepare_scalar_protection(
            payer,
            command,
            crate::pndr_owner_services::ScalarProtectionInputs {
                genesis,
                original: &self.original,
                enrollment: &work.join("p/enrollment"),
                endpoint: &work.join("p/c.sock"),
                recipient_key_cipher: &work.join("original-receive-key-cipher"),
                sender_key_cipher: &work.join("original-change-key-cipher"),
                archive_worker: &self.archive,
                recovery_backend: &work.join("owner-backend"),
                owner_root: work,
                archive_codec: ArchiveCodec::DposI5LocalV1,
                clock: &work.join("clock"),
                required_until: self.until,
            },
        )
        .unwrap();
        let mut bytes = Vec::new();
        payer
            .pndr_release_to(
                view,
                &NativeCrypto::new(),
                command,
                &protection,
                &archive,
                &self.authority,
                &mut crate::pndr_send_protection::NativeEscapeAuthority {
                    authority: &self.authority,
                },
                &mut bytes,
                &|| Ok(now),
            )
            .unwrap();
        assert!(bytes == outbox.bytes);
        bytes
    }
}
