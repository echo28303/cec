//! Separate deliberate consent for the installed owner's public receiving policy.

use super::*;
use crate::{
    native_network::ViewToken,
    native_receiving::{now, successor as receiving},
    pndr_send_contact::CheckedReceivingPolicy,
    private_authority_store::{accept_protected, read_protected},
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
};
use cec_crypto::{
    pndr_contacts::{BUNDLE_BODY_LEN, ContactPublicKey},
    pndr_nd1::{Context, Purpose},
};
use std::os::unix::fs::OpenOptionsExt;

/// The exact native proposal to display before separate consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedReceivingView {
    pub proposal_sha256: Id,
    pub renewal_sha256: Id,
    pub original_bundle_sha256: Id,
    pub parent: Id,
    pub account: Id,
    pub contact_root: Id,
    pub destination: Id,
    pub issued_at: u64,
    pub valid_until: u64,
    pub generation: u64,
}

/// Native RAM only. Its session and selection must still be current at apply.
pub struct ManagedReceivingReview {
    session: Session,
    token: ViewToken,
    view: ManagedReceivingView,
}

impl ManagedReceivingReview {
    pub fn view(&self) -> &ManagedReceivingView {
        &self.view
    }
}

/// Constructed only after successful installed Start on the renewed term.
pub(crate) struct ManagedReceivingConnection {
    term: TermSuccessor,
    installation: Id,
    account: Id,
    genesis: Arc<ApplicationGenesis>,
}

impl ManagedReceivingConnection {
    pub(super) fn term(&self) -> &TermSuccessor {
        &self.term
    }

    pub(super) fn new(
        term: TermSuccessor,
        installation: Id,
        account: Id,
        genesis: Arc<ApplicationGenesis>,
    ) -> Self {
        Self {
            term,
            installation,
            account,
            genesis,
        }
    }
}

struct Proposal {
    view: ManagedReceivingView,
    original: [u8; 160],
    prior: Zeroizing<Vec<u8>>,
    delivery: Context,
    root: ContactPublicKey,
    unsigned: Vec<u8>,
    body: Vec<u8>,
}

impl Proposal {
    fn create(
        connection: &ManagedReceivingConnection,
        selected: &SelectedOwner,
        context: AccountContext,
    ) -> Result<Self> {
        let term = &connection.term;
        let original = selected.original()?.0;
        let context_prefix = [
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
        ]
        .concat();
        if original[..128] != context_prefix
            || digest(&original) != term.original_q_sha256
            || selected.public_owner()? != term.owner_q
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let prior = selected
            .read_selected_only(
                &selected.directory().join("receive-bundle"),
                BUNDLE_BODY_LEN + 64,
            )?
            .ok_or(WalletError::RecoveryGuarded)?;
        term.check_receiving_original(&prior)?;
        let delivery = Context::new(
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
            Purpose::Delivery,
            1,
            1,
        )
        .map_err(|_| WalletError::Network)?;
        let contact_root = selected.secrets()[128..160]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let root = ContactPublicKey::parse(contact_root).map_err(|_| WalletError::Artifact)?;
        let prior_policy =
            CheckedReceivingPolicy::verify_archival_original(&prior, contact_root, &delivery)?;
        if prior_policy.destination() != term.owner_q {
            return Err(WalletError::RecoveryGuarded);
        }
        let issued_at = term.view.not_before;
        let valid_until = term.view.valid_until;
        let body = prior_policy.s18_successor_body(issued_at, valid_until)?;
        let original_bundle_sha256 = digest(&prior);
        let mut unsigned = receiving::proposal_prefix(
            connection.installation,
            term.view.proposal_sha256,
            term.signature_sha256,
            connection.account,
            term.original_q_sha256,
            original_bundle_sha256,
        );
        unsigned.extend(&body);
        let view = ManagedReceivingView {
            proposal_sha256: digest(&unsigned),
            renewal_sha256: term.view.proposal_sha256,
            original_bundle_sha256,
            parent: prior_policy.bundle_id(),
            account: connection.account,
            contact_root,
            destination: term.owner_q,
            issued_at,
            valid_until,
            generation: prior_policy.generation() + 1,
        };
        Ok(Self {
            view,
            original,
            prior,
            delivery,
            root,
            unsigned,
            body,
        })
    }

    fn authenticate(&self, record: &[u8]) -> Result<ManagedReceivingResult> {
        if record.len() != receiving::RECORD_MAX || !record.starts_with(&self.unsigned) {
            return Err(WalletError::RecoveryGuarded);
        }
        let time = now()?;
        let (package, result) = receiving::authenticate(
            record,
            self.view.account,
            &self.original,
            &self.prior,
            self.root,
            &self.delivery,
            self.view.destination,
            time,
        )?;
        package.checked_policy().contact_valid_at(time)?;
        Ok(result)
    }
}

impl NativeWallet {
    /// A local availability hint. Only the exact checked review may authorize
    /// issuance or repair.
    pub fn has_current_managed_receiving_term(&self, session: &Session) -> bool {
        self.authority.check_session(session).is_ok()
            && !self.runtime_is_finished()
            && self
                .managed_receiving_connection
                .as_ref()
                .is_some_and(|connection| {
                    managed_deadline(
                        connection.term.view.valid_until,
                        connection.term.view.not_before,
                    )
                    .is_ok()
                })
    }
}

impl InstalledSetup {
    pub fn review_managed_receiving(
        &self,
        setup: &NativeSetup,
        wallet: &NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<ManagedReceivingReview> {
        let (connection, selected, token) =
            self.receiving_connection(setup, wallet, session, network, account)?;
        let _lease = selected.setup_lease()?;
        let proposal = Proposal::create(connection, selected, account.context())?;
        self.check_receiving_connection(wallet, connection)?;
        network.publish_selected(&token, || ManagedReceivingReview {
            session: session.clone(),
            token: token.clone(),
            view: proposal.view,
        })
    }

    /// One explicit consent to issue or recover the exact reviewed proposal.
    /// A repeat on retained bytes performs no signing or enrollment.
    pub fn apply_managed_receiving_reviewed(
        &self,
        setup: &NativeSetup,
        wallet: &NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: ManagedReceivingReview,
        current: impl Fn() -> bool,
    ) -> Result<ManagedReceivingResult> {
        if !current() || wallet.authority.check_session(&review.session).is_err() {
            return Err(WalletError::RecoveryGuarded);
        }
        let (connection, selected, _) =
            self.receiving_connection(setup, wallet, session, network, account)?;
        let _lease = selected.setup_lease()?;
        let proposal = Proposal::create(connection, selected, account.context())?;
        if proposal.view != review.view {
            return Err(WalletError::RecoveryGuarded);
        }
        let admit = || {
            if !current() {
                return Err(WalletError::RecoveryGuarded);
            }
            self.check_receiving_connection(wallet, connection)
        };
        network.publish_selected(&review.token, || {
            retain_exact_receiving(
                &selected.directory().join(receiving::RECORD),
                selected.records(),
                &proposal.unsigned,
                |record| proposal.authenticate(record),
                &admit,
                || {
                    setup::sign_s22_installed_receiving(
                        selected,
                        &connection.genesis,
                        &proposal.prior,
                        &proposal.body,
                        &admit,
                    )
                },
            )
        })?
    }

    fn receiving_connection<'a>(
        &self,
        setup: &NativeSetup,
        wallet: &'a NativeWallet,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<(&'a ManagedReceivingConnection, &'a SelectedOwner, ViewToken)> {
        setup.check_installed_managed_start(wallet, session, self.selection, account.context())?;
        let (token, account_id, _, owner) = network.receiving_binding(wallet, session, account)?;
        let selected = self.selected(wallet, session)?;
        let connection = wallet
            .managed_receiving_connection
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if connection.installation != self.selection
            || connection.account != account_id
            || connection.term.owner_q != owner
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Recheck the currently selected Direct route. The view token holds
        // this same authenticated network revision through the durable effect.
        selected.direct_service_route_revision()?;
        self.check_receiving_connection(wallet, connection)?;
        Ok((connection, selected, token))
    }

    fn check_receiving_connection(
        &self,
        wallet: &NativeWallet,
        connection: &ManagedReceivingConnection,
    ) -> Result<()> {
        if wallet.runtime_is_finished() {
            return Err(WalletError::RecoveryGuarded);
        }
        connection.term.check_current(self)?;
        connection.term.check_discovery_selection(self)
    }
}

/// The caller holds the original setup lease. Authenticate a staged record
/// before allowing the explicit exact retry to finish its atomic selection.
fn retain_exact_receiving<T>(
    path: &Path,
    key: &SelectedRecordKey,
    unsigned: &[u8],
    authenticate: impl Fn(&[u8]) -> Result<T>,
    admit: impl Fn() -> Result<()>,
    sign: impl FnOnce() -> Result<[u8; 64]>,
) -> Result<T> {
    let limit = receiving::RECORD_MAX;
    admit()?;
    let read = || receiving::read_selected(path, key);
    let (record, sealed, result) = match read() {
        Ok(Some(record)) => {
            let result = authenticate(&record)?;
            admit()?;
            // Recover an acknowledgement lost after rename or directory sync.
            // Reaffirm the existing commit without creating another stage.
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .and_then(|file| file.sync_all())
                .map_err(|_| WalletError::Io)?;
            fs::File::open(path.parent().ok_or(WalletError::Artifact)?)
                .and_then(|file| file.sync_all())
                .map_err(|_| WalletError::Io)?;
            if read()?.as_deref().map(Vec::as_slice) != Some(record.as_slice()) {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(result);
        }
        Ok(None) => {
            admit()?;
            let mut record = unsigned.to_vec();
            record.extend(sign()?);
            let record = Zeroizing::new(record);
            let result = authenticate(&record)?;
            let sealed = key
                .seal(path, RecordPurpose::Authority, &record, limit)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            // Atomically seed the permanent lock inode with the complete
            // authenticated intent. Any first-install interruption before
            // this rename leaves no selected or undecided authority name.
            admit()?;
            setup::write_new(&path.with_extension("authority-lock"), &sealed)?;
            (record, sealed, result)
        }
        Err(error) => {
            let sealed = receiving::read_intent(path, key)?.ok_or(error)?;
            let record = receiving::open_intent(path, key, &sealed)?;
            let result = authenticate(&record)?;
            if read_protected(path, limit, key)
                .map_err(|_| WalletError::RecoveryGuarded)?
                .is_some_and(|previous| previous != record.as_slice())
            {
                return Err(WalletError::RecoveryGuarded);
            }
            (record, sealed, result)
        }
    };
    admit()?;
    prepare_receiving_stage(path, &sealed)?;
    admit()?;
    accept_protected(path, &record, limit, key, |previous| {
        if previous.is_some_and(|previous| previous != record.as_slice()) {
            return Err(std::io::Error::other("SELECTED_RECORD_CHANGED"));
        }
        Ok(())
    })
    .map_err(|_| WalletError::RecoveryGuarded)?;
    if read()?.as_deref().map(Vec::as_slice) != Some(record.as_slice()) {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(result)
}

fn prepare_receiving_stage(path: &Path, sealed: &[u8]) -> Result<()> {
    let stage = path.with_extension("authority-stage");
    match fs::symlink_metadata(&stage) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            setup::write_new(&stage, sealed)
        }
        Err(_) => Err(WalletError::Io),
        Ok(_) => {
            let staged =
                crate::secret_store::read_private(&stage, receiving::RECORD_MAX + OVERHEAD)?;
            if staged == sealed {
                return Ok(());
            }
            // Only a strict byte prefix of the immutable authenticated
            // intent can be repaired. A different complete or partial
            // candidate remains untouched.
            if !sealed.starts_with(&staged) {
                return Err(WalletError::RecoveryGuarded);
            }
            crate::secret_store::atomic_replace(
                stage.parent().ok_or(WalletError::Artifact)?,
                stage
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or(WalletError::Artifact)?,
                sealed,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        native_share::{
            encode_complete_receiving, verify_complete_receiving,
            verify_complete_receiving_successor,
        },
        pndr_send_protection::EnrolledContactReferences,
        wallet_store::pndr_recovery::Original,
    };
    use cec_crypto::pndr_contacts::ContactIssuer;
    use rand_core::{OsRng, RngCore};
    use std::{cell::Cell, os::unix::fs::DirBuilderExt};

    #[test]
    fn s22_exact_issuance_recovers_dropped_ack_and_repairs_only_after_validation() {
        let directory =
            std::env::temp_dir().join(format!("cec-s22-receiving-{}", OsRng.next_u64()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let path = directory.join(receiving::RECORD);
        let prior_path = directory.join("receive-bundle");
        let key =
            SelectedRecordKey::from_persisted([31; 32], [32; 32], [33; 32], [34; 32], &directory)
                .unwrap();
        let account = [30; 32];
        let issuer = ContactIssuer::generate().unwrap();
        let root = issuer.public_key();
        let seed = [7; 32];
        let owner = crate::nam_owner_from_seed(&seed).unwrap();
        let context =
            Context::new([1; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1).unwrap();
        let original = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]]
            .concat()
            .try_into()
            .unwrap();
        let prior = setup::receiving_bundle(
            &Original(original),
            &seed,
            &issuer,
            1,
            &[6; 1216],
            &[7; 1216],
            [8; 32],
            EnrolledContactReferences {
                directory: [9; 32],
                arrangement: [10; 32],
                policy: [11; 32],
            },
            100,
            200,
        )
        .unwrap();
        accept_protected(&prior_path, &prior, prior.len(), &key, |_| Ok(())).unwrap();
        let prior_sealed = fs::read(&prior_path).unwrap();
        let old = CheckedReceivingPolicy::verify_archival_original(
            &prior,
            root.contact_exchange_bytes(),
            &context,
        )
        .unwrap();
        let body = old.s18_successor_body(250, 350).unwrap();
        let mut unsigned = receiving::proposal_prefix(
            [20; 32],
            [21; 32],
            [22; 32],
            account,
            digest(&original),
            digest(&prior),
        );
        unsigned.extend(&body);
        let lock = path.with_extension("authority-lock");
        let staged = path.with_extension("authority-stage");
        let read = || receiving::read_selected(&path, &key);
        let authenticate = |record: &[u8]| {
            if !record.starts_with(&unsigned) {
                return Err(WalletError::RecoveryGuarded);
            }
            receiving::authenticate(
                record, account, &original, &prior, root, &context, owner, 250,
            )
        };
        let allowed = Cell::new(false);
        let sign_calls = Cell::new(0);
        let stop_after_intent = Cell::new(false);
        let apply = || {
            retain_exact_receiving(
                &path,
                &key,
                &unsigned,
                authenticate,
                || {
                    if !allowed.get() {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    if stop_after_intent.get() && lock.exists() {
                        return Err(WalletError::Io);
                    }
                    Ok(())
                },
                || {
                    sign_calls.set(sign_calls.get() + 1);
                    issuer.sign_bundle(&body).map_err(|_| WalletError::Crypto)
                },
            )
        };
        assert!(apply().is_err());
        assert_eq!(sign_calls.get(), 0);
        assert!(read().unwrap().is_none());
        allowed.set(true);
        // Interrupt the real first installation with only the stable
        // intent in place. No passive read can select it or open a stage.
        stop_after_intent.set(true);
        assert!(apply().is_err());
        assert_eq!(sign_calls.get(), 1);
        let intent = fs::read(&lock).unwrap();
        assert!(read().is_err());
        assert!(!path.exists());
        assert!(!staged.exists());
        stop_after_intent.set(false);
        // Drop the actual successful reply after its signed result is retained.
        drop(apply().unwrap());
        assert_eq!(sign_calls.get(), 1);
        let retained = read().unwrap().unwrap();
        let (package, passive) = authenticate(&retained).unwrap();
        let bytes = encode_complete_receiving(package.export()).unwrap();
        let trusted_prior = encode_complete_receiving(&prior).unwrap();
        let independent =
            verify_complete_receiving_successor(&bytes, &trusted_prior, root, &context, owner, 250)
                .unwrap();
        assert_eq!(independent.receiving().records()[0], prior);
        assert_eq!(independent.receiving().generation(), 2);
        assert_eq!(passive.bundle_id, independent.receiving().bundle_id());
        assert_eq!(passive.package_sha256, digest(&bytes));
        assert_eq!(passive.result_id, digest(&retained));
        assert_eq!(passive.proposal_sha256, digest(&unsigned));
        assert!(verify_complete_receiving(&trusted_prior, root, &context, owner, 250).is_err());
        assert!(
            verify_complete_receiving_successor(&bytes, &trusted_prior, root, &context, owner, 350)
                .is_err()
        );
        assert!(
            verify_complete_receiving_successor(
                &bytes,
                &trusted_prior,
                root,
                &context,
                [1; 32],
                250
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), intent);
        fs::remove_file(&path).unwrap();
        let partial_stage = &intent[..intent.len() / 2];
        crate::secret_store::write_new_sync(&staged, partial_stage).unwrap();
        // The passive path refuses the interrupted selection. No main is
        // installed by reading or by a crossed renewal or parent retry.
        assert!(read().is_err());
        for changed_at in [
            unsigned.len() - BUNDLE_BODY_LEN - 5 * 32,
            unsigned.len() - BUNDLE_BODY_LEN + 179,
        ] {
            let mut other = unsigned.clone();
            other[changed_at] ^= 1;
            let result = retain_exact_receiving(
                &path,
                &key,
                &other,
                |record| {
                    if !record.starts_with(&other) {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    authenticate(record)
                },
                || Ok(()),
                || panic!("crossed retry attempted signing"),
            );
            assert!(result.is_err());
            assert!(!path.exists());
            assert_eq!(fs::read(&staged).unwrap(), partial_stage);
        }
        assert_eq!(apply().unwrap().1, passive);
        assert_eq!(apply().unwrap().1, passive);
        assert_eq!(sign_calls.get(), 1);
        assert!(!staged.exists());
        assert_eq!(read().unwrap().unwrap().as_slice(), retained.as_slice());
        assert_eq!(fs::read(&path).unwrap(), intent);
        assert_eq!(fs::read(&lock).unwrap(), intent);
        assert_eq!(fs::read(&prior_path).unwrap(), prior_sealed);
        fs::remove_dir_all(&directory).unwrap();
    }
}
