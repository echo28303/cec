//! Exact fresh sensitive authorization for a root-free selected spending file.
use super::*;
use crate::{
    selected_spending::{self, SpendingTransferApproval, SpendingTransferBinding},
    wallet_recovery_package::OfflineChecker,
};
use std::os::unix::ffi::OsStrExt;

/// Frozen native selection. Contains public expectations and a recipient only;
/// no terminal leaf, source root, Catalog key or recovery factor escapes capture.
pub struct SelectedSpendingAction {
    session: Session,
    approval: ActionPreview,
    transfer: SpendingTransferApproval,
    recipient: age::x25519::Recipient,
    destination: views::CapturedDestination,
    binding: Id,
    inventory: crate::selected_spending::SpendingFactorInventory,
}
impl SelectedSpendingAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
    pub fn transfer_approval(&self) -> &SpendingTransferApproval {
        &self.transfer
    }
    pub fn factor_inventory(&self) -> &crate::selected_spending::SpendingFactorInventory {
        &self.inventory
    }
    pub fn disclosed_field_classes(&self) -> &'static str {
        "One terminal financial leaf, original account identity/context, eight checked original recovery roles and their signed public historical path strings as inert evidence."
    }
}
fn action_binding(
    transfer: &SpendingTransferApproval,
    destination: &views::CapturedDestination,
) -> Id {
    let (device, inode) = destination.parent_identity();
    let path = destination.path.as_os_str().as_bytes();
    let mut h = Sha256::new();
    h.update(b"CEC-W06-SELECTED-SPENDING-ACTION-v1\0");
    h.update(transfer.digest());
    h.update((path.len() as u64).to_be_bytes());
    h.update(path);
    h.update(device.to_be_bytes());
    h.update(inode.to_be_bytes());
    h.finalize().into()
}
impl NativeWallet {
    #[allow(clippy::too_many_arguments)]
    pub fn selected_spending_preview(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        request_id: Id,
        receiver_destination: Id,
        recipient: &age::x25519::Recipient,
        destination: &Path,
        minimum_required_until: u64,
        checker: &OfflineChecker,
    ) -> Result<SelectedSpendingAction> {
        self.authority.check_session(session).map_err(refused)?;
        if request_id == [0; 32]
            || receiver_destination == [0; 32]
            || destination.starts_with(&self.directory)
            || destination.as_os_str().as_bytes().len() > 4096
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let destination = views::CapturedDestination::capture(destination)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if custody.generation() != self.configuration_generation {
            return Err(WalletError::JournalRollback);
        }
        let capture = custody.capture_selected_spending(request, checker)?;
        let transfer = SpendingTransferApproval {
            expected: capture.authority().expectation(minimum_required_until),
            binding: SpendingTransferBinding {
                request_id,
                source: capture.source_binding(),
                source_generation: custody.generation(),
                recipient: selected_spending::recipient_digest(recipient),
                destination: receiver_destination,
            },
        };
        let inventory = capture.authority().inventory();
        let binding = action_binding(&transfer, &destination);
        capture.recheck()?;
        let approval = self
            .authority
            .preview_local(session, LocalAction::SelectedSpendingExport, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || SelectedSpendingAction {
                session: session.clone(),
                approval,
                transfer,
                recipient: recipient.clone(),
                destination,
                binding,
                inventory,
            })
            .map_err(refused)
    }
    pub fn selected_spending_destination(
        &self,
        session: &Session,
        action: &SelectedSpendingAction,
    ) -> Result<PathBuf> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || action.destination.path.clone())
            .map_err(refused)
    }
    /// Fresh CURRENT authentication and exact one-use native admission precede
    /// encrypted publication. The capture leases survive the final readback.
    pub fn export_selected_spending(
        &self,
        session: &Session,
        action: SelectedSpendingAction,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        checker: &OfflineChecker,
    ) -> Result<Id> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if custody.generation() != self.configuration_generation
            || custody.generation() != action.transfer.binding.source_generation
        {
            return Err(WalletError::JournalRollback);
        }
        let capture = custody.capture_selected_spending(request, checker)?;
        if capture.source_binding() != action.transfer.binding.source
            || capture
                .authority()
                .expectation(action.transfer.expected.minimum_required_until)
                != action.transfer.expected
            || action_binding(&action.transfer, &action.destination) != action.binding
            || Instant::now() >= deadline
        {
            return Err(WalletError::RecoveryGuarded);
        }
        action.destination.validate()?;
        capture.recheck()?;
        let grant = self
            .authority
            .approve_sensitive_authenticated(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&grant, LocalAction::SelectedSpendingExport, &action.binding)
            .map_err(refused)?;
        selected_spending::publish_saved(
            &action.destination.path,
            action.destination.parent_identity(),
            capture.authority(),
            &action.recipient,
            &action.transfer,
        )?;
        capture.recheck()?;
        Ok(action.transfer.expected.authority_digest)
    }
}
