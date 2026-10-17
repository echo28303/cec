//! The default-off S17 offline factory uses the actual common RuntimeActor.
//! Every supported local route rejoins one gate; production network loaders are
//! unchanged. Backends receive no caller-controlled protection permission.
//! This laboratory coordinator synchronously uses finite owner-local Unix
//! protocols (new coverage calls120s; inherited native transport calls600s) under
//! the owning command/process supervisor. It does not claim production runtime
//! responsiveness. Resume requests one retry; startup never schedules a send.
use super::*;
use crate::pndr_send_protection::{CheckedProtection, EscapeAuthority, ProtectionSource};
use crate::wallet_store::pndr_recovery::CheckedSenderArchive;
use crate::wallet_v2::WalletV2;
use crate::{Result, WalletError};
use cec_abci::{incremental::VerifiedIncremental, pndr_publication::Authority};
use cec_crypto::NativeCrypto;
use std::fs::File;

/// Owns a selected real wallet and independently checked shared writer. Objects
/// can be installed only by their authentic verification constructors.
pub(crate) struct Coordinator {
    pub(crate) wallet: WalletV2,
    pub(crate) view: VerifiedIncremental,
    pub(crate) crypto: NativeCrypto,
    pub(crate) command: [u8; 32],
    pub(crate) native: Arc<Authority>,
    pub(crate) escape: Box<dyn EscapeAuthority + Send>,
    pub(crate) protection: Option<CheckedProtection>,
    pub(crate) protection_source: Option<Box<dyn ProtectionSource>>,
    pub(crate) archive: Option<CheckedSenderArchive>,
    pub(crate) dispatch: Arc<Mutex<File>>,
    pub(crate) export: Arc<Mutex<File>>,
    pub(crate) export_path: String,
    pub(crate) successful_sinks: u64,
}
impl Coordinator {
    fn dispatch(&mut self, export: bool) -> Result<()> {
        let fresh = self
            .protection_source
            .as_mut()
            .ok_or(WalletError::RecoveryGuarded)?
            .refresh()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.protection = Some(fresh);
        #[cfg(test)]
        crate::wallet_v2::pndr_send::maybe_native_boundary(
            crate::pndr_s17_kill_tests::Boundary::Protected,
        )?;
        let protection = self
            .protection
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let archive = self.archive.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let sink = if export {
            self.export.clone()
        } else {
            self.dispatch.clone()
        };
        let mut sink = sink.lock().map_err(|_| WalletError::Io)?;
        self.wallet.pndr_release_to(
            &mut self.view,
            &self.crypto,
            self.command,
            protection,
            archive,
            &self.native,
            &mut *self.escape,
            &mut *sink,
        )?;
        sink.sync_all().map_err(|_| WalletError::Io)?;
        #[cfg(test)]
        crate::wallet_v2::pndr_send::maybe_native_boundary(
            crate::pndr_s17_kill_tests::Boundary::SinkReceived,
        )?;
        self.successful_sinks = self
            .successful_sinks
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        Ok(())
    }
}
/// Configured only by the explicit offline factory. It cannot create commands,
/// obtain contact secrets or open a production network transport.
pub(crate) struct PndrSendBackend {
    coordinator: Arc<Mutex<Coordinator>>,
    automatic: bool,
}
impl PndrSendBackend {
    pub(crate) fn new(coordinator: Arc<Mutex<Coordinator>>) -> Self {
        Self {
            coordinator,
            automatic: false,
        }
    }
}
impl Backend for PndrSendBackend {
    type ProofJob = ();
    type ProofResult = ();
    type NetworkJob = ();
    type NetworkResult = ();
    fn execute(
        &mut self,
        request: RuntimeRequest,
    ) -> std::result::Result<RuntimeResponse, ActorError> {
        let mut c = self.coordinator.lock().map_err(|_| ActorError::Backend)?;
        let command = c.command;
        let exact = match c.wallet.pndr_local_command_id(command) {
            Ok(exact) => exact,
            // Stale checked identity authorizes nothing, and is not itself
            // proof of a FENCE. Preserve an explicit refusal for both routes.
            Err(WalletError::JournalRollback | WalletError::RecoveryGuarded) => {
                return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
            }
            // Arbitrary I/O/corruption never passes the fence negative.
            Err(_) => return Err(ActorError::Backend),
        };
        let result = match request.command {
            TypedRuntimeCommand::Release { command_id } if command_id == exact => c.dispatch(false),
            TypedRuntimeCommand::Export { command_id, path }
                if command_id == exact && path == c.export_path =>
            {
                c.dispatch(true)
            }
            TypedRuntimeCommand::Resume => {
                self.automatic = true;
                Ok(())
            }
            // This bounded one-outbox factory does not implement production
            // persisted policy/pause scheduling. Unsupported controls refuse
            // before any mutation; cancellation only clears the local trigger.
            TypedRuntimeCommand::Pause | TypedRuntimeCommand::Policy { .. } => {
                Err(WalletError::RecoveryGuarded)
            }
            TypedRuntimeCommand::Status | TypedRuntimeCommand::Stop => Ok(()),
            TypedRuntimeCommand::CommandStatus { command_id } if command_id == exact => Ok(()),
            // Recovery creation, Seal/Resolve, swaps, CLI-like Send and arbitrary
            // byte helpers have no accepted candidate route in this factory.
            _ => Err(WalletError::RecoveryGuarded),
        };
        Ok(if result.is_ok() {
            RuntimeResponse::new(ResponseStatus::Accepted)
        } else {
            RuntimeResponse::refused(ResponseCode::AuthorityGuarded)
        })
    }
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> std::result::Result<Option<WorkJob<(), ()>>, ActorError> {
        if pool == Pool::Network && self.automatic {
            self.automatic = false;
            // The static worker is deliberately never handed signed bytes.
            // This bounded local sink shares precisely the command gate.
            let _guarded = self
                .coordinator
                .lock()
                .map_err(|_| ActorError::Backend)?
                .dispatch(false);
        }
        Ok(None)
    }
    fn prove(_: ()) -> std::result::Result<(), WorkerError> {
        Err(WorkerError::Failed)
    }
    fn network(_: ()) -> std::result::Result<(), WorkerError> {
        Err(WorkerError::Failed)
    }
    fn apply_result(
        &mut self,
        _: JobTicket,
        _: WorkerResult<(), ()>,
    ) -> std::result::Result<Apply, ActorError> {
        Ok(Apply::DeferredRetained)
    }
    fn defer(&mut self, _: JobTicket, _: DeferReason) -> std::result::Result<(), ActorError> {
        Ok(())
    }
    fn cancel_all_durable(&mut self, _: DeferReason) -> std::result::Result<(), ActorError> {
        self.automatic = false;
        Ok(())
    }
}
