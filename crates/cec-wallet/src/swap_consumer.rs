//! Typed frontend interface over the one durable shared swap engine. The CLI,
//! Tauri backend and local automation can all use these exact action methods;
//! adapters remain responsible for independently verified chain observations.
use cec_swap_core::{
    Hash, Result, Secret,
    adapter::{Action, ChainAdapter, Receipt, SignerProvider, SignerRef},
    engine::{BranchArtifacts, Status, SwapEngine},
    terms::{Role, SignedAgreement},
};
use std::path::Path;

pub struct SwapConsumer<A, S> {
    pub engine: SwapEngine,
    adapter: A,
    signer: S,
}
impl<A: ChainAdapter, S: SignerProvider> SwapConsumer<A, S> {
    pub fn new(engine: SwapEngine, adapter: A, signer: S) -> Self {
        Self {
            engine,
            adapter,
            signer,
        }
    }
    pub fn accept(
        &mut self,
        intent: Hash,
        quote: SignedAgreement,
        role: Role,
        secret: Option<Secret>,
        salt: Secret,
        branches: BranchArtifacts,
        signers: Vec<SignerRef>,
    ) -> Result<Hash> {
        self.engine.accept(
            self.engine.version(),
            intent,
            quote,
            role,
            secret,
            salt,
            branches,
            signers,
            &mut self.adapter,
        )
    }
    pub fn status(&self, swap: Hash) -> Result<Status> {
        self.engine.status(swap)
    }
    pub fn list(&self) -> Result<Vec<Status>> {
        self.engine.list()
    }
    /// Persists fresh independent observations and cursor progress.
    pub fn watch(&mut self, swap: Hash) -> Result<Status> {
        self.engine
            .reconcile(self.engine.version(), swap, &mut self.adapter)
    }
    pub fn resume(&mut self, swap: Hash) -> Result<Status> {
        self.watch(swap)
    }
    pub fn execute(
        &mut self,
        intent: Hash,
        swap: Hash,
        action: Action,
        signer: &SignerRef,
    ) -> Result<Receipt> {
        self.engine.execute(
            self.engine.version(),
            intent,
            swap,
            action,
            signer,
            &mut self.adapter,
            &mut self.signer,
        )
    }
    pub fn claim(
        &mut self,
        intent: Hash,
        swap: Hash,
        role: Role,
        signer: &SignerRef,
    ) -> Result<Receipt> {
        self.execute(
            intent,
            swap,
            match role {
                Role::CecContributor => Action::ClaimExternal,
                Role::ExternalContributor => Action::ClaimCec,
            },
            signer,
        )
    }
    pub fn refund(
        &mut self,
        intent: Hash,
        swap: Hash,
        role: Role,
        signer: &SignerRef,
    ) -> Result<Receipt> {
        self.execute(
            intent,
            swap,
            match role {
                Role::CecContributor => Action::RefundCec,
                Role::ExternalContributor => Action::RefundExternal,
            },
            signer,
        )
    }
    /// Pay an already resolved native-ETH credit to its authorized beneficiary.
    /// The engine verifies the local role and the adapter verifies EOA authority.
    pub fn withdraw(&mut self, intent: Hash, swap: Hash, signer: &SignerRef) -> Result<Receipt> {
        let beneficiary = self.engine.external_withdrawal_destination(swap)?;
        self.withdraw_to(intent, swap, beneficiary, signer)
    }
    /// A different destination is an explicit part of this durable business
    /// intent. It never changes who is authorized to consume the credit.
    pub fn withdraw_to(
        &mut self,
        intent: Hash,
        swap: Hash,
        destination: [u8; 20],
        signer: &SignerRef,
    ) -> Result<Receipt> {
        self.execute(
            intent,
            swap,
            Action::WithdrawExternal { destination },
            signer,
        )
    }
    pub fn cancel_unfunded(&mut self, swap: Hash) -> Result<Status> {
        self.engine
            .cancel_unfunded(self.engine.version(), swap, &mut self.adapter)
    }
    pub fn export_recovery(&self, path: &Path) -> Result<()> {
        self.engine.export_recovery(path)
    }
}
