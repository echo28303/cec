use super::ExternalSwapAccounts;
use crate::{
    Result,
    native_swap_signer::{
        ExternalSigner,
        test_fixtures::{prove_bitcoin_fixture, prove_evm_fixture},
    },
};

/// Run inside the original protected owner's selected-account closure. The
/// fixture approves a disposable BTC prevout and an exact local EVM call before
/// signing. Only their independently verified signature checks leave this scope.
pub(crate) fn prove_selected_signers(
    bitcoin: &ExternalSigner,
    evm: &ExternalSigner,
    accounts: &ExternalSwapAccounts,
    escrow_code: &[u8],
) -> Result<()> {
    prove_bitcoin_fixture(bitcoin, accounts.source, &accounts.bitcoin)?;
    prove_evm_fixture(evm, accounts.source, &accounts.evm, escrow_code)
}
