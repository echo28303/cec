//! Shared direct-move composition from authenticated owner history.
//! The caller retains the separate exact profile, writer and action checks.
use crate::{Id, Result, WalletError};
use cec_ledger::staking::State;
use cec_nam::{
    dpos::{Action, Artifacts, Claim, Units, Witness},
    note::FieldBytes,
    proof::NoteTree,
};

fn membership(state: &State, input: &Claim) -> Result<cec_nam::proof::Membership> {
    let commitments = state.commitments();
    let cm = input
        .commitment(state.binding(), Artifacts::profile())
        .map_err(|_| WalletError::History)?;
    let position = commitments
        .iter()
        .position(|candidate| *candidate == cm)
        .ok_or(WalletError::History)?;
    NoteTree::new(commitments)
        .map_err(|_| WalletError::History)?
        .membership(u32::try_from(position).map_err(|_| WalletError::Limit)?)
        .map_err(|_| WalletError::History)
}

pub(crate) fn prepare_dpos_move_request(
    state: &State,
    secret: FieldBytes,
    input: Claim,
    units: impl Into<cec_nam::dpos::Shares>,
    destination: Id,
    context: Id,
    native_root: Id,
) -> Result<Witness> {
    let request = input
        .nullifier(state.binding(), Artifacts::profile(), secret.field())
        .map_err(|_| WalletError::History)?
        .bytes();
    let outputs = state
        .requested_move_metadata(&input.metadata, units, destination, request)
        .map_err(|_| WalletError::History)?;
    let path = membership(state, &input)?;
    Witness::move_request(
        state.binding(),
        state.checkpoint(),
        state.root().map_err(|_| WalletError::History)?,
        &[input],
        vec![path],
        secret.field(),
        outputs,
        destination,
        context,
        FieldBytes::new(native_root).map_err(|_| WalletError::History)?,
    )
    .map_err(|_| WalletError::History)
}

pub(crate) fn prepare_dpos_move_realization(
    state: &State,
    secret: FieldBytes,
    input: Claim,
    context: Id,
    native_root: Id,
) -> Result<Witness> {
    let outputs = state
        .realized_move_metadata(&input.metadata)
        .map_err(|_| WalletError::History)?;
    let path = membership(state, &input)?;
    Witness::continuation(
        state.binding(),
        state.checkpoint(),
        state.root().map_err(|_| WalletError::History)?,
        &[input],
        vec![path],
        secret.field(),
        outputs,
        Action::RealizeMove,
        None,
        context,
        FieldBytes::new(native_root).map_err(|_| WalletError::History)?,
    )
    .map_err(|_| WalletError::History)
}
