//! Protected private custody for the exact locked-right delivery. Public history
//! cannot recover the owner seed, output opening or original proof intent.
use crate::{Result, WalletError};
use age::x25519;
use cec_core::Id;
use cec_ledger::Ledger;
use cec_nam::{
    note::{self, FieldBytes, Opening},
    operation::{Body, Candidate, Context, Kind},
    proof::SpendWitness,
    vesting::{Artifacts, Statement},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const MAX_ARCHIVE: usize = 160 * 1024;
const PURPOSE: &str = "cec-owner-vesting-delivery-private-v1";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateDelivery {
    schema: String,
    seed: [u8; 32],
    body: Vec<u8>,
    opening: Vec<u8>,
    candidate: Option<Vec<u8>>,
}
impl Drop for PrivateDelivery {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.opening.zeroize();
    }
}
fn private(
    seed: &[u8; 32],
    body: &Body,
    opening: &Opening,
    candidate: Option<&Candidate>,
) -> Result<PrivateDelivery> {
    let Kind::Vesting { statement } = &body.kind else {
        return Err(WalletError::Artifact);
    };
    let statement = Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
    statement
        .check_body(body)
        .map_err(|_| WalletError::Artifact)?;
    let secret = crate::nam_spending_secret(seed)?;
    if statement.owner.bytes() != crate::nam_owner_from_seed(seed)?
        || opening.asset != note::NATIVE
        || opening.amount != statement.amount
        || opening.owner != statement.owner
        || opening.commitment().map_err(|_| WalletError::Note)? != statement.output
    {
        return Err(WalletError::Note);
    }
    opening
        .nullifier(secret.field())
        .map_err(|_| WalletError::Note)?;
    if let Some(candidate) = candidate {
        if candidate.body != *body {
            return Err(WalletError::Artifact);
        }
        Artifacts::shared()
            .map_err(|_| WalletError::Artifact)?
            .verify(body, &candidate.proof)
            .map_err(|_| WalletError::Crypto)?;
    }
    Ok(PrivateDelivery {
        schema: PURPOSE.into(),
        seed: *seed,
        body: body.encode().map_err(|_| WalletError::Artifact)?,
        opening: opening.encode().map_err(|_| WalletError::Note)?.to_vec(),
        candidate: candidate
            .map(Candidate::encode)
            .transpose()
            .map_err(|_| WalletError::Artifact)?,
    })
}
fn seal(data: &PrivateDelivery, recipient: &x25519::Recipient) -> Result<Vec<u8>> {
    let bytes = Zeroizing::new(serde_json::to_vec(data).map_err(|_| WalletError::Artifact)?);
    if bytes.len() > MAX_ARCHIVE {
        return Err(WalletError::Limit);
    }
    age::encrypt(recipient, &bytes).map_err(|_| WalletError::Encryption)
}
/// Retain this ciphertext durably before producing the owner proof. The caller
/// keeps the original recipient identity under its existing private custody.
pub fn seal_intent(
    seed: &[u8; 32],
    context: &Context,
    root: FieldBytes,
    admission: cec_nam::operation::AdmissionPolicy,
    statement: &Statement,
    opening: &Opening,
    recipient: &x25519::Recipient,
) -> Result<Vec<u8>> {
    let body = Body {
        context: context.clone(),
        root,
        nullifiers: vec![],
        outputs: vec![statement.output],
        fee: 0,
        admission,
        kind: Kind::Vesting {
            statement: statement.encode().map_err(|_| WalletError::Artifact)?,
        },
    };
    seal(&private(seed, &body, opening, None)?, recipient)
}
/// Completed exact candidate plus its original owner/output material. This is
/// recovery custody, not a public snapshot or an independent signing identity.
pub fn seal_archive(
    seed: &[u8; 32],
    candidate: &Candidate,
    opening: &Opening,
    recipient: &x25519::Recipient,
) -> Result<Vec<u8>> {
    seal(
        &private(seed, &candidate.body, opening, Some(candidate))?,
        recipient,
    )
}
// Native payment ordinals are chronological in both retained pages and the
// legacy owner. Locate the authenticated inclusion with bounded point reads.
fn included_payment(
    inclusion: (u64, u32),
    count: u64,
    mut read: impl FnMut(u64) -> Result<cec_ledger::paged_state::PublicPaymentRow>,
) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
    let mut low = 0;
    let mut high = count;
    while low < high {
        let mid = low + (high - low) / 2;
        let row = read(mid)?;
        match (row.height, row.index).cmp(&inclusion) {
            std::cmp::Ordering::Less => low = mid + 1,
            std::cmp::Ordering::Greater => high = mid,
            std::cmp::Ordering::Equal => return Ok(row),
        }
    }
    Err(WalletError::History)
}

pub struct RecoveredDelivery {
    candidate: Candidate,
    opening: Opening,
    secret: FieldBytes,
}
impl Drop for RecoveredDelivery {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
impl RecoveredDelivery {
    pub fn candidate(&self) -> &Candidate {
        &self.candidate
    }
    pub fn opening(&self) -> &Opening {
        &self.opening
    }
    pub fn secret(&self) -> FieldBytes {
        self.secret
    }
    fn included(&self, ledger: &Ledger) -> Result<(Id, u64, (u64, u32))> {
        if self.candidate.body.context != *ledger.descriptor().nam_context() {
            return Err(WalletError::Network);
        }
        let Kind::Vesting { statement } = &self.candidate.body.kind else {
            return Err(WalletError::Artifact);
        };
        let s = Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
        let staking = ledger.staking().ok_or(WalletError::History)?;
        s.check_locked(
            staking.locked_allocation().ok_or(WalletError::History)?,
            ledger.descriptor().nam_context(),
            staking.binding(),
            staking.config().local_profile,
            ledger.height(),
        )
        .map_err(|_| WalletError::History)?;
        let tx = self
            .candidate
            .identity()
            .map_err(|_| WalletError::Artifact)?;
        let inclusion = ledger
            .applied_checked(&tx)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        staking
            .committed_native_context(inclusion.0)
            .map_err(|_| WalletError::History)?;
        let payment = included_payment(inclusion, ledger.payment_count(), |index| {
            ledger
                .public_payment(index)
                .map_err(|_| WalletError::History)
        })?;
        if !staking
            .source_consumed_checked(s.source())
            .map_err(|_| WalletError::History)?
            || inclusion.0 < s.eligible_height
            || payment.tx != tx
            || (payment.height, payment.index) != inclusion
            || payment.payment != self.candidate.encode().map_err(|_| WalletError::Artifact)?
            || self.candidate.body.outputs
                != [self.opening.commitment().map_err(|_| WalletError::Note)?]
            || payment.output_positions != [payment.first_position]
            || ledger
                .commitment_checked(payment.first_position)
                .map_err(|_| WalletError::History)?
                != s.output.bytes()
        {
            return Err(WalletError::History);
        }
        Ok((tx, payment.first_position, inclusion))
    }
    /// Genuine owner knowledge and the native append association must both hold.
    /// The same recovered opening becomes an ordinary maintained spend witness.
    pub fn spend_witness(&self, ledger: &Ledger) -> Result<SpendWitness> {
        let (_, position, _) = self.included(ledger)?;
        let nf = self
            .opening
            .nullifier(self.secret.field())
            .map_err(|_| WalletError::Note)?;
        if ledger
            .spend_checked(&nf.bytes())
            .map_err(|_| WalletError::History)?
            .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let membership = ledger
            .nam_witness_checked(position)
            .map_err(|_| WalletError::History)?;
        if membership
            .root(self.opening.commitment().map_err(|_| WalletError::Note)?)
            .bytes()
            != ledger.root()
        {
            return Err(WalletError::History);
        }
        SpendWitness::new(self.opening.clone(), self.secret.field(), membership)
            .map_err(|_| WalletError::Note)
    }
}
/// Recover the exact retained candidate and owner/output custody, including a
/// pending original. This authenticates the archive, proof and expected context;
/// it establishes no admission permission, native inclusion or spendability.
/// Missing seed/opening/candidate or changed output must refuse.
pub fn open_retained(
    identity: &x25519::Identity,
    ciphertext: &[u8],
    expected_context: &Context,
) -> Result<RecoveredDelivery> {
    if ciphertext.len() > MAX_ARCHIVE + 8192 {
        return Err(WalletError::Limit);
    }
    let bytes = cec_swap_core::private_io::decrypt(identity, ciphertext, MAX_ARCHIVE)
        .map_err(WalletError::from)?;
    let data: PrivateDelivery =
        serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
    if data.schema != PURPOSE {
        return Err(WalletError::Artifact);
    }
    let candidate = Candidate::decode(
        data.candidate
            .as_deref()
            .ok_or(WalletError::RecoveryGuarded)?,
    )
    .map_err(|_| WalletError::Artifact)?;
    let opening = Opening::decode(&data.opening).map_err(|_| WalletError::Note)?;
    if candidate.body.encode().map_err(|_| WalletError::Artifact)? != data.body {
        return Err(WalletError::Artifact);
    }
    if candidate.body.context != *expected_context {
        return Err(WalletError::Network);
    }
    private(&data.seed, &candidate.body, &opening, Some(&candidate))?;
    Ok(RecoveredDelivery {
        candidate,
        opening,
        secret: crate::nam_spending_secret(&data.seed)?,
    })
}
/// Open from the encrypted archive alone and rejoin exact native committed
/// history. A missing seed/opening/candidate or changed output must refuse.
pub fn open_archive(
    identity: &x25519::Identity,
    ciphertext: &[u8],
    ledger: &Ledger,
) -> Result<RecoveredDelivery> {
    let recovered = open_retained(identity, ciphertext, ledger.descriptor().nam_context())?;
    recovered.included(ledger)?;
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vesting_checked_payment_lookup_is_bounded_and_propagates_errors() {
        // Chronological point DATA only. Existing genuine archive/spendability
        // fixtures own proof, output and retained-delivery authentication.
        fn row(ordinal: u64) -> cec_ledger::paged_state::PublicPaymentRow {
            cec_ledger::paged_state::PublicPaymentRow {
                height: ordinal / 4 + 1,
                index: (ordinal % 4) as u32,
                first_position: ordinal,
                tx: [0; 32],
                nullifiers: vec![],
                output_positions: vec![],
                payment: vec![],
            }
        }
        for ordinal in [0, 1, 2048, 4095, 4096] {
            let expected = row(ordinal);
            let mut reads = 0;
            let found = included_payment((expected.height, expected.index), 4097, |at| {
                reads += 1;
                Ok(row(at))
            })
            .unwrap();
            assert_eq!(found.first_position, ordinal);
            assert!(reads <= 13);
        }
        assert!(included_payment((1026, 0), 4097, |at| Ok(row(at))).is_err());
        assert!(included_payment((1, 0), 0, |_| panic!("empty history read")).is_err());
        let mut reads = 0;
        assert!(matches!(
            included_payment((1, 0), 4097, |_| {
                reads += 1;
                Err(WalletError::History)
            }),
            Err(WalletError::History)
        ));
        assert_eq!(reads, 1);
    }
}
