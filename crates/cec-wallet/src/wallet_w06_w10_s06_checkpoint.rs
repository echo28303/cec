//! Test-carrier submit-to-sign boundary. This is a proposal check, never
//! finalized authority. Only genuine signed replay may apply its effects.
use crate::wallet_w04_w05_s01b_native::signed_fixture::BlockRequest;
use cec_core::{Id, wire::Context};
use cec_ledger::{BlockContext, ConsensusTime, Ledger, LedgerError, NativePower};

pub(crate) struct CheckedProposal {
    prestate: Id,
    genesis: Id,
    context: Context,
    predecessor: BlockContext,
    prior_tip: Id,
    height: u64,
    time: (u64, u32),
    entries: Vec<Vec<u8>>,
    previous: Vec<NativePower>,
    current: Vec<NativePower>,
    next: Vec<NativePower>,
    fixed_powers: (Vec<u64>, Vec<u64>),
}
impl CheckedProposal {
    pub(crate) fn validate(
        ledger: &Ledger,
        prior_tip: Id,
        height: u64,
        time: (u64, u32),
        entries: Vec<Vec<u8>>,
    ) -> cec_ledger::Result<Self> {
        if ledger.height().checked_add(1) != Some(height)
            || (ledger.height() > 0
                && (prior_tip == [0; 32] || ledger.block_context().engine_hash != Some(prior_tip)))
        {
            return Err(LedgerError::Height);
        }
        let proposed = ConsensusTime {
            seconds: i64::try_from(time.0).map_err(|_| LedgerError::Arithmetic)?,
            nanos: time.1,
        }
        .validate()?;
        if ledger
            .block_context()
            .time
            .is_some_and(|prior| proposed <= prior)
        {
            return Err(LedgerError::Height);
        }
        let block = BlockContext {
            height,
            time: Some(ConsensusTime {
                seconds: i64::try_from(time.0).map_err(|_| LedgerError::Arithmetic)?,
                nanos: time.1,
            }),
            // A proposal has no authenticated current native block hash yet.
            engine_hash: None,
        };
        // The production checkpoint decoder verifies certificates and proofs;
        // its complete ordered fold checks mutable eligibility and capacity.
        // Discard the hypothetical result; never commit or attach native input.
        ledger.prepare_with_context(&cec_crypto::NativeCrypto::new(), block, &entries)?;
        let staking = ledger.staking().ok_or(LedgerError::UnsupportedKind)?;
        let powers = |at| -> cec_ledger::Result<Vec<NativePower>> {
            let mut rows = staking
                .authority_at(at)
                .map_err(LedgerError::Staking)?
                .into_iter()
                .map(|p| NativePower {
                    consensus: p.consensus,
                    power: p.power,
                })
                .collect::<Vec<_>>();
            rows.sort_by_key(|p| p.consensus);
            Ok(rows)
        };
        let current = powers(height)?;
        let next = powers(height.checked_add(1).ok_or(LedgerError::Arithmetic)?)?;
        let fixed_powers = if ledger.descriptor().dpos_s06_local()
            || ledger
                .descriptor()
                .staking_config()
                .is_some_and(|c| c.local_profile == cec_ledger::staking::s07_profile())
        {
            let mut genesis_keys = ledger
                .descriptor()
                .members()
                .iter()
                .map(|m| m.comet_public_key)
                .collect::<Vec<_>>();
            genesis_keys.sort();
            let vector = |rows: &[NativePower]| -> cec_ledger::Result<Vec<u64>> {
                if rows.iter().any(|p| !genesis_keys.contains(&p.consensus)) {
                    return Err(LedgerError::Height);
                }
                Ok(genesis_keys
                    .iter()
                    .map(|key| {
                        rows.iter()
                            .find(|p| &p.consensus == key)
                            .map_or(0, |p| p.power)
                    })
                    .collect())
            };
            (vector(&current)?, vector(&next)?)
        } else {
            return Err(LedgerError::UnsupportedKind);
        };
        Ok(Self {
            prestate: ledger.state_hash(),
            genesis: ledger.genesis_hash(),
            context: ledger.context(),
            predecessor: ledger.block_context(),
            prior_tip,
            height,
            time,
            previous: powers(height.saturating_sub(1).max(1))?,
            current,
            next,
            fixed_powers,
            entries,
        })
    }
    pub(crate) fn sign<T>(
        self,
        ledger: &Ledger,
        prior_tip: Id,
        signer: impl FnOnce(BlockRequest<'_>) -> T,
    ) -> cec_ledger::Result<T> {
        if self.prestate != ledger.state_hash()
            || self.genesis != ledger.genesis_hash()
            || self.context != ledger.context()
            || self.predecessor != ledger.block_context()
            || self.prior_tip != prior_tip
            || ledger.height().checked_add(1) != Some(self.height)
        {
            return Err(LedgerError::Height);
        }
        // Recheck owning mutable predicates at the irreversible boundary. The
        // private checked entries/time cannot be substituted by the caller.
        let checked = Self::validate(ledger, prior_tip, self.height, self.time, self.entries)?;
        if checked.previous != self.previous
            || checked.current != self.current
            || checked.next != self.next
            || checked.fixed_powers != self.fixed_powers
        {
            return Err(LedgerError::Height);
        }
        let mut request = BlockRequest::new(checked.height, checked.prestate, &checked.entries);
        request.time = Some(checked.time);
        request.current_powers = Some(&checked.fixed_powers.0);
        request.next_powers = Some(&checked.fixed_powers.1);
        Ok(signer(request))
    }
}
