//! Private immutable event-bound validation and bounded native worker admission.
#[cfg(test)]
use crate::writer::WriterResourceLimits;
use crate::{StoreError, events::Event};
use cec_core::{
    certificate::{Certificate, VerifiedCertificate},
    wire::{Context, Phase},
};
use cec_crypto::{CheckedPayment, NativeCrypto};
use cec_ledger::{Ledger, PreparedCheckpoint, evidence_verifier::ReplayHistoryVerifier};
#[cfg(test)]
use std::sync::{Condvar, Mutex};

fn any_spent(ledger: &Ledger, nullifiers: &[cec_core::Id]) -> Result<bool, StoreError> {
    for nf in nullifiers {
        if ledger.spend_checked(nf)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) struct Validated {
    pub event: Event,
    pub context: Context,
    pub payment: Option<CheckedPayment>,
    pub target: Option<CheckedPayment>,
    pub group: Option<(cec_ledger::ValidatedEntry, cec_core::Id)>,
    pub reserve: Option<VerifiedCertificate>,
    pub final_certificate: Option<VerifiedCertificate>,
    pub prepared: Option<PreparedCheckpoint>,
    pub history_receipt: Option<cec_ledger::staking::CheckedHistoricalRead>,
}
impl Validated {
    pub fn new(ledger: &Ledger, crypto: &NativeCrypto, event: &Event) -> Result<Self, StoreError> {
        Self::validate(ledger, crypto, event, false, None)
    }
    pub fn replay(
        ledger: &Ledger,
        crypto: &NativeCrypto,
        event: &Event,
        history: Option<&ReplayHistoryVerifier>,
    ) -> Result<Self, StoreError> {
        Self::validate(ledger, crypto, event, false, history)
    }
    pub fn admission(
        ledger: &Ledger,
        crypto: &NativeCrypto,
        event: &Event,
    ) -> Result<Self, StoreError> {
        Self::validate(ledger, crypto, event, true, None)
    }
    fn validate(
        ledger: &Ledger,
        crypto: &NativeCrypto,
        event: &Event,
        admission: bool,
        replay: Option<&ReplayHistoryVerifier>,
    ) -> Result<Self, StoreError> {
        if admission
            && !ledger.descriptor().network_admission_allowed()
            && !ledger.descriptor().financial_handover_enabled()
            && matches!(event, Event::Reserve(_) | Event::Publish { .. })
        {
            return Err(StoreError::FastPathDisabled);
        }

        if let Event::Continue {
            phase, payment, rc, ..
        } = event
        {
            if !ledger.descriptor().financial_handover_enabled() {
                return Err(StoreError::FastPathDisabled);
            }
            let original = match phase {
                Phase::Reserve if rc.is_empty() => Event::Reserve(payment.clone()),
                Phase::Publish => Event::Publish {
                    payment: payment.clone(),
                    rc: rc.clone(),
                },
                _ => return Err(StoreError::Configuration),
            };
            let mut validated = Self::validate(ledger, crypto, &original, admission, replay)?;
            validated.event = event.clone();
            return Ok(validated);
        }
        let mut v = Self {
            event: event.clone(),
            context: ledger.context(),
            payment: None,
            target: None,
            group: None,
            reserve: None,
            final_certificate: None,
            prepared: None,
            history_receipt: None,
        };
        let native = |raw: &[u8]| {
            if raw.len() > ledger.descriptor().limits().max_transaction_bytes {
                return Err(StoreError::Limit);
            }
            Ok(
                if admission
                    && (!ledger.descriptor().financial_handover_enabled()
                        || ledger.descriptor().dpos_native_financial())
                {
                    ledger
                        .verify_payment_admission(crypto, raw)
                        .map_err(|error| match error {
                            cec_ledger::LedgerError::Crypto(error) => StoreError::from(error),
                            error => StoreError::from(error),
                        })?
                } else {
                    ledger.verify_payment(crypto, raw)?
                },
            )
        };
        match event {
            Event::Reserve(raw) => {
                let payment = native(raw)?;
                if payment.nam_candidate().is_some_and(|p| {
                    matches!(
                        p.body.kind,
                        cec_nam::operation::Kind::FeeContribution { .. }
                    )
                }) {
                    return Err(StoreError::Configuration);
                }
                v.payment = Some(payment);
            }
            Event::FeeGroup(raw) => {
                cec_core::conditional::FeeGroup::decode(raw)?;
                let mut framed = vec![];
                cec_core::wire::put_bytes(&mut framed, raw)?;
                let checked = ledger.validate_checkpoint_entry_with_context(
                    crypto,
                    ledger.block_context(),
                    &framed,
                )?;
                v.group = Some((checked, ledger.state_hash()));
            }
            Event::ConditionalPublish {
                target,
                payment,
                rc,
                binding,
                authority,
            } => {
                if authority.is_some() && !ledger.descriptor().financial_handover_enabled() {
                    return Err(StoreError::FastPathDisabled);
                }
                let t = native(target)?;
                let p = if admission {
                    ledger.verify_conditional_payment_admission(crypto, payment)?
                } else {
                    ledger.verify_conditional_payment(crypto, payment)?
                };
                let tc = t.nam_candidate().ok_or(StoreError::Configuration)?;
                let pc = p.nam_candidate().ok_or(StoreError::Configuration)?;
                if !matches!(tc.body.kind, cec_nam::operation::Kind::Transfer)
                    || tc.body.nullifiers.is_empty()
                    || binding.target != *t.tx_id()
                    || binding.contribution != *p.tx_id()
                    || binding.context != tc.body.context.identity()
                    || pc.body.context != tc.body.context
                    || !matches!(pc.body.kind, cec_nam::operation::Kind::FeeContribution { target, exclusion } if target==binding.target && exclusion==binding.exclusion)
                    || cec_nam::fees::exclusion_evidence_id(binding.context, binding.target, rc)
                        .map_err(|_| StoreError::Configuration)?
                        != binding.exclusion
                {
                    return Err(StoreError::Configuration);
                }
                let roster = crate::writer::certificate_roster(ledger, rc)?;
                let cert = Certificate::decode(rc, &roster)?;
                if cert.encode()? != *rc {
                    return Err(StoreError::Configuration);
                }
                let cert = cert.verify(&ledger.context(), &roster)?;
                if cert.phase() != Phase::Reserve || cert.tx_id() != binding.target {
                    return Err(StoreError::Core(cec_core::Error::InvalidCertificate));
                }
                v.target = Some(t);
                v.payment = Some(p);
                v.reserve = Some(cert);
            }
            Event::Publish { payment, rc } | Event::LearnReservation { payment, rc } => {
                if matches!(event, Event::LearnReservation { .. })
                    && !ledger.descriptor().dpos_s06_local()
                    && !ledger.descriptor().dpos_authority_continuity()
                    && !ledger.descriptor().swaps_enabled()
                {
                    return Err(StoreError::Configuration);
                }
                let p = native(payment)?;
                if matches!(event, Event::LearnReservation { .. })
                    && p.nam_candidate().is_none_or(|c| {
                        !matches!(
                            c.body.kind,
                            cec_nam::operation::Kind::Transfer
                                | cec_nam::operation::Kind::DposClaim { .. }
                                | cec_nam::operation::Kind::Swap { .. }
                        )
                    })
                {
                    return Err(StoreError::Configuration);
                }
                if p.nam_candidate().is_some_and(|p| {
                    matches!(
                        p.body.kind,
                        cec_nam::operation::Kind::FeeContribution { .. }
                    )
                }) {
                    return Err(StoreError::Configuration);
                }
                let roster = crate::writer::certificate_roster(ledger, rc)?;
                let decoded = Certificate::decode(rc, &roster)?;
                if decoded.encode()? != *rc {
                    return Err(StoreError::Configuration);
                }
                let rc = decoded.verify(&ledger.context(), &roster)?;
                if rc.phase() != Phase::Reserve || rc.tx_id() != *p.tx_id() {
                    return Err(StoreError::Core(cec_core::Error::InvalidCertificate));
                }
                v.payment = Some(p);
                v.reserve = Some(rc);
            }
            Event::Receipt(raw) => {
                let receipt = crate::writer::decode_receipt(ledger, raw)?;
                let payment = native(receipt.payment)?;
                v.payment = Some(payment);
                v.final_certificate = Some(receipt.publish);
                v.reserve = Some(receipt.reserve);
            }
            Event::Stage {
                height,
                time,
                entries,
                engine_block_hash,
                native_input,
                validator_update,
                ..
            } => {
                let context = cec_core::block_context::BlockContext {
                    engine_hash: Some(*engine_block_hash),
                    height: *height,
                    time: *time,
                };
                let prepared = match (native_input, replay) {
                    (Some(input), Some(replay)) => ledger.prepare_replay_with_native_context(
                        crypto, context, entries, input, replay,
                    )?,
                    (Some(input), None) => {
                        ledger.prepare_with_native_context(crypto, context, entries, input)?
                    }
                    (None, _) => ledger.prepare_with_context(crypto, context, entries)?,
                };
                if (ledger.staking().is_some() && !prepared.native_authenticated())
                    || prepared.native_block_input()?.as_ref() != native_input.as_ref()
                    || prepared.validator_update() != *validator_update
                {
                    return Err(StoreError::Integrity);
                }
                v.prepared = Some(prepared);
            }
            _ => return Err(StoreError::Integrity),
        }
        Ok(v)
    }
    pub fn checkpoint(event: Event, prepared: PreparedCheckpoint) -> Self {
        Self {
            event,
            context: prepared.context(),
            payment: None,
            target: None,
            group: None,
            reserve: None,
            final_certificate: None,
            prepared: Some(prepared),
            history_receipt: None,
        }
    }
    pub fn check_current(&self, ledger: &Ledger, event: &Event) -> Result<(), StoreError> {
        if self.context != ledger.context()
            || self.event != *event
            || self
                .group
                .as_ref()
                .is_some_and(|(_, source)| *source != ledger.state_hash())
        {
            return Err(StoreError::Integrity);
        }
        if let Some(receipt) = &self.history_receipt {
            ledger
                .staking()
                .ok_or(StoreError::Configuration)?
                .accept_history_receipt(receipt.clone())
                .map_err(|error| {
                    if error == cec_nam::dpos::Reject::Context {
                        StoreError::Busy
                    } else {
                        StoreError::from(cec_ledger::LedgerError::Staking(error))
                    }
                })?;
        }
        if let Some(p) = &self.payment {
            if p.nam_candidate().is_some_and(|c| c.body.needs_proof())
                && !ledger.accepted_root_checked(p.anchor())?
            {
                return Err(StoreError::Configuration);
            }
            if matches!(event, Event::LearnReservation { .. })
                && ledger.applied_checked(p.tx_id())?.is_none()
                && any_spent(ledger, p.nullifiers())?
            {
                return Err(StoreError::Core(cec_core::Error::AlreadyCheckpointed));
            }
        }
        if matches!(event, Event::LearnReservation { .. }) {
            // A verified historical certificate is public exclusion knowledge,
            // not a fresh execution request. Its exact native proof, domain,
            // accepted anchor and certificate were authenticated above; current
            // conflicts are checked here and by LocalState::learn_reserve. An
            // unrelated claim may change today's staking checkpoint without
            // invalidating this signed evidence or authorizing its execution.
            return Ok(());
        }
        if let Some(target) = &self.target {
            if ledger.applied_checked(target.tx_id())?.is_some()
                || !ledger.accepted_root_checked(target.anchor())?
                || any_spent(ledger, target.nullifiers())?
            {
                return Err(StoreError::Core(cec_core::Error::AlreadyCheckpointed));
            }
            ledger.check_conditional_capacity(
                target,
                self.payment.as_ref().ok_or(StoreError::Integrity)?,
            )?;
        }
        if let Some(candidate) = self.payment.as_ref().and_then(|p| p.nam_candidate()) {
            if ledger
                .applied_checked(self.payment.as_ref().ok_or(StoreError::Integrity)?.tx_id())?
                .is_none()
            {
                ledger
                    .check_swap_eligibility(self.payment.as_ref().ok_or(StoreError::Integrity)?)?;
                ledger
                    .registry()
                    .check(candidate)
                    .map_err(cec_ledger::LedgerError::Nam)?;
                if let Some(claim) = self
                    .payment
                    .as_ref()
                    .and_then(|p| p.nam())
                    .and_then(|p| p.dpos_claim())
                    && matches!(
                        claim.statement().action,
                        cec_nam::dpos::Action::CaptureReserve
                            | cec_nam::dpos::Action::RealizeReserve
                            | cec_nam::dpos::Action::RequestExit
                            | cec_nam::dpos::Action::RequestTarget
                            | cec_nam::dpos::Action::RealizeTarget
                            | cec_nam::dpos::Action::RealizeExit
                            | cec_nam::dpos::Action::Settle
                            | cec_nam::dpos::Action::Redeem
                    )
                {
                    // The proof establishes association. Before admitting a
                    // new financial obligation, the live accountant also owns
                    // its pool owner, predecessor, pending slot and completion
                    // capacity. A durable retry after inclusion retains the
                    // existing applied candidate/result rather than recapturing.
                    ledger
                        .staking()
                        .ok_or(StoreError::Configuration)?
                        .check(claim.statement())
                        .map_err(cec_ledger::LedgerError::Staking)?;
                }
            }
        }
        if self.prepared.as_ref().is_some_and(|p| {
            p.previous_hash() != ledger.state_hash()
                || ledger.height().checked_add(1) != Some(p.height())
        }) {
            return Err(StoreError::ReplayMismatch);
        }
        Ok(())
    }
}
/// Configured proof workers and bounded waiting requests per writer. This is
/// local admission control, not a consensus or cryptographic parameter.
#[cfg(test)]
pub(crate) struct VerificationGate {
    counts: Mutex<(usize, usize)>,
    ready: Condvar,
    limits: WriterResourceLimits,
}
#[cfg(test)]
pub(crate) struct Permit<'a>(&'a VerificationGate);
#[cfg(test)]
impl VerificationGate {
    pub fn new(limits: WriterResourceLimits) -> Result<Self, StoreError> {
        limits.check()?;
        Ok(Self {
            counts: Mutex::new((0, 0)),
            ready: Condvar::new(),
            limits,
        })
    }
    pub fn stats(&self) -> Result<(usize, usize), StoreError> {
        Ok(*self.counts.lock().map_err(|_| StoreError::SigningHalted)?)
    }
    pub fn acquire(&self) -> Result<Permit<'_>, StoreError> {
        let mut c = self.counts.lock().map_err(|_| StoreError::SigningHalted)?;
        if c.0 >= self.limits.proof_workers {
            if c.1 >= self.limits.queued_verifications {
                return Err(StoreError::Busy);
            }
            c.1 += 1;
            while c.0 >= self.limits.proof_workers {
                c = self.ready.wait(c).map_err(|_| StoreError::SigningHalted)?;
            }
            c.1 -= 1;
        }
        c.0 += 1;
        Ok(Permit(self))
    }
}
#[cfg(test)]
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Ok(mut c) = self.0.counts.lock() {
            c.0 -= 1;
            self.0.ready.notify_one();
        }
    }
}

#[cfg(test)]
#[path = "validation_tests.rs"]
mod tests;

#[test]
#[ignore = "bounded retained B03 public proof/certificate validation only; no writer or signing"]
fn b03_retained_learn_reservation_gate() {
    use std::{fs, path::PathBuf, sync::Arc};
    let checkout = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B03_ROOT").unwrap());
    assert_eq!(
        root,
        checkout
            .join(".local/dpos-b03-f2/native-01")
            .canonicalize()
            .unwrap()
    );
    let public: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("public.json")).unwrap()).unwrap();
    let bytes = |value: &serde_json::Value| hex::decode(value.as_str().unwrap()).unwrap();
    let id = |value: &serde_json::Value| -> cec_core::Id { bytes(value).try_into().unwrap() };
    let trust = cec_ledger::InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: id(&public["trust"]["artifact"]),
            proof: id(&public["trust"]["proof"]),
            policy: id(&public["trust"]["policy"]),
        },
        descriptor: id(&public["trust"]["descriptor"]),
    };
    let crypto = NativeCrypto::new();
    let ledger = Ledger::initialize_nam(
        &crypto,
        Arc::new(cec_nam::proof::Artifacts::derive().unwrap()),
        &bytes(&public["app_state"]["network_descriptor_hex"]),
        &bytes(&public["app_state"]["nam_genesis_hex"]),
        &trust,
    )
    .unwrap();
    assert!(ledger.descriptor().dpos_authority_continuity());
    assert_eq!(
        cec_ledger::staking::authority_continuity_profile(),
        id(&public["profile"])
    );
    let payment = fs::read(root.join("original.candidate")).unwrap();
    let rc = fs::read(root.join("original.reserve")).unwrap();
    let event = Event::LearnReservation {
        payment: payment.clone(),
        rc: rc.clone(),
    };
    let before = ledger.state_hash();
    let checked = Validated::new(&ledger, &crypto, &event).unwrap();
    checked.check_current(&ledger, &event).unwrap();
    assert_eq!(checked.reserve.as_ref().unwrap().phase(), Phase::Reserve);
    assert_eq!(
        *checked.payment.as_ref().unwrap().tx_id(),
        id(&public["original_tx_hex"])
    );
    let mut corrupted = rc.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(matches!(
        Validated::new(
            &ledger,
            &crypto,
            &Event::LearnReservation {
                payment: payment.clone(),
                rc: corrupted
            }
        ),
        Err(StoreError::Core(cec_core::Error::InvalidCertificate))
    ));
    let framed = fs::read(root.join("register.entry")).unwrap();
    let mut frame = cec_core::wire::Reader::new(&framed, 64 * 1024 * 1024).unwrap();
    let receipt = cec_core::certificate::Receipt::decode(
        frame.bytes(64 * 1024 * 1024).unwrap(),
        &ledger.context(),
        &ledger.cec_roster_at(1).unwrap(),
        64 * 1024 * 1024,
    )
    .unwrap();
    frame.finish().unwrap();
    let other_rc = receipt.reserve.certificate().encode().unwrap();
    assert!(matches!(
        Validated::new(
            &ledger,
            &crypto,
            &Event::LearnReservation {
                payment,
                rc: other_rc.clone()
            }
        ),
        Err(StoreError::Core(cec_core::Error::InvalidCertificate))
    ));
    assert!(matches!(
        Validated::new(
            &ledger,
            &crypto,
            &Event::LearnReservation {
                payment: receipt.payment.to_vec(),
                rc: other_rc
            }
        ),
        Err(StoreError::Configuration)
    ));
    assert_eq!(ledger.state_hash(), before);
}
