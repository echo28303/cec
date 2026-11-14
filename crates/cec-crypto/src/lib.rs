//! Current NAM checked-operation adapter, key derivation and commitment tree.
//! Wallet secrets are native objects and excluded from Debug and Serde.
mod nam_tree;
#[cfg(feature = "pndr-private-candidate")]
pub mod pndr_contacts;
pub mod pndr_escrow;
#[cfg(feature = "pndr-private-candidate")]
pub mod pndr_nd1;
pub mod tree_pages;
mod verification;
use orchard::tree::MerkleHashOrchard;
#[cfg(feature = "pndr-private-candidate")]
use rand_core_10::UnwrapErr;
use std::{sync::Arc, time::Instant};
use thiserror::Error;
use verification::{Lane, VerificationService};
pub use verification::{RootMembership, VerificationStats};
pub use zeroize::Zeroizing;
// Orchard is retained for current seed/key/address semantics and canonical tree
// field carriers. No Orchard bundle, circuit, prover or old monetary codec remains.
pub use orchard::{
    keys::{FullViewingKey, Scope, SpendingKey},
    tree::{Anchor, MerklePath},
};
pub const TREE_DEPTH: u8 = 32;
pub const TREE_CAPACITY: u64 = 1_u64 << TREE_DEPTH;
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("malformed or noncanonical native payment: {0}")]
    Malformed(&'static str),
    #[error("wrong network, configuration, profile, epoch, or operation kind")]
    WrongContext,
    #[error("NAM verification rejected: {0:?}")]
    Nam(cec_nam::Reject),
    #[error("anchor is not a committed root")]
    UnknownAnchor,
    #[error("local native verification capacity is busy")]
    VerificationBusy,
    #[error("local native verification execution failed")]
    VerificationExecution,
    #[error("commitment tree capacity exhausted")]
    TreeFull,
    #[error("commitment witness position is not committed")]
    Witness,
}
pub type Result<T> = std::result::Result<T, CryptoError>;

/// Current key/delivery association context; this is not a payment wire header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentContext {
    pub network_id: [u8; 32],
    pub config_hash: [u8; 32],
    pub profile_id: [u8; 32],
}
// Current contact signatures use rand_core 0.10 OS entropy. This adapter
// preserves fail-closed entropy behavior without retaining monetary construction.
#[cfg(feature = "pndr-private-candidate")]
fn native_rng() -> UnwrapErr<rand_10::rngs::SysRng> {
    UnwrapErr(rand_10::rngs::SysRng)
}

/// Opaque current NAM effects, constructed only by checked verification.
#[derive(Clone)]
pub struct CheckedPayment(CheckedNamOperation);
/// Checked current NAM operation. Control operations have real authority and no
/// monetary proof; monetary operations retain their inseparable proof evidence.
/// Current registry/root/spend eligibility is rechecked at application.
#[derive(Clone)]
pub struct CheckedNamOperation {
    verified: Option<cec_nam::proof::VerifiedOperation>,
    candidate: cec_nam::operation::Candidate,
    bytes: Arc<[u8]>,
    tx_id: [u8; 32],
    nullifiers: Vec<[u8; 32]>,
    commitments: Vec<[u8; 32]>,
    anchor: [u8; 32],
}

impl CheckedPayment {
    pub fn nam(&self) -> Option<&cec_nam::proof::VerifiedOperation> {
        self.0.verified.as_ref()
    }
    pub fn nam_candidate(&self) -> Option<&cec_nam::operation::Candidate> {
        Some(&self.0.candidate)
    }
    pub fn tx_id(&self) -> &[u8; 32] {
        &self.0.tx_id
    }
    pub fn nullifiers(&self) -> &[[u8; 32]] {
        &self.0.nullifiers
    }
    pub fn commitments(&self) -> &[[u8; 32]] {
        &self.0.commitments
    }
    pub fn anchor(&self) -> &[u8; 32] {
        &self.0.anchor
    }
    pub fn fee(&self) -> u64 {
        self.0.candidate.body.fee
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
}

pub struct NativeCrypto {
    verification: VerificationService,
}
impl Default for NativeCrypto {
    fn default() -> Self {
        Self::new()
    }
}
impl NativeCrypto {
    pub fn new() -> Self {
        Self {
            verification: VerificationService::default(),
        }
    }
    pub fn configure_verification(&mut self, workers: usize, queued: usize) -> Result<()> {
        if workers == 0 || workers > 256 || queued > 65_536 {
            return Err(CryptoError::VerificationExecution);
        }
        self.verification = VerificationService::new(workers, queued);
        Ok(())
    }
    pub fn verification_workers(&self) -> usize {
        self.verification.workers()
    }
    pub fn verification_stats(&self) -> VerificationStats {
        self.verification.stats()
    }

    /// Current operation entry. The registry is authenticated live state, never
    /// selected by the request. The common reducer rechecks it at each enforcing
    /// boundary; immutable proof-cache hits do not cache issuer/nonce/cap checks.
    pub fn verify_nam_operation<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Consensus,
            false,
            None,
        )
    }
    pub fn verify_nam_operation_admission<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Admission,
            false,
            None,
        )
    }
    /// Immutable contribution funding verification only. The common evaluator
    /// must separately authenticate the conditional certificate and atomic group.
    pub fn verify_nam_conditional_operation<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Consensus,
            true,
            None,
        )
    }
    pub fn verify_nam_conditional_operation_admission<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Admission,
            true,
            None,
        )
    }
    /// Same complete verifier, with the external native genesis/core binding.
    /// Expected binding participates in cache identity and is checked each call.
    pub fn verify_nam_swap_operation<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
        expected: [u8; 32],
        admission: bool,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            if admission {
                Lane::Admission
            } else {
                Lane::Consensus
            },
            false,
            Some(expected),
        )
    }
    fn verify_nam_operation_lane<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
        lane: Lane,
        conditional: bool,
        swap_bindings: Option<[u8; 32]>,
    ) -> Result<CheckedPayment> {
        use cec_nam::operation::Kind;
        self.verification.request();
        let candidate = cec_nam::operation::Candidate::decode(bytes).map_err(CryptoError::Nam)?;
        if candidate.body.context != *context
            || registry.context() != context
            || artifacts.identity() != context.proof
        {
            return Err(CryptoError::WrongContext);
        }
        if matches!(candidate.body.kind, Kind::FeeContribution { .. }) != conditional {
            return Err(CryptoError::WrongContext);
        }
        if !matches!(
            candidate.body.kind,
            Kind::Transfer
                | Kind::FeeContribution { .. }
                | Kind::Register { .. }
                | Kind::Mint { .. }
                | Kind::Burn { .. }
                | Kind::Rotate { .. }
                | Kind::DposClaim { .. }
                | Kind::Vesting { .. }
                | Kind::DposAdmin { .. }
                | Kind::Swap { .. }
        ) {
            return Err(CryptoError::WrongContext);
        }
        if let Kind::Swap { statement } = &candidate.body.kind {
            let s = cec_nam::swap::Statement::decode(statement).map_err(CryptoError::Nam)?;
            if swap_bindings != Some(s.native_bindings) {
                return Err(CryptoError::WrongContext);
            }
        } else if swap_bindings.is_some() {
            return Err(CryptoError::WrongContext);
        }
        self.verification.state_recheck();
        registry.check(&candidate).map_err(CryptoError::Nam)?;
        let anchor = candidate.body.root.bytes();
        let proof = if candidate.body.needs_proof() {
            if !accepted_roots.contains_root(&anchor) {
                return Err(CryptoError::UnknownAnchor);
            }
            let artifact_id = if let Some(expected) = swap_bindings {
                cec_nam::digest(
                    b"CEC/checked-swap-artifact-binding/v2",
                    &[&artifacts.identity(), &expected],
                )
            } else if matches!(candidate.body.kind, Kind::DposClaim { .. }) {
                cec_nam::digest(
                    b"CEC/checked-DPoS-artifact-binding/v1",
                    &[&artifacts.identity(), &cec_nam::dpos::Artifacts::profile()],
                )
            } else {
                artifacts.identity()
            };
            let mut verifier = cec_nam::proof::Verifier::new(context.clone(), artifacts)
                .map_err(CryptoError::Nam)?;
            if let Some(expected) = swap_bindings {
                verifier = verifier.with_swap_bindings(expected);
            }
            Some(
                self.verification
                    .verify_nam(bytes, context, artifact_id, lane, |bytes| {
                        self.verification.cold_reparse();
                        self.verification.proof_check();
                        let started = Instant::now();
                        let result = verifier.verify(&bytes).map_err(CryptoError::Nam);
                        self.verification.proof_elapsed(started.elapsed());
                        result
                    })?,
            )
        } else {
            // The parser enforces the exact zero-input/output/fee/root shape.
            // Token controls also have configured/current issuer authorization
            // here; staking administration is checked by the staking ledger.
            None
        };
        Ok(CheckedPayment(CheckedNamOperation {
            tx_id: candidate.identity().map_err(CryptoError::Nam)?,
            nullifiers: candidate
                .body
                .nullifiers
                .iter()
                .map(|value| value.bytes())
                .collect(),
            commitments: candidate
                .body
                .outputs
                .iter()
                .map(|value| value.bytes())
                .collect(),
            anchor,
            candidate,
            bytes: Arc::from(bytes),
            verified: proof,
        }))
    }
}
mod tree;
pub use tree::{CommitmentTree, TreeWorkSnapshot};
