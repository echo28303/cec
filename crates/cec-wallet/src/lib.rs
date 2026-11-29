//! Local-only native CEC wallet. Finality and eligible witnesses originate in
//! the independently verified full checkpoint history, never a server status.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod account_view;
#[cfg(feature = "pndr-send-candidate")]
pub mod asset_actions;
#[cfg(feature = "pndr-send-candidate")]
pub mod asset_activity;
#[cfg(feature = "pndr-send-candidate")]
pub mod assets;
pub mod bench_events;
#[cfg(feature = "wallet-accounts-candidate")]
pub(crate) mod catalog_client;
pub mod cli;
#[cfg(feature = "pndr-send-candidate")]
pub mod disclosure_cli;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p2_tests;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p3_caller;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p3_guard_tests;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p3_tests;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p4_tests;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p5_tests;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p6_tests;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_p7_tests;
#[cfg(all(test, feature="pndr-local-network-candidate", feature="local-fault-tests"))]
mod dpos_b10_a1_tests;
#[cfg(all(test, feature="pndr-local-network-candidate", feature="local-fault-tests"))]
mod dpos_b10_a2_tests;
#[cfg(all(test, feature="pndr-local-network-candidate", feature="local-fault-tests"))]
mod dpos_b10_a3_tests;
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
mod dpos_b10_a4_tests;
#[cfg(all(test, feature = "pndr-local-network-candidate", feature = "local-fault-tests"))]
mod dpos_b10_a5_tests;
#[cfg(all(test, feature = "pndr-local-network-candidate", feature = "local-fault-tests"))]
mod dpos_b10_a6_tests;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod dpos_s02_fee_fixture;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_genesis;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_i5_journey;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_i5_native;
mod dpos_move;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_owner;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod dpos_owner_tests;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_p6_journey;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_p7_journey;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_vesting;
#[cfg(feature = "pndr-send-candidate")]
pub mod fee_estimator;
pub mod financial_custody;
#[cfg(feature = "pndr-send-candidate")]
pub mod holding_advice;
mod indexed_store;
pub mod interactive_authority;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
mod local_vault;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod nam_payments_checks;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod nam_payments_native;
pub mod native_amounts;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_batch_import;
#[cfg(feature = "pndr-send-candidate")]
pub mod send_input_plan;
#[cfg(feature = "pndr-send-candidate")]
pub mod send_plan_policy;
#[cfg(feature = "pndr-send-candidate")]
pub mod send_planning;
#[cfg(feature = "pndr-send-candidate")]
pub mod send_review;
#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
pub mod native_send_planning;
#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
pub mod s03_financial_fixture;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_assets;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_balances;
#[cfg(feature = "wallet-accounts-candidate")]
pub mod native_catalog;
pub mod native_chain_trust;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_desktop_lifecycle;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_hardware;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_locked_receiving;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_network;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_network_input;
pub mod native_local_node;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_passkey;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_privacy_display;
#[cfg(feature = "pndr-send-candidate")]
pub mod native_protection;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_receiving;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_restore_staging;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_retained_activity;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_session;
#[cfg(feature = "pndr-send-candidate")]
pub mod native_swap_action_review;
#[cfg(feature = "pndr-send-candidate")]
pub mod native_swap_timeline;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
mod native_swap_original;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_swap_quote;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_swap_quote_source;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
mod native_swap_signer;
#[cfg(feature = "pndr-send-candidate")]
pub mod native_session_operation_review;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) mod native_session_recovered_master;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_setup;
#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
pub mod installed_setup;
#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
pub mod native_staking;
#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
pub mod native_staking_public;
#[cfg(feature = "pndr-send-candidate")]
pub mod ordinary_balances;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod paired_exchange;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod personal_records;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod personal_sync;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_api;
#[cfg(feature = "pndr-recovery-candidate")]
pub mod pndr_archive_verifier;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_contact_runtime;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_control;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_disclosure;
#[cfg(feature = "pndr-note-import-candidate")]
mod pndr_envelope;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_escrow;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_fee_projection;
mod pndr_import_history;
#[cfg(feature = "pndr-local-network-candidate")]
mod pndr_in_process;
#[cfg(all(test, feature = "pndr-recovery-candidate"))]
mod pndr_key_metrics;
#[cfg(feature = "pndr-send-candidate")]
pub(crate) mod pndr_optional_history;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_backend;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_handoff;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_replacement;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_owner_restore;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_owner_runtime;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_services;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_owner_setup;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_recovery_kit;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_request_mailbox;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_request_runtime;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_request_worker;
#[cfg(feature = "pndr-send-candidate")]
pub(crate) mod pndr_seal;
#[cfg(feature = "pndr-send-candidate")]
pub(crate) mod pndr_send_contact;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_send_protection;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_snapshot;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod pregenesis_development;
mod private_authority_store;
mod private_network;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) mod protected_catalog;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) mod protected_master_recovery;
pub mod protected_records;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) mod protected_recovered_owner;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod protected_setup;
#[cfg(feature = "pndr-send-candidate")]
mod protected_worker;
#[cfg(feature = "pndr-send-candidate")]
mod receiver_endpoint;
#[cfg(feature = "pndr-send-candidate")]
pub mod receiving_package;
#[cfg(feature = "pndr-send-candidate")]
pub mod restricted_holdings;
mod runtime_actor;
pub mod runtime_client;
mod runtime_history;
pub mod runtime_ipc;
mod secret_store;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod selected_spending;
#[cfg(feature = "pndr-send-candidate")]
pub mod swap_monitor;
#[cfg(feature = "pndr-send-candidate")]
pub mod swap_offer;
#[cfg(feature = "pndr-send-candidate")]
pub mod swap_owner;
#[cfg(feature = "pndr-send-candidate")]
pub mod swap_presentation;
#[cfg(feature = "pndr-send-candidate")]
pub mod swap_recovery;
#[cfg(feature = "pndr-send-candidate")]
pub mod swap_recovery_activation;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod swap_recovery_external_component;
mod wallet_store;
mod wallet_v2;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s01b_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s02_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s02_recovery_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
mod wallet_w04_w05_s05_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s06_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s07_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s08_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s09_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w04_w05_s10_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s05b_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s06_checkpoint;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s06_checkpoint_tests;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
mod wallet_w06_w10_s06_fee;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s06_native;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s06_r2_preflight;

pub mod current_wallet;
pub use current_wallet::CurrentWallet;

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod wallet_accounts;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod wallet_recovery_package;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod wallet_recovery_set;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod wallet_replacement;

/// Distinct private signing purposes; neither grants note spending authority.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamAuthorityPurpose {
    Admission,
    Issuer,
}

use cec_core::Id;

/// Read the current Rayon pool width for setup/runtime resource verification.
/// This returns configured capacity, not utilization or an OS thread ceiling.
pub fn current_proof_pool_threads() -> usize {
    rayon::current_num_threads()
}

// The sole executor boundary deliberately excludes verifier gates, cache
// single-flight waits, note installation and synchronous encrypted persistence.
fn run_proof_builder<T: Send>(
    pool: Option<&rayon::ThreadPool>,
    build: impl FnOnce() -> T + Send,
) -> T {
    match pool {
        Some(pool) => pool.install(build),
        None => build(),
    }
}

/// Safe native reason for declining a selected-output CEC-VIEW review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifiableReceiptReason {
    #[error("independently authenticated history with the matching signed successor is required")]
    IndependentHistoryRequired,
    #[error("the exact original output or its authenticated opening is unavailable")]
    SelectedOutputUnavailable,
    #[error("the selected output origin or native profile is unsupported")]
    UnsupportedOriginOrProfile,
}

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    #[error(transparent)]
    Hardware(#[from] native_hardware::Error),
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    #[error(transparent)]
    Passkey(#[from] native_passkey::Error),
    #[error("INVALID_CEC_ADDRESS")]
    Address,
    #[error("WRONG_NETWORK_OR_PROFILE")]
    Network,
    #[error("SELECTED_SERVICE_TRANSPORT_REQUIRED")]
    ServiceTransportRequired,
    #[error("INVALID_WALLET_ARTIFACT")]
    Artifact,
    #[error("WALLET_NOT_SYNCHRONIZED")]
    NotSynchronized,
    #[error("UNVERIFIED_OR_REWOUND_HISTORY")]
    History,
    #[error("INVALID_RECEIPT")]
    Receipt,
    #[error("VERIFIABLE_RECEIPT_UNAVAILABLE: {0}")]
    VerifiableReceiptUnavailable(VerifiableReceiptReason),
    #[error("RECIPIENT_OR_AMOUNT_MISMATCH")]
    Request,
    #[error("NATIVE_CRYPTOGRAPHY_FAILED")]
    Crypto,
    #[error("INVALID_NOTE_COMMITMENT_OR_OWNERSHIP")]
    Note,
    #[error("INSUFFICIENT_SPENDABLE_NOTES")]
    Insufficient,
    #[error("CHECKPOINTED_CONSOLIDATION_REQUIRED")]
    Consolidation,
    #[error("ARITHMETIC_OVERFLOW")]
    Arithmetic,
    #[error("LOCAL_WALLET_RESOURCE_LIMIT")]
    Limit,
    #[error("WALLET_IO_ERROR")]
    Io,
    #[error("PRIVATE_FILE_PERMISSIONS_REQUIRED")]
    Permissions,
    #[error("WALLET_ALREADY_OPEN")]
    Busy,
    #[error("AGE_ENCRYPTION_ERROR")]
    Encryption,
    #[error("MISSING_OR_STALE_OPERATION_JOURNAL")]
    JournalRollback,
    #[error("PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED")]
    PersistenceUncertain,
    #[error("OS_ENTROPY_UNAVAILABLE")]
    Entropy,
    #[error("UNKNOWN_OUTGOING_OPERATION")]
    UnknownOperation,
    #[error("RECOVERY_NOT_AUTHORIZED_OR_GUARDED")]
    RecoveryGuarded,
    /// Authenticated retained or newly observed signed contact equivocation.
    #[error("CONTACT_SIGNED_HISTORY_CONFLICTED")]
    ContactConflicted,
    /// A genuinely authenticated contact policy has reached its expiry.
    #[error("CONTACT_POLICY_EXPIRED")]
    ContactExpired,
    /// The owning contact worker could not complete verification; acceptance
    /// remains unknown and existing protected trust is retained.
    #[error("CONTACT_VERIFICATION_UNAVAILABLE")]
    ContactUnavailable,
    #[error("FEE_ACCELERATION_UNAVAILABLE")]
    FeeAccelerationUnavailable,
    #[error("CONTRIBUTION_LIMITS_REQUIRED")]
    ContributionLimitsRequired,
    #[error("CONTRIBUTION_LIMIT_EXCEEDED")]
    ContributionLimitExceeded,
    #[error("PERSONAL_RECORD_CONFLICT")]
    PersonalConflict,
    /// A bounded personal history is missing authenticated causal ancestry.
    #[error("PERSONAL_RECORD_DEPENDENCY_INCOMPLETE")]
    PersonalDependency,
    #[error("TERMINAL_OR_SUPERSEDED_OPERATION")]
    TerminalOperation,
}
pub type Result<T> = std::result::Result<T, WalletError>;

impl From<cec_swap_core::private_io::Error> for WalletError {
    fn from(error: cec_swap_core::private_io::Error) -> Self {
        use cec_swap_core::private_io::Error;
        match error {
            Error::Io => Self::Io,
            Error::Permissions => Self::Permissions,
            Error::Limit => Self::Limit,
            Error::Encryption => Self::Encryption,
        }
    }
}

/// Exact current monetary intent. Assets and CEC fees have separate units.
/// Construction does not reserve inputs or confer release authority.
#[derive(Clone)]
pub struct NamPaymentLeg {
    pub(crate) asset: Id,
    pub(crate) receiver: cec_nam::note::FieldBytes,
    pub(crate) amount: u64,
}
impl NamPaymentLeg {
    pub fn new(asset: Id, receiver: [u8; 32], amount: &str) -> Result<Self> {
        Ok(Self {
            asset,
            receiver: cec_nam::note::FieldBytes::new(receiver).map_err(|_| WalletError::Request)?,
            amount: cec_nam::amount::Atomic::parse(amount)
                .and_then(|v| v.note())
                .map_err(|_| WalletError::Request)?,
        })
    }
}
/// Explicit owner choice for the current admission grammar. This is independent
/// of local quote, delivery, session and proof-worker clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "policy",
    content = "height",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WalletAdmissionPolicy {
    NoExpiration,
    ThroughHeight(u64),
}
impl WalletAdmissionPolicy {
    pub(crate) fn valid(self) -> bool {
        !matches!(self, Self::ThroughHeight(0))
    }
    pub(crate) fn native(self) -> cec_nam::operation::AdmissionPolicy {
        match self {
            Self::NoExpiration => cec_nam::operation::AdmissionPolicy::NoExpiration,
            Self::ThroughHeight(height) => {
                cec_nam::operation::AdmissionPolicy::ThroughHeight(height)
            }
        }
    }
}
/// None has only the explicitly supported NAM2 meaning. Descriptor dispatch
/// refuses that old grammar on B10; it never supplies current no-expiration.
pub(crate) fn wallet_admission(
    policy: Option<WalletAdmissionPolicy>,
) -> cec_nam::operation::AdmissionPolicy {
    policy.map_or(
        cec_nam::operation::AdmissionPolicy::HistoricalNam2,
        WalletAdmissionPolicy::native,
    )
}
pub(crate) fn check_wallet_admission(
    policy: Option<WalletAdmissionPolicy>,
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
    kind: &cec_nam::operation::Kind,
) -> Result<()> {
    if policy.is_some() != descriptor.admission_deadlines_enabled()
        || policy.is_some_and(|p| !p.valid())
        || (policy.is_some() && !descriptor.admission_kind_supported(kind))
    {
        return Err(WalletError::Request);
    }
    Ok(())
}
#[derive(Clone)]
pub struct NamPaymentRequest {
    pub(crate) admission: Option<WalletAdmissionPolicy>,
    pub(crate) network: Id,
    pub(crate) legs: Vec<NamPaymentLeg>,
    pub(crate) fee: u64,
}
impl NamPaymentRequest {
    /// Select exact current-format terms. Callers must select one on B10.
    pub fn with_admission_policy(mut self, policy: WalletAdmissionPolicy) -> Result<Self> {
        if !policy.valid() {
            return Err(WalletError::Request);
        }
        self.admission = Some(policy);
        Ok(self)
    }
    pub fn new(network: Id, legs: Vec<NamPaymentLeg>, fee: &str) -> Result<Self> {
        if legs.is_empty() || legs.len() > cec_nam::note::OUTPUTS {
            return Err(WalletError::Request);
        }
        Ok(Self {
            admission: None,
            network,
            legs,
            fee: cec_nam::amount::Atomic::parse(fee)
                .and_then(|v| v.fee())
                .map_err(|_| WalletError::Request)?,
        })
    }
}

/// Bind the ordered monetary legs into the generic reservation journal.
pub(crate) fn nam_payment_intent_commitment(
    legs: impl IntoIterator<Item = (Id, u64, [u8; 32])>,
    fee: u64,
) -> Id {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"CEC-NAM-owner-ordered-legs-v1\0");
    let mut count = 0u64;
    for (asset, amount, receiver) in legs {
        h.update(asset);
        h.update(amount.to_be_bytes());
        h.update(receiver);
        count += 1;
    }
    h.update(count.to_be_bytes());
    h.update(fee.to_be_bytes());
    h.finalize().into()
}

/// Derive the current spending authority from the retained private seed. Rejection
/// sampling preserves a canonical nonzero Fp without reduction aliases.
pub fn nam_spending_secret(seed: &[u8; 32]) -> Result<cec_nam::note::FieldBytes> {
    use sha2::{Digest, Sha256};
    for counter in 0u32..1024 {
        let mut hash = Sha256::new();
        hash.update(b"CEC-NAM-wallet-spending-secret-v1\0");
        hash.update(seed);
        hash.update(counter.to_le_bytes());
        let bytes: [u8; 32] = hash.finalize().into();
        if let Ok(secret) = cec_nam::note::FieldBytes::new(bytes) {
            if !secret.is_zero() {
                return Ok(secret);
            }
        }
    }
    Err(WalletError::Crypto)
}

pub fn nam_owner_from_seed(seed: &[u8; 32]) -> Result<[u8; 32]> {
    let secret = nam_spending_secret(seed)?;
    cec_nam::note::owner(secret.field())
        .map(|owner| cec_nam::note::FieldBytes::from_field(owner).bytes())
        .map_err(|_| WalletError::Crypto)
}

#[cfg(test)]
mod proof_pool_tests;
#[cfg(test)]
mod tests;

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s07r1_fixture;

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s09_fixture;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s09_preflight;

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s10_fixture;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod installed_setup_fixture;
#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
mod wallet_w06_w10_s10_preflight;

#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
mod swap_freshness_bitcoin_fixture;
#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
mod swap_freshness_native_fixture;
#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
mod swap_freshness_publication_fixture;

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_requests;

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub mod native_share;

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
mod tauri_s01_receiving_fixture;

#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
mod wallet_w11_w15_s08_fixture;

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
mod s09_r2_protection;
