//! Current-NAM, owner-driven Bitcoin lane. No legacy native permits or reader.
use crate::{rpc::CoreRpc, *};
use bitcoin::{Network, Txid};
pub use cec_swap_base::nam::NativeFunding;
use cec_swap_core::{
    Hash as Digest32,
    nam_intent::{ApprovedNativeIntent, native_intent},
    nam_terms::{self as terms, ExpectedTerms, NativeContext, SignedTerms},
    store::{EncryptedJournal, JournalCheckpoint, PortableJournal},
};
use serde_json::Value;
use std::{
    path::{Path as FsPath, PathBuf},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};
type EngineResult<T> = cec_swap_core::Result<T>;
fn error(_: Error) -> cec_swap_core::Error {
    cec_swap_core::Error::Adapter
}
fn hash(v: &[u8]) -> Digest32 {
    Sha256::digest(v).into()
}
fn now() -> EngineResult<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| cec_swap_core::Error::Deadline)?
        .as_secs())
}
fn state() -> cec_swap_core::Error {
    cec_swap_core::Error::Observation
}
fn hexbytes(v: &Value) -> EngineResult<Vec<u8>> {
    hex::decode(v.as_str().ok_or_else(state)?).map_err(|_| state())
}
fn tx(v: &Value) -> EngineResult<Transaction> {
    consensus::deserialize(&hexbytes(v)?).map_err(|_| state())
}
fn blockhash(v: &Value) -> EngineResult<BlockHash> {
    BlockHash::from_str(v.as_str().ok_or_else(state)?).map_err(|_| state())
}

/// Selected independently before approval. Local paths and keys never come from an offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedLocalPolicy {
    pub escrow: Escrow,
    pub bitcoind: PathBuf,
    pub bitcoind_sha256: Digest32,
    pub bitcoin_cli: PathBuf,
    pub bitcoin_cli_sha256: Digest32,
    pub core_version: u64,
    pub datadir: PathBuf,
    pub port: u16,
    pub wallet: String,
    pub wallet_descriptor_sha256: Digest32,
    pub anchor: Cursor,
    pub claim_fee_reserve: OutPoint,
    pub refund_fee_reserve: OutPoint,
    pub confirmations: u32,
    pub maximum_tip_age: u64,
    pub maximum_scan_blocks: u32,
    pub minimum_sat_vbyte: u64,
    pub dust_relay_sat_kvb: u64,
    pub incremental_relay_sat_kvb: u64,
}
impl SelectedLocalPolicy {
    pub fn execution_digest(&self) -> Digest32 {
        hash(
            &serde_json::to_vec(&(
                b"CEC-SWAPS-BTC-EXECUTION-v1".as_slice(),
                &self.escrow,
                self.claim_fee_reserve,
                self.refund_fee_reserve,
                self.minimum_sat_vbyte,
                self.dust_relay_sat_kvb,
                self.incremental_relay_sat_kvb,
            ))
            .expect("fixed policy"),
        )
    }
    pub fn asset_behavior_digest() -> Digest32 {
        hash(b"CEC-SWAPS-BTC-exact-principal-two-input-P2WPKH-v1")
    }
    pub fn finality_digest(&self) -> Digest32 {
        hash(
            &serde_json::to_vec(&(
                b"CEC-SWAPS-BTC-FINALITY-v1".as_slice(),
                self.confirmations,
                self.maximum_tip_age,
                self.maximum_scan_blocks,
            ))
            .expect("fixed policy"),
        )
    }
    pub fn script_template(&self) -> EngineResult<Digest32> {
        Ok(hash(
            self.escrow.witness_script().map_err(error)?.as_bytes(),
        ))
    }
    pub fn claim_script(&self) -> EngineResult<ScriptBuf> {
        Ok(ScriptBuf::new_p2wpkh(
            &self
                .escrow
                .claim_key
                .wpubkey_hash()
                .map_err(|_| cec_swap_core::Error::Signer)?,
        ))
    }
    pub fn refund_script(&self) -> EngineResult<ScriptBuf> {
        Ok(ScriptBuf::new_p2wpkh(
            &self
                .escrow
                .refund_key
                .wpubkey_hash()
                .map_err(|_| cec_swap_core::Error::Signer)?,
        ))
    }
    pub fn dust_sats(&self) -> EngineResult<u64> {
        self.dust_relay_sat_kvb
            .checked_mul(98)
            .and_then(|v| v.checked_add(999))
            .map(|v| v / 1000)
            .filter(|v| *v > 0)
            .ok_or(cec_swap_core::Error::Fee)
    }

    /// Display-only facts from the same candidate builder used by the owner.
    /// The caller authenticates the selected outpoints. Live admission still
    /// independently checks their availability on Core.
    pub fn preview_funding(
        &self,
        principal_sats: u64,
        fee_ceiling: u128,
        inputs: &[FundingCoin],
        change_script: &ScriptBuf,
        fee_sats: u64,
    ) -> EngineResult<FundingCandidateReview> {
        for coin in inputs {
            if coin.output().map_err(error)?.script_pubkey != *change_script {
                return Err(cec_swap_core::Error::Fee);
            }
        }
        let (candidate, input_sats) = LocalNamAdapter::build_funding_candidate(
            self,
            principal_sats,
            fee_ceiling,
            inputs,
            change_script,
            fee_sats,
        )?;
        Ok(FundingCandidateReview {
            candidate: candidate.compute_txid().to_byte_array(),
            input_sats,
            input_outpoints: candidate
                .input
                .iter()
                .map(|input| input.previous_output)
                .collect(),
            change: candidate.output.get(1).cloned(),
        })
    }

    pub fn check(&self, t: &terms::Terms) -> EngineResult<()> {
        t.validate()?;
        self.escrow.validate().map_err(error)?;
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest)
            .block_hash()
            .to_byte_array();
        if t.external
            != (terms::External::Bitcoin {
                genesis,
                script_template: self.script_template()?,
            })
            || t.execution_policy != self.execution_digest()
            || t.asset_behavior_policy != Self::asset_behavior_digest()
            || t.finality_policy != self.finality_digest()
            || t.hashlock != self.escrow.hash
            || t.timing.external_refund != u64::from(self.escrow.expiry)
            || t.beneficiaries.external_claim
                != terms::ExternalDestination::BitcoinScript(self.claim_script()?.into_bytes())
            || t.beneficiaries.external_refund
                != terms::ExternalDestination::BitcoinScript(self.refund_script()?.into_bytes())
            || t.external_atoms == 0
            || t.external_atoms > MAX_MONEY as u128
            || t.external_minimum != t.external_atoms
            || t.fees.external_withdrawal.ceiling != 0
            || self.confirmations == 0
            || self.maximum_tip_age == 0
            || self.maximum_scan_blocks == 0
            || self.maximum_scan_blocks > 8192
            || self.minimum_sat_vbyte == 0
            || self.dust_relay_sat_kvb == 0
            || self.incremental_relay_sat_kvb == 0
            || self.anchor.height == 0
            || !self.bitcoin_cli.is_absolute()
            || !self.datadir.is_absolute()
            || self.port == 0
            || self.wallet.is_empty()
            || !self.bitcoind.is_absolute()
            || self.bitcoind_sha256 == [0; 32]
            || self.claim_fee_reserve == self.refund_fee_reserve
            || self.wallet_descriptor_sha256 == [0; 32]
            || self.bitcoin_cli_sha256 == [0; 32]
        {
            return Err(cec_swap_core::Error::Terms);
        }
        for ceiling in [
            t.fees.external_funding.ceiling,
            t.fees.external_claim.ceiling,
            t.fees.external_refund.ceiling,
        ] {
            if ceiling > MAX_MONEY as u128 {
                return Err(cec_swap_core::Error::Fee);
            }
        }
        self.dust_sats()?;
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ExternalAction {
    Fund {
        inputs: Vec<FundingCoin>,
        change_script: ScriptBuf,
        fee_sats: u64,
    },
    Claim {
        fee_coin: FundingCoin,
        fee_sats: u64,
    },
    Refund {
        fee_coin: FundingCoin,
        fee_sats: u64,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeeClass {
    Funding,
    Claim,
    Refund,
}
impl ExternalAction {
    fn class(&self) -> FeeClass {
        match self {
            Self::Fund { .. } => FeeClass::Funding,
            Self::Claim { .. } => FeeClass::Claim,
            Self::Refund { .. } => FeeClass::Refund,
        }
    }
    fn fee(&self) -> u64 {
        match self {
            Self::Fund { fee_sats, .. }
            | Self::Claim { fee_sats, .. }
            | Self::Refund { fee_sats, .. } => *fee_sats,
        }
    }
    pub fn needs_native(&self) -> bool {
        !matches!(self, Self::Refund { .. })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CanonicalCharge {
    pub transaction: Digest32,
    pub wtxid: Digest32,
    pub block: Cursor,
    pub paid: u64,
    pub principal_vout: u32,
}
/// Allowlisted facts from an existing authenticated attempt journal.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedAttemptStatus {
    pub attempt: Digest32,
    pub action: FeeClass,
    pub fee_sats: u64,
    pub candidate: Digest32,
    pub transaction: Option<Digest32>,
    pub dispatch_attempted: bool,
    pub observed_in_mempool: bool,
    pub historical_confirmation: Option<CanonicalCharge>,
    pub current_confirmation: Option<CanonicalCharge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_review: Option<FundingCandidateReview>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundingCandidateReview {
    pub candidate: Digest32,
    pub input_sats: u64,
    pub input_outpoints: Vec<OutPoint>,
    pub change: Option<TxOut>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinStatus {
    pub genesis: Digest32,
    pub terms: Digest32,
    pub attempts: Vec<RetainedAttemptStatus>,
    pub attempts_complete: bool,
    pub possibly_exposed: bool,
    pub retained_public_claim_transaction: Option<Digest32>,
    pub historical_funding: Option<HistoricalFunding>,
    pub funding: Option<CanonicalCharge>,
    /// The exact retained public Claim at the current authenticated tip.
    /// Retained preimage knowledge alone supplies no current confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<CanonicalCharge>,
    pub tip: Option<BitcoinStatusTip>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalFunding {
    pub transaction: Digest32,
    pub principal_vout: u32,
    pub block: Cursor,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinStatusTip {
    pub tip: Cursor,
    pub median_time_past: u64,
    pub observed_at: u64,
    pub block_time: u64,
    pub required_confirmations: u32,
    pub refund_time_reached: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Accounting {
    pub ceiling: u64,
    pub canonical_paid: u64,
    pub unresolved_reserved: u64,
    pub available: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObservedPreimage {
    pub secret: [u8; 32],
    pub transaction: Transaction,
    pub terms: Digest32,
}
impl ObservedPreimage {
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckedExternalFunding {
    pub terms: Digest32,
    pub outpoint: OutPoint,
    pub transaction: Transaction,
    pub block: Cursor,
}
impl CheckedExternalFunding {
    pub fn terms_digest(&self) -> Digest32 {
        self.terms
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Attempt {
    id: Digest32,
    action: ExternalAction,
    unsigned: Transaction,
    spend: Option<SpendIntent>,
    replacement: Option<Digest32>,
    group: Digest32,
    signed: Option<Transaction>,
    psbt: Option<Vec<u8>>,
    dispatch_attempted: bool,
    canonical: Option<CanonicalCharge>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    version: u32,
    terms: Digest32,
    selected: SelectedLocalPolicy,
    role: terms::Role,
    signer: PublicKey,
    attempts: Vec<Attempt>,
    funding: Option<CheckedExternalFunding>,
    possibly_exposed: bool,
    observed_secret: Option<ObservedPreimage>,
    native_transaction: Option<Digest32>,
    native_escrow: Option<Digest32>,
    native_consumption: Option<Digest32>,
    cursor: Cursor,
    #[serde(default)]
    runtime: Option<RuntimeAssociation>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeAssociation {
    original_checkpoint: Digest32,
    selected: SelectedLocalPolicy,
}
pub struct LocalNamAdapter {
    rpc: CoreRpc,
    core_process: Option<crate::core_process::CurrentCoreProcess>,
    approval: ApprovedNativeIntent,
    terms: terms::Terms,
    signer: Option<SoftwareSigner>,
    journal: EncryptedJournal,
    committed_payload: [u8; 32],
    recovery: Recovery,
    #[cfg(feature = "local-fault-tests")]
    component_clock: Option<cec_swap_base::nam::ComponentClock>,
}
/// Stable descriptor identity excludes mutable derivation cursors and balances.
pub fn wallet_descriptor_digest(value: &Value) -> EngineResult<Digest32> {
    let descriptors = value["descriptors"].as_array().ok_or_else(state)?;
    let mut stable = Vec::new();
    for d in descriptors {
        stable.push((
            d["desc"].as_str().ok_or_else(state)?.to_owned(),
            d["active"].as_bool().ok_or_else(state)?,
            d["internal"].as_bool().unwrap_or(false),
        ));
    }
    stable.sort();
    Ok(hash(
        &serde_json::to_vec(&(value["wallet_name"].as_str().ok_or_else(state)?, stable))
            .map_err(|_| state())?,
    ))
}
impl LocalNamAdapter {
    #[cfg(feature = "local-fault-tests")]
    pub fn set_component_clock(
        &mut self,
        clock: cec_swap_base::nam::ComponentClock,
    ) -> EngineResult<()> {
        if !clock.matches_native(&self.terms.context) {
            return Err(cec_swap_core::Error::Terms);
        }
        self.component_clock = Some(clock);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
    ) -> EngineResult<Self> {
        Self::create_inner(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            directory,
            keyring,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_core_process(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
        core_process: crate::core_process::CurrentCoreProcess,
    ) -> EngineResult<Self> {
        Self::create_inner(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            directory,
            keyring,
            Some(core_process),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn create_inner(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
        core_process: Option<crate::core_process::CurrentCoreProcess>,
    ) -> EngineResult<Self> {
        let intent = native_intent(&signed.offer.terms)?;
        let approval = ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        selected.check(&signed.offer.terms)?;
        let key = Self::actor_key(&selected, expected.role());
        if signer.as_ref().is_none_or(|s| s.public_key() != key) {
            return Err(cec_swap_core::Error::Signer);
        }
        Self::check_identity_with_process(&rpc, &selected, core_process.as_ref())?;
        let recovery = Recovery {
            version: 1,
            terms: intent.terms,
            selected: selected.clone(),
            role: expected.role(),
            signer: key,
            attempts: vec![],
            funding: None,
            possibly_exposed: false,
            observed_secret: None,
            native_transaction: None,
            native_escrow: None,
            native_consumption: None,
            cursor: selected.anchor.clone(),
            runtime: None,
        };
        let journal = EncryptedJournal::create(
            directory,
            keyring,
            &serde_json::to_vec(&recovery).map_err(|_| cec_swap_core::Error::State)?,
        )?;
        Ok(Self {
            rpc,
            core_process,
            approval,
            terms: signed.offer.terms.clone(),
            signer,
            journal,
            committed_payload: hash(
                &serde_json::to_vec(&recovery).map_err(|_| cec_swap_core::Error::State)?,
            ),
            recovery,
            #[cfg(feature = "local-fault-tests")]
            component_clock: None,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open_retained(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
    ) -> EngineResult<Self> {
        Self::open_retained_inner(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            directory,
            keyring,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open_retained_with_core_process(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
        core_process: crate::core_process::CurrentCoreProcess,
    ) -> EngineResult<Self> {
        Self::open_retained_inner(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            directory,
            keyring,
            Some(core_process),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn open_retained_inner(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
        core_process: Option<crate::core_process::CurrentCoreProcess>,
    ) -> EngineResult<Self> {
        let intent = native_intent(&signed.offer.terms)?;
        let approval = ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        selected.check(&signed.offer.terms)?;
        let key = Self::actor_key(&selected, expected.role());
        if signer.as_ref().is_some_and(|s| s.public_key() != key) {
            return Err(cec_swap_core::Error::Signer);
        }
        let (journal, payload) = EncryptedJournal::open(directory, keyring)?;
        let mut recovery: Recovery =
            serde_json::from_slice(&payload).map_err(|_| cec_swap_core::Error::State)?;
        if recovery.version != 1
            || recovery.terms != intent.terms
            || recovery
                .runtime
                .as_ref()
                .map_or(&recovery.selected, |r| &r.selected)
                != &selected
            || recovery.role != expected.role()
            || recovery.signer != key
        {
            return Err(cec_swap_core::Error::Terms);
        }
        if journal.restored_checkpoint()?.is_some() {
            recovery.possibly_exposed = true;
        }
        // Validate transport selection even while offline; observations may resume later.
        Self::check_transport(&rpc, &selected)?;
        if let Some(process) = &core_process {
            process.check(&selected)?;
        }
        Ok(Self {
            rpc,
            core_process,
            approval,
            terms: signed.offer.terms.clone(),
            signer,
            journal,
            committed_payload: hash(&payload),
            recovery,
            #[cfg(feature = "local-fault-tests")]
            component_clock: None,
        })
    }
    /// Validate the complete portable history and its original retained approval
    /// without opening any file, actor, signer or RPC connection.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_portable(
        portable: &PortableJournal,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        original: &SelectedLocalPolicy,
    ) -> EngineResult<JournalCheckpoint> {
        Self::check_portable(portable, signed, expected, actual_native, original, false)
    }
    /// Authenticate the original initialization record before any attempt or
    /// observation was persisted. Independent chain checks remain necessary.
    pub fn validate_pre_fund_portable(
        portable: &PortableJournal,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        original: &SelectedLocalPolicy,
    ) -> EngineResult<JournalCheckpoint> {
        Self::check_portable(portable, signed, expected, actual_native, original, true)
    }
    fn check_portable(
        portable: &PortableJournal,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        original: &SelectedLocalPolicy,
        pre_fund: bool,
    ) -> EngineResult<JournalCheckpoint> {
        let intent = native_intent(&signed.offer.terms)?;
        ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        original.check(&signed.offer.terms)?;
        let (checkpoint, bytes) = if pre_fund {
            portable.initial_payload()?
        } else {
            portable.checked_latest()?
        };
        let recovery: Recovery =
            serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::State)?;
        if recovery.version != 1
            || recovery.terms != intent.terms
            || recovery.selected != *original
            || recovery.role != expected.role()
            || recovery.signer != Self::actor_key(original, expected.role())
        {
            return Err(cec_swap_core::Error::Terms);
        }
        if pre_fund
            && (!recovery.attempts.is_empty()
                || recovery.funding.is_some()
                || recovery.possibly_exposed
                || recovery.observed_secret.is_some()
                || recovery.native_transaction.is_some()
                || recovery.native_escrow.is_some()
                || recovery.native_consumption.is_some()
                || recovery.cursor != original.anchor
                || recovery.runtime.is_some())
        {
            return Err(cec_swap_core::Error::State);
        }
        Ok(checkpoint)
    }
    pub fn capture_history(&self) -> EngineResult<PortableJournal> {
        self.journal.capture_complete()
    }
    pub fn journal_checkpoint(&self) -> (u64, Digest32) {
        (self.journal.sequence(), self.journal.head())
    }
    pub fn require_recovery_checkpoint(&self, expected: &JournalCheckpoint) -> EngineResult<()> {
        self.journal.require_checkpoint(expected)?;
        if self
            .recovery
            .runtime
            .as_ref()
            .map(|runtime| runtime.original_checkpoint)
            != Some(expected.digest)
        {
            return Err(cec_swap_core::Error::Rollback);
        }
        Ok(())
    }
    /// Only independently selected service locations may change. Original
    /// signed economics, wallet identity, reserves, anchors and attempts remain.
    fn compatible_runtime(original: &SelectedLocalPolicy, runtime: &SelectedLocalPolicy) -> bool {
        let mut p = runtime.clone();
        p.bitcoind = original.bitcoind.clone();
        p.bitcoin_cli = original.bitcoin_cli.clone();
        p.datadir = original.datadir.clone();
        p.port = original.port;
        p == *original
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open_relocated(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
    ) -> EngineResult<Self> {
        Self::open_relocated_inner(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            directory,
            keyring,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open_relocated_with_core_process(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
        core_process: crate::core_process::CurrentCoreProcess,
    ) -> EngineResult<Self> {
        Self::open_relocated_inner(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            directory,
            keyring,
            Some(core_process),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn open_relocated_inner(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
        core_process: Option<crate::core_process::CurrentCoreProcess>,
    ) -> EngineResult<Self> {
        let intent = native_intent(&signed.offer.terms)?;
        let approval = ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        selected.check(&signed.offer.terms)?;
        let key = Self::actor_key(&selected, expected.role());
        if signer.as_ref().is_some_and(|s| s.public_key() != key) {
            return Err(cec_swap_core::Error::Signer);
        }
        let (journal, bytes) = EncryptedJournal::open(directory, keyring)?;
        let original_checkpoint = journal
            .restored_checkpoint()?
            .ok_or(cec_swap_core::Error::SigningHistory)?;
        let mut recovery: Recovery =
            serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::State)?;
        if recovery.version != 1
            || recovery.terms != intent.terms
            || recovery.role != expected.role()
            || recovery.signer != key
            || !Self::compatible_runtime(&recovery.selected, &selected)
        {
            return Err(cec_swap_core::Error::Terms);
        }
        Self::check_identity_with_process(&rpc, &selected, core_process.as_ref())?;
        recovery.runtime = Some(RuntimeAssociation {
            original_checkpoint,
            selected,
        });
        recovery.possibly_exposed = true;
        let mut adapter = Self {
            rpc,
            core_process,
            approval,
            terms: signed.offer.terms.clone(),
            signer,
            journal,
            committed_payload: hash(&bytes),
            recovery,
            #[cfg(feature = "local-fault-tests")]
            component_clock: None,
        };
        adapter.commit()?;
        Ok(adapter)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        rpc: CoreRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Option<SoftwareSigner>,
        directory: &FsPath,
        keyring: &FsPath,
    ) -> EngineResult<Self> {
        let mut a = Self::open_retained(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            directory,
            keyring,
        )?;
        a.reconcile()?;
        Ok(a)
    }
    fn actor_key(p: &SelectedLocalPolicy, role: terms::Role) -> PublicKey {
        match role {
            terms::Role::NativeContributor => p.escrow.claim_key,
            terms::Role::ExternalContributor => p.escrow.refund_key,
        }
    }
    fn commit(&mut self) -> EngineResult<()> {
        self.journal.check_current()?;
        let payload =
            serde_json::to_vec(&self.recovery).map_err(|_| cec_swap_core::Error::State)?;
        let digest = hash(&payload);
        if digest == self.committed_payload {
            return Ok(());
        }
        self.journal.append(self.journal.sequence(), &payload)?;
        self.committed_payload = digest;
        Ok(())
    }
    fn call(&self, m: &str, p: &[String]) -> EngineResult<Value> {
        self.rpc.call(m, p, None).map_err(error)
    }
    fn check_transport(rpc: &CoreRpc, p: &SelectedLocalPolicy) -> EngineResult<()> {
        if rpc.bitcoin_cli != p.bitcoin_cli
            || rpc.datadir != p.datadir
            || rpc.port != p.port
            || hash(&std::fs::read(&p.bitcoin_cli).map_err(|_| state())?) != p.bitcoin_cli_sha256
        {
            return Err(cec_swap_core::Error::Terms);
        }
        Ok(())
    }
    /// Read-only production identity checker for a separately selected local
    /// service, including the process/config/descriptor provenance boundary.
    pub fn verify_selected_service(
        rpc: &CoreRpc,
        selected: &SelectedLocalPolicy,
    ) -> EngineResult<()> {
        Self::check_identity(rpc, selected)
    }
    /// Check a new CEC exposure against the selected current Bitcoin Core
    /// session, both branch reserves and the exact intended funding input.
    /// This samples liquidity before use. It neither reserves the coins nor
    /// establishes that any swap funding transaction exists or is final.
    pub fn verify_new_exposure(
        rpc: &CoreRpc,
        selected: &SelectedLocalPolicy,
        terms: &terms::Terms,
        funding_input: OutPoint,
        funding_fee_sats: u64,
    ) -> EngineResult<()> {
        selected.check(terms)?;
        Self::check_identity(rpc, selected)?;
        let (tip, _, current, _) = Self::read_checked_tip(rpc, selected, &terms.timing, now()?)?;
        terms.check_negotiation_time(current)?;
        if [selected.claim_fee_reserve, selected.refund_fee_reserve].contains(&funding_input) {
            return Err(cec_swap_core::Error::Fee);
        }

        let mempool = rpc.call("getmempoolinfo", &[], None).map_err(error)?;
        let policy_floor = selected
            .minimum_sat_vbyte
            .checked_mul(1000)
            .ok_or(cec_swap_core::Error::Fee)?;
        let relay = parse_btc_sats(&mempool["minrelaytxfee"].to_string()).map_err(error)?;
        let mempool_floor = parse_btc_sats(&mempool["mempoolminfee"].to_string()).map_err(error)?;
        let rate = policy_floor.max(relay).max(mempool_floor);
        let required_fee = |vsize: u64| {
            rate.checked_mul(vsize)
                .and_then(|total| total.checked_add(999))
                .map(|total| total / 1000)
                .ok_or(cec_swap_core::Error::Fee)
        };

        let refund = selected.refund_script()?;
        let funding_coin =
            Self::checked_available_coin(rpc, selected, &tip, funding_input, &refund)?;
        let funding =
            Self::funding_transaction(selected, terms, &[funding_coin], &refund, funding_fee_sats)?;
        let mut sized_funding = funding.clone();
        sized_funding.input[0].witness.push([0; 73]);
        sized_funding.input[0].witness.push([0; 33]);
        if funding_fee_sats < required_fee(sized_funding.vsize() as u64)? {
            return Err(cec_swap_core::Error::Fee);
        }

        for (path, point, script, fee) in [
            (
                Path::Claim,
                selected.claim_fee_reserve,
                selected.claim_script()?,
                &terms.fees.external_claim,
            ),
            (
                Path::Refund,
                selected.refund_fee_reserve,
                refund,
                &terms.fees.external_refund,
            ),
        ] {
            let fee_coin = Self::checked_available_coin(rpc, selected, &tip, point, &script)?;
            let ceiling = u64::try_from(fee.ceiling).map_err(|_| cec_swap_core::Error::Fee)?;
            let spend = SpendIntent {
                escrow: selected.escrow.clone(),
                principal: FundingCoin {
                    parent: funding.clone(),
                    vout: 0,
                },
                fee_coin,
                destination: script,
                fee_sats: ceiling,
                policy: FeePolicy {
                    maximum_sats: ceiling,
                    minimum_sat_vbyte: selected.minimum_sat_vbyte,
                    dust_sats: selected.dust_sats()?,
                },
                path,
            };
            let vsize = spend.estimate_fee_sats(1).map_err(error)?;
            if ceiling < required_fee(vsize)? {
                return Err(cec_swap_core::Error::Fee);
            }
        }
        Self::require_core_tip(rpc, &tip)?;
        terms.check_negotiation_time(now()?)
    }

    fn checked_available_coin(
        rpc: &CoreRpc,
        selected: &SelectedLocalPolicy,
        tip: &Cursor,
        point: OutPoint,
        script: &ScriptBuf,
    ) -> EngineResult<FundingCoin> {
        let unspent = rpc
            .call(
                "gettxout",
                &[
                    point.txid.to_string(),
                    point.vout.to_string(),
                    "true".into(),
                ],
                None,
            )
            .map_err(error)?;
        let confirmations = unspent["confirmations"].as_u64().ok_or_else(state)?;
        let coinbase = unspent["coinbase"].as_bool().ok_or_else(state)?;
        let sats = parse_btc_sats(&unspent["value"].to_string()).map_err(error)?;
        if blockhash(&unspent["bestblock"])? != tip.hash
            || confirmations < u64::from(selected.confirmations)
            || confirmations > u64::from(tip.height - selected.anchor.height)
            || (coinbase
                && confirmations < u64::from(bitcoin::blockdata::constants::COINBASE_MATURITY))
            || hexbytes(&unspent["scriptPubKey"]["hex"])? != script.as_bytes()
        {
            return Err(state());
        }
        let raw = rpc
            .call("getrawtransaction", &[point.txid.to_string()], None)
            .map_err(error)?;
        let coin = FundingCoin {
            parent: tx(&raw)?,
            vout: point.vout,
        };
        let output = coin.output().map_err(error)?;
        if coin.outpoint() != point
            || output.value.to_sat() != sats
            || output.script_pubkey != *script
        {
            return Err(state());
        }
        Ok(coin)
    }

    pub fn verify_selected_service_with_core_process(
        rpc: &CoreRpc,
        selected: &SelectedLocalPolicy,
        process: &crate::core_process::CurrentCoreProcess,
    ) -> EngineResult<()> {
        Self::check_identity_with_process(rpc, selected, Some(process))
    }
    fn check_identity(rpc: &CoreRpc, p: &SelectedLocalPolicy) -> EngineResult<()> {
        Self::check_identity_with_process(rpc, p, None)
    }
    fn check_identity_with_process(
        rpc: &CoreRpc,
        p: &SelectedLocalPolicy,
        process: Option<&crate::core_process::CurrentCoreProcess>,
    ) -> EngineResult<()> {
        Self::check_transport(rpc, p)?;
        rpc.verify_network().map_err(error)?;
        let network = rpc.call("getnetworkinfo", &[], None).map_err(error)?;
        if network["version"].as_u64() != Some(p.core_version) || network["networkactive"] != true {
            return Err(state());
        }
        let incremental = parse_btc_sats(&network["incrementalfee"].to_string()).map_err(error)?;
        let relay = parse_btc_sats(&network["relayfee"].to_string()).map_err(error)?;
        if incremental != p.incremental_relay_sat_kvb
            || p.minimum_sat_vbyte
                .checked_mul(1000)
                .is_none_or(|v| v < relay)
        {
            return Err(cec_swap_core::Error::Fee);
        }
        if rpc
            .call("getblockhash", &[p.anchor.height.to_string()], None)
            .map_err(error)?
            .as_str()
            != Some(&p.anchor.hash.to_string())
        {
            return Err(state());
        }
        if let Some(process) = process {
            process.check(p)?;
        } else {
            Self::check_visible_process(p)?;
        }
        let server = rpc.call("getrpcinfo", &[], None).map_err(error)?;
        if server["logpath"].as_str().map(PathBuf::from)
            != Some(p.datadir.join("regtest/debug.log"))
        {
            return Err(state());
        }
        let wallet = rpc
            .call("getwalletinfo", &[], Some(&p.wallet))
            .map_err(error)?;
        if wallet["walletname"].as_str() != Some(&p.wallet) {
            return Err(state());
        }
        let descriptors = rpc
            .call("listdescriptors", &[], Some(&p.wallet))
            .map_err(error)?;
        if wallet_descriptor_digest(&descriptors)? != p.wallet_descriptor_sha256 {
            return Err(state());
        }
        // Core dust relay is startup configuration, not exposed by an RPC in v28.
        // An explicit unique value is required; launcher pins the owned config.
        let config =
            std::fs::read_to_string(p.datadir.join("bitcoin.conf")).map_err(|_| state())?;
        let wanted = format!(
            "dustrelayfee={}.{:08}",
            p.dust_relay_sat_kvb / 100_000_000,
            p.dust_relay_sat_kvb % 100_000_000
        );
        if config
            .lines()
            .filter(|l| l.trim_start().starts_with("dustrelayfee="))
            .collect::<Vec<_>>()
            != vec![wanted.as_str()]
            || config
                .lines()
                .any(|l| l.trim_start().starts_with("includeconf="))
        {
            return Err(cec_swap_core::Error::Terms);
        }
        Ok(())
    }
    fn check_visible_process(p: &SelectedLocalPolicy) -> EngineResult<()> {
        // Authenticate the owned daemon executable and startup dust policy, not merely its CLI.
        let mut owned = 0usize;
        let selected_arg = format!("-datadir={}", p.datadir.display());
        for entry in std::fs::read_dir("/proc").map_err(|_| state())?.flatten() {
            if !entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
            {
                continue;
            }
            let Ok(cmd) = std::fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let args: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
            if !args.contains(&selected_arg.as_bytes()) {
                continue;
            }
            let port_arg = format!("-rpcport={}", p.port);
            if !args.contains(&port_arg.as_bytes())
                || !args.contains(&b"-regtest".as_slice())
                || !args.contains(&b"-rpcbind=127.0.0.1".as_slice())
            {
                continue;
            }

            let Ok(exe) = std::fs::read_link(entry.path().join("exe")) else {
                continue;
            };
            if exe != p.bitcoind {
                continue;
            }
            if hash(&std::fs::read(&exe).map_err(|_| state())?) != p.bitcoind_sha256
                || args
                    .iter()
                    .any(|a| a.starts_with(b"-dustrelayfee=") || a.starts_with(b"-includeconf="))
            {
                return Err(state());
            }
            owned += 1;
        }
        if owned != 1 {
            return Err(state());
        }
        Ok(())
    }
    fn checked_tip(&self) -> EngineResult<(Cursor, u64, u64)> {
        self.checked_tip_with_time()
            .map(|(tip, mtp, current, _)| (tip, mtp, current))
    }
    fn checked_tip_with_time(&self) -> EngineResult<(Cursor, u64, u64, u64)> {
        Self::check_identity_with_process(
            &self.rpc,
            self.recovery
                .runtime
                .as_ref()
                .map_or(&self.recovery.selected, |r| &r.selected),
            self.core_process.as_ref(),
        )?;
        let current = now()?;
        #[cfg(feature = "local-fault-tests")]
        let current = self
            .component_clock
            .as_ref()
            .map(|clock| clock.sample().map(|sample| sample.0))
            .transpose()?
            .unwrap_or(current);
        Self::read_checked_tip(
            &self.rpc,
            &self.recovery.selected,
            &self.terms.timing,
            current,
        )
    }

    fn read_checked_tip(
        rpc: &CoreRpc,
        selected: &SelectedLocalPolicy,
        timing: &terms::Timing,
        current: u64,
    ) -> EngineResult<(Cursor, u64, u64, u64)> {
        let info = rpc.call("getblockchaininfo", &[], None).map_err(error)?;
        let tip = Cursor {
            height: info["blocks"]
                .as_u64()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(state)?,
            hash: blockhash(&info["bestblockhash"])?,
        };
        let header = rpc
            .call(
                "getblockheader",
                &[tip.hash.to_string(), "true".into()],
                None,
            )
            .map_err(error)?;
        let timestamp = header["time"].as_u64().ok_or_else(state)?;
        let mtp = header["mediantime"].as_u64().ok_or_else(state)?;
        if timestamp > current.saturating_add(timing.clock_uncertainty)
            || current.saturating_sub(timestamp) > selected.maximum_tip_age
            || mtp > current.saturating_add(timing.clock_uncertainty)
            || current.saturating_sub(mtp)
                > timing
                    .external_clock_lag
                    .saturating_add(timing.clock_uncertainty)
            || tip.height < selected.anchor.height
            || tip.height - selected.anchor.height > selected.maximum_scan_blocks
        {
            return Err(state());
        }
        Self::require_core_tip(rpc, &tip)?;
        Ok((tip, mtp, current, timestamp))
    }

    fn require_core_tip(rpc: &CoreRpc, tip: &Cursor) -> EngineResult<()> {
        if blockhash(&rpc.call("getbestblockhash", &[], None).map_err(error)?)? != tip.hash {
            return Err(state());
        }
        Ok(())
    }
    fn same_tip(&self, tip: &Cursor) -> EngineResult<()> {
        Self::require_core_tip(&self.rpc, tip)
    }
    fn canonical_transaction(
        &self,
        raw: &Transaction,
        tip: &Cursor,
    ) -> EngineResult<Option<Cursor>> {
        let meta = self.call(
            "getrawtransaction",
            &[raw.compute_txid().to_string(), "true".into()],
        )?;
        if tx(&meta["hex"])? != *raw {
            return Err(state());
        }
        if meta["confirmations"].as_i64().unwrap_or(0) <= 0 {
            return Ok(None);
        }
        let bh = blockhash(&meta["blockhash"])?;
        let header = self.call("getblockheader", &[bh.to_string(), "true".into()])?;
        let height = header["height"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(state)?;
        if height > tip.height
            || tip.height - height + 1 < self.recovery.selected.confirmations
            || blockhash(&self.call("getblockhash", &[height.to_string()])?)? != bh
        {
            return Ok(None);
        }
        let block: bitcoin::Block = consensus::deserialize(&hexbytes(
            &self.call("getblock", &[bh.to_string(), "0".into()])?,
        )?)
        .map_err(|_| state())?;
        if block.block_hash() != bh
            || !block.check_merkle_root()
            || !block.check_witness_commitment()
            || block.txdata.iter().filter(|t| *t == raw).count() != 1
        {
            return Err(state());
        }
        // Follow canonical ancestry to the retained anchor, bounding the work.
        let anchor = &self.recovery.selected.anchor;
        if height <= anchor.height {
            return Err(state());
        }
        let mut cursor = block.header.prev_blockhash;
        for h in (anchor.height..height).rev() {
            if blockhash(&self.call("getblockhash", &[h.to_string()])?)? != cursor {
                return Err(state());
            }
            if h == anchor.height {
                if cursor != anchor.hash {
                    return Err(state());
                }
                break;
            }
            cursor = blockhash(
                &self.call("getblockheader", &[cursor.to_string(), "true".into()])?["previousblockhash"],
            )?;
        }
        self.same_tip(tip)?;
        Ok(Some(Cursor { height, hash: bh }))
    }
    fn check_coin(
        &self,
        coin: &FundingCoin,
        script: &ScriptBuf,
        tip: &Cursor,
        available: bool,
    ) -> EngineResult<()> {
        if coin.output().map_err(error)?.script_pubkey != *script
            || self.canonical_transaction(&coin.parent, tip)?.is_none()
        {
            return Err(state());
        }
        if available {
            let point = coin.outpoint();
            let unspent = self.call(
                "gettxout",
                &[
                    point.txid.to_string(),
                    point.vout.to_string(),
                    "true".into(),
                ],
            )?;
            if unspent.is_null()
                || unspent["confirmations"].as_u64().unwrap_or(0)
                    < u64::from(self.recovery.selected.confirmations)
                || parse_btc_sats(&unspent["value"].to_string()).map_err(error)?
                    != coin.output().map_err(error)?.value.to_sat()
                || hexbytes(&unspent["scriptPubKey"]["hex"])? != script.as_bytes()
            {
                return Err(state());
            }
        }
        Ok(())
    }
    fn check_pending_coin(&self, coin: &FundingCoin) -> EngineResult<()> {
        let point = coin.outpoint();
        let unspent = self.call(
            "gettxout",
            &[
                point.txid.to_string(),
                point.vout.to_string(),
                "false".into(),
            ],
        )?;
        if unspent.is_null() {
            return Err(state());
        }
        let query = format!("[{{\"txid\":\"{}\",\"vout\":{}}}]", point.txid, point.vout);
        let spenders = self.call("gettxspendingprevout", &[query])?;
        let rows = spenders.as_array().ok_or_else(state)?;
        if rows.len() != 1 {
            return Err(state());
        }
        if let Some(spender) = rows[0]["spendingtxid"].as_str() {
            if !self.recovery.attempts.iter().any(|a| {
                a.signed
                    .as_ref()
                    .is_some_and(|s| s.compute_txid().to_string() == spender)
            }) {
                return Err(state());
            }
        }
        Ok(())
    }
    fn ceiling(&self, class: FeeClass) -> u64 {
        (match class {
            FeeClass::Funding => self.terms.fees.external_funding.ceiling,
            FeeClass::Claim => self.terms.fees.external_claim.ceiling,
            FeeClass::Refund => self.terms.fees.external_refund.ceiling,
        }) as u64
    }
    fn fee_policy(&self, class: FeeClass) -> EngineResult<FeePolicy> {
        Ok(FeePolicy {
            maximum_sats: self.ceiling(class),
            minimum_sat_vbyte: self.recovery.selected.minimum_sat_vbyte,
            dust_sats: self.recovery.selected.dust_sats()?,
        })
    }
    fn check_native(&self, native: Option<&NativeFunding<'_>>, funding: bool) -> EngineResult<()> {
        let n = native.ok_or(cec_swap_core::Error::Observation)?;
        n.check_observation(self.terms_digest())?;
        if n.current_consumption()?.is_some() {
            return Err(state());
        }
        if funding {
            n.check_funding_time(self.terms_digest())?;
        }
        if self
            .recovery
            .native_transaction
            .is_some_and(|v| v != n.transaction())
            || self
                .recovery
                .native_escrow
                .is_some_and(|v| v != n.escrow().bytes())
            || self
                .recovery
                .native_consumption
                .is_some_and(|v| v != n.consumption().bytes())
        {
            return Err(state());
        }
        Ok(())
    }
    fn guard(
        &self,
        action: &ExternalAction,
        native: Option<&NativeFunding<'_>>,
        allow_pending: bool,
    ) -> EngineResult<()> {
        self.journal.check_current()?;
        let (tip, mtp, current) = self.checked_tip()?;
        match action {
            ExternalAction::Fund { inputs, .. } => {
                if self.recovery.role != terms::Role::ExternalContributor {
                    return Err(cec_swap_core::Error::Signer);
                }
                self.approval
                    .check_new_funding(self.approval.intent(), current)?;
                self.check_native(native, true)?;
                for coin in inputs {
                    if [
                        self.recovery.selected.claim_fee_reserve,
                        self.recovery.selected.refund_fee_reserve,
                    ]
                    .contains(&coin.outpoint())
                    {
                        return Err(cec_swap_core::Error::Fee);
                    }
                    self.check_coin(
                        coin,
                        &self.recovery.selected.refund_script()?,
                        &tip,
                        !allow_pending,
                    )?;
                    if allow_pending {
                        self.check_pending_coin(coin)?;
                    }
                }
            }
            ExternalAction::Claim { fee_coin, .. } | ExternalAction::Refund { fee_coin, .. } => {
                let claim = matches!(action, ExternalAction::Claim { .. });
                if claim != (self.recovery.role == terms::Role::NativeContributor) {
                    return Err(cec_swap_core::Error::Signer);
                }
                if claim {
                    self.check_native(native, false)?;
                    self.approval
                        .check_new_reveal(self.approval.intent(), current)?;
                } else if !refund_eligible(self.recovery.selected.escrow.expiry, mtp) {
                    return Err(cec_swap_core::Error::Deadline);
                }
                let funding = self.recovery.funding.as_ref().ok_or_else(state)?;
                if self
                    .canonical_transaction(&funding.transaction, &tip)?
                    .is_none()
                {
                    return Err(state());
                }
                let principal = FundingCoin {
                    parent: funding.transaction.clone(),
                    vout: funding.outpoint.vout,
                };
                self.check_coin(
                    &principal,
                    &self
                        .recovery
                        .selected
                        .escrow
                        .script_pubkey()
                        .map_err(error)?,
                    &tip,
                    !allow_pending,
                )?;
                let own = if claim {
                    self.recovery.selected.claim_script()?
                } else {
                    self.recovery.selected.refund_script()?
                };
                if fee_coin.outpoint()
                    != if claim {
                        self.recovery.selected.claim_fee_reserve
                    } else {
                        self.recovery.selected.refund_fee_reserve
                    }
                {
                    return Err(cec_swap_core::Error::Terms);
                }
                self.check_coin(fee_coin, &own, &tip, !allow_pending)?;
                if allow_pending {
                    self.check_pending_coin(&principal)?;
                    self.check_pending_coin(fee_coin)?;
                }
            }
        }
        self.same_tip(&tip)?;
        Ok(())
    }
    fn funding_transaction(
        selected: &SelectedLocalPolicy,
        terms: &terms::Terms,
        inputs: &[FundingCoin],
        change_script: &ScriptBuf,
        fee_sats: u64,
    ) -> EngineResult<Transaction> {
        let principal =
            u64::try_from(terms.external_atoms).map_err(|_| cec_swap_core::Error::Fee)?;
        let (candidate, _) = Self::build_funding_candidate(
            selected,
            principal,
            terms.fees.external_funding.ceiling,
            inputs,
            change_script,
            fee_sats,
        )?;
        Ok(candidate)
    }

    fn build_funding_candidate(
        selected: &SelectedLocalPolicy,
        principal: u64,
        fee_ceiling: u128,
        inputs: &[FundingCoin],
        change_script: &ScriptBuf,
        fee_sats: u64,
    ) -> EngineResult<(Transaction, u64)> {
        if inputs.is_empty()
            || inputs.len() > 16
            || *change_script != selected.refund_script()?
            || fee_sats == 0
            || fee_sats > u64::try_from(fee_ceiling).map_err(|_| cec_swap_core::Error::Fee)?
        {
            return Err(cec_swap_core::Error::Fee);
        }
        let mut total = 0u64;
        let mut seen = std::collections::BTreeSet::new();
        for coin in inputs {
            if !seen.insert(coin.outpoint()) {
                return Err(cec_swap_core::Error::Fee);
            }
            total = total
                .checked_add(coin.output().map_err(error)?.value.to_sat())
                .filter(|v| *v <= MAX_MONEY)
                .ok_or(cec_swap_core::Error::Fee)?;
        }
        let change = total
            .checked_sub(principal)
            .and_then(|v| v.checked_sub(fee_sats))
            .ok_or(cec_swap_core::Error::Fee)?;
        if principal
            < selected
                .dust_relay_sat_kvb
                .checked_mul(110)
                .and_then(|n| n.checked_add(999))
                .map(|n| n / 1000)
                .ok_or(cec_swap_core::Error::Fee)?
            || (change > 0 && change < selected.dust_sats()?)
        {
            return Err(cec_swap_core::Error::Fee);
        }
        let mut output = vec![TxOut {
            value: Amount::from_sat(principal),
            script_pubkey: selected.escrow.script_pubkey().map_err(error)?,
        }];
        if change > 0 {
            output.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: change_script.clone(),
            });
        }
        let candidate = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|c| TxIn {
                    previous_output: c.outpoint(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence(0xfffffffd),
                    witness: Witness::new(),
                })
                .collect(),
            output,
        };
        Ok((candidate, total))
    }

    fn build(&self, action: &ExternalAction) -> EngineResult<(Transaction, Option<SpendIntent>)> {
        match action {
            ExternalAction::Fund {
                inputs,
                change_script,
                fee_sats,
            } => Ok((
                Self::funding_transaction(
                    &self.recovery.selected,
                    &self.terms,
                    inputs,
                    change_script,
                    *fee_sats,
                )?,
                None,
            )),
            ExternalAction::Claim { fee_coin, fee_sats }
            | ExternalAction::Refund { fee_coin, fee_sats } => {
                let funding = self.recovery.funding.as_ref().ok_or_else(state)?;
                let path = if matches!(action, ExternalAction::Claim { .. }) {
                    Path::Claim
                } else {
                    Path::Refund
                };
                let intent = SpendIntent {
                    escrow: self.recovery.selected.escrow.clone(),
                    principal: FundingCoin {
                        parent: funding.transaction.clone(),
                        vout: funding.outpoint.vout,
                    },
                    fee_coin: fee_coin.clone(),
                    destination: if path == Path::Claim {
                        self.recovery.selected.claim_script()?
                    } else {
                        self.recovery.selected.refund_script()?
                    },
                    fee_sats: *fee_sats,
                    policy: self.fee_policy(action.class())?,
                    path,
                };
                Ok((intent.transaction().map_err(error)?, Some(intent)))
            }
        }
    }
    pub fn prepare(
        &mut self,
        action: ExternalAction,
        native: Option<&NativeFunding<'_>>,
    ) -> EngineResult<Digest32> {
        self.reconcile()?;
        if matches!(action, ExternalAction::Fund { .. }) && self.recovery.funding.is_some() {
            return Err(cec_swap_core::Error::State);
        }
        if self
            .recovery
            .attempts
            .iter()
            .any(|a| a.action.class() == action.class())
        {
            return Err(cec_swap_core::Error::State);
        }
        if !matches!(action, ExternalAction::Fund { .. })
            && self
                .recovery
                .attempts
                .iter()
                .any(|a| a.action.class() != FeeClass::Funding)
        {
            return Err(cec_swap_core::Error::State);
        }
        self.guard(&action, native, false)?;
        let (unsigned, spend) = self.build(&action)?;
        let id = hash(
            &serde_json::to_vec(&(
                b"CEC-BTC-ATTEMPT-v1".as_slice(),
                self.terms_digest(),
                &action,
                &unsigned,
            ))
            .map_err(|_| cec_swap_core::Error::State)?,
        );
        if let Some(n) = native {
            self.recovery.native_transaction = Some(n.transaction());
            self.recovery.native_escrow = Some(n.escrow().bytes());
            self.recovery.native_consumption = Some(n.consumption().bytes());
        }
        let psbt = spend
            .as_ref()
            .map(|i| i.psbt().map(|p| p.serialize()))
            .transpose()
            .map_err(error)?;
        self.recovery.attempts.push(Attempt {
            id,
            action,
            unsigned,
            spend,
            replacement: None,
            group: id,
            signed: None,
            psbt,
            dispatch_attempted: false,
            canonical: None,
        });
        self.commit()?;
        Ok(id)
    }
    pub fn prepare_replacement(
        &mut self,
        id: Digest32,
        fee_sats: u64,
        native: Option<&NativeFunding<'_>>,
    ) -> EngineResult<Digest32> {
        self.reconcile()?;
        let original = self.attempt(id)?.clone();
        if matches!(original.action, ExternalAction::Fund { .. })
            || original.signed.is_none()
            || original.canonical.is_some()
        {
            return Err(cec_swap_core::Error::State);
        }
        let mut action = original.action.clone();
        match &mut action {
            ExternalAction::Claim { fee_sats: f, .. }
            | ExternalAction::Refund { fee_sats: f, .. } => *f = fee_sats,
            _ => unreachable!(),
        }
        self.guard(&action, native, true)?;
        let spend = original
            .spend
            .as_ref()
            .ok_or_else(state)?
            .replace(fee_sats)
            .map_err(error)?;
        let unsigned = spend.transaction().map_err(error)?;
        let estimate = spend.estimate_fee_sats(1).map_err(error)?;
        let required_increment = self
            .recovery
            .selected
            .incremental_relay_sat_kvb
            .checked_mul(estimate)
            .and_then(|v| v.checked_add(999))
            .map(|v| v / 1000)
            .ok_or(cec_swap_core::Error::Fee)?;
        let maximum_previous = self
            .recovery
            .attempts
            .iter()
            .filter(|a| a.group == original.group)
            .map(|a| a.action.fee())
            .max()
            .ok_or_else(state)?;
        if fee_sats
            .checked_sub(maximum_previous)
            .is_none_or(|v| v < required_increment)
        {
            return Err(cec_swap_core::Error::Fee);
        }
        let next = hash(
            &serde_json::to_vec(&(
                b"CEC-BTC-REPLACEMENT-v1".as_slice(),
                self.terms_digest(),
                id,
                &action,
                &unsigned,
            ))
            .map_err(|_| cec_swap_core::Error::State)?,
        );
        if self.recovery.attempts.iter().any(|a| a.id == next) {
            return Err(cec_swap_core::Error::State);
        }
        let psbt = Some(spend.psbt().map_err(error)?.serialize());
        self.recovery.attempts.push(Attempt {
            id: next,
            action,
            unsigned,
            spend: Some(spend),
            replacement: Some(id),
            group: original.group,
            signed: None,
            psbt,
            dispatch_attempted: false,
            canonical: None,
        });
        self.commit()?;
        Ok(next)
    }
    fn attempt(&self, id: Digest32) -> EngineResult<&Attempt> {
        self.recovery
            .attempts
            .iter()
            .find(|a| a.id == id)
            .ok_or(cec_swap_core::Error::State)
    }
    pub fn sign_original(
        &mut self,
        id: Digest32,
        secret: Option<&[u8; 32]>,
        native: Option<&NativeFunding<'_>>,
    ) -> EngineResult<Digest32> {
        let a = self.attempt(id)?.clone();
        if let Some(raw) = a.signed {
            return Ok(raw.compute_txid().to_byte_array());
        }
        self.guard(&a.action, native, a.replacement.is_some())?;
        if matches!(a.action, ExternalAction::Claim { .. }) {
            if secret.is_none_or(|s| hash(s) != self.terms.hashlock) {
                return Err(cec_swap_core::Error::Intent);
            }
            // Exposure is durable BEFORE signing/finalization can produce secret bytes.
            self.recovery.possibly_exposed = true;
            self.commit()?;
        } else if secret.is_some() {
            return Err(cec_swap_core::Error::Intent);
        }
        let signer = self.signer.as_ref().ok_or(cec_swap_core::Error::Signer)?;
        let (signed, psbt) = if let Some(i) = &a.spend {
            let mut p =
                Psbt::deserialize(a.psbt.as_ref().ok_or_else(state)?).map_err(|_| state())?;
            signer.sign(i, &mut p).map_err(error)?;
            (
                i.finalize(&p, secret.map(|s| s.as_slice()))
                    .map_err(error)?,
                Some(p.serialize()),
            )
        } else {
            let ExternalAction::Fund { inputs, .. } = &a.action else {
                return Err(state());
            };
            (
                signer.sign_p2wpkh(&a.unsigned, inputs).map_err(error)?,
                None,
            )
        };
        self.validate_signed(&a, &signed)?;
        self.guard(&a.action, native, a.replacement.is_some())?;
        let tid = signed.compute_txid().to_byte_array();
        let index = self
            .recovery
            .attempts
            .iter()
            .position(|a| a.id == id)
            .ok_or_else(state)?;
        self.recovery.attempts[index].signed = Some(signed);
        self.recovery.attempts[index].psbt = psbt;
        self.commit()?;
        Ok(tid)
    }
    fn validate_signed(&self, a: &Attempt, signed: &Transaction) -> EngineResult<()> {
        if let Some(intent) = &a.spend {
            intent.validate_finalized(signed).map_err(error)?;
        } else {
            let ExternalAction::Fund { inputs, .. } = &a.action else {
                return Err(state());
            };
            let mut unsigned = signed.clone();
            for input in &mut unsigned.input {
                input.witness = Witness::new();
            }
            if unsigned != a.unsigned || signed.input.len() != inputs.len() {
                return Err(cec_swap_core::Error::State);
            }
            let key = self.recovery.selected.escrow.refund_key;
            let script = self.recovery.selected.refund_script()?;
            for (i, coin) in inputs.iter().enumerate() {
                let w: Vec<_> = signed.input[i].witness.iter().collect();
                if w.len() != 2 || w[1] != key.to_bytes() {
                    return Err(cec_swap_core::Error::Signer);
                }
                let sig = bitcoin::ecdsa::Signature::from_slice(w[0])
                    .map_err(|_| cec_swap_core::Error::Signer)?;
                if sig.sighash_type != EcdsaSighashType::All {
                    return Err(cec_swap_core::Error::Signer);
                }
                let h = SighashCache::new(signed)
                    .p2wpkh_signature_hash(
                        i,
                        &script,
                        coin.output().map_err(error)?.value,
                        EcdsaSighashType::All,
                    )
                    .map_err(|_| state())?;
                Secp256k1::verification_only()
                    .verify_ecdsa(
                        &Message::from_digest(h.to_byte_array()),
                        &sig.signature,
                        &key.inner,
                    )
                    .map_err(|_| cec_swap_core::Error::Signer)?;
            }
        }
        let total = match &a.action {
            ExternalAction::Fund { inputs, .. } => inputs
                .iter()
                .try_fold(0u64, |v, c| v.checked_add(c.output().ok()?.value.to_sat()))
                .ok_or(cec_swap_core::Error::Fee)?,
            _ => {
                let i = a.spend.as_ref().ok_or_else(state)?;
                i.principal
                    .output()
                    .map_err(error)?
                    .value
                    .to_sat()
                    .checked_add(i.fee_coin.output().map_err(error)?.value.to_sat())
                    .ok_or(cec_swap_core::Error::Fee)?
            }
        };
        let paid = total
            .checked_sub(checked_outputs(&signed.output).map_err(error)?)
            .ok_or(cec_swap_core::Error::Fee)?;
        if total > MAX_MONEY
            || paid != a.action.fee()
            || paid > self.ceiling(a.action.class())
            || paid
                < self
                    .recovery
                    .selected
                    .minimum_sat_vbyte
                    .checked_mul(signed.vsize() as u64)
                    .ok_or(cec_swap_core::Error::Fee)?
        {
            return Err(cec_swap_core::Error::Fee);
        }
        Ok(())
    }
    pub fn submit_original(
        &mut self,
        id: Digest32,
        native: Option<&NativeFunding<'_>>,
    ) -> EngineResult<Digest32> {
        let a = self.attempt(id)?.clone();
        let signed = a.signed.as_ref().ok_or(cec_swap_core::Error::State)?;
        if a.dispatch_attempted {
            if let Some(c) = self.query_original(id)? {
                return Ok(c.transaction);
            }
        }
        self.guard(
            &a.action,
            native,
            a.dispatch_attempted || a.replacement.is_some(),
        )?;
        self.validate_signed(&a, signed)?;
        let index = self
            .recovery
            .attempts
            .iter()
            .position(|a| a.id == id)
            .ok_or_else(state)?;
        self.recovery.attempts[index].dispatch_attempted = true;
        self.commit()?;
        // Exact bytes and dispatch marker precede both Core simulation and send.
        let params = [format!("[\"{}\"]", transaction_hex(signed))];
        let accepted = self
            .rpc
            .call_guarded("testmempoolaccept", &params, None, || {
                self.guard(&a.action, native, true)
                    .map_err(|_| Error::Funding)
            })
            .map_err(error)?;
        if accepted[0]["allowed"] != true {
            // An already pending original is acknowledged by exact public bytes.
            let pending = self.call(
                "getrawtransaction",
                &[signed.compute_txid().to_string(), "false".into()],
            );
            if pending
                .as_ref()
                .is_ok_and(|v| tx(v).is_ok_and(|t| t == *signed))
            {
                return Ok(signed.compute_txid().to_byte_array());
            }
            return Err(cec_swap_core::Error::Adapter);
        }
        let result = self
            .rpc
            .call_guarded(
                "sendrawtransaction",
                &[transaction_hex(signed)],
                None,
                || {
                    self.guard(&a.action, native, true)
                        .map_err(|_| Error::Funding)
                },
            )
            .map_err(error)?;
        if Txid::from_str(result.as_str().ok_or_else(state)?).map_err(|_| state())?
            != signed.compute_txid()
        {
            return Err(state());
        }
        Ok(signed.compute_txid().to_byte_array())
    }
    pub fn continue_original(
        &mut self,
        id: Digest32,
        native: Option<&NativeFunding<'_>>,
    ) -> EngineResult<Digest32> {
        if let Some(c) = self.query_original(id)? {
            return Ok(c.transaction);
        }
        self.submit_original(id, native)
    }
    fn raw_block(&self, height: u32) -> EngineResult<bitcoin::Block> {
        let bh = blockhash(&self.call("getblockhash", &[height.to_string()])?)?;
        let b: bitcoin::Block = consensus::deserialize(&hexbytes(
            &self.call("getblock", &[bh.to_string(), "0".into()])?,
        )?)
        .map_err(|_| state())?;
        if b.block_hash() != bh || !b.check_merkle_root() || !b.check_witness_commitment() {
            return Err(state());
        }
        Ok(b)
    }
    /// An absent RPC result never proves absence. Bounded checked canonical
    /// blocks establish original-attempt absence before continuation.
    fn find_canonical(
        &self,
        id: Txid,
        tip: &Cursor,
    ) -> EngineResult<Option<(Transaction, Cursor)>> {
        let start = self
            .recovery
            .selected
            .anchor
            .height
            .checked_add(1)
            .ok_or_else(state)?;
        let mut previous = self.recovery.selected.anchor.hash;
        let mut found = None;
        for height in start..=tip.height {
            let block = self.raw_block(height)?;
            if block.header.prev_blockhash != previous {
                return Err(state());
            }
            previous = block.block_hash();
            for tx in block.txdata {
                if tx.compute_txid() == id {
                    if found.is_some() {
                        return Err(state());
                    }
                    if tip.height - height + 1 >= self.recovery.selected.confirmations {
                        found = Some((
                            tx,
                            Cursor {
                                height,
                                hash: previous,
                            },
                        ));
                    }
                }
            }
        }
        if previous != tip.hash {
            return Err(state());
        }
        self.same_tip(tip)?;
        Ok(found)
    }
    pub fn query_original(&mut self, id: Digest32) -> EngineResult<Option<CanonicalCharge>> {
        let a = self.attempt(id)?.clone();
        let Some(signed) = &a.signed else {
            return Ok(None);
        };
        self.validate_signed(&a, signed)?;
        let (tip, _, _) = self.checked_tip()?;
        let found = self.find_canonical(signed.compute_txid(), &tip)?;
        let charge = if let Some((observed, block)) = found {
            if observed != *signed {
                return Err(state());
            }
            self.validate_signed(&a, &observed)?;
            Some(CanonicalCharge {
                transaction: observed.compute_txid().to_byte_array(),
                wtxid: observed.compute_wtxid().to_byte_array(),
                block,
                paid: a.action.fee(),
                principal_vout: 0,
            })
        } else {
            None
        };
        let index = self
            .recovery
            .attempts
            .iter()
            .position(|a| a.id == id)
            .ok_or_else(state)?;
        self.recovery.attempts[index].canonical = charge.clone();
        if let Some(c) = &charge {
            for other in &mut self.recovery.attempts {
                if other.group == a.group && other.id != id {
                    other.canonical = None;
                }
            }
            if matches!(a.action, ExternalAction::Fund { .. }) {
                self.recovery.funding = Some(CheckedExternalFunding {
                    terms: self.terms_digest(),
                    outpoint: OutPoint {
                        txid: signed.compute_txid(),
                        vout: 0,
                    },
                    transaction: signed.clone(),
                    block: c.block.clone(),
                });
            }
        }
        self.recovery.cursor = tip;
        self.commit()?;
        Ok(charge)
    }
    pub fn reconcile(&mut self) -> EngineResult<()> {
        let ids = self.attempt_ids();
        for id in ids {
            self.query_original(id)?;
        }
        Ok(())
    }

    /// Inspect exact originals without learning, reconciling or dispatching.
    /// The journal facts survive failure to authenticate a current chain cut.
    pub fn read_status(&self, sample_chain: bool) -> EngineResult<BitcoinStatus> {
        self.journal.check_current()?;
        const MAX_ATTEMPTS: usize = 32;
        let originals = &self.recovery.attempts[..self.recovery.attempts.len().min(MAX_ATTEMPTS)];
        let mut attempts = Vec::with_capacity(originals.len());
        for attempt in originals {
            if let Some(signed) = &attempt.signed {
                self.validate_signed(attempt, signed)?;
            }
            let candidate = attempt.unsigned.compute_txid().to_byte_array();
            let funding_review = if let ExternalAction::Fund {
                inputs,
                change_script,
                fee_sats,
            } = &attempt.action
            {
                let principal = u64::try_from(self.terms.external_atoms)
                    .map_err(|_| cec_swap_core::Error::Fee)?;
                let review = self.recovery.selected.preview_funding(
                    principal,
                    self.terms.fees.external_funding.ceiling,
                    inputs,
                    change_script,
                    *fee_sats,
                )?;
                if review.candidate != candidate {
                    return Err(state());
                }
                Some(review)
            } else {
                None
            };
            attempts.push(RetainedAttemptStatus {
                attempt: attempt.id,
                action: attempt.action.class(),
                fee_sats: attempt.action.fee(),
                candidate,
                transaction: attempt
                    .signed
                    .as_ref()
                    .map(|tx| tx.compute_txid().to_byte_array()),
                dispatch_attempted: attempt.dispatch_attempted,
                observed_in_mempool: false,
                historical_confirmation: attempt.canonical.clone(),
                current_confirmation: None,
                funding_review,
            });
        }
        let mut status =
            BitcoinStatus {
                genesis: bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                    .block_hash()
                    .to_byte_array(),
                terms: self.terms_digest(),
                attempts,
                attempts_complete: self.recovery.attempts.len() <= MAX_ATTEMPTS,
                possibly_exposed: self.recovery.possibly_exposed,
                retained_public_claim_transaction: self
                    .checked_public_preimage()?
                    .as_ref()
                    .and(self.recovery.observed_secret.as_ref())
                    .map(|observed| observed.transaction.compute_txid().to_byte_array()),
                historical_funding: self.recovery.funding.as_ref().map(|funding| {
                    HistoricalFunding {
                        transaction: funding.outpoint.txid.to_byte_array(),
                        principal_vout: funding.outpoint.vout,
                        block: funding.block.clone(),
                    }
                }),
                funding: None,
                claim: None,
                tip: None,
            };
        if sample_chain
            && let Ok((tip, confirmations, funding, claim)) = self.read_chain_status(originals)
        {
            for (attempt, (confirmation, mempool)) in status.attempts.iter_mut().zip(confirmations)
            {
                attempt.current_confirmation = confirmation;
                attempt.observed_in_mempool = mempool;
            }
            status.funding = funding;
            status.claim = claim;
            status.tip = Some(tip);
        }
        self.journal.check_current()?;
        Ok(status)
    }

    /// A previously checked public reveal survives later chain reorganization.
    /// Verify its exact journal, HTLC outpoint, witness path and hashlock.
    pub fn read_public_preimage(&self) -> EngineResult<Option<Digest32>> {
        self.journal.check_current()?;
        let found = self.checked_public_preimage()?;
        self.journal.check_current()?;
        Ok(found)
    }

    fn checked_public_preimage(&self) -> EngineResult<Option<Digest32>> {
        let Some(observed) = &self.recovery.observed_secret else {
            return Ok(None);
        };
        let funding = self.recovery.funding.as_ref().ok_or_else(state)?;
        let mut checked = ObservationState::new(funding.outpoint);
        if observed.terms != self.terms_digest()
            || funding.terms != observed.terms
            || !checked
                .learn_public_claim(&observed.transaction, &self.recovery.selected.escrow)
                .map_err(error)?
        {
            return Err(state());
        }
        let found = checked.learned_secret.take().ok_or_else(state)?;
        if &found != observed.secret() {
            return Err(state());
        }
        Ok(Some(found))
    }

    fn read_chain_status(
        &self,
        attempts: &[Attempt],
    ) -> EngineResult<(
        BitcoinStatusTip,
        Vec<(Option<CanonicalCharge>, bool)>,
        Option<CanonicalCharge>,
        Option<CanonicalCharge>,
    )> {
        let (tip, mtp, observed_at, block_time) = self.checked_tip_with_time()?;
        let confirmations: Vec<_> = attempts
            .iter()
            .map(|attempt| {
                let Some(raw) = &attempt.signed else {
                    return (None, false);
                };
                // An unavailable RPC result carries no current confirmation.
                let block = self.canonical_transaction(raw, &tip).ok().flatten();
                let txid = raw.compute_txid();
                let mempool = block.is_none()
                    && attempt.dispatch_attempted
                    && self.call("getmempoolentry", &[txid.to_string()]).is_ok()
                    && self
                        .call("getrawtransaction", &[txid.to_string(), "false".into()])
                        .is_ok_and(|value| tx(&value).is_ok_and(|seen| &seen == raw));
                (
                    block.map(|block| CanonicalCharge {
                        transaction: txid.to_byte_array(),
                        wtxid: raw.compute_wtxid().to_byte_array(),
                        block,
                        paid: attempt.action.fee(),
                        principal_vout: 0,
                    }),
                    mempool,
                )
            })
            .collect();
        let funding = match &self.recovery.funding {
            Some(funding) => match self
                .canonical_transaction(&funding.transaction, &tip)
                .ok()
                .flatten()
            {
                Some(block) => Some(CanonicalCharge {
                    transaction: funding.outpoint.txid.to_byte_array(),
                    wtxid: funding.transaction.compute_wtxid().to_byte_array(),
                    block,
                    paid: self.verify_funding_bytes(&funding.transaction, &tip)?,
                    principal_vout: funding.outpoint.vout,
                }),
                None => None,
            },
            None => None,
        };
        let claim = funding
            .as_ref()
            .and(self.recovery.observed_secret.as_ref())
            .and_then(|observed| {
                let raw = &observed.transaction;
                // A verified local attempt already authenticates the same
                // finalized transaction, including its fee.
                let own = attempts.iter().zip(&confirmations).find(|(attempt, _)| {
                    attempt.action.class() == FeeClass::Claim
                        && attempt.signed.as_ref() == Some(raw)
                });
                match own {
                    Some((_, (confirmation, _))) => confirmation.clone(),
                    None => self.read_observed_claim_at(raw, &tip).ok().flatten(),
                }
            });
        self.same_tip(&tip)?;
        let cut = BitcoinStatusTip {
            tip,
            median_time_past: mtp,
            observed_at,
            block_time,
            required_confirmations: self.recovery.selected.confirmations,
            refund_time_reached: refund_eligible(self.recovery.selected.escrow.expiry, mtp),
        };
        Ok((cut, confirmations, funding, claim))
    }

    fn read_observed_claim_at(
        &self,
        raw: &Transaction,
        tip: &Cursor,
    ) -> EngineResult<Option<CanonicalCharge>> {
        let Some(block) = self.canonical_transaction(raw, tip)? else {
            return Ok(None);
        };
        let intent = self.checked_spend(raw, FeeClass::Claim)?;
        self.check_spend_parents(&intent, tip)?;
        Ok(Some(CanonicalCharge {
            transaction: raw.compute_txid().to_byte_array(),
            wtxid: raw.compute_wtxid().to_byte_array(),
            block,
            paid: intent.fee_sats,
            principal_vout: 0,
        }))
    }

    fn verify_funding_bytes(&self, raw: &Transaction, tip: &Cursor) -> EngineResult<u64> {
        let principal =
            u64::try_from(self.terms.external_atoms).map_err(|_| cec_swap_core::Error::Fee)?;
        if raw.version != transaction::Version::TWO
            || raw.lock_time != absolute::LockTime::ZERO
            || raw.input.is_empty()
            || raw.input.len() > 16
            || ![1, 2].contains(&raw.output.len())
            || raw.output[0].value.to_sat() != principal
            || raw.output[0].script_pubkey
                != self
                    .recovery
                    .selected
                    .escrow
                    .script_pubkey()
                    .map_err(error)?
        {
            return Err(state());
        }
        if raw.output.len() == 2
            && (raw.output[1].script_pubkey != self.recovery.selected.refund_script()?
                || raw.output[1].value.to_sat() < self.recovery.selected.dust_sats()?)
        {
            return Err(state());
        }
        let mut inputs = Vec::new();
        let mut sum = 0u64;
        let mut unique = std::collections::BTreeSet::new();
        for input in &raw.input {
            if input.sequence != Sequence(0xfffffffd)
                || !input.script_sig.is_empty()
                || !unique.insert(input.previous_output)
                || [
                    self.recovery.selected.claim_fee_reserve,
                    self.recovery.selected.refund_fee_reserve,
                ]
                .contains(&input.previous_output)
            {
                return Err(state());
            }
            let parent = tx(&self.call(
                "getrawtransaction",
                &[input.previous_output.txid.to_string(), "false".into()],
            )?)?;
            if parent.compute_txid() != input.previous_output.txid {
                return Err(state());
            }
            let coin = FundingCoin {
                parent,
                vout: input.previous_output.vout,
            };
            self.check_coin(&coin, &self.recovery.selected.refund_script()?, tip, false)?;
            sum = sum
                .checked_add(coin.output().map_err(error)?.value.to_sat())
                .filter(|v| *v <= MAX_MONEY)
                .ok_or(cec_swap_core::Error::Fee)?;
            inputs.push(coin);
        }
        let fee_sats = sum
            .checked_sub(checked_outputs(&raw.output).map_err(error)?)
            .ok_or(cec_swap_core::Error::Fee)?;
        let action = ExternalAction::Fund {
            inputs,
            change_script: self.recovery.selected.refund_script()?,
            fee_sats,
        };
        let (unsigned, spend) = self.build(&action)?;
        let a = Attempt {
            id: [0; 32],
            action,
            unsigned,
            spend,
            replacement: None,
            group: [0; 32],
            signed: None,
            psbt: None,
            dispatch_attempted: false,
            canonical: None,
        };
        self.validate_signed(&a, raw)?;
        Ok(fee_sats)
    }
    pub fn track_funding(&mut self, transaction: Digest32) -> EngineResult<CheckedExternalFunding> {
        let (tip, _, _) = self.checked_tip()?;
        let funding = self.checked_funding_at(Txid::from_byte_array(transaction), &tip)?
            .ok_or_else(state)?;
        if self.recovery.funding.as_ref().is_some_and(|old| {
            old.transaction != funding.transaction || old.outpoint != funding.outpoint
        }) {
            return Err(cec_swap_core::Error::State);
        }
        self.recovery.funding = Some(funding.clone());
        self.commit()?;
        Ok(funding)
    }
    fn checked_funding_at(
        &self,
        id: Txid,
        tip: &Cursor,
    ) -> EngineResult<Option<CheckedExternalFunding>> {
        let Some((raw, block)) = self.find_canonical(id, tip)? else {
            return Ok(None);
        };
        self.verify_funding_bytes(&raw, tip)?;
        let script = self
            .recovery
            .selected
            .escrow
            .script_pubkey()
            .map_err(error)?;
        let principal =
            u64::try_from(self.terms.external_atoms).map_err(|_| cec_swap_core::Error::Fee)?;
        let matches: Vec<_> = raw
            .output
            .iter()
            .enumerate()
            .filter(|(_, out)| out.script_pubkey == script)
            .collect();
        if matches.len() != 1 || matches[0].1.value.to_sat() != principal {
            return Err(state());
        }
        let vout = u32::try_from(matches[0].0).map_err(|_| state())?;
        // Current selected funding format has the unique HTLC at output zero.
        if vout != 0 {
            return Err(state());
        }
        Ok(Some(CheckedExternalFunding {
            terms: self.terms_digest(),
            outpoint: OutPoint { txid: id, vout },
            transaction: raw,
            block,
        }))
    }
    pub fn discover_funding(&mut self) -> EngineResult<CheckedExternalFunding> {
        if let Some(f) = &self.recovery.funding {
            return self.track_funding(f.outpoint.txid.to_byte_array());
        }
        let (tip, _, _) = self.checked_tip()?;
        let script = self
            .recovery
            .selected
            .escrow
            .script_pubkey()
            .map_err(error)?;
        let mut found = None;
        for height in self.recovery.selected.anchor.height + 1..=tip.height {
            let block = self.raw_block(height)?;
            for transaction in block.txdata {
                if transaction.output.iter().any(|o| o.script_pubkey == script) {
                    if found.is_some() {
                        return Err(state());
                    }
                    found = Some(transaction.compute_txid().to_byte_array());
                }
            }
        }
        self.same_tip(&tip)?;
        self.track_funding(found.ok_or_else(state)?)
    }
    fn learn(&mut self, raw: &Transaction) -> EngineResult<()> {
        let Some(funding) = &self.recovery.funding else {
            return Ok(());
        };
        let mut observation = ObservationState::new(funding.outpoint);
        if observation
            .learn_public_claim(raw, &self.recovery.selected.escrow)
            .map_err(error)?
        {
            let preimage = ObservedPreimage {
                secret: observation.learned_secret.ok_or_else(state)?,
                transaction: raw.clone(),
                terms: self.terms_digest(),
            };
            if self
                .recovery
                .observed_secret
                .as_ref()
                .is_none_or(|old| old.transaction != preimage.transaction)
            {
                self.recovery.possibly_exposed = true;
                self.recovery.observed_secret = Some(preimage);
                self.commit()?;
            }
        }
        Ok(())
    }
    /// Knowledge is committed immediately, before another provider operation.
    pub fn scan_preimages(&mut self) -> EngineResult<Option<ObservedPreimage>> {
        let (tip, _, _) = self.checked_tip()?;
        for height in self.recovery.selected.anchor.height + 1..=tip.height {
            for transaction in self.raw_block(height)?.txdata {
                self.learn(&transaction)?;
            }
        }
        let ids = self.call("getrawmempool", &[])?;
        for id in ids.as_array().ok_or_else(state)? {
            let raw = tx(&self.call(
                "getrawtransaction",
                &[id.as_str().ok_or_else(state)?.into(), "false".into()],
            )?)?;
            self.learn(&raw)?;
        }
        self.same_tip(&tip)?;
        self.recovery.cursor = tip;
        self.commit()?;
        Ok(self.recovery.observed_secret.clone())
    }
    fn checked_spend(&self, raw: &Transaction, class: FeeClass) -> EngineResult<SpendIntent> {
        let funding = self.recovery.funding.as_ref().ok_or_else(state)?;
        self.checked_spend_against(raw, class, funding)
    }
    fn checked_spend_against(
        &self,
        raw: &Transaction,
        class: FeeClass,
        funding: &CheckedExternalFunding,
    ) -> EngineResult<SpendIntent> {
        if !matches!(class, FeeClass::Claim | FeeClass::Refund) || raw.input.len() != 2 {
            return Err(state());
        }
        let expected = if class == FeeClass::Claim {
            self.recovery.selected.claim_fee_reserve
        } else {
            self.recovery.selected.refund_fee_reserve
        };
        if raw.input[0].previous_output != funding.outpoint
            || raw.input[1].previous_output != expected
        {
            return Err(state());
        }
        let parent = tx(&self.call(
            "getrawtransaction",
            &[expected.txid.to_string(), "false".into()],
        )?)?;
        if parent.compute_txid() != expected.txid {
            return Err(state());
        }
        let fee_coin = FundingCoin {
            parent,
            vout: expected.vout,
        };
        let p = funding
            .transaction
            .output
            .get(funding.outpoint.vout as usize)
            .ok_or_else(state)?
            .value
            .to_sat();
        let total = p
            .checked_add(fee_coin.output().map_err(error)?.value.to_sat())
            .filter(|v| *v <= MAX_MONEY)
            .ok_or(cec_swap_core::Error::Fee)?;
        let fee = total
            .checked_sub(checked_outputs(&raw.output).map_err(error)?)
            .ok_or(cec_swap_core::Error::Fee)?;
        let i = SpendIntent {
            escrow: self.recovery.selected.escrow.clone(),
            principal: FundingCoin {
                parent: funding.transaction.clone(),
                vout: funding.outpoint.vout,
            },
            fee_coin,
            destination: if class == FeeClass::Claim {
                self.recovery.selected.claim_script()?
            } else {
                self.recovery.selected.refund_script()?
            },
            fee_sats: fee,
            policy: self.fee_policy(class)?,
            path: if class == FeeClass::Claim {
                Path::Claim
            } else {
                Path::Refund
            },
        };
        i.validate_finalized(raw).map_err(error)?;
        Ok(i)
    }

    fn check_spend_parents(&self, intent: &SpendIntent, tip: &Cursor) -> EngineResult<()> {
        // Authenticate both parents independently. A spent coin requires
        // canonical chain evidence, while a current UTXO is unnecessary.
        self.check_coin(
            &intent.principal,
            &self.recovery.selected.escrow.script_pubkey().map_err(error)?,
            tip,
            false,
        )?;
        self.check_coin(
            &intent.fee_coin,
            &intent.actor_script().map_err(error)?,
            tip,
            false,
        )
    }

    pub fn verify_delivery(
        &mut self,
        transaction: Digest32,
        class: FeeClass,
    ) -> EngineResult<CheckedDelivery> {
        let (tip, _, _) = self.checked_tip()?;
        let (raw, block) = self
            .find_canonical(Txid::from_byte_array(transaction), &tip)?
            .ok_or_else(state)?;
        let (paid, path) = if class == FeeClass::Funding {
            (self.verify_funding_bytes(&raw, &tip)?, None)
        } else {
            let intent = self.checked_spend(&raw, class)?;
            self.check_spend_parents(&intent, &tip)?;
            if intent.path == Path::Refund {
                let previous =
                    self.call("getblockheader", &[block.hash.to_string(), "true".into()])?;
                let prior = self.call(
                    "getblockheader",
                    &[
                        previous["previousblockhash"]
                            .as_str()
                            .ok_or_else(state)?
                            .into(),
                        "true".into(),
                    ],
                )?;
                if !refund_eligible(
                    intent.escrow.expiry,
                    prior["mediantime"].as_u64().ok_or_else(state)?,
                ) {
                    return Err(state());
                }
            }
            (intent.fee_sats, Some(intent.path))
        };
        self.learn(&raw)?;
        self.same_tip(&tip)?;
        Ok(CheckedDelivery {
            transaction,
            wtxid: raw.compute_wtxid().to_byte_array(),
            outpoint: OutPoint {
                txid: raw.compute_txid(),
                vout: 0,
            },
            principal_sats: raw.output[0].value.to_sat(),
            paid,
            block,
            path,
        })
    }
    pub fn accounting(&self, class: FeeClass) -> EngineResult<Accounting> {
        let ceiling = self.ceiling(class);
        let mut groups = std::collections::BTreeMap::<Digest32, (u64, u64)>::new();
        for a in self
            .recovery
            .attempts
            .iter()
            .filter(|a| a.action.class() == class)
        {
            let entry = groups.entry(a.group).or_default();
            if let Some(c) = &a.canonical {
                if entry.0 != 0 {
                    return Err(cec_swap_core::Error::State);
                }
                entry.0 = c.paid;
            }
            entry.1 = entry.1.max(a.action.fee());
        }
        let mut canonical_paid = 0u64;
        let mut unresolved_reserved = 0u64;
        for (paid, reserved) in groups.values() {
            if *paid > 0 {
                canonical_paid = canonical_paid
                    .checked_add(*paid)
                    .ok_or(cec_swap_core::Error::Fee)?;
            } else {
                unresolved_reserved = unresolved_reserved
                    .checked_add(*reserved)
                    .ok_or(cec_swap_core::Error::Fee)?;
            }
        }
        let available = ceiling
            .checked_sub(canonical_paid)
            .and_then(|v| v.checked_sub(unresolved_reserved))
            .ok_or(cec_swap_core::Error::Fee)?;
        Ok(Accounting {
            ceiling,
            canonical_paid,
            unresolved_reserved,
            available,
        })
    }
    /// A refund review needs a fresh BTC view while preserving the journal
    /// unchanged. An attempted funding original without a checked current
    /// output, or a pending spend, cannot establish refund eligibility.
    pub fn read_native_refund(&self) -> EngineResult<ExternalAbortObservation> {
        self.journal.check_current()?;
        let (tip, mtp, current, timestamp) = self.checked_tip_with_time()?;
        let attempted_funding = self.recovery.attempts.iter().any(|attempt| {
            attempt.dispatch_attempted && matches!(attempt.action, ExternalAction::Fund { .. })
        });
        let (outcome, exposed) = if self.possibly_exposed() {
            (ExternalAbortState::Unknown, true)
        } else if let Some(funding) = self.recovery.funding.as_ref() {
            self.read_native_refund_funding(funding, &tip)?
        } else {
            let script = self.recovery.selected.escrow.script_pubkey().map_err(error)?;
            let mut original = None;
            let anchor = &self.recovery.selected.anchor;
            let mut previous = anchor.hash;
            let start = anchor.height.checked_add(1).ok_or_else(state)?;
            for height in start..=tip.height {
                let block = self.raw_block(height)?;
                if block.header.prev_blockhash != previous {
                    return Err(state());
                }
                previous = block.block_hash();
                for raw in block.txdata {
                    if raw.output.iter().any(|out| out.script_pubkey == script)
                        && original.replace(raw.compute_txid()).is_some()
                    {
                        return Err(state());
                    }
                }
            }
            if previous != tip.hash {
                return Err(state());
            }
            if let Some(original) = original {
                let funding = self.checked_funding_at(original, &tip)?.ok_or_else(state)?;
                self.read_native_refund_funding(&funding, &tip)?
            } else {
                let mut pending = false;
                let mempool = self.call("getrawmempool", &[])?;
                for id in mempool.as_array().ok_or_else(state)? {
                    let raw = tx(&self.call(
                        "getrawtransaction",
                        &[id.as_str().ok_or_else(state)?.into(), "false".into()],
                    )?)?;
                    if raw.output.iter().any(|out| out.script_pubkey == script) {
                        pending = true;
                    }
                }
                let outcome = if pending {
                    ExternalAbortState::Pending
                } else if attempted_funding {
                    ExternalAbortState::Unknown
                } else {
                    ExternalAbortState::NoFunding
                };
                (outcome, false)
            }
        };
        let observation = ExternalAbortObservation {
            terms: self.terms_digest(),
            state: outcome,
            observed_at: current,
            checked_head_time: mtp,
            checked_tip_time: timestamp,
            head: tip,
            possibly_exposed: exposed,
        };
        self.check_abort_observation(&observation)?;
        self.journal.check_current()?;
        Ok(observation)
    }

    fn read_native_refund_funding(
        &self,
        funding: &CheckedExternalFunding,
        tip: &Cursor,
    ) -> EngineResult<(ExternalAbortState, bool)> {
        let Some((raw, block)) = self.find_canonical(funding.outpoint.txid, tip)? else {
            return Ok((ExternalAbortState::Unknown, false));
        };
        if raw != funding.transaction {
            return Err(state());
        }
        let mut previous = block.hash;
        let mut outcome = (ExternalAbortState::Unspent, false);
        for height in block.height..=tip.height {
            let current = self.raw_block(height)?;
            let hash = current.block_hash();
            if (height == block.height && hash != block.hash)
                || (height != block.height && current.header.prev_blockhash != previous)
            {
                return Err(state());
            }
            previous = hash;
            for raw in current.txdata {
                if !raw.input.iter().any(|i| i.previous_output == funding.outpoint) {
                    continue;
                }
                if outcome.0 != ExternalAbortState::Unspent {
                    return Err(state());
                }
                let mut observation = ObservationState::new(funding.outpoint);
                if observation.learn_public_claim(&raw, &self.recovery.selected.escrow).map_err(error)? {
                    outcome = (ExternalAbortState::Claimed, true);
                    continue;
                }
                self.checked_spend_against(&raw, FeeClass::Refund, funding)?;
                outcome = (
                    if tip.height - height + 1 >= self.recovery.selected.confirmations {
                        ExternalAbortState::Refunded
                    } else {
                        ExternalAbortState::Pending
                    },
                    false,
                );
            }
        }
        if previous != tip.hash {
            return Err(state());
        }
        // A live external HTLC still admits competing spend and disclosure.
        // It does not establish a safe native refund until its refund confirms.
        Ok(outcome)
    }

    pub fn observe_abort(&mut self) -> EngineResult<ExternalAbortObservation> {
        self.reconcile()?;
        if self.recovery.funding.is_none() {
            let (tip, _, _) = self.checked_tip()?;
            let script = self
                .recovery
                .selected
                .escrow
                .script_pubkey()
                .map_err(error)?;
            let mut found = None;
            for height in self.recovery.selected.anchor.height + 1..=tip.height {
                for raw in self.raw_block(height)?.txdata {
                    if raw.output.iter().any(|o| o.script_pubkey == script) {
                        if found.is_some() {
                            return Err(state());
                        }
                        found = Some(raw.compute_txid().to_byte_array());
                    }
                }
            }
            if let Some(id) = found {
                self.track_funding(id)?;
            }
            self.same_tip(&tip)?;
        }
        self.scan_preimages()?;
        let (tip, mtp, current, timestamp) = self.checked_tip_with_time()?;
        let result = if let Some(f) = self.recovery.funding.clone() {
            if let Some((funding_bytes, current_block)) =
                self.find_canonical(f.outpoint.txid, &tip)?
            {
                if funding_bytes != f.transaction {
                    return Err(state());
                }
                if let Some(retained) = &mut self.recovery.funding {
                    retained.block = current_block.clone();
                }
                let mut spent = None;
                for height in current_block.height..=tip.height {
                    for raw in self.raw_block(height)?.txdata {
                        if raw.input.iter().any(|i| i.previous_output == f.outpoint) {
                            self.learn(&raw)?;
                            let items: Vec<_> = raw.input[0].witness.iter().collect();
                            let class = if items.len() == 4 {
                                FeeClass::Claim
                            } else {
                                FeeClass::Refund
                            };
                            self.checked_spend(&raw, class)?;
                            if tip.height - height + 1 >= self.recovery.selected.confirmations {
                                spent = Some(if class == FeeClass::Claim {
                                    ExternalAbortState::Claimed
                                } else {
                                    ExternalAbortState::Refunded
                                });
                            } else {
                                spent = Some(ExternalAbortState::Pending);
                            }
                        }
                    }
                }
                if let Some(s) = spent {
                    s
                } else {
                    let chain = self.call(
                        "gettxout",
                        &[
                            f.outpoint.txid.to_string(),
                            f.outpoint.vout.to_string(),
                            "false".into(),
                        ],
                    )?;
                    let pooled = self.call(
                        "gettxout",
                        &[
                            f.outpoint.txid.to_string(),
                            f.outpoint.vout.to_string(),
                            "true".into(),
                        ],
                    )?;
                    if chain.is_null() {
                        ExternalAbortState::Unknown
                    } else if pooled.is_null() {
                        ExternalAbortState::Pending
                    } else {
                        ExternalAbortState::Unspent
                    }
                }
            } else {
                ExternalAbortState::Unknown
            }
        } else {
            let script = self
                .recovery
                .selected
                .escrow
                .script_pubkey()
                .map_err(error)?;
            let ids = self.call("getrawmempool", &[])?;
            let mut pending = false;
            for id in ids.as_array().ok_or_else(state)? {
                let raw = tx(&self.call(
                    "getrawtransaction",
                    &[id.as_str().ok_or_else(state)?.into(), "false".into()],
                )?)?;
                if raw.output.iter().any(|o| o.script_pubkey == script) {
                    pending = true;
                }
            }
            if pending {
                ExternalAbortState::Pending
            } else {
                ExternalAbortState::NoFunding
            }
        };
        self.same_tip(&tip)?;
        self.recovery.cursor = tip.clone();
        self.commit()?;
        Ok(ExternalAbortObservation {
            terms: self.terms_digest(),
            state: result,
            observed_at: current,
            checked_head_time: mtp,
            checked_tip_time: timestamp,
            head: tip,
            possibly_exposed: self.possibly_exposed(),
        })
    }
    /// Recheck the original observation's exact chain tip at the final join.
    /// This cannot turn an earlier state scan into an observation of a new tip.
    pub fn check_abort_observation(
        &self,
        observation: &ExternalAbortObservation,
    ) -> EngineResult<()> {
        let (tip, mtp, current, timestamp) = self.checked_tip_with_time()?;
        if tip != observation.head
            || mtp != observation.checked_head_time
            || timestamp != observation.checked_tip_time
        {
            return Err(state());
        }
        let latest = current
            .checked_add(self.terms.timing.clock_uncertainty)
            .ok_or(cec_swap_core::Error::Deadline)?;
        self.check_abort_observation_age(observation, latest)
    }
    /// Join against the final native guard's exact sampled upper time. No later
    /// clock read is substituted for that verdict and no RPC work ages native.
    pub fn check_abort_observation_age(
        &self,
        observation: &ExternalAbortObservation,
        latest: u64,
    ) -> EngineResult<()> {
        if observation.terms != self.terms_digest() {
            return Err(cec_swap_core::Error::Terms);
        }
        // The final native upper sample also bounds the age of the external
        // signed/header DATA. A young observation stamp cannot refresh an old
        // Bitcoin tip/MTP. Keep the existing > equality and separate error class.
        let mtp_limit = self
            .terms
            .timing
            .external_clock_lag
            .checked_add(self.terms.timing.clock_uncertainty)
            .ok_or(cec_swap_core::Error::Deadline)?;
        // All ages/margins use exactly the supplied native upper sample.
        // This emits DATA only and introduces no second clock/RPC observation.
        eprintln!(
            "SWAP_BTC_FRESHNESS latest_upper_seconds={} observed_seconds={} tip_seconds={} mtp_seconds={} tip_age_s={} mtp_age_s={} observation_age_s={} tip_margin_s={} mtp_margin_s={} lifetime_margin_s={:?}",
            latest,
            observation.observed_at,
            observation.checked_tip_time,
            observation.checked_head_time,
            latest.saturating_sub(observation.checked_tip_time),
            latest.saturating_sub(observation.checked_head_time),
            latest.saturating_sub(observation.observed_at),
            i128::from(self.recovery.selected.maximum_tip_age)
                - (i128::from(latest) - i128::from(observation.checked_tip_time)),
            i128::from(mtp_limit)
                - (i128::from(latest) - i128::from(observation.checked_head_time)),
            observation
                .observed_at
                .checked_add(self.terms.timing.max_observation_age)
                .map(|end| i128::from(end) - i128::from(latest)),
        );
        if observation.checked_tip_time > latest
            || observation.checked_head_time > latest
            || latest.saturating_sub(observation.checked_tip_time)
                > self.recovery.selected.maximum_tip_age
            || latest.saturating_sub(observation.checked_head_time) > mtp_limit
        {
            return Err(state());
        }
        let expiry = observation
            .observed_at
            .checked_add(self.terms.timing.max_observation_age)
            .ok_or(cec_swap_core::Error::Deadline)?;
        if latest >= expiry {
            return Err(cec_swap_core::Error::Stale);
        }
        Ok(())
    }
    pub fn terms_digest(&self) -> Digest32 {
        self.recovery.terms
    }
    pub fn possibly_exposed(&self) -> bool {
        self.recovery.possibly_exposed
    }
    pub fn observed_preimage(&self) -> Option<&ObservedPreimage> {
        self.recovery.observed_secret.as_ref()
    }
    pub fn attempt_ids(&self) -> Vec<Digest32> {
        self.recovery.attempts.iter().map(|a| a.id).collect()
    }
    pub fn attempt_outpoints(&self, id: Digest32) -> EngineResult<Vec<OutPoint>> {
        Ok(self
            .attempt(id)?
            .unsigned
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect())
    }
    pub fn requires_native(&self, id: Digest32) -> EngineResult<bool> {
        Ok(self.attempt(id)?.action.needs_native())
    }
    /// Discovery provenance gates only new external funding. Claim and Refund
    /// retain their established protective obligations after quote expiry.
    pub fn requires_offer_association(&self, id: Digest32) -> EngineResult<bool> {
        Ok(matches!(
            &self.attempt(id)?.action,
            ExternalAction::Fund { .. }
        ))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckedDelivery {
    pub transaction: Digest32,
    pub wtxid: Digest32,
    pub outpoint: OutPoint,
    pub principal_sats: u64,
    pub paid: u64,
    pub block: Cursor,
    pub path: Option<Path>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalAbortState {
    NoFunding,
    Unspent,
    Pending,
    Claimed,
    Refunded,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalAbortObservation {
    pub terms: Digest32,
    pub state: ExternalAbortState,
    pub observed_at: u64,
    pub checked_head_time: u64,
    pub checked_tip_time: u64,
    pub head: Cursor,
    pub possibly_exposed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use terms::*;
    fn selected_terms() -> (SelectedLocalPolicy, terms::Terms) {
        let a = SoftwareSigner::new(SecretKey::from_slice(&[1; 32]).unwrap());
        let b = SoftwareSigner::new(SecretKey::from_slice(&[2; 32]).unwrap());
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest).block_hash();
        let selected = SelectedLocalPolicy {
            escrow: Escrow {
                hash: [18; 32],
                claim_key: a.public_key(),
                refund_key: b.public_key(),
                expiry: 500_010_000,
            },
            bitcoind: "/selected/bitcoind".into(),
            bitcoind_sha256: [1; 32],
            bitcoin_cli: "/selected/bitcoin-cli".into(),
            bitcoin_cli_sha256: [2; 32],
            core_version: 280100,
            datadir: "/selected/data".into(),
            port: 19447,
            wallet: "selected".into(),
            wallet_descriptor_sha256: [3; 32],
            anchor: Cursor {
                height: 1,
                hash: genesis,
            },
            claim_fee_reserve: OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            },
            refund_fee_reserve: OutPoint {
                txid: Txid::from_byte_array([5; 32]),
                vout: 0,
            },
            confirmations: 2,
            maximum_tip_age: 300,
            maximum_scan_blocks: 8192,
            minimum_sat_vbyte: 2,
            dust_relay_sat_kvb: 3000,
            incremental_relay_sat_kvb: 1000,
        };
        let fee = |payer| ExternalFee {
            ceiling: 10_000,
            payer,
        };
        let t = terms::Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: NativeContext {
                nam: NamContext {
                    bootstrap: [6; 32],
                    genesis: [7; 32],
                    proof: [8; 32],
                    policy: [9; 32],
                },
                network: [10; 32],
                configuration: [11; 32],
                suite: 1,
                profile: [12; 32],
                engine_genesis: [13; 32],
            },
            native_asset: [0x91; 32],
            native_atoms: 40,
            external: External::Bitcoin {
                genesis: genesis.to_byte_array(),
                script_template: selected.script_template().unwrap(),
            },
            external_atoms: 1_000_000,
            external_minimum: 1_000_000,
            native_identity: SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes(),
            external_identity: SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: [1; 32],
                native_refund: [2; 32],
                external_claim: ExternalDestination::BitcoinScript(
                    selected.claim_script().unwrap().into_bytes(),
                ),
                external_refund: ExternalDestination::BitcoinScript(
                    selected.refund_script().unwrap().into_bytes(),
                ),
            },
            fees: Fees {
                native_funding: NativeFee {
                    ceiling: 1,
                    payer: Role::NativeContributor,
                },
                native_claim: NativeFee {
                    ceiling: 1,
                    payer: Role::ExternalContributor,
                },
                native_refund: NativeFee {
                    ceiling: 1,
                    payer: Role::NativeContributor,
                },
                external_funding: fee(Role::ExternalContributor),
                external_claim: fee(Role::NativeContributor),
                external_refund: fee(Role::ExternalContributor),
                external_withdrawal: ExternalFee {
                    ceiling: 0,
                    payer: Role::NativeContributor,
                },
            },
            timing: Timing {
                quote_expiry: 500_001_000,
                last_new_exposure: 500_001_000,
                native_refund: 500_020_000,
                external_refund: 500_010_000,
                native_clock_lag: 60,
                external_clock_lag: 60,
                clock_uncertainty: 1,
                max_observation_age: 60,
                external_resolution: 10,
                secret_observation: 10,
                native_claim: 10,
                native_recovery: 10,
                external_claim: 10,
                safety_margin: 10,
            },
            hashlock: [18; 32],
            nonce: [19; 32],
            execution_policy: selected.execution_digest(),
            finality_policy: selected.finality_digest(),
            asset_behavior_policy: SelectedLocalPolicy::asset_behavior_digest(),
        };
        (selected, t)
    }

    #[test]
    fn funding_preview_matches_exact_candidate_outputs() {
        let (policy, terms) = selected_terms();
        let principal = u64::try_from(terms.external_atoms).unwrap();
        let ceiling = terms.fees.external_funding.ceiling;
        let refund = policy.refund_script().unwrap();
        let fee = 1_000;
        let coin = |value, script_pubkey| FundingCoin {
            parent: Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: Vec::new(),
                output: vec![TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey,
                }],
            },
            vout: 0,
        };
        let funded = [coin(principal + fee + 5_000, refund.clone())];
        let expected =
            LocalNamAdapter::funding_transaction(&policy, &terms, &funded, &refund, fee).unwrap();
        let review = policy
            .preview_funding(principal, ceiling, &funded, &refund, fee)
            .unwrap();
        assert_eq!(review.candidate, expected.compute_txid().to_byte_array());
        assert_eq!(review.input_sats, principal + fee + 5_000);
        assert_eq!(review.input_outpoints, [funded[0].outpoint()]);
        let change = review.change.unwrap();
        assert_eq!(change.value.to_sat(), 5_000);
        assert_eq!(change.script_pubkey, refund);

        let exact = [coin(principal + fee, refund.clone())];
        let review = policy
            .preview_funding(principal, ceiling, &exact, &refund, fee)
            .unwrap();
        assert!(review.change.is_none());
        let wrong = policy.claim_script().unwrap();
        assert!(
            policy
                .preview_funding(principal, ceiling, &funded, &wrong, fee)
                .is_err()
        );
        let wrong_coin = [coin(principal + fee + 5_000, wrong)];
        assert!(
            policy
                .preview_funding(principal, ceiling, &wrong_coin, &refund, fee)
                .is_err()
        );
    }

    #[test]
    fn full_width_nonzero_nam_bridge_approval_and_high_bit_substitution_refusal() {
        let (selected, t) = selected_terms();
        selected.check(&t).unwrap();
        let a = SigningKey::from_bytes(&[41; 32]);
        let b = SigningKey::from_bytes(&[42; 32]);
        let ea =
            ExpectedTerms::new(&t, Role::NativeContributor, a.verifying_key().to_bytes()).unwrap();
        let eb = ExpectedTerms::new(&t, Role::ExternalContributor, b.verifying_key().to_bytes())
            .unwrap();
        let signed = SignedOffer::create(t.clone(), &a, &ea, 500_000_000)
            .unwrap()
            .countersign(&b, &eb, 500_000_000)
            .unwrap();
        let mapped = native_intent(&t).unwrap();
        assert_eq!(mapped.asset, [0x91; 32]);
        assert_eq!(mapped.principal, 40);
        let approved =
            ApprovedNativeIntent::approve(&signed, &ea, &t.context, &mapped, 500_000_000).unwrap();
        // Synthetic common-clock policy arithmetic only: no NativeFunding or
        // current runtime observation authority is minted by this unit.
        let cutoff = approved.reveal_before().unwrap();
        assert!(approved.check_new_reveal(&mapped, cutoff - 1).is_ok());
        for later in [cutoff, cutoff + 1] {
            assert_eq!(
                approved.check_new_reveal(&mapped, later),
                Err(cec_swap_core::Error::Deadline)
            );
            assert_eq!(
                t.check_reveal_time(later),
                Err(cec_swap_core::Error::Deadline)
            );
            // Expiry closes new disclosure, while the original immutable
            // approval/policy can still be restored for protective observation.
            let retained =
                ApprovedNativeIntent::restore(&signed, &ea, &t.context, &mapped).unwrap();
            assert!(retained.intent() == &mapped);
            assert!(signed.verify_retained(&ea).is_ok());
            assert!(selected.check(&t).is_ok());
            assert_eq!(
                retained.check_new_reveal(&mapped, later),
                Err(cec_swap_core::Error::Deadline)
            );
        }
        let mut high = mapped.clone();
        high.asset[31] ^= 0x80;
        assert!(ApprovedNativeIntent::restore(&signed, &ea, &t.context, &high).is_err());
        let mut principal = mapped.clone();
        principal.principal ^= 1u64 << 63;
        assert!(ApprovedNativeIntent::restore(&signed, &ea, &t.context, &principal).is_err());
        let mut changed = t.clone();
        changed.native_asset[31] ^= 0x80;
        assert!(
            ExpectedTerms::new(
                &changed,
                Role::NativeContributor,
                a.verifying_key().to_bytes()
            )
            .is_ok()
        );
        assert!(
            signed
                .verify_retained(
                    &ExpectedTerms::new(
                        &changed,
                        Role::NativeContributor,
                        a.verifying_key().to_bytes()
                    )
                    .unwrap()
                )
                .is_err()
        );
        // Incoming policy bytes cannot appoint another branch key or fee reserve.
        let mut changed = selected.clone();
        changed.claim_fee_reserve.vout = 1;
        assert!(changed.check(&t).is_err());
        let mut changed = selected.clone();
        changed.escrow.claim_key =
            SoftwareSigner::new(SecretKey::from_slice(&[3; 32]).unwrap()).public_key();
        assert!(changed.check(&t).is_err());
    }
    #[test]
    fn portable_runtime_relocation_preserves_original_policy_and_wallet_identity() {
        let (original, _) = selected_terms();
        let mut relocated = original.clone();
        relocated.bitcoind = "/independently-selected/bin/bitcoind".into();
        relocated.bitcoin_cli = "/independently-selected/bin/bitcoin-cli".into();
        relocated.datadir = "/independently-selected/service".into();
        relocated.port = 19444;
        assert!(LocalNamAdapter::compatible_runtime(&original, &relocated));
        let mut changed = relocated.clone();
        changed.claim_fee_reserve.vout ^= 1;
        assert!(!LocalNamAdapter::compatible_runtime(&original, &changed));
        let mut changed = relocated.clone();
        changed.refund_fee_reserve.vout ^= 1;
        assert!(!LocalNamAdapter::compatible_runtime(&original, &changed));
        let mut changed = relocated.clone();
        changed.wallet.push_str("-other");
        assert!(!LocalNamAdapter::compatible_runtime(&original, &changed));
        let mut changed = relocated.clone();
        changed.wallet_descriptor_sha256[0] ^= 1;
        assert!(!LocalNamAdapter::compatible_runtime(&original, &changed));
        let mut changed = relocated.clone();
        changed.anchor.height += 1;
        assert!(!LocalNamAdapter::compatible_runtime(&original, &changed));
        let mut changed = relocated.clone();
        changed.bitcoind_sha256[0] ^= 1;
        assert!(!LocalNamAdapter::compatible_runtime(&original, &changed));
        let mut changed = relocated;
        changed.confirmations += 1;
        assert!(!LocalNamAdapter::compatible_runtime(&original, &changed));
    }
}
