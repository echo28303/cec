//! Current NAM closed local ETH/direct-token boundary. No Agreement conversion.
//! Private attempts and possible disclosure share the existing encrypted journal.
use crate::{local_rpc::LocalRpc, *};
use cec_abci::observer::{ConsensusTime, NetworkDescriptor, PublicPaymentRow};
use cec_swap_core::{
    nam_intent::{ApprovedNativeIntent, native_intent},
    nam_terms::{self as nam, ExpectedTerms, NativeContext, SignedTerms},
    store::{EncryptedJournal, JournalCheckpoint, PortableJournal},
};
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = cec_swap_core::Result<T>;
fn err(_: Error) -> cec_swap_core::Error {
    cec_swap_core::Error::Adapter
}
fn hash(v: &[u8]) -> Hash {
    Sha256::digest(v).into()
}
fn hx(v: &[u8]) -> String {
    format!("0x{}", hex::encode(v))
}
fn bytes(v: &Value) -> Result<Vec<u8>> {
    hex::decode(
        v.as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or(cec_swap_core::Error::Observation)?,
    )
    .map_err(|_| cec_swap_core::Error::Observation)
}
fn hh(v: &Value) -> Result<Hash> {
    bytes(v)?
        .try_into()
        .map_err(|_| cec_swap_core::Error::Observation)
}
fn quantity(v: &Value) -> Result<u128> {
    u128::from_str_radix(
        v.as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or(cec_swap_core::Error::Observation)?,
        16,
    )
    .map_err(|_| cec_swap_core::Error::Observation)
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| cec_swap_core::Error::Deadline)?
        .as_secs())
}
fn at(h: Hash) -> Value {
    json!({"blockHash":hx(&h),"requireCanonical":true})
}

/// Exact wei input for internally tagged commands. Serde's tagged-enum content
/// cannot deserialize u128 directly; use canonical decimal strings for the full
/// range, or an exact JSON u64. Floating point is never an accepted fee source.
pub mod wei {
    use serde::{
        Deserializer, Serializer,
        de::{self, Visitor},
    };
    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        struct Exact;
        impl<'de> Visitor<'de> for Exact {
            type Value = u128;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("canonical decimal wei or exact JSON u64")
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<u128, E> {
                Ok(value as u128)
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<u128, E> {
                if value.is_empty()
                    || value.len() > 39
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || (value.len() > 1 && value.starts_with('0'))
                {
                    return Err(E::custom("invalid wei"));
                }
                value.parse().map_err(|_| E::custom("wei overflow"))
            }
        }
        deserializer.deserialize_any(Exact)
    }
}

mod optional_wei {
    use serde::{Serialize, Serializer};
    pub fn serialize<S: Serializer>(
        value: &Option<u128>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.map(|v| v.to_string()).serialize(serializer)
    }
}

/// Independently selected local pins. These must come from reviewed deployment
/// selection, never from the incoming offer. Closed ETH or exact-token route only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalRoute {
    NativeEth,
    DirectToken { expected_decimals: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedLocalPolicy {
    pub route: LocalRoute,
    pub genesis: Hash,
    pub token: Address,
    pub token_code_hash: Hash,
    pub escrow: Address,
    pub escrow_code_hash: Hash,
    pub maximum_head_age: u64,
    pub maximum_ancestry: u64,
}
impl SelectedLocalPolicy {
    /// Explicitly binds aggregate funding cost, local zero L1 fees, direct token,
    /// and original nonce-group accounting. Not applicable to historical terms.
    pub fn execution_digest() -> Hash {
        hash(b"CEC-NAM-FIXED-TOKEN-LOCAL-S06-v2\0aggregate-reset-approve-fund-revoke-failed-gas;actual-plus-max-unresolved-nonce;zero-l1;original-only")
    }
    pub fn asset_behavior_digest() -> Hash {
        Self::asset_behavior_digest_for_precision(6)
    }
    pub fn asset_behavior_digest_for_precision(precision: u8) -> Hash {
        hash(
            &[
                b"CEC-NAM-FIXED-TOKEN-DIRECT-EXACT-TRANSFER-v2\0".as_slice(),
                &[precision],
            ]
            .concat(),
        )
    }
    pub fn template() -> Hash {
        code_hash(b"CEC-FIXED-TOKEN-SWAP-V2")
    }
    pub fn finality(&self) -> FinalityPolicy {
        FinalityPolicy {
            maximum_head_age: self.maximum_head_age,
            maximum_ancestry: self.maximum_ancestry,
            synthetic_local: true,
        }
    }
    pub fn identity(&self) -> Identity {
        Identity {
            chain: LOCAL_CHAIN,
            expected_decimals: self.expected_decimals(),
            token: self.token,
            escrow: self.escrow,
            token_code_hash: self.token_code_hash,
            escrow_code_hash: self.escrow_code_hash,
            implementation: None,
            local_fixture: true,
        }
    }
    pub fn is_native_eth(&self) -> bool {
        matches!(self.route, LocalRoute::NativeEth)
    }
    pub fn expected_decimals(&self) -> u8 {
        match self.route {
            LocalRoute::NativeEth => 18,
            LocalRoute::DirectToken { expected_decimals } => expected_decimals,
        }
    }
    pub fn selected_execution_digest(&self) -> Hash {
        if self.is_native_eth() {
            Self::eth_execution_digest()
        } else {
            Self::execution_digest()
        }
    }
    pub fn selected_asset_behavior_digest(&self) -> Hash {
        if self.is_native_eth() {
            Self::eth_asset_behavior_digest()
        } else {
            Self::asset_behavior_digest_for_precision(self.expected_decimals())
        }
    }
    pub fn selected_template(&self) -> Hash {
        if self.is_native_eth() {
            native_eth::domain()
        } else {
            Self::template()
        }
    }
    pub fn selected_finality_digest(&self) -> Hash {
        if self.is_native_eth() {
            self.eth_finality().digest(LOCAL_CHAIN)
        } else {
            self.finality().digest(LOCAL_CHAIN)
        }
    }
    pub fn eth_execution_digest() -> Hash {
        hash(b"CEC-NAM-ETH-LOCAL-S06-v1\0gas-only-funding;claim-withdrawal-native-contributor;refund-and-withdrawal-aggregate-external-refund;actual-plus-max-unresolved-nonce;reserve-principal;original-only")
    }
    pub fn eth_asset_behavior_digest() -> Hash {
        hash(b"CEC-NAM-NATIVE-ETH-PULL-CREDIT-v1\0")
    }
    pub fn eth_finality(&self) -> native_eth::FinalityPolicy {
        native_eth::FinalityPolicy {
            maximum_head_age: self.maximum_head_age,
            maximum_ancestry: self.maximum_ancestry,
            synthetic_local: true,
        }
    }
    pub fn eth_identity(&self) -> native_eth::Identity {
        native_eth::Identity {
            chain: LOCAL_CHAIN,
            genesis: self.genesis,
            escrow: self.escrow,
            escrow_code_hash: self.escrow_code_hash,
            local_fixture: true,
        }
    }
    /// Pure selected-policy check for a native ETH quote. No chain observation,
    /// runtime, reserve, or financial action is selected here.
    pub fn check_native_eth_quote(&self, terms: &nam::Terms) -> Result<()> {
        if !self.is_native_eth() {
            return Err(cec_swap_core::Error::Terms);
        }
        terms.validate()?;
        self.check(terms).map(|_| ())
    }

    fn check(&self, terms: &nam::Terms) -> Result<Terms> {
        let eth = self.is_native_eth();
        let expected = nam::External::Evm {
            chain_id: LOCAL_CHAIN,
            genesis: self.genesis,
            asset: if eth {
                nam::EvmAsset::NativeCoin {}
            } else {
                nam::EvmAsset::Erc20 {
                    token: self.token,
                    code_hash: self.token_code_hash,
                    implementation: nam::TokenImplementation::Direct {},
                }
            },
            escrow: self.escrow,
            escrow_code_hash: self.escrow_code_hash,
            template: if eth {
                native_eth::domain()
            } else {
                Self::template()
            },
        };
        if self.genesis == [0; 32]
            || self.maximum_head_age == 0
            || self.maximum_ancestry == 0
            || self.maximum_ancestry > 8192
            || (eth && (self.token != [0; 20] || self.token_code_hash != [0; 32]))
            || (!eth && ![6, 18].contains(&self.expected_decimals()))
            || terms.external != expected
            || terms.execution_policy
                != if eth {
                    Self::eth_execution_digest()
                } else {
                    Self::execution_digest()
                }
            || terms.asset_behavior_policy
                != if eth {
                    Self::eth_asset_behavior_digest()
                } else {
                    Self::asset_behavior_digest_for_precision(self.expected_decimals())
                }
            || terms.finality_policy
                != if eth {
                    self.eth_finality().digest(LOCAL_CHAIN)
                } else {
                    self.finality().digest(LOCAL_CHAIN)
                }
            || (!eth && terms.fees.external_withdrawal.ceiling != 0)
        {
            return Err(cec_swap_core::Error::Terms);
        }
        if eth {
            self.eth_identity().permit_write()?;
        } else {
            self.identity().permit_write().map_err(err)?;
        }
        let nam::ExternalDestination::EvmAddress(recipient) = terms.beneficiaries.external_claim
        else {
            return Err(cec_swap_core::Error::Terms);
        };
        let nam::ExternalDestination::EvmAddress(funder) = terms.beneficiaries.external_refund
        else {
            return Err(cec_swap_core::Error::Terms);
        };
        Ok(Terms {
            funder,
            recipient,
            amount: terms.external_atoms,
            hashlock: terms.hashlock,
            refund_at: terms.timing.external_refund,
            nonce: terms.nonce,
            offer: terms.digest()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalAction {
    ResetAllowance,
    Approve,
    Fund,
    RevokeAllowance,
    Claim,
    Refund,
    /// Fixed terminal beneficiary; no caller-selected redirect.
    Withdraw,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FeeClass {
    Funding,
    Claim,
    Refund,
    Withdrawal,
}
impl ExternalAction {
    fn class(self) -> FeeClass {
        match self {
            Self::Claim => FeeClass::Claim,
            Self::Refund => FeeClass::Refund,
            Self::Withdraw => FeeClass::Withdrawal,
            _ => FeeClass::Funding,
        }
    }
    fn needs_native(self) -> bool {
        matches!(self, Self::ResetAllowance | Self::Approve | Self::Fund)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalCharge {
    pub transaction: Hash,
    pub block: Header,
    pub success: bool,
    pub gas_used: u64,
    #[serde(with = "wei")]
    pub effective_gas_price: u128,
    #[serde(with = "wei")]
    pub paid: u128,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    id: Hash,
    action: ExternalAction,
    fee_class: FeeClass,
    plan: TransactionPlan,
    input: Vec<u8>,
    signed: Option<Vec<u8>>,
    charge: Option<CanonicalCharge>,
    replacement_of: Option<Hash>,
    dispatch_attempted: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    version: u32,
    terms: Hash,
    selected: SelectedLocalPolicy,
    role: nam::Role,
    signer: Address,
    emergency_reserve: u128,
    initial_nonce: u64,
    scan_start: u64,
    attempts: Vec<Attempt>,
    possibly_exposed: bool,
    observed_secret: Option<ObservedPreimage>,
    funding: Option<Hash>,
    #[serde(default)]
    runtime: Option<RuntimeAssociation>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeAssociation {
    original_checkpoint: Hash,
    endpoint: std::net::SocketAddr,
}
/// Actual public calldata provenance, retained even if the containing transaction
/// reverted or its block was later removed. Knowledge is not payment completion.
#[derive(Clone, Serialize, Deserialize)]
pub struct ObservedPreimage {
    secret: [u8; 32],
    pub transaction: Hash,
    pub calldata_digest: Hash,
    pub observed_block: Option<Hash>,
}
impl ObservedPreimage {
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}
/// Checked observation has no unchecked/deserializing constructor. Reverify it
/// at each first-disclosure boundary; snapshots do not grant perpetual authority.
pub struct CheckedExternalFunding {
    terms: Hash,
    funding: VerifiedFunding,
}
impl CheckedExternalFunding {
    pub fn terms_digest(&self) -> Hash {
        self.terms
    }
    pub fn funding(&self) -> &VerifiedFunding {
        &self.funding
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Accounting {
    pub class: FeeClass,
    #[serde(with = "wei")]
    pub actual_paid: u128,
    #[serde(with = "wei")]
    pub unresolved_reserved: u128,
    #[serde(with = "wei")]
    pub ceiling: u128,
}

pub struct LocalNamAdapter {
    rpc: LocalRpc,
    approval: ApprovedNativeIntent,
    terms: nam::Terms,
    external: Terms,
    journal: EncryptedJournal,
    committed_payload: [u8; 32],
    recovery: Recovery,
}
impl LocalNamAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        rpc: LocalRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Address,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
    ) -> Result<Self> {
        let intent = native_intent(&signed.offer.terms)?;
        // Creating the external journal records an already retained approval;
        // it introduces no financial risk. Every action owns its live cutoff.
        let approval = ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        let external = selected.check(&signed.offer.terms)?;
        Self::check_signer(expected.role(), signer, &external)?;
        let head = rpc.finalized().map_err(err)?;
        Self::check_identity(&rpc, &selected, &head)?;
        if !rpc.code(signer, head.hash).map_err(err)?.is_empty() {
            return Err(cec_swap_core::Error::Signer);
        }
        let nonce = quantity(
            &rpc.call("eth_getTransactionCount", json!([hx(&signer), "latest"]))
                .map_err(err)?,
        )?;
        if nonce > u64::MAX as u128
            || quantity(
                &rpc.call("eth_getTransactionCount", json!([hx(&signer), "pending"]))
                    .map_err(err)?,
            )? != nonce
        {
            return Err(cec_swap_core::Error::State);
        }
        let recovery = Recovery {
            version: 2,
            terms: intent.terms,
            selected,
            role: expected.role(),
            signer,
            emergency_reserve,
            initial_nonce: nonce as u64,
            scan_start: head.number,
            attempts: vec![],
            possibly_exposed: false,
            observed_secret: None,
            funding: None,
            runtime: None,
        };
        let journal = EncryptedJournal::create(
            directory,
            keyring,
            &serde_json::to_vec(&recovery).map_err(|_| cec_swap_core::Error::State)?,
        )?;
        Ok(Self {
            rpc,
            approval,
            terms: signed.offer.terms.clone(),
            external,
            journal,
            committed_payload: hash(
                &serde_json::to_vec(&recovery).map_err(|_| cec_swap_core::Error::State)?,
            ),
            recovery,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        rpc: LocalRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Address,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
    ) -> Result<Self> {
        let mut adapter = Self::open_retained(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            emergency_reserve,
            directory,
            keyring,
        )?;
        adapter.reconcile()?;
        Ok(adapter)
    }
    /// Reauthenticate retained approval/config/private journal without contacting
    /// EVM. Public secret knowledge survives provider failure and reorgs.
    #[allow(clippy::too_many_arguments)]
    pub fn open_retained(
        rpc: LocalRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Address,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
    ) -> Result<Self> {
        let intent = native_intent(&signed.offer.terms)?;
        let approval = ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        let external = selected.check(&signed.offer.terms)?;
        Self::check_signer(expected.role(), signer, &external)?;
        let (journal, bytes) = EncryptedJournal::open(directory, keyring)?;
        let mut recovery: Recovery =
            serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::State)?;
        if recovery.version != 2
            || recovery.terms != intent.terms
            || recovery.selected != selected
            || recovery.role != expected.role()
            || recovery.signer != signer
            || recovery.emergency_reserve != emergency_reserve
            || recovery
                .runtime
                .as_ref()
                .is_some_and(|r| r.endpoint != rpc.endpoint())
        {
            return Err(cec_swap_core::Error::Terms);
        }
        if journal.restored_checkpoint()?.is_some() {
            recovery.possibly_exposed = true;
        }
        let adapter = Self {
            rpc,
            approval,
            terms: signed.offer.terms.clone(),
            external,
            journal,
            committed_payload: hash(&bytes),
            recovery,
        };
        // Reopen is observation only. It never signs or sends a retained attempt.
        Ok(adapter)
    }
    /// Public retained observation needs only the independently approved actor
    /// address. No external signing factor is read or appointed by this API.
    #[allow(clippy::too_many_arguments)]
    pub fn open_observer(
        rpc: LocalRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
    ) -> Result<Self> {
        let external = selected.check(&signed.offer.terms)?;
        let signer = match expected.role() {
            nam::Role::NativeContributor => external.recipient,
            nam::Role::ExternalContributor => external.funder,
        };
        Self::open_retained(
            rpc,
            signed,
            expected,
            actual_native,
            selected,
            signer,
            emergency_reserve,
            directory,
            keyring,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn validate_portable(
        portable: &PortableJournal,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        original: &SelectedLocalPolicy,
        emergency_reserve: u128,
    ) -> Result<JournalCheckpoint> {
        Self::check_portable(
            portable,
            signed,
            expected,
            actual_native,
            original,
            emergency_reserve,
            false,
        )
    }
    /// Authenticate the original initialization record, including its nonce
    /// floor, without asserting a current nonce or independently live chain.
    pub fn validate_pre_fund_portable(
        portable: &PortableJournal,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        original: &SelectedLocalPolicy,
        emergency_reserve: u128,
    ) -> Result<JournalCheckpoint> {
        Self::check_portable(
            portable,
            signed,
            expected,
            actual_native,
            original,
            emergency_reserve,
            true,
        )
    }
    fn check_portable(
        portable: &PortableJournal,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        original: &SelectedLocalPolicy,
        emergency_reserve: u128,
        pre_fund: bool,
    ) -> Result<JournalCheckpoint> {
        let intent = native_intent(&signed.offer.terms)?;
        ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        let external = original.check(&signed.offer.terms)?;
        let (checkpoint, bytes) = if pre_fund {
            portable.initial_payload()?
        } else {
            portable.checked_latest()?
        };
        let recovery: Recovery =
            serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::State)?;
        Self::check_signer(expected.role(), recovery.signer, &external)?;
        if recovery.version != 2
            || recovery.terms != intent.terms
            || recovery.selected != *original
            || recovery.role != expected.role()
            || recovery.emergency_reserve != emergency_reserve
        {
            return Err(cec_swap_core::Error::Terms);
        }
        if pre_fund
            && (!recovery.attempts.is_empty()
                || recovery.funding.is_some()
                || recovery.possibly_exposed
                || recovery.observed_secret.is_some()
                || recovery.runtime.is_some())
        {
            return Err(cec_swap_core::Error::State);
        }
        Ok(checkpoint)
    }
    pub fn capture_history(&self) -> Result<PortableJournal> {
        self.journal.capture_complete()
    }
    pub fn journal_checkpoint(&self) -> (u64, Hash) {
        (self.journal.sequence(), self.journal.head())
    }
    pub fn require_recovery_checkpoint(&self, expected: &JournalCheckpoint) -> Result<()> {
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
    /// The selected original economic/deployment identity never changes. Only
    /// the independently chosen loopback service association is recorded anew.
    #[allow(clippy::too_many_arguments)]
    pub fn open_relocated(
        rpc: LocalRpc,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        selected: SelectedLocalPolicy,
        signer: Address,
        emergency_reserve: u128,
        directory: &Path,
        keyring: &Path,
    ) -> Result<Self> {
        let intent = native_intent(&signed.offer.terms)?;
        let approval = ApprovedNativeIntent::restore(signed, expected, actual_native, &intent)?;
        let external = selected.check(&signed.offer.terms)?;
        Self::check_signer(expected.role(), signer, &external)?;
        let (journal, bytes) = EncryptedJournal::open(directory, keyring)?;
        let original_checkpoint = journal
            .restored_checkpoint()?
            .ok_or(cec_swap_core::Error::SigningHistory)?;
        let mut recovery: Recovery =
            serde_json::from_slice(&bytes).map_err(|_| cec_swap_core::Error::State)?;
        if recovery.version != 2
            || recovery.terms != intent.terms
            || recovery.selected != selected
            || recovery.role != expected.role()
            || recovery.signer != signer
            || recovery.emergency_reserve != emergency_reserve
        {
            return Err(cec_swap_core::Error::Terms);
        }
        let head = rpc.finalized().map_err(err)?;
        Self::check_identity(&rpc, &selected, &head)?;
        recovery.runtime = Some(RuntimeAssociation {
            original_checkpoint,
            endpoint: rpc.endpoint(),
        });
        recovery.possibly_exposed = true;
        let mut adapter = Self {
            rpc,
            approval,
            terms: signed.offer.terms.clone(),
            external,
            journal,
            committed_payload: hash(&bytes),
            recovery,
        };
        adapter.commit()?;
        Ok(adapter)
    }
    fn check_signer(role: nam::Role, signer: Address, t: &Terms) -> Result<()> {
        if signer
            != match role {
                nam::Role::NativeContributor => t.recipient,
                nam::Role::ExternalContributor => t.funder,
            }
        {
            return Err(cec_swap_core::Error::Signer);
        }
        Ok(())
    }
    fn commit(&mut self) -> Result<()> {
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
    fn call(&self, m: &str, p: Value) -> Result<Value> {
        self.rpc.call(m, p).map_err(err)
    }
    fn check_identity(rpc: &LocalRpc, selected: &SelectedLocalPolicy, head: &Header) -> Result<()> {
        if rpc.canonical_header(0).map_err(err)?.hash != selected.genesis
            || rpc.canonical_header(head.number).map_err(err)? != *head
        {
            return Err(cec_swap_core::Error::Observation);
        }
        if selected.is_native_eth() {
            native_eth::verify_identity(rpc, &selected.eth_identity(), head.hash)?;
            return Ok(());
        }
        verify_identity(rpc, &selected.identity(), head.hash).map_err(err)?;
        let token=bytes(&rpc.call("eth_call",json!([{"to":hx(&selected.escrow),"data":hx(&calldata("token()",&[]))},at(head.hash)])).map_err(err)?)?;
        if token != addr(selected.token) {
            return Err(cec_swap_core::Error::Terms);
        }
        for (signature, expected) in [
            (
                "expectedDecimals()",
                word(selected.expected_decimals() as u128),
            ),
            ("DOMAIN()", selected.selected_template()),
            ("VERSION()", word(2)),
        ] {
            let observed=bytes(&rpc.call("eth_call",json!([{"to":hx(&selected.escrow),"data":hx(&calldata(signature,&[]))},at(head.hash)])).map_err(err)?)?;
            if observed != expected {
                return Err(cec_swap_core::Error::Terms);
            }
        }
        Ok(())
    }
    fn checked_head(&self) -> Result<Header> {
        let h = self.rpc.finalized().map_err(err)?;
        Self::check_identity(&self.rpc, &self.recovery.selected, &h)?;
        Ok(h)
    }
    fn fresh_head(&self) -> Result<Header> {
        let h = self.checked_head()?;
        self.check_external_clock(&h, now()?)?;
        Ok(h)
    }
    fn latest_now(&self) -> Result<u64> {
        now()?
            .checked_add(self.terms.timing.clock_uncertainty)
            .ok_or(cec_swap_core::Error::Deadline)
    }
    fn check_external_clock(&self, h: &Header, now: u64) -> Result<()> {
        let t = &self.terms.timing;
        let future = now
            .checked_add(t.clock_uncertainty)
            .ok_or(cec_swap_core::Error::Deadline)?;
        let age = self
            .recovery
            .selected
            .maximum_head_age
            .min(t.max_observation_age)
            .min(t.external_clock_lag);
        if h.timestamp > future || future.saturating_sub(h.timestamp) > age {
            return Err(cec_swap_core::Error::Stale);
        }
        Ok(())
    }
    fn token_uint(&self, signature: &str, words: &[Hash], at_hash: Hash) -> Result<u128> {
        let b=bytes(&self.call("eth_call",json!([{"to":hx(&self.recovery.selected.token),"data":hx(&calldata(signature,words))},at(at_hash)]))?)?;
        if b.len() != 32 || b[..16] != [0; 16] {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(u128::from_be_bytes(
            b[16..]
                .try_into()
                .map_err(|_| cec_swap_core::Error::Observation)?,
        ))
    }
    fn allowance(&self, h: Hash) -> Result<u128> {
        if self.recovery.selected.is_native_eth() {
            return Ok(self.external.amount);
        }
        self.token_uint(
            "allowance(address,address)",
            &[
                addr(self.external.funder),
                addr(self.recovery.selected.escrow),
            ],
            h,
        )
    }
    fn eth_terms(&self) -> native_eth::Terms {
        native_eth::Terms {
            funder: self.external.funder,
            recipient: self.external.recipient,
            refund_recipient: self.external.funder,
            amount: self.external.amount,
            hashlock: self.external.hashlock,
            refund_at: self.external.refund_at,
            nonce: self.external.nonce,
            offer: self.external.offer,
        }
    }
    fn fund_calldata(&self) -> Vec<u8> {
        if self.recovery.selected.is_native_eth() {
            self.eth_terms().fund_calldata()
        } else {
            self.external.fund_calldata()
        }
    }
    fn funding_value(&self) -> u128 {
        if self.recovery.selected.is_native_eth() {
            self.external.amount
        } else {
            0
        }
    }
    fn record(&self, h: Hash) -> Result<Record> {
        if self.recovery.selected.is_native_eth() {
            let r = native_eth::record(
                &self.rpc,
                &self.recovery.selected.eth_identity(),
                self.id(),
                h,
            )?;
            if r.state != 0 && r.terms != self.eth_terms() {
                return Err(cec_swap_core::Error::Observation);
            }
            Ok(Record {
                terms: self.external.clone(),
                state: r.state,
            })
        } else {
            self.rpc
                .record(self.recovery.selected.escrow, self.id(), h)
                .map_err(err)
        }
    }
    fn verify_funding(&self, tx: Hash, head: &Header, now: u64) -> Result<VerifiedFunding> {
        if self.recovery.selected.is_native_eth() {
            let r = native_eth::verify_funding_at(
                &self.rpc,
                &self.recovery.selected.eth_identity(),
                &self.eth_terms(),
                tx,
                &self.recovery.selected.eth_finality(),
                head,
                now,
            )?;
            if self.record(head.hash)?.state != 1 {
                return Err(cec_swap_core::Error::Observation);
            }
            Ok(VerifiedFunding {
                id: self.id(),
                transaction: tx,
                block: r.block,
                finalized: head.clone(),
                synthetic_local: true,
            })
        } else {
            verify_funding_at(
                &self.rpc,
                &self.recovery.selected.identity(),
                &self.external,
                tx,
                &self.recovery.selected.finality(),
                head,
                now,
            )
            .map_err(err)
        }
    }
    pub fn id(&self) -> Hash {
        if self.recovery.selected.is_native_eth() {
            self.eth_terms()
                .id(LOCAL_CHAIN, self.recovery.selected.escrow)
        } else {
            self.external.id_for_precision(
                LOCAL_CHAIN,
                self.recovery.selected.escrow,
                self.recovery.selected.token,
                self.recovery.selected.expected_decimals(),
            )
        }
    }
    pub fn terms_digest(&self) -> Hash {
        self.recovery.terms
    }
    pub fn possibly_exposed(&self) -> bool {
        self.recovery.possibly_exposed
    }
    pub fn observed_preimage(&self) -> Option<&ObservedPreimage> {
        self.recovery.observed_secret.as_ref()
    }
    pub fn is_native_eth(&self) -> bool {
        self.recovery.selected.is_native_eth()
    }
    pub fn residual_allowance(&self) -> Result<u128> {
        if self.is_native_eth() {
            return Ok(0);
        }
        let h = self.fresh_head()?;
        self.allowance(h.hash)
    }
    fn withdrawal_class(&self, h: Hash) -> Result<FeeClass> {
        if !self.recovery.selected.is_native_eth() {
            return Err(cec_swap_core::Error::Terms);
        }
        let r = self.record(h)?;
        let (beneficiary, class) = match r.state {
            2 => (self.external.recipient, FeeClass::Withdrawal),
            3 => (self.external.funder, FeeClass::Refund),
            _ => return Err(cec_swap_core::Error::State),
        };
        let expected_class = if self.recovery.role == nam::Role::NativeContributor {
            FeeClass::Withdrawal
        } else {
            FeeClass::Refund
        };
        if class != expected_class
            || self.recovery.signer != beneficiary
            || native_eth::contract_number(
                &self.rpc,
                &self.recovery.selected.eth_identity(),
                "credits(bytes32)",
                &[self.id()],
                h,
            )? != self.external.amount
        {
            return Err(cec_swap_core::Error::Signer);
        }
        native_eth::accounting_at(&self.rpc, &self.recovery.selected.eth_identity(), h)?;
        Ok(class)
    }
    fn ceiling(&self, c: FeeClass) -> u128 {
        match c {
            FeeClass::Funding => self.terms.fees.external_funding.ceiling,
            FeeClass::Claim => self.terms.fees.external_claim.ceiling,
            FeeClass::Refund => self.terms.fees.external_refund.ceiling,
            FeeClass::Withdrawal => self.terms.fees.external_withdrawal.ceiling,
        }
    }
    pub fn accounting(&self, class: FeeClass) -> Result<Accounting> {
        accounting(&self.recovery.attempts, class, self.ceiling(class))
    }
    fn check_budget_and_balance(&self, attempts: &[Attempt]) -> Result<()> {
        for class in [
            FeeClass::Funding,
            FeeClass::Claim,
            FeeClass::Refund,
            FeeClass::Withdrawal,
        ] {
            let a = accounting(attempts, class, self.ceiling(class))?;
            if a.actual_paid
                .checked_add(a.unresolved_reserved)
                .ok_or(cec_swap_core::Error::Fee)?
                > a.ceiling
            {
                return Err(cec_swap_core::Error::Fee);
            }
        }
        let balance = quantity(&self.call(
            "eth_getBalance",
            json!([hx(&self.recovery.signer), "latest"]),
        )?)?;
        let reserved = [
            FeeClass::Funding,
            FeeClass::Claim,
            FeeClass::Refund,
            FeeClass::Withdrawal,
        ]
        .into_iter()
        .try_fold(self.recovery.emergency_reserve, |sum, c| {
            sum.checked_add(accounting(attempts, c, self.ceiling(c))?.unresolved_reserved)
                .ok_or(cec_swap_core::Error::Fee)
        })?;
        let mut nonce_values: BTreeMap<u64, u128> = BTreeMap::new();
        for a in attempts {
            if !attempts
                .iter()
                .any(|other| other.plan.nonce == a.plan.nonce && other.charge.is_some())
            {
                nonce_values
                    .entry(a.plan.nonce)
                    .and_modify(|v| *v = (*v).max(a.plan.value))
                    .or_insert(a.plan.value);
            }
        }
        let mut reserved = nonce_values.values().try_fold(reserved, |sum, v| {
            sum.checked_add(*v).ok_or(cec_swap_core::Error::Fee)
        })?;
        if self.recovery.selected.is_native_eth() {
            let completion = if self.recovery.role == nam::Role::NativeContributor {
                FeeClass::Withdrawal
            } else {
                FeeClass::Refund
            };
            let a = accounting(attempts, completion, self.ceiling(completion))?;
            // Signed completion pool is retained beyond the current gas reservation.
            reserved = reserved
                .checked_add(
                    a.ceiling
                        .saturating_sub(a.actual_paid)
                        .saturating_sub(a.unresolved_reserved),
                )
                .ok_or(cec_swap_core::Error::Fee)?;
        }
        if balance < reserved {
            return Err(cec_swap_core::Error::Fee);
        }
        Ok(())
    }
    pub fn track_funding(&mut self, transaction: Hash) -> Result<CheckedExternalFunding> {
        let head = self.fresh_head()?;
        let funding = self.verify_funding(transaction, &head, self.latest_now()?)?;
        self.verify_backing(&head)?;
        self.verify_fund_transaction(transaction)?;
        self.recovery.funding = Some(transaction);
        self.commit()?;
        Ok(CheckedExternalFunding {
            terms: self.recovery.terms,
            funding,
        })
    }
    fn verify_fund_transaction(&self, transaction: Hash) -> Result<()> {
        let tx = self.call("eth_getTransactionByHash", json!([hx(&transaction)]))?;
        if hh(&tx["hash"])? != transaction
            || bytes(&tx["from"])? != self.external.funder
            || bytes(&tx["to"])? != self.recovery.selected.escrow
            || bytes(&tx["input"])? != self.fund_calldata()
            || quantity(&tx["value"])? != self.funding_value()
        {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(())
    }
    fn verify_backing(&self, head: &Header) -> Result<()> {
        if self.recovery.selected.is_native_eth() {
            let a = native_eth::accounting_at(
                &self.rpc,
                &self.recovery.selected.eth_identity(),
                head.hash,
            )?;
            if a.active_liabilities < self.external.amount {
                return Err(cec_swap_core::Error::Observation);
            }
            return Ok(());
        }
        let liabilities=bytes(&self.call("eth_call",json!([{"to":hx(&self.recovery.selected.escrow),"data":hx(&calldata("liabilities()",&[]))},at(head.hash)]))?)?;
        if liabilities.len() != 32 || liabilities[..16] != [0; 16] {
            return Err(cec_swap_core::Error::Observation);
        }
        let liabilities = u128::from_be_bytes(
            liabilities[16..]
                .try_into()
                .map_err(|_| cec_swap_core::Error::Observation)?,
        );
        let balance = self.token_uint(
            "balanceOf(address)",
            &[addr(self.recovery.selected.escrow)],
            head.hash,
        )?;
        if liabilities < self.external.amount || balance < liabilities {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(())
    }
    fn check_reveal(&self) -> Result<()> {
        let tx = self
            .recovery
            .funding
            .ok_or(cec_swap_core::Error::Observation)?;
        let head = self.fresh_head()?;
        self.verify_funding(tx, &head, self.latest_now()?)?;
        self.verify_backing(&head)?;
        self.verify_fund_transaction(tx)?;
        if self.rpc.canonical_header(head.number).map_err(err)? != head {
            return Err(cec_swap_core::Error::Observation);
        }
        self.check_external_clock(&head, now()?)?;
        self.approval
            .check_new_reveal(self.approval.intent(), self.latest_now()?)
    }
    fn guard(&self, action: ExternalAction, native: Option<&NativeFunding<'_>>) -> Result<()> {
        self.journal.check_current()?;
        if self.recovery.selected.is_native_eth()
            && matches!(
                action,
                ExternalAction::ResetAllowance
                    | ExternalAction::Approve
                    | ExternalAction::RevokeAllowance
            )
        {
            return Err(cec_swap_core::Error::Terms);
        }
        if !self
            .rpc
            .code(self.recovery.signer, self.checked_head()?.hash)
            .map_err(err)?
            .is_empty()
        {
            return Err(cec_swap_core::Error::Signer);
        }
        if action != ExternalAction::Claim {
            let head = if matches!(
                action,
                ExternalAction::Refund | ExternalAction::RevokeAllowance | ExternalAction::Withdraw
            ) {
                self.checked_head()?
            } else {
                self.fresh_head()?
            };
            match action {
                ExternalAction::Fund => {
                    if self.allowance(head.hash)? != self.external.amount
                        || (!self.recovery.selected.is_native_eth()
                            && self.token_uint(
                                "balanceOf(address)",
                                &[addr(self.external.funder)],
                                head.hash,
                            )? < self.external.amount)
                        || self.record(head.hash)?.state != 0
                    {
                        return Err(cec_swap_core::Error::State);
                    }
                    self.external
                        .validate(self.recovery.selected.escrow, head.timestamp)
                        .map_err(err)?;
                }
                ExternalAction::Approve => {
                    if self.allowance(head.hash)? != 0 {
                        return Err(cec_swap_core::Error::State);
                    }
                }
                ExternalAction::ResetAllowance | ExternalAction::RevokeAllowance => {
                    if self.allowance(head.hash)? == 0 {
                        return Err(cec_swap_core::Error::State);
                    }
                }
                ExternalAction::Refund => {
                    let r = self.record(head.hash)?;
                    if r.state != 1
                        || r.terms != self.external
                        || head.timestamp < self.external.refund_at
                    {
                        return Err(cec_swap_core::Error::State);
                    }
                }
                ExternalAction::Withdraw => {
                    self.withdrawal_class(head.hash)?;
                }
                ExternalAction::Claim => unreachable!(),
            }
            if self.rpc.canonical_header(head.number).map_err(err)? != head {
                return Err(cec_swap_core::Error::Observation);
            }
            if action.needs_native() {
                self.check_external_clock(&head, now()?)?;
            }
        }
        if action.needs_native() {
            let permit = native.ok_or(cec_swap_core::Error::State)?;
            permit.check_funding_time(self.recovery.terms)?;
            self.approval
                .check_new_funding(self.approval.intent(), now()?)?;
        }
        if action == ExternalAction::Claim {
            if !self.recovery.possibly_exposed {
                return Err(cec_swap_core::Error::State);
            }
            self.check_reveal()?;
        }
        // Earlier journaled receipts are observations, not a permanent fee
        // discount. Reprice removed receipts as unresolved at this boundary.
        let head = self.checked_head()?;
        let mut live = self.recovery.attempts.clone();
        for attempt in &mut live {
            attempt.charge = self.canonical_charge(attempt, &head)?;
        }
        self.check_budget_and_balance(&live)?;
        if self.rpc.canonical_header(head.number).map_err(err)? != head {
            return Err(cec_swap_core::Error::Observation);
        }
        self.journal.check_current()?;
        if action.needs_native() {
            native
                .ok_or(cec_swap_core::Error::State)?
                .check_funding_time(self.recovery.terms)?;
            self.approval
                .check_new_funding(self.approval.intent(), self.latest_now()?)?;
        }
        if action.needs_native() || action == ExternalAction::Claim {
            self.check_external_clock(&head, now()?)?;
        }
        if action == ExternalAction::Claim {
            self.approval
                .check_new_reveal(self.approval.intent(), self.latest_now()?)?;
        }
        Ok(())
    }
    /// Plans contain private calldata only in encrypted owner state. Fixed gas
    /// avoids handing a preimage to an estimator before durable exposure.
    pub fn prepare(
        &mut self,
        action: ExternalAction,
        gas: u64,
        max_fee: u128,
        priority_fee: u128,
        native: Option<&NativeFunding<'_>>,
        secret: Option<&[u8; 32]>,
    ) -> Result<Hash> {
        self.reconcile()?;
        let head = if matches!(
            action,
            ExternalAction::Refund | ExternalAction::RevokeAllowance | ExternalAction::Withdraw
        ) {
            self.checked_head()?
        } else {
            self.fresh_head()?
        };
        if self.recovery.selected.is_native_eth()
            && matches!(
                action,
                ExternalAction::ResetAllowance
                    | ExternalAction::Approve
                    | ExternalAction::RevokeAllowance
            )
        {
            return Err(cec_swap_core::Error::Terms);
        }
        let class = if action == ExternalAction::Withdraw {
            self.withdrawal_class(head.hash)?
        } else {
            action.class()
        };
        if (matches!(class, FeeClass::Claim | FeeClass::Withdrawal))
            != (self.recovery.role == nam::Role::NativeContributor)
            || (action != ExternalAction::Claim && secret.is_some())
        {
            return Err(cec_swap_core::Error::Signer);
        }
        if action.needs_native() {
            native
                .ok_or(cec_swap_core::Error::State)?
                .check_funding_time(self.recovery.terms)?;
            self.approval
                .check_new_funding(self.approval.intent(), now()?)?;
        }
        let escrow = self.recovery.selected.escrow;
        let allowance = self.allowance(head.hash)?;
        let (to, input) = match action {
            ExternalAction::ResetAllowance => {
                if allowance == 0 || allowance == self.external.amount {
                    return Err(cec_swap_core::Error::State);
                }
                (
                    self.recovery.selected.token,
                    calldata("approve(address,uint256)", &[addr(escrow), word(0)]),
                )
            }
            ExternalAction::Approve => {
                if allowance != 0 {
                    return Err(cec_swap_core::Error::State);
                }
                (
                    self.recovery.selected.token,
                    calldata(
                        "approve(address,uint256)",
                        &[addr(escrow), word(self.external.amount)],
                    ),
                )
            }
            ExternalAction::RevokeAllowance => {
                if allowance == 0 {
                    return Err(cec_swap_core::Error::State);
                }
                (
                    self.recovery.selected.token,
                    calldata("approve(address,uint256)", &[addr(escrow), word(0)]),
                )
            }
            ExternalAction::Fund => {
                if allowance != self.external.amount
                    || (!self.recovery.selected.is_native_eth()
                        && self.token_uint(
                            "balanceOf(address)",
                            &[addr(self.external.funder)],
                            head.hash,
                        )? < self.external.amount)
                    || self.record(head.hash)?.state != 0
                {
                    return Err(cec_swap_core::Error::State);
                }
                self.external
                    .validate(escrow, head.timestamp)
                    .map_err(err)?;
                (escrow, self.fund_calldata())
            }
            ExternalAction::Claim => {
                let s = secret.ok_or(cec_swap_core::Error::State)?;
                if hash_secret(s).map_err(err)? != self.external.hashlock {
                    return Err(cec_swap_core::Error::Terms);
                }
                self.check_reveal()?;
                (escrow, claim_calldata(self.id(), s).map_err(err)?)
            }
            ExternalAction::Withdraw => {
                self.withdrawal_class(head.hash)?;
                (escrow, calldata("withdraw(bytes32)", &[self.id()]))
            }
            ExternalAction::Refund => {
                let record = self.record(head.hash)?;
                if record.state != 1
                    || record.terms != self.external
                    || head.timestamp < self.external.refund_at
                {
                    return Err(cec_swap_core::Error::State);
                }
                (escrow, refund_calldata(self.id()))
            }
        };
        let nonce = quantity(&self.call(
            "eth_getTransactionCount",
            json!([hx(&self.recovery.signer), "pending"]),
        )?)?;
        if nonce > u64::MAX as u128 {
            return Err(cec_swap_core::Error::State);
        }
        let nonce = nonce as u64;
        // Only one economic action can occupy a nonce; an unresolved original
        // cannot be displaced by a freshly prepared alternative after restart.
        let expected = self
            .recovery
            .attempts
            .iter()
            .map(|a| a.plan.nonce)
            .max()
            .map_or(self.recovery.initial_nonce, |n| n.saturating_add(1));
        if nonce != expected || self.recovery.attempts.iter().any(|a| a.charge.is_none()) {
            return Err(cec_swap_core::Error::State);
        }
        let plan = TransactionPlan {
            chain: LOCAL_CHAIN,
            signer: self.recovery.signer,
            to,
            value: if action == ExternalAction::Fund {
                self.funding_value()
            } else {
                0
            },
            nonce,
            calldata_digest: hash(&input),
            gas,
            max_fee,
            priority_fee,
            l1_fee_cap: 0,
        };
        plan.maximum_cost().map_err(err)?;
        let id = hash(
            &serde_json::to_vec(&(
                b"CEC-NAM-BASE-ATTEMPT-v1".as_slice(),
                self.recovery.terms,
                action,
                &plan,
            ))
            .map_err(|_| cec_swap_core::Error::State)?,
        );
        if self.recovery.attempts.iter().any(|a| a.id == id) {
            return Err(cec_swap_core::Error::State);
        }
        let attempt = Attempt {
            id,
            action,
            fee_class: class,
            plan,
            input,
            signed: None,
            charge: None,
            replacement_of: None,
            dispatch_attempted: false,
        };
        let mut proposed = self.recovery.attempts.clone();
        proposed.push(attempt.clone());
        self.check_budget_and_balance(&proposed)?;
        if action == ExternalAction::Claim {
            self.recovery.possibly_exposed = true;
        }
        self.recovery.attempts.push(attempt);
        self.commit()?; // durable original intent AND possible exposure before signer/RPC
        self.guard(action, native)?;
        Ok(id)
    }
    /// Same nonce, exact original calldata/value/gas/payees; full replacement
    /// history remains retained. A fee bump reserves max(candidates), not sum.
    pub fn prepare_replacement(
        &mut self,
        original: Hash,
        max_fee: u128,
        priority_fee: u128,
        native: Option<&NativeFunding<'_>>,
    ) -> Result<Hash> {
        self.reconcile()?;
        let previous = self.attempt(original)?.clone();
        if previous.charge.is_some()
            || previous.signed.is_none()
            || max_fee <= previous.plan.max_fee
            || priority_fee <= previous.plan.priority_fee
        {
            return Err(cec_swap_core::Error::Fee);
        }
        let bump = |n: u128| {
            n.checked_mul(11000)
                .and_then(|v| v.checked_add(9999))
                .map(|v| v / 10000)
                .ok_or(cec_swap_core::Error::Fee)
        };
        if max_fee < bump(previous.plan.max_fee)?
            || priority_fee < bump(previous.plan.priority_fee)?
        {
            return Err(cec_swap_core::Error::Fee);
        }
        let mut replacement = previous;
        replacement.plan.max_fee = max_fee;
        replacement.plan.priority_fee = priority_fee;
        replacement.charge = None;
        replacement.signed = None;
        replacement.dispatch_attempted = false;
        replacement.replacement_of = Some(original);
        replacement.id = hash(
            &serde_json::to_vec(&(
                b"CEC-NAM-BASE-REPLACEMENT-v1".as_slice(),
                original,
                &replacement.plan,
            ))
            .map_err(|_| cec_swap_core::Error::State)?,
        );
        if self
            .recovery
            .attempts
            .iter()
            .any(|a| a.id == replacement.id)
        {
            return Err(cec_swap_core::Error::State);
        }
        self.guard(replacement.action, native)?;
        let mut proposed = self.recovery.attempts.clone();
        proposed.push(replacement.clone());
        self.check_budget_and_balance(&proposed)?;
        let id = replacement.id;
        self.recovery.attempts.push(replacement);
        self.commit()?;
        self.guard(self.attempt(id)?.action, native)?;
        Ok(id)
    }
    fn attempt(&self, id: Hash) -> Result<&Attempt> {
        self.recovery
            .attempts
            .iter()
            .find(|a| a.id == id)
            .ok_or(cec_swap_core::Error::Intent)
    }
    /// Signs exactly the already journaled original. Returning a transaction hash
    /// does not imply transmission, inclusion or payment.
    pub fn sign_original(
        &mut self,
        id: Hash,
        key: &[u8; 32],
        native: Option<&NativeFunding<'_>>,
    ) -> Result<Hash> {
        self.reconcile()?;
        let a = self.attempt(id)?.clone();
        if a.charge.is_some() {
            return Ok(code_hash(
                a.signed.as_ref().ok_or(cec_swap_core::Error::State)?,
            ));
        }
        self.check_budget_and_balance(&self.recovery.attempts)?;
        self.guard(a.action, native)?;
        if let Some(raw) = a.signed {
            transaction::verify_signed(&raw, &a.plan, &a.input).map_err(err)?;
            return Ok(code_hash(&raw));
        }
        let raw = transaction::sign_local(&a.plan, &a.input, key).map_err(err)?;
        let tx = code_hash(&raw);
        self.recovery
            .attempts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or(cec_swap_core::Error::Intent)?
            .signed = Some(raw);
        self.commit()?;
        self.guard(a.action, native)?;
        Ok(tx)
    }
    /// Explicit original submission only. Query after a lost reply; this method
    /// never selects another nonce or silently retries a missing transaction.
    pub fn submit_original(
        &mut self,
        id: Hash,
        native: Option<&NativeFunding<'_>>,
    ) -> Result<Hash> {
        self.reconcile()?;
        let a = self.attempt(id)?.clone();
        let raw = a.signed.as_ref().ok_or(cec_swap_core::Error::State)?;
        transaction::verify_signed(raw, &a.plan, &a.input).map_err(err)?;
        let tx = code_hash(raw);
        if a.charge.is_some() {
            return Ok(tx);
        }
        // A prior possible body write is reconciled through query_original;
        // only an explicitly selected continuation can retransmit exact bytes.
        if a.dispatch_attempted {
            return Err(cec_swap_core::Error::State);
        }
        self.check_budget_and_balance(&self.recovery.attempts)?;
        self.guard(a.action, native)?;
        self.recovery
            .attempts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or(cec_swap_core::Error::Intent)?
            .dispatch_attempted = true;
        self.commit()?;
        let response = self
            .rpc
            .call_with_guard("eth_sendRawTransaction", json!([hx(raw)]), || {
                self.guard(a.action, native).is_ok()
            })
            .map_err(err)?;
        if hh(&response)? != tx {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(tx)
    }
    /// Owner-selected same-original continuation, never a new economic attempt.
    /// A canonical receipt closes dispatch; UNKNOWN keeps its reservation.
    pub fn continue_original(
        &mut self,
        id: Hash,
        native: Option<&NativeFunding<'_>>,
    ) -> Result<Hash> {
        if self.query_original(id)?.is_some() {
            let a = self.attempt(id)?;
            return Ok(code_hash(
                a.signed.as_ref().ok_or(cec_swap_core::Error::State)?,
            ));
        }
        let a = self.attempt(id)?.clone();
        if !a.dispatch_attempted {
            return self.submit_original(id, native);
        }
        let raw = a.signed.as_ref().ok_or(cec_swap_core::Error::State)?;
        let tx = code_hash(raw);
        let pending = self.call("eth_getTransactionByHash", json!([hx(&tx)]))?;
        if !pending.is_null() {
            self.verify_observed_transaction(&pending, &a, tx)?;
            return Ok(tx);
        }
        // Nonce cannot be borrowed by any other operation. Preserve original
        // fees and body; uncertain fee changes need prepare_replacement.
        self.check_budget_and_balance(&self.recovery.attempts)?;
        self.guard(a.action, native)?;
        let response = self
            .rpc
            .call_with_guard("eth_sendRawTransaction", json!([hx(raw)]), || {
                self.guard(a.action, native).is_ok()
            })
            .map_err(err)?;
        if hh(&response)? != tx {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(tx)
    }
    fn verify_observed_transaction(&self, tx: &Value, a: &Attempt, id: Hash) -> Result<()> {
        if hh(&tx["hash"])? != id
            || bytes(&tx["from"])? != a.plan.signer
            || bytes(&tx["to"])? != a.plan.to
            || bytes(&tx["input"])? != a.input
            || quantity(&tx["nonce"])? != a.plan.nonce as u128
            || quantity(&tx["value"])? != a.plan.value
            || quantity(&tx["gas"])? != a.plan.gas as u128
            || quantity(&tx["maxFeePerGas"])? != a.plan.max_fee
            || quantity(&tx["maxPriorityFeePerGas"])? != a.plan.priority_fee
            || quantity(&tx["chainId"])? != LOCAL_CHAIN as u128
            || quantity(&tx["type"])? != 2
        {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(())
    }
    fn canonical_charge(&self, a: &Attempt, head: &Header) -> Result<Option<CanonicalCharge>> {
        let Some(raw) = &a.signed else {
            return Ok(None);
        };
        transaction::verify_signed(raw, &a.plan, &a.input).map_err(err)?;
        let tx = code_hash(raw);
        let receipt = self.call("eth_getTransactionReceipt", json!([hx(&tx)]))?;
        if receipt.is_null() {
            return Ok(None);
        }
        let block = self.rpc.header(hh(&receipt["blockHash"])?).map_err(err)?;
        if self.rpc.canonical_header(block.number).map_err(err)? != block {
            return Ok(None);
        }
        if block.number > head.number
            || head.number - block.number > self.recovery.selected.maximum_ancestry
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let mut cursor = head.clone();
        while cursor.number > block.number {
            let parent = self.rpc.header(cursor.parent).map_err(err)?;
            if parent.hash != cursor.parent
                || parent.number.checked_add(1) != Some(cursor.number)
                || parent.timestamp > cursor.timestamp
            {
                return Err(cec_swap_core::Error::Observation);
            }
            cursor = parent;
        }
        if cursor != block
            || hh(&receipt["transactionHash"])? != tx
            || quantity(&receipt["blockNumber"])? != block.number as u128
            || bytes(&receipt["from"])? != a.plan.signer
            || bytes(&receipt["to"])? != a.plan.to
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let observed = self.call("eth_getTransactionByHash", json!([hx(&tx)]))?;
        self.verify_observed_transaction(&observed, a, tx)?;
        if hh(&observed["blockHash"])? != block.hash {
            return Err(cec_swap_core::Error::Observation);
        }
        let status = quantity(&receipt["status"])?;
        let gas = quantity(&receipt["gasUsed"])?;
        let price = quantity(&receipt["effectiveGasPrice"])?;
        if status > 1
            || gas > a.plan.gas as u128
            || price > a.plan.max_fee
            || receipt.get("l1Fee").is_some_and(|v| quantity(v) != Ok(0))
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let paid = gas.checked_mul(price).ok_or(cec_swap_core::Error::Fee)?;
        Ok(Some(CanonicalCharge {
            transaction: tx,
            block,
            success: status == 1,
            gas_used: gas as u64,
            effective_gas_price: price,
            paid,
        }))
    }
    pub fn query_original(&mut self, id: Hash) -> Result<Option<CanonicalCharge>> {
        self.reconcile()?;
        Ok(self.attempt(id)?.charge.clone())
    }
    /// Receipt removal restores the whole nonce group's maximum reservation.
    /// An RPC/verification failure refuses action, retaining prior durable state.
    pub fn reconcile(&mut self) -> Result<()> {
        self.journal.check_current()?;
        let head = self.rpc.finalized().map_err(err)?;
        if self.rpc.canonical_header(0).map_err(err)?.hash != self.recovery.selected.genesis {
            return Err(cec_swap_core::Error::Observation);
        }
        let mut proposed = self.recovery.attempts.clone();
        for a in &mut proposed {
            a.charge = self.canonical_charge(a, &head)?;
        }
        for class in [
            FeeClass::Funding,
            FeeClass::Claim,
            FeeClass::Refund,
            FeeClass::Withdrawal,
        ] {
            let _ = accounting(&proposed, class, self.ceiling(class))?;
        }
        self.recovery.attempts = proposed;
        self.commit()
    }
    /// Independent scan runs before identity refusal. A code change, revert or
    /// reorg must not erase public knowledge required for protective native Claim.
    pub fn scan_preimages(&mut self) -> Result<Option<ObservedPreimage>> {
        self.journal.check_current()?;
        if self.rpc.canonical_header(0).map_err(err)?.hash != self.recovery.selected.genesis {
            return Err(cec_swap_core::Error::Observation);
        }
        let head = self.rpc.finalized().map_err(err)?;
        if head.number < self.recovery.scan_start
            || head.number - self.recovery.scan_start > self.recovery.selected.maximum_ancestry
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let prefix = calldata("claim(bytes32,bytes32)", &[self.id()]);
        for number in self.recovery.scan_start..=head.number {
            let block = self.call(
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), true]),
            )?;
            self.scan_block(&block, &prefix, Some(hh(&block["hash"])?))?;
        }
        let pending = self.call("eth_getBlockByNumber", json!(["pending", true]))?;
        if !pending.is_null() {
            self.scan_block(&pending, &prefix, None)?;
        }
        self.commit()?;
        Ok(self.recovery.observed_secret.clone())
    }
    fn scan_block(&mut self, block: &Value, prefix: &[u8], block_hash: Option<Hash>) -> Result<()> {
        let transactions = block["transactions"]
            .as_array()
            .ok_or(cec_swap_core::Error::Observation)?;
        if transactions.len() > 4096 {
            return Err(cec_swap_core::Error::Limit);
        }
        for tx in transactions {
            if bytes(&tx["to"]).ok().as_deref() != Some(self.recovery.selected.escrow.as_slice()) {
                continue;
            }
            let input = bytes(&tx["input"])?;
            if input.len() == 68
                && input[..36] == *prefix
                && hash_secret(&input[36..]).map_err(err)? == self.external.hashlock
            {
                self.recovery.observed_secret = Some(ObservedPreimage {
                    secret: input[36..]
                        .try_into()
                        .map_err(|_| cec_swap_core::Error::Observation)?,
                    transaction: hh(&tx["hash"])?,
                    calldata_digest: hash(&input),
                    observed_block: block_hash,
                });
                self.recovery.possibly_exposed = true;
                // Knowledge is irreversible. Retain it before any later block
                // or pending RPC can fail, even if this whole scan cannot finish.
                self.commit()?;
            }
        }
        Ok(())
    }
    /// Discover original exact funding from independently fetched canonical
    /// transaction bodies. track_funding still verifies receipt/event/backing.
    pub fn discover_funding(&mut self) -> Result<CheckedExternalFunding> {
        let tx = if let Some(tx) = self.recovery.funding {
            tx
        } else {
            let head = self.fresh_head()?;
            self.find_funding(&head)?
        };
        self.track_funding(tx)
    }
    fn find_funding(&self, head: &Header) -> Result<Hash> {
        if head.number < self.recovery.scan_start
            || head.number - self.recovery.scan_start > self.recovery.selected.maximum_ancestry
        {
            return Err(cec_swap_core::Error::Limit);
        }
        let mut found = None;
        for n in self.recovery.scan_start..=head.number {
            let b = self.call("eth_getBlockByNumber", json!([format!("0x{n:x}"), true]))?;
            let txs = b["transactions"]
                .as_array()
                .ok_or(cec_swap_core::Error::Observation)?;
            if txs.len() > 4096 {
                return Err(cec_swap_core::Error::Limit);
            }
            for tx in txs {
                if bytes(&tx["to"]).ok().as_deref()
                    == Some(self.recovery.selected.escrow.as_slice())
                    && bytes(&tx["from"]).ok().as_deref() == Some(self.external.funder.as_slice())
                    && bytes(&tx["input"]).ok().as_deref() == Some(self.fund_calldata().as_slice())
                {
                    let id = hh(&tx["hash"])?;
                    if self.rpc.receipt(id).map_err(err)?.success {
                        if found.replace(id).is_some() {
                            return Err(cec_swap_core::Error::Observation);
                        }
                    }
                }
            }
        }
        found.ok_or(cec_swap_core::Error::Observation)
    }
    pub fn requires_native(&self, id: Hash) -> Result<bool> {
        Ok(self.attempt(id)?.action.needs_native())
    }
    pub fn attempt_ids(&self) -> Vec<Hash> {
        self.recovery.attempts.iter().map(|a| a.id).collect()
    }
}

/// Diagnostic branches at one selected canonical EVM cut. These never grant
/// native maturity, financial dispatch, or a promise that both sides can refund.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ExternalAbortState {
    Absent,
    FundedWithoutLocallyKnownExposure,
    ExposedRequiresProtectiveResolution,
    Claimed,
    Refunded,
    /// ETH resolution created beneficiary credit; this does not assert delivery.
    ClaimCredit,
    RefundCredit,
}
#[derive(Clone, Debug, Serialize)]
pub struct ExternalAbortObservation {
    pub terms: Hash,
    pub head: Header,
    pub state: ExternalAbortState,
    pub locally_known_exposure: bool,
    pub refund_at: u64,
    pub refund_mature: bool,
}
impl LocalNamAdapter {
    pub fn observe_abort(&mut self) -> Result<ExternalAbortObservation> {
        // Retain irreversible public knowledge before later refusal/RPC errors.
        self.scan_preimages()?;
        self.reconcile()?;
        if self
            .recovery
            .attempts
            .iter()
            .any(|a| a.dispatch_attempted && a.charge.is_none())
        {
            return Err(cec_swap_core::Error::Observation);
        }
        // A matching public pending Fund is UNKNOWN, even for the other
        // participant whose journal does not contain the sender's attempt.
        let pending = self.call("eth_getBlockByNumber", json!(["pending", true]))?;
        if let Some(transactions) = pending["transactions"].as_array() {
            if transactions.len() > 4096 {
                return Err(cec_swap_core::Error::Limit);
            }
            for tx in transactions {
                if bytes(&tx["to"]).ok().as_deref()
                    == Some(self.recovery.selected.escrow.as_slice())
                    && bytes(&tx["from"]).ok().as_deref() == Some(self.external.funder.as_slice())
                    && bytes(&tx["input"]).ok().as_deref() == Some(self.fund_calldata().as_slice())
                {
                    return Err(cec_swap_core::Error::Observation);
                }
            }
        } else if !pending.is_null() {
            return Err(cec_swap_core::Error::Observation);
        }
        let head = self.checked_head()?;
        let record = self.record(head.hash)?;
        if record.state != 0 && record.terms != self.external {
            return Err(cec_swap_core::Error::Observation);
        }
        let known = self.recovery.possibly_exposed || self.recovery.observed_secret.is_some();
        let state = match record.state {
            0 => {
                if known {
                    ExternalAbortState::ExposedRequiresProtectiveResolution
                } else {
                    ExternalAbortState::Absent
                }
            }
            1 => {
                let tx = match self.recovery.funding {
                    Some(tx) => tx,
                    None => self.find_funding(&head)?,
                };
                // This is a canonical-state diagnostic, not a new-exposure
                // freshness certificate. Actual signed EVMtime owns maturity.
                self.verify_funding(tx, &head, head.timestamp)?;
                self.verify_fund_transaction(tx)?;
                self.verify_backing(&head)?;
                self.recovery.funding = Some(tx);
                self.commit()?;
                if known {
                    ExternalAbortState::ExposedRequiresProtectiveResolution
                } else {
                    ExternalAbortState::FundedWithoutLocallyKnownExposure
                }
            }
            2 => {
                if self.is_native_eth() {
                    ExternalAbortState::ClaimCredit
                } else {
                    ExternalAbortState::Claimed
                }
            }
            3 => {
                if self.is_native_eth() {
                    ExternalAbortState::RefundCredit
                } else {
                    ExternalAbortState::Refunded
                }
            }
            _ => return Err(cec_swap_core::Error::Observation),
        };
        if self.rpc.canonical_header(head.number).map_err(err)? != head {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(ExternalAbortObservation {
            terms: self.recovery.terms,
            state,
            locally_known_exposure: known,
            refund_at: self.external.refund_at,
            refund_mature: head.timestamp >= self.external.refund_at,
            head,
        })
    }
}

fn accounting(attempts: &[Attempt], class: FeeClass, ceiling: u128) -> Result<Accounting> {
    let mut groups: BTreeMap<u64, Vec<&Attempt>> = BTreeMap::new();
    for a in attempts {
        groups.entry(a.plan.nonce).or_default().push(a);
    }
    let mut paid = 0u128;
    let mut reserved = 0u128;
    for candidates in groups.values() {
        if candidates
            .iter()
            .any(|a| a.fee_class != candidates[0].fee_class)
        {
            return Err(cec_swap_core::Error::State);
        }
        if candidates[0].fee_class != class {
            continue;
        }
        let charges: Vec<_> = candidates
            .iter()
            .filter_map(|a| a.charge.as_ref())
            .collect();
        if charges.len() > 1 {
            return Err(cec_swap_core::Error::Observation);
        }
        if let Some(charge) = charges.first() {
            paid = paid
                .checked_add(charge.paid)
                .ok_or(cec_swap_core::Error::Fee)?;
        } else {
            let maximum = candidates.iter().try_fold(0u128, |max, a| {
                Ok::<_, cec_swap_core::Error>(
                    max.max(
                        (a.plan.gas as u128)
                            .checked_mul(a.plan.max_fee)
                            .ok_or(cec_swap_core::Error::Fee)?,
                    ),
                )
            })?;
            reserved = reserved
                .checked_add(maximum)
                .ok_or(cec_swap_core::Error::Fee)?;
        }
    }
    Ok(Accounting {
        class,
        actual_paid: paid,
        unresolved_reserved: reserved,
        ceiling,
    })
}

/// Deterministic time for an explicitly authless, non-admitted signed component.
/// No serialized clock or original local grant can construct this test seam.
#[cfg(feature = "local-fault-tests")]
#[derive(Clone)]
pub struct ComponentClock {
    native: nam::NativeContext,
    descriptor: Hash,
    sample: std::sync::Arc<std::sync::Mutex<(u64, std::time::Duration)>>,
}
#[cfg(feature = "local-fault-tests")]
impl ComponentClock {
    pub fn new(view: &cec_abci::incremental::VerifiedIncremental, wall: u64) -> Result<Self> {
        view.selected_native_anchor()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        let d = view.network_descriptor();
        if !d.swaps_freshness_component() || d.network_admission_allowed() {
            return Err(cec_swap_core::Error::Terms);
        }
        let n = d.nam_context();
        let native = nam::NativeContext {
            nam: nam::NamContext {
                bootstrap: n.bootstrap,
                genesis: n.genesis,
                proof: n.proof,
                policy: n.policy,
            },
            network: d.network_id(),
            configuration: d.configuration_id(),
            suite: 1,
            profile: d.profile_id(),
            engine_genesis: d.native_genesis_sha().ok_or(cec_swap_core::Error::Terms)?,
        };
        Ok(Self {
            native,
            descriptor: hash(d.bytes()),
            sample: std::sync::Arc::new(std::sync::Mutex::new((wall, std::time::Duration::ZERO))),
        })
    }
    pub fn advance_seconds(&self, seconds: u64) -> Result<()> {
        let mut sample = self
            .sample
            .lock()
            .map_err(|_| cec_swap_core::Error::State)?;
        let wall = sample
            .0
            .checked_add(seconds)
            .ok_or(cec_swap_core::Error::Deadline)?;
        let elapsed = sample
            .1
            .checked_add(std::time::Duration::from_secs(seconds))
            .ok_or(cec_swap_core::Error::Deadline)?;
        *sample = (wall, elapsed);
        Ok(())
    }
    pub fn sample(&self) -> Result<(u64, std::time::Duration)> {
        self.sample
            .lock()
            .map(|sample| *sample)
            .map_err(|_| cec_swap_core::Error::State)
    }
    pub fn matches_native(&self, native: &nam::NativeContext) -> bool {
        &self.native == native
    }
    fn check_observed(&self, view: &cec_abci::incremental::ObservedIncremental) -> Result<()> {
        if !view.network_descriptor().swaps_freshness_component()
            || view.network_descriptor().network_admission_allowed()
            || hash(view.network_descriptor().bytes()) != self.descriptor
        {
            return Err(cec_swap_core::Error::Terms);
        }
        view.check_current()
            .map_err(|_| cec_swap_core::Error::Observation)
    }
    fn check_view(&self, view: &cec_abci::incremental::VerifiedIncremental) -> Result<()> {
        if !view.network_descriptor().swaps_freshness_component()
            || view.network_descriptor().network_admission_allowed()
            || hash(view.network_descriptor().bytes()) != self.descriptor
        {
            return Err(cec_swap_core::Error::Terms);
        }
        view.selected_native_anchor()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        Ok(())
    }
}

// Closed adapter: callers cannot implement a source or provide a paid/winner
// verdict. Both variants own genuine authenticated ledger access.
enum FundingProofView<'a> {
    Selected(&'a mut cec_abci::incremental::VerifiedIncremental),
    Observed(&'a mut cec_abci::incremental::ObservedIncremental),
}
macro_rules! funding_view_method {
    ($name:ident, $result:ty $(, $arg:ident: $ty:ty)*) => {
        fn $name(&mut self $(, $arg: $ty)*) -> $result {
            match self {
                Self::Selected(view) => view.$name($($arg),*),
                Self::Observed(view) => view.$name($($arg),*),
            }
        }
    };
}
impl FundingProofView<'_> {
    fn network_descriptor(&self) -> &NetworkDescriptor {
        match self {
            Self::Selected(v) => v.network_descriptor(),
            Self::Observed(v) => v.network_descriptor(),
        }
    }
    fn payment_count(&self) -> u64 {
        match self {
            Self::Selected(v) => v.payment_count(),
            Self::Observed(v) => v.payment_count(),
        }
    }
    fn height(&self) -> u64 {
        match self {
            Self::Selected(v) => v.height(),
            Self::Observed(v) => v.height(),
        }
    }
    fn consensus_time(&self) -> Option<ConsensusTime> {
        match self {
            Self::Selected(v) => v.consensus_time(),
            Self::Observed(v) => v.consensus_time(),
        }
    }
    funding_view_method!(payment, std::result::Result<PublicPaymentRow, cec_abci::observer::ReplayError>, index: u64);
    funding_view_method!(commitment, std::result::Result<Hash, cec_abci::observer::ReplayError>, position: u64);
    funding_view_method!(applied, std::result::Result<Option<(u64,u32)>, cec_abci::observer::ReplayError>, id: &Hash);
}
fn verify_native_funding(
    mut view: FundingProofView<'_>,
    approval: &ApprovedNativeIntent,
    transaction: Hash,
    escrow: cec_nam::note::FieldBytes,
    consumption: cec_nam::note::FieldBytes,
) -> Result<(u64, u64, u64)> {
    let descriptor = view.network_descriptor();
    let intent = approval.intent();
    let bindings = descriptor
        .swap_native_bindings()
        .map_err(|_| cec_swap_core::Error::Terms)?;
    if !descriptor.swaps_enabled()
        || descriptor.nam_context() != &intent.context
        || bindings != intent.native_bindings
        || descriptor.native_genesis_sha().is_none()
    {
        return Err(cec_swap_core::Error::Terms);
    }
    let verifier =
        cec_nam::proof::Verifier::new(descriptor.nam_context().clone(), descriptor.nam_artifacts())
            .map_err(|_| cec_swap_core::Error::Terms)?
            .with_swap_bindings(bindings);
    let mut found = false;
    let mut proof_checks = 0;
    for i in 0..view.payment_count() {
        let row = view
            .payment(i)
            .map_err(|_| cec_swap_core::Error::Observation)?;
        if row.tx != transaction {
            continue;
        }
        if found {
            return Err(cec_swap_core::Error::Observation);
        }
        verifier
            .verify(&row.payment)
            .map_err(|_| cec_swap_core::Error::Observation)?;
        proof_checks += 1;
        let candidate = cec_nam::operation::Candidate::decode(&row.payment)
            .map_err(|_| cec_swap_core::Error::Observation)?;
        let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
            return Err(cec_swap_core::Error::Observation);
        };
        let statement = cec_nam::swap::Statement::decode(statement)
            .map_err(|_| cec_swap_core::Error::Observation)?;
        if statement.branch != cec_nam::swap::Branch::Funding
            || statement.intent
                != intent
                    .commitment()
                    .map_err(|_| cec_swap_core::Error::Terms)?
            || statement.escrow != escrow
            || statement.consumption != consumption
            || candidate
                .identity()
                .map_err(|_| cec_swap_core::Error::Observation)?
                != transaction
            || candidate.body.outputs.first() != Some(&escrow)
            || row.output_positions.first() != Some(&row.first_position)
            || view
                .commitment(row.first_position)
                .map_err(|_| cec_swap_core::Error::Observation)?
                != escrow.bytes()
            || view
                .applied(&transaction)
                .map_err(|_| cec_swap_core::Error::Observation)?
                != Some((row.height, row.index))
        {
            return Err(cec_swap_core::Error::Observation);
        }
        found = true;
    }
    if !found {
        return Err(cec_swap_core::Error::Observation);
    }
    let native_time = view
        .consensus_time()
        .ok_or(cec_swap_core::Error::Observation)?
        .validate()
        .map_err(|_| cec_swap_core::Error::Observation)?
        .seconds as u64;
    Ok((view.height(), native_time, proof_checks))
}

/// Borrowed authenticated native observation. Only real committed proof/history
/// verification constructs it. No serialized receipt, caller Boolean, digest or
/// candidate alone can mint external funding authority.
pub struct NativeFunding<'a> {
    view: std::cell::RefCell<&'a mut cec_abci::incremental::VerifiedIncremental>,
    approval: ApprovedNativeIntent,
    transaction: Hash,
    escrow: cec_nam::note::FieldBytes,
    consumption: cec_nam::note::FieldBytes,
    height: u64,
    native_time: u64,
    observed: u64,
    issued: Instant,
    #[cfg(feature = "local-fault-tests")]
    component_clock: Option<(ComponentClock, std::time::Duration)>,
}
impl<'a> NativeFunding<'a> {
    pub fn verify(
        view: &'a mut cec_abci::incremental::VerifiedIncremental,
        approval: &ApprovedNativeIntent,
        transaction: Hash,
        escrow: cec_nam::note::FieldBytes,
        consumption: cec_nam::note::FieldBytes,
    ) -> Result<Self> {
        Self::verify_inner(
            view,
            approval,
            transaction,
            escrow,
            consumption,
            #[cfg(feature = "local-fault-tests")]
            None,
        )
    }
    #[cfg(feature = "local-fault-tests")]
    pub fn verify_component(
        view: &'a mut cec_abci::incremental::VerifiedIncremental,
        approval: &ApprovedNativeIntent,
        transaction: Hash,
        escrow: cec_nam::note::FieldBytes,
        consumption: cec_nam::note::FieldBytes,
        clock: &ComponentClock,
    ) -> Result<Self> {
        clock.check_view(view)?;
        Self::verify_inner(
            view,
            approval,
            transaction,
            escrow,
            consumption,
            Some(clock.clone()),
        )
    }
    fn verify_inner(
        view: &'a mut cec_abci::incremental::VerifiedIncremental,
        approval: &ApprovedNativeIntent,
        transaction: Hash,
        escrow: cec_nam::note::FieldBytes,
        consumption: cec_nam::note::FieldBytes,
        #[cfg(feature = "local-fault-tests")] clock: Option<ComponentClock>,
    ) -> Result<Self> {
        let (height, native_time, _) = verify_native_funding(
            FundingProofView::Selected(view),
            approval,
            transaction,
            escrow,
            consumption,
        )?;
        let intent = approval.intent();
        // The approval owns exact signed timing; inspect the retained immutable
        // terms through its independently checked private intent connection.
        #[cfg(feature = "local-fault-tests")]
        let component_sample = clock.as_ref().map(ComponentClock::sample).transpose()?;
        let observed = now()?;
        #[cfg(feature = "local-fault-tests")]
        let observed = component_sample.map_or(observed, |sample| sample.0);
        let result = Self {
            view: std::cell::RefCell::new(view),
            approval: approval.clone(),
            transaction,
            escrow,
            consumption,
            height,
            native_time,
            observed,
            issued: Instant::now(),
            #[cfg(feature = "local-fault-tests")]
            component_clock: clock.zip(component_sample.map(|sample| sample.1)),
        };
        result.check_observation_at(intent.terms, ObservationStage::InitialVerification)?;
        Ok(result)
    }
    pub fn terms_digest(&self) -> Hash {
        self.approval.intent().terms
    }
    pub fn transaction(&self) -> Hash {
        self.transaction
    }
    pub fn escrow(&self) -> cec_nam::note::FieldBytes {
        self.escrow
    }
    pub fn consumption(&self) -> cec_nam::note::FieldBytes {
        self.consumption
    }
    pub fn native_time(&self) -> u64 {
        self.native_time
    }
    fn observation(&self, stage: ObservationStage) -> Result<(u64, Option<Hash>)> {
        let mut view = self.view.borrow_mut();
        if view.height() != self.height {
            return Err(cec_swap_core::Error::Observation);
        }
        let consumed = view
            .spend(&self.consumption.bytes())
            .map_err(|_| cec_swap_core::Error::Observation)?;
        drop(view);
        let latest = native_observation_latest(
            self.native_time,
            self.observed,
            self.issued,
            &self.approval,
            #[cfg(feature = "local-fault-tests")]
            self.component_clock.as_ref(),
            stage,
        )?;
        Ok((latest, consumed))
    }
    /// Fresh authenticated observation is distinct from permission to introduce
    /// new funding risk. Quote expiry cannot suppress protective observation.
    pub fn check_observation(&self, terms: Hash) -> Result<()> {
        self.check_observation_at(terms, ObservationStage::Observation)
    }
    /// The owner's final join after Bitcoin reconciliation/preimage work.
    /// Attribution only: this uses the same policy and clock sample as every
    /// native observation, and does not renew the borrowed observation.
    pub fn check_abort_observation(&self, terms: Hash) -> Result<()> {
        self.check_observation_at(terms, ObservationStage::AbortPostExternal)
    }
    fn check_observation_at(&self, terms: Hash, stage: ObservationStage) -> Result<()> {
        if terms != self.terms_digest() {
            return Err(cec_swap_core::Error::Terms);
        }
        self.observation(stage).map(|_| ())
    }
    pub fn current_consumption(&self) -> Result<Option<Hash>> {
        Ok(self.current_consumption_with_latest()?.1)
    }
    /// Same protected consumption check and same sampled upper time, for a
    /// caller joining another chain's observation at this consuming boundary.
    pub fn current_consumption_with_latest(&self) -> Result<(u64, Option<Hash>)> {
        self.observation(ObservationStage::CurrentConsumption)
    }
    pub fn check_funding_time(&self, terms: Hash) -> Result<()> {
        if terms != self.terms_digest() {
            return Err(cec_swap_core::Error::Terms);
        }
        let (latest, consumed) = self.observation(ObservationStage::Funding)?;
        if consumed.is_some() {
            return Err(cec_swap_core::Error::Observation);
        }
        self.approval
            .check_new_funding(self.approval.intent(), latest)
    }
}

/// Informational Abort evidence only. It cannot be passed to external funding,
/// signing or release APIs, and never promotes the unselected suffix.
///
/// Financial preparation retains its selected funding capability:
/// ```no_run
/// use cec_swap_base::nam::{ExternalAction, LocalNamAdapter, NativeFunding};
/// fn financial(adapter: &mut LocalNamAdapter, native: &NativeFunding<'_>) {
///     let _ = adapter.prepare(ExternalAction::Fund, 0, 0, 0, Some(native), None);
/// }
/// ```
/// ```compile_fail
/// use cec_swap_base::nam::{ExternalAction, LocalNamAdapter, NativeAbortObservation};
/// fn informational(adapter: &mut LocalNamAdapter, native: &NativeAbortObservation<'_>) {
///     let _ = adapter.prepare(ExternalAction::Fund, 0, 0, 0, Some(native), None);
/// }
/// ```
/// Genuine Fund verification also requires the selected view:
/// ```no_run
/// use cec_abci::incremental::VerifiedIncremental;
/// use cec_swap_base::nam::NativeFunding;
/// use cec_swap_core::nam_intent::ApprovedNativeIntent;
/// use cec_nam::note::FieldBytes;
/// fn selected(view: &mut VerifiedIncremental, approval: &ApprovedNativeIntent,
///             tx: [u8; 32], c: FieldBytes, n: FieldBytes) {
///     let _ = NativeFunding::verify(view, approval, tx, c, n);
/// }
/// ```
/// ```compile_fail
/// use cec_abci::incremental::ObservedIncremental;
/// use cec_swap_base::nam::NativeFunding;
/// use cec_swap_core::nam_intent::ApprovedNativeIntent;
/// use cec_nam::note::FieldBytes;
/// fn unselected(view: &mut ObservedIncremental, approval: &ApprovedNativeIntent,
///               tx: [u8; 32], c: FieldBytes, n: FieldBytes) {
///     let _ = NativeFunding::verify(view, approval, tx, c, n);
/// }
/// ```
pub struct NativeAbortObservation<'a> {
    view: std::cell::RefCell<&'a mut cec_abci::incremental::ObservedIncremental>,
    approval: ApprovedNativeIntent,
    transaction: Hash,
    escrow: cec_nam::note::FieldBytes,
    consumption: cec_nam::note::FieldBytes,
    native_time: u64,
    funding_proof_checks: u64,
    observed: u64,
    issued: Instant,
    #[cfg(feature = "local-fault-tests")]
    component_clock: Option<(ComponentClock, std::time::Duration)>,
}
impl<'a> NativeAbortObservation<'a> {
    pub fn verify(
        view: &'a mut cec_abci::incremental::ObservedIncremental,
        approval: &ApprovedNativeIntent,
        transaction: Hash,
        escrow: cec_nam::note::FieldBytes,
        consumption: cec_nam::note::FieldBytes,
    ) -> Result<Self> {
        Self::verify_inner(
            view,
            approval,
            transaction,
            escrow,
            consumption,
            #[cfg(feature = "local-fault-tests")]
            None,
        )
    }
    #[cfg(feature = "local-fault-tests")]
    pub fn verify_component(
        view: &'a mut cec_abci::incremental::ObservedIncremental,
        approval: &ApprovedNativeIntent,
        transaction: Hash,
        escrow: cec_nam::note::FieldBytes,
        consumption: cec_nam::note::FieldBytes,
        clock: &ComponentClock,
    ) -> Result<Self> {
        clock.check_observed(view)?;
        Self::verify_inner(
            view,
            approval,
            transaction,
            escrow,
            consumption,
            Some(clock.clone()),
        )
    }
    fn verify_inner(
        view: &'a mut cec_abci::incremental::ObservedIncremental,
        approval: &ApprovedNativeIntent,
        transaction: Hash,
        escrow: cec_nam::note::FieldBytes,
        consumption: cec_nam::note::FieldBytes,
        #[cfg(feature = "local-fault-tests")] clock: Option<ComponentClock>,
    ) -> Result<Self> {
        view.check_current()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        let verified = verify_native_funding(
            FundingProofView::Observed(view),
            approval,
            transaction,
            escrow,
            consumption,
        );
        // A changed/uncertain source takes precedence on failure as well.
        view.check_current()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        let (_, native_time, funding_proof_checks) = verified?;
        #[cfg(feature = "local-fault-tests")]
        let sample = clock.as_ref().map(ComponentClock::sample).transpose()?;
        let observed = now()?;
        #[cfg(feature = "local-fault-tests")]
        let observed = sample.map_or(observed, |sample| sample.0);
        let result = Self {
            view: std::cell::RefCell::new(view),
            approval: approval.clone(),
            transaction,
            escrow,
            consumption,
            native_time,
            funding_proof_checks,
            observed,
            issued: Instant::now(),
            #[cfg(feature = "local-fault-tests")]
            component_clock: clock.zip(sample.map(|sample| sample.1)),
        };
        result.observation(ObservationStage::InitialVerification)?;
        Ok(result)
    }
    pub fn terms_digest(&self) -> Hash {
        self.approval.intent().terms
    }
    pub fn transaction(&self) -> Hash {
        self.transaction
    }
    pub fn escrow(&self) -> cec_nam::note::FieldBytes {
        self.escrow
    }
    pub fn consumption(&self) -> cec_nam::note::FieldBytes {
        self.consumption
    }
    /// Successful exact Fund proof verifications in this issuance, separate
    /// from proofs verified by public suffix replay.
    pub fn funding_proof_checks(&self) -> u64 {
        self.funding_proof_checks
    }
    pub fn native_time(&self) -> u64 {
        self.native_time
    }
    fn observation(&self, stage: ObservationStage) -> Result<(u64, Option<Hash>)> {
        let mut view = self.view.borrow_mut();
        view.check_current()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        let consumed = view
            .spend(&self.consumption.bytes())
            .map_err(|_| cec_swap_core::Error::Observation)?;
        let latest = native_observation_latest(
            self.native_time,
            self.observed,
            self.issued,
            &self.approval,
            #[cfg(feature = "local-fault-tests")]
            self.component_clock.as_ref(),
            stage,
        );
        view.check_current()
            .map_err(|_| cec_swap_core::Error::Observation)?;
        Ok((latest?, consumed))
    }
    pub fn check_observation(&self, terms: Hash) -> Result<()> {
        self.check_at(terms, ObservationStage::Observation)
    }
    pub fn check_abort_observation(&self, terms: Hash) -> Result<()> {
        self.check_at(terms, ObservationStage::AbortPostExternal)
    }
    fn check_at(&self, terms: Hash, stage: ObservationStage) -> Result<()> {
        if terms != self.terms_digest() {
            return Err(cec_swap_core::Error::Terms);
        }
        self.observation(stage).map(|_| ())
    }
    pub fn current_consumption(&self) -> Result<Option<Hash>> {
        Ok(self.current_consumption_with_latest()?.1)
    }
    pub fn current_consumption_with_latest(&self) -> Result<(u64, Option<Hash>)> {
        self.observation(ObservationStage::CurrentConsumption)
    }
}

fn native_observation_latest(
    native_time: u64,
    observed: u64,
    issued: Instant,
    approval: &ApprovedNativeIntent,
    #[cfg(feature = "local-fault-tests")] component_clock: Option<&(
        ComponentClock,
        std::time::Duration,
    )>,
    stage: ObservationStage,
) -> Result<u64> {
    let elapsed = issued.elapsed();
    let wall = now()?;
    #[cfg(feature = "local-fault-tests")]
    let (elapsed, wall) = if let Some((clock, issued)) = component_clock {
        let (wall, current) = clock.sample()?;
        (
            current
                .checked_sub(*issued)
                .ok_or(cec_swap_core::Error::Deadline)?,
            wall,
        )
    } else {
        (elapsed, wall)
    };
    observation_latest(
        native_time,
        observed,
        elapsed_seconds(elapsed),
        approval.timing(),
        wall,
        stage,
    )
}

// Closed internal diagnostics. Never include terms, request/trade identities,
// selected commitments, private evidence or arbitrary error text in these rows.
#[derive(Clone, Copy, Debug)]
enum ObservationStage {
    InitialVerification,
    Observation,
    AbortPostExternal,
    CurrentConsumption,
    Funding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FreshnessRefusal {
    WallOverflow,
    ElapsedOverflow,
    ExpiryOverflow,
    ObservationLifetime,
    FutureNativeTime,
    NativeClockLag,
}
impl FreshnessRefusal {
    fn error(self) -> cec_swap_core::Error {
        match self {
            Self::WallOverflow | Self::ElapsedOverflow | Self::ExpiryOverflow => {
                cec_swap_core::Error::Deadline
            }
            _ => cec_swap_core::Error::Stale,
        }
    }
}

fn elapsed_seconds(elapsed: std::time::Duration) -> u64 {
    elapsed
        .as_secs()
        .saturating_add(u64::from(elapsed.subsec_nanos() != 0))
}

struct FreshnessSample<'a> {
    native_time: u64,
    observed: u64,
    elapsed: u64,
    timing: &'a nam::Timing,
    wall: u64,
}
impl FreshnessSample<'_> {
    // Single policy implementation, preserving the original short-circuit order.
    // A refusal reports the FIRST failed predicate, not all potential failures.
    fn latest(&self) -> std::result::Result<u64, FreshnessRefusal> {
        let wall_upper = self
            .wall
            .checked_add(self.timing.clock_uncertainty)
            .ok_or(FreshnessRefusal::WallOverflow)?;
        let latest = wall_upper.max(
            self.observed
                .checked_add(self.elapsed)
                .ok_or(FreshnessRefusal::ElapsedOverflow)?,
        );
        let expiry = self
            .observed
            .checked_add(self.timing.max_observation_age)
            .ok_or(FreshnessRefusal::ExpiryOverflow)?;
        if latest >= expiry {
            return Err(FreshnessRefusal::ObservationLifetime);
        }
        if self.native_time > wall_upper {
            return Err(FreshnessRefusal::FutureNativeTime);
        }
        if latest.saturating_sub(self.native_time) > self.timing.native_clock_lag {
            return Err(FreshnessRefusal::NativeClockLag);
        }
        Ok(latest)
    }

    fn record(
        &self,
        stage: ObservationStage,
        verdict: &std::result::Result<u64, FreshnessRefusal>,
    ) {
        // Derived only from this evaluated sample: no second wall/monotonic read.
        // Option values preserve overflow as unavailable rather than saturation.
        let wall_upper = self.wall.checked_add(self.timing.clock_uncertainty);
        let latest = wall_upper
            .zip(self.observed.checked_add(self.elapsed))
            .map(|(wall, monotonic)| wall.max(monotonic));
        eprintln!(
            "SWAP_NATIVE_FRESHNESS stage={stage:?} first_refusal={:?} native_age_s={:?} observation_age_s={:?} future_s={:?} elapsed_ceil_s={} max_age_s={} native_lag_s={} uncertainty_s={} native_consensus_seconds={} observed_seconds={} wall_seconds={} latest_upper_seconds={:?}",
            verdict.as_ref().err(),
            latest.map(|v| v.saturating_sub(self.native_time)),
            latest.map(|v| v.saturating_sub(self.observed)),
            wall_upper.map(|v| self.native_time.saturating_sub(v)),
            self.elapsed,
            self.timing.max_observation_age,
            self.timing.native_clock_lag,
            self.timing.clock_uncertainty,
            self.native_time,
            self.observed,
            self.wall,
            latest,
        );
    }
}

fn observation_latest(
    native_time: u64,
    observed: u64,
    elapsed: u64,
    timing: &nam::Timing,
    wall: u64,
    stage: ObservationStage,
) -> Result<u64> {
    let sample = FreshnessSample {
        native_time,
        observed,
        elapsed,
        timing,
        wall,
    };
    let verdict = sample.latest();
    sample.record(stage, &verdict);
    verdict.map_err(FreshnessRefusal::error)
}

#[derive(Clone, Debug, Serialize)]
pub struct CheckedDelivery {
    pub terms: Hash,
    pub action: ExternalAction,
    pub transaction: Hash,
    pub block: Header,
    pub recipient: Address,
    #[serde(with = "wei")]
    pub amount: u128,
    #[serde(with = "wei")]
    pub recipient_before: u128,
    #[serde(with = "wei")]
    pub recipient_after: u128,
    #[serde(with = "wei")]
    pub escrow_before: u128,
    #[serde(with = "wei")]
    pub escrow_after: u128,
    #[serde(with = "wei")]
    pub liabilities_before: u128,
    #[serde(with = "wei")]
    pub liabilities_after: u128,
    pub delivered: bool,
    #[serde(with = "wei")]
    pub gas_paid: u128,
    #[serde(with = "optional_wei")]
    pub credit_before: Option<u128>,
    #[serde(with = "optional_wei")]
    pub credit_after: Option<u128>,
}
impl LocalNamAdapter {
    fn liabilities(&self, at_hash: Hash) -> Result<u128> {
        let b=bytes(&self.call("eth_call",json!([{"to":hx(&self.recovery.selected.escrow),"data":hx(&calldata("liabilities()",&[]))},at(at_hash)]))?)?;
        if b.len() != 32 || b[..16] != [0; 16] {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(u128::from_be_bytes(
            b[16..]
                .try_into()
                .map_err(|_| cec_swap_core::Error::Observation)?,
        ))
    }
    /// Exact actual local token accounting around the canonical containing block.
    /// Ambiguous other token effects in that block refuse this delivery claim.
    pub fn verify_delivery(
        &self,
        transaction: Hash,
        action: ExternalAction,
    ) -> Result<CheckedDelivery> {
        if self.recovery.selected.is_native_eth() {
            return self.verify_eth_effect(transaction, action);
        }
        if !matches!(
            action,
            ExternalAction::Fund | ExternalAction::Claim | ExternalAction::Refund
        ) {
            return Err(cec_swap_core::Error::State);
        }
        let head = self.checked_head()?;
        let receipt = self.rpc.receipt(transaction).map_err(err)?;
        if !receipt.success
            || receipt.transaction != transaction
            || receipt.block.number == 0
            || receipt.block.number > head.number
            || head.number - receipt.block.number > self.recovery.selected.maximum_ancestry
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let mut cursor = head;
        while cursor.number > receipt.block.number {
            let parent = self.rpc.header(cursor.parent).map_err(err)?;
            if parent.number.checked_add(1) != Some(cursor.number) || parent.hash != cursor.parent {
                return Err(cec_swap_core::Error::Observation);
            }
            cursor = parent;
        }
        if cursor != receipt.block
            || self.rpc.canonical_header(cursor.number).map_err(err)? != cursor
        {
            return Err(cec_swap_core::Error::Observation);
        }
        Self::check_identity(&self.rpc, &self.recovery.selected, &receipt.block)?;
        let previous = self.rpc.header(receipt.block.parent).map_err(err)?;
        if previous.number.checked_add(1) != Some(receipt.block.number) {
            return Err(cec_swap_core::Error::Observation);
        }
        let recipient = if action == ExternalAction::Claim {
            self.external.recipient
        } else {
            self.external.funder
        };
        let recipient_before =
            self.token_uint("balanceOf(address)", &[addr(recipient)], previous.hash)?;
        let recipient_after =
            self.token_uint("balanceOf(address)", &[addr(recipient)], receipt.block.hash)?;
        let escrow_before = self.token_uint(
            "balanceOf(address)",
            &[addr(self.recovery.selected.escrow)],
            previous.hash,
        )?;
        let escrow_after = self.token_uint(
            "balanceOf(address)",
            &[addr(self.recovery.selected.escrow)],
            receipt.block.hash,
        )?;
        let liabilities_before = self.liabilities(previous.hash)?;
        let liabilities_after = self.liabilities(receipt.block.hash)?;
        let record = self.record(receipt.block.hash)?;
        let expected_state = match action {
            ExternalAction::Fund => 1,
            ExternalAction::Claim => 2,
            ExternalAction::Refund => 3,
            _ => unreachable!(),
        };
        if record.terms != self.external
            || record.state != expected_state
            || escrow_before < liabilities_before
            || escrow_after < liabilities_after
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let (from, to) = if action == ExternalAction::Fund {
            (self.external.funder, self.recovery.selected.escrow)
        } else {
            (self.recovery.selected.escrow, recipient)
        };
        let transfer = vec![
            code_hash(b"Transfer(address,address,uint256)"),
            addr(from),
            addr(to),
        ];
        if receipt
            .logs
            .iter()
            .filter(|l| {
                l.address == self.recovery.selected.token
                    && l.topics == transfer
                    && l.data == word(self.external.amount)
            })
            .count()
            != 1
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let exact = if action == ExternalAction::Fund {
            self.verify_fund_transaction(transaction)?;
            recipient_before.checked_sub(recipient_after) == Some(self.external.amount)
                && escrow_after.checked_sub(escrow_before) == Some(self.external.amount)
                && liabilities_after.checked_sub(liabilities_before) == Some(self.external.amount)
        } else {
            let topic = if action == ExternalAction::Claim {
                code_hash(b"Claimed(bytes32,bytes32)")
            } else {
                code_hash(b"Refunded(bytes32)")
            };
            let tx = self.call("eth_getTransactionByHash", json!([hx(&transaction)]))?;
            let input = bytes(&tx["input"])?;
            let expected = if action == ExternalAction::Claim {
                if input.len() != 68
                    || hash_secret(&input[36..]).map_err(err)? != self.external.hashlock
                {
                    return Err(cec_swap_core::Error::Observation);
                }
                claim_calldata(self.id(), &input[36..]).map_err(err)?
            } else {
                refund_calldata(self.id())
            };
            if hh(&tx["hash"])? != transaction
                || bytes(&tx["to"])? != self.recovery.selected.escrow
                || input != expected
                || quantity(&tx["value"])? != 0
                || receipt
                    .logs
                    .iter()
                    .filter(|l| {
                        l.address == self.recovery.selected.escrow
                            && l.topics == vec![topic, self.id()]
                            && l.data
                                == if action == ExternalAction::Claim {
                                    input[36..].to_vec()
                                } else {
                                    vec![]
                                }
                    })
                    .count()
                    != 1
            {
                return Err(cec_swap_core::Error::Observation);
            }
            recipient_after.checked_sub(recipient_before) == Some(self.external.amount)
                && escrow_before.checked_sub(escrow_after) == Some(self.external.amount)
                && liabilities_before.checked_sub(liabilities_after) == Some(self.external.amount)
        };
        if !exact {
            return Err(cec_swap_core::Error::Observation);
        }
        let tx = self.call("eth_getTransactionByHash", json!([hx(&transaction)]))?;
        let gas_paid = self.receipt_gas(transaction, &receipt, &tx)?;
        Ok(CheckedDelivery {
            terms: self.recovery.terms,
            action,
            transaction,
            block: receipt.block,
            recipient,
            amount: self.external.amount,
            recipient_before,
            recipient_after,
            escrow_before,
            escrow_after,
            liabilities_before,
            liabilities_after,
            delivered: true,
            gas_paid,
            credit_before: None,
            credit_after: None,
        })
    }
}

/// Authenticated credit and backing at one canonical local cut. A terminal credit
/// is explicitly unpaid until an exact withdrawal passes verify_delivery.
#[derive(Clone, Debug, Serialize)]
pub struct EthCreditObservation {
    pub head: Header,
    pub state: u8,
    pub beneficiary: Option<Address>,
    #[serde(with = "wei")]
    pub credit: u128,
    pub accounting: native_eth::Accounting,
}
impl LocalNamAdapter {
    pub fn observe_eth_credit(&self) -> Result<EthCreditObservation> {
        if !self.recovery.selected.is_native_eth() {
            return Err(cec_swap_core::Error::Terms);
        }
        let head = self.checked_head()?;
        let record = self.record(head.hash)?;
        let beneficiary = match record.state {
            2 => Some(self.external.recipient),
            3 => Some(self.external.funder),
            0 | 1 => None,
            _ => return Err(cec_swap_core::Error::Observation),
        };
        let credit = native_eth::contract_number(
            &self.rpc,
            &self.recovery.selected.eth_identity(),
            "credits(bytes32)",
            &[self.id()],
            head.hash,
        )?;
        if (beneficiary.is_none() && credit != 0) || (credit != 0 && credit != self.external.amount)
        {
            return Err(cec_swap_core::Error::Observation);
        }
        let accounting = native_eth::accounting_at(
            &self.rpc,
            &self.recovery.selected.eth_identity(),
            head.hash,
        )?;
        if self.rpc.canonical_header(head.number).map_err(err)? != head {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(EthCreditObservation {
            head,
            state: record.state,
            beneficiary,
            credit,
            accounting,
        })
    }
    fn receipt_gas(&self, transaction: Hash, receipt: &Receipt, tx: &Value) -> Result<u128> {
        let raw = self.call("eth_getTransactionReceipt", json!([hx(&transaction)]))?;
        let gas = quantity(&raw["gasUsed"])?;
        let price = quantity(&raw["effectiveGasPrice"])?;
        if hh(&raw["transactionHash"])? != transaction
            || hh(&raw["blockHash"])? != receipt.block.hash
            || quantity(&raw["blockNumber"])? != receipt.block.number as u128
            || bytes(&raw["from"])? != bytes(&tx["from"])?
            || bytes(&raw["to"])? != self.recovery.selected.escrow
            || quantity(&raw["status"])? != 1
            || gas > quantity(&tx["gas"])?
            || price > quantity(&tx["maxFeePerGas"])?
            || hh(&tx["hash"])? != transaction
            || hh(&tx["blockHash"])? != receipt.block.hash
            || quantity(&tx["chainId"])? != LOCAL_CHAIN as u128
            || quantity(&tx["type"])? != 2
            || raw.get("l1Fee").is_some_and(|v| quantity(v) != Ok(0))
        {
            return Err(cec_swap_core::Error::Observation);
        }
        gas.checked_mul(price).ok_or(cec_swap_core::Error::Fee)
    }
    fn eth_balance(&self, address: Address, h: Hash) -> Result<u128> {
        quantity(&self.call("eth_getBalance", json!([hx(&address), at(h)]))?)
    }
    fn verify_eth_effect(
        &self,
        transaction: Hash,
        action: ExternalAction,
    ) -> Result<CheckedDelivery> {
        if !matches!(
            action,
            ExternalAction::Fund
                | ExternalAction::Claim
                | ExternalAction::Refund
                | ExternalAction::Withdraw
        ) {
            return Err(cec_swap_core::Error::State);
        }
        let head = self.checked_head()?;
        let receipt = native_eth::canonical_receipt(
            &self.rpc,
            transaction,
            &head,
            &self.recovery.selected.eth_finality(),
        )?;
        if !receipt.success || receipt.block.number == 0 {
            return Err(cec_swap_core::Error::Observation);
        }
        let previous = self.rpc.header(receipt.block.parent).map_err(err)?;
        Self::check_identity(&self.rpc, &self.recovery.selected, &previous)?;
        Self::check_identity(&self.rpc, &self.recovery.selected, &receipt.block)?;
        let tx = self.call("eth_getTransactionByHash", json!([hx(&transaction)]))?;
        let input = bytes(&tx["input"])?;
        let record = self.record(receipt.block.hash)?;
        let before_record = self.record(previous.hash)?;
        let (recipient, expected_input, expected_state) = match action {
            ExternalAction::Fund => (self.external.funder, self.fund_calldata(), 1),
            ExternalAction::Claim => {
                if input.len() != 68
                    || hash_secret(&input[36..]).map_err(err)? != self.external.hashlock
                {
                    return Err(cec_swap_core::Error::Observation);
                }
                (
                    self.external.recipient,
                    claim_calldata(self.id(), &input[36..]).map_err(err)?,
                    2,
                )
            }
            ExternalAction::Refund => (self.external.funder, refund_calldata(self.id()), 3),
            ExternalAction::Withdraw => {
                let beneficiary = match record.state {
                    2 => self.external.recipient,
                    3 => self.external.funder,
                    _ => return Err(cec_swap_core::Error::Observation),
                };
                (
                    beneficiary,
                    calldata("withdraw(bytes32)", &[self.id()]),
                    record.state,
                )
            }
            _ => unreachable!(),
        };
        if hh(&tx["hash"])? != transaction
            || hh(&tx["blockHash"])? != receipt.block.hash
            || bytes(&tx["from"])? != recipient
            || bytes(&tx["to"])? != self.recovery.selected.escrow
            || input != expected_input
            || quantity(&tx["value"])?
                != if action == ExternalAction::Fund {
                    self.external.amount
                } else {
                    0
                }
            || record.terms != self.external
            || record.state != expected_state
        {
            return Err(cec_swap_core::Error::Observation);
        }
        // A local block containing other transactions makes balance attribution
        // ambiguous. Refuse instead of treating an unrelated transfer as delivery.
        let block = self.call(
            "eth_getBlockByHash",
            json!([hx(&receipt.block.hash), false]),
        )?;
        let txs = block["transactions"]
            .as_array()
            .ok_or(cec_swap_core::Error::Observation)?;
        if txs.len() != 1 || hh(&txs[0])? != transaction {
            return Err(cec_swap_core::Error::Observation);
        }
        let paid = self.receipt_gas(transaction, &receipt, &tx)?;
        let recipient_before = self.eth_balance(recipient, previous.hash)?;
        let recipient_after = self.eth_balance(recipient, receipt.block.hash)?;
        let id = self.recovery.selected.eth_identity();
        let before = native_eth::accounting_at(&self.rpc, &id, previous.hash)?;
        let after = native_eth::accounting_at(&self.rpc, &id, receipt.block.hash)?;
        let credit_before = native_eth::contract_number(
            &self.rpc,
            &id,
            "credits(bytes32)",
            &[self.id()],
            previous.hash,
        )?;
        let credit_after = native_eth::contract_number(
            &self.rpc,
            &id,
            "credits(bytes32)",
            &[self.id()],
            receipt.block.hash,
        )?;
        let has_event = |topics: Vec<Hash>, data: Vec<u8>| {
            receipt
                .logs
                .iter()
                .filter(|l| l.address == id.escrow && l.topics == topics && l.data == data)
                .count()
                == 1
        };
        let amount = self.external.amount;
        let exact = match action {
            ExternalAction::Fund => {
                let (topics, data) = self.eth_terms().funding_event(LOCAL_CHAIN, id.escrow);
                before_record.state == 0
                    && credit_before == 0
                    && credit_after == 0
                    && has_event(topics, data)
                    && recipient_before.checked_sub(recipient_after) == amount.checked_add(paid)
                    && after.balance.checked_sub(before.balance) == Some(amount)
                    && after
                        .active_liabilities
                        .checked_sub(before.active_liabilities)
                        == Some(amount)
                    && after.unpaid_credits == before.unpaid_credits
            }
            ExternalAction::Claim | ExternalAction::Refund => {
                let topic = if action == ExternalAction::Claim {
                    code_hash(b"Claimed(bytes32,bytes32)")
                } else {
                    code_hash(b"Refunded(bytes32)")
                };
                before_record.state == 1
                    && credit_before == 0
                    && credit_after == amount
                    && has_event(
                        vec![topic, self.id()],
                        if action == ExternalAction::Claim {
                            input[36..].to_vec()
                        } else {
                            vec![]
                        },
                    )
                    && recipient_before.checked_sub(recipient_after) == Some(paid)
                    && after.balance == before.balance
                    && before
                        .active_liabilities
                        .checked_sub(after.active_liabilities)
                        == Some(amount)
                    && after.unpaid_credits.checked_sub(before.unpaid_credits) == Some(amount)
            }
            ExternalAction::Withdraw => {
                let current = self.record(head.hash)?;
                credit_before == amount
                    && credit_after == 0
                    && before_record.state == record.state
                    && current.state == record.state
                    && native_eth::contract_number(
                        &self.rpc,
                        &id,
                        "credits(bytes32)",
                        &[self.id()],
                        head.hash,
                    )? == 0
                    && has_event(
                        vec![
                            code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
                            self.id(),
                            addr(recipient),
                            addr(recipient),
                        ],
                        word(amount).to_vec(),
                    )
                    && recipient_after
                        .checked_add(paid)
                        .and_then(|v| v.checked_sub(recipient_before))
                        == Some(amount)
                    && before.balance.checked_sub(after.balance) == Some(amount)
                    && before.unpaid_credits.checked_sub(after.unpaid_credits) == Some(amount)
                    && before.active_liabilities == after.active_liabilities
            }
            _ => false,
        };
        if !exact
            || before.donations != after.donations
            || self.rpc.canonical_header(head.number).map_err(err)? != head
        {
            return Err(cec_swap_core::Error::Observation);
        }
        Ok(CheckedDelivery {
            terms: self.recovery.terms,
            action,
            transaction,
            block: receipt.block,
            recipient,
            amount,
            recipient_before,
            recipient_after,
            escrow_before: before.balance,
            escrow_after: after.balance,
            liabilities_before: before.active_liabilities + before.unpaid_credits,
            liabilities_after: after.active_liabilities + after.unpaid_credits,
            delivered: action == ExternalAction::Withdraw,
            gas_paid: paid,
            credit_before: Some(credit_before),
            credit_after: Some(credit_after),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn selected_terms() -> (SelectedLocalPolicy, nam::Terms) {
        use nam::{ExternalDestination::EvmAddress, Role::*};
        let selected = SelectedLocalPolicy {
            genesis: [1; 32],
            route: LocalRoute::DirectToken {
                expected_decimals: 6,
            },
            token: [2; 20],
            token_code_hash: [3; 32],
            escrow: [4; 20],
            escrow_code_hash: [5; 32],
            maximum_head_age: 60,
            maximum_ancestry: 8192,
        };
        let fee = |payer| nam::ExternalFee {
            ceiling: 1000000,
            payer,
        };
        let terms = nam::Terms {
            format: nam::Format::V1,
            protocol: nam::Protocol::WholeSha256Htlc,
            context: nam::NativeContext {
                nam: nam::NamContext {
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
            native_atoms: 250,
            external: nam::External::Evm {
                chain_id: LOCAL_CHAIN,
                genesis: selected.genesis,
                asset: nam::EvmAsset::Erc20 {
                    token: selected.token,
                    code_hash: selected.token_code_hash,
                    implementation: nam::TokenImplementation::Direct {},
                },
                escrow: selected.escrow,
                escrow_code_hash: selected.escrow_code_hash,
                template: SelectedLocalPolicy::template(),
            },
            external_atoms: 1000000,
            external_minimum: 1000000,
            native_identity: ed25519_dalek::SigningKey::from_bytes(&[41; 32])
                .verifying_key()
                .to_bytes(),
            external_identity: ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                .verifying_key()
                .to_bytes(),
            beneficiaries: nam::Beneficiaries {
                native_claim: [1; 32],
                native_refund: [2; 32],
                external_claim: EvmAddress([16; 20]),
                external_refund: EvmAddress([17; 20]),
            },
            fees: nam::Fees {
                native_funding: nam::NativeFee {
                    ceiling: 1,
                    payer: NativeContributor,
                },
                native_claim: nam::NativeFee {
                    ceiling: 1,
                    payer: ExternalContributor,
                },
                native_refund: nam::NativeFee {
                    ceiling: 1,
                    payer: NativeContributor,
                },
                external_funding: fee(ExternalContributor),
                external_claim: fee(NativeContributor),
                external_refund: fee(ExternalContributor),
                external_withdrawal: nam::ExternalFee {
                    ceiling: 0,
                    payer: NativeContributor,
                },
            },
            timing: nam::Timing {
                quote_expiry: 100,
                last_new_exposure: 100,
                native_refund: 10000,
                external_refund: 1000,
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
            execution_policy: SelectedLocalPolicy::execution_digest(),
            finality_policy: selected.finality().digest(LOCAL_CHAIN),
            asset_behavior_policy: SelectedLocalPolicy::asset_behavior_digest(),
        };
        (selected, terms)
    }
    /// Genuine monetary proof under synthetic component context. This does not
    /// establish committed funding, authenticated native time or a paid swap.
    #[test]
    #[ignore = "selected genuine CEC/direct-EVM NAM proof component"]
    fn genuine_cec_direct_evm_approved_funding_component() {
        use cec_nam::{
            note::{self, FieldBytes, Opening},
            proof::{NoteTree, SpendWitness},
            swap::{Artifacts, EscrowOpening, Prover},
        };
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;
        let artifacts =
            Artifacts::shared(Arc::new(cec_nam::proof::Artifacts::derive().unwrap())).unwrap();
        let native = SigningKey::from_bytes(&[41; 32]);
        let external = SigningKey::from_bytes(&[42; 32]);
        let (selected, mut terms) = selected_terms();
        terms.context.nam.proof = artifacts.nam_artifacts().identity();
        terms.native_asset = note::NATIVE;
        terms.native_identity = native.verifying_key().to_bytes();
        terms.external_identity = external.verifying_key().to_bytes();
        let local = ExpectedTerms::new(&terms, nam::Role::NativeContributor, terms.native_identity)
            .unwrap();
        let peer = ExpectedTerms::new(
            &terms,
            nam::Role::ExternalContributor,
            terms.external_identity,
        )
        .unwrap();
        let signed = nam::SignedOffer::create(terms.clone(), &native, &local, 1)
            .unwrap()
            .countersign(&external, &peer, 1)
            .unwrap();
        let intent = native_intent(&terms).unwrap();
        let approved =
            ApprovedNativeIntent::approve(&signed, &local, &terms.context, &intent, 1).unwrap();
        assert_eq!(approved.intent().asset, [0; 32]);
        assert_eq!(
            selected.check(&terms).unwrap().offer,
            terms.digest().unwrap()
        );
        let escrow = EscrowOpening::new(approved.intent().clone()).unwrap();
        let field = |n| {
            let mut b = [0; 32];
            b[0] = n;
            FieldBytes::new(b).unwrap().field()
        };
        let principal_secret = field(51);
        let fee_secret = field(52);
        let principal_owner = FieldBytes::from_field(note::owner(principal_secret).unwrap());
        let fee_owner = FieldBytes::from_field(note::owner(fee_secret).unwrap());
        let principal =
            Opening::new(note::NATIVE, terms.native_atoms + 20, principal_owner).unwrap();
        let fee = Opening::new(note::NATIVE, 17, fee_owner).unwrap();
        let principal_change = Opening::new(note::NATIVE, 20, principal_owner).unwrap();
        let fee_change = Opening::new(note::NATIVE, 16, fee_owner).unwrap();
        let tree =
            NoteTree::new(&[principal.commitment().unwrap(), fee.commitment().unwrap()]).unwrap();
        let proof = Prover::new(artifacts.clone())
            .unwrap()
            .fund(
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                &escrow,
                SpendWitness::new(principal, principal_secret, tree.membership(0).unwrap())
                    .unwrap(),
                vec![SpendWitness::new(fee, fee_secret, tree.membership(1).unwrap()).unwrap()],
                Some(principal_change.clone()),
                &[fee_change.clone()],
                1,
            )
            .unwrap();
        let verifier =
            cec_nam::proof::Verifier::new(intent.context.clone(), artifacts.nam_artifacts())
                .unwrap()
                .with_swap_bindings(intent.native_bindings);
        let checked = verifier.verify(&proof.encode().unwrap()).unwrap();
        assert!(checked.body().outputs[0] == escrow.commitment().unwrap());
        assert!(checked.body().outputs[1] == principal_change.commitment().unwrap());
        assert!(checked.body().outputs[2] == fee_change.commitment().unwrap());
        assert_eq!(checked.body().fee, 1);
        let mut wrong = proof.clone();
        wrong.body.fee = 2;
        assert!(match wrong.encode() {
            Err(_) => true,
            Ok(bytes) => verifier.verify(&bytes).is_err(),
        });
        let mut wrong = proof;
        wrong.body.outputs[1] = Opening::new(note::NATIVE, 21, principal_owner)
            .unwrap()
            .commitment()
            .unwrap();
        assert!(match wrong.encode() {
            Err(_) => true,
            Ok(bytes) => verifier.verify(&bytes).is_err(),
        });
        let mut wrong = intent.clone();
        wrong.principal += 1;
        assert!(ApprovedNativeIntent::restore(&signed, &local, &terms.context, &wrong).is_err());
        let mut wrong = intent;
        wrong.funding_fee_cap += 1;
        assert!(ApprovedNativeIntent::restore(&signed, &local, &terms.context, &wrong).is_err());
        println!(
            "CEC/direct-EVM component: separate principal and CEC fee notes; principal={} principal_change=20 fee=1 fee_change=16; committed funding/payment NOT_ESTABLISHED",
            terms.native_atoms
        );
    }
    #[test]
    fn local_selection_joins_canonical_terms_and_refuses_substituted_genesis_code_or_proxy() {
        let (selected, terms) = selected_terms();
        let external = selected.check(&terms).unwrap();
        assert_eq!(external.offer, terms.digest().unwrap());
        assert_eq!(
            (
                external.amount,
                external.nonce,
                external.funder,
                external.recipient
            ),
            (terms.external_atoms, terms.nonce, [17; 20], [16; 20])
        );
        let mut changed = selected.clone();
        changed.genesis = [20; 32];
        assert!(changed.check(&terms).is_err());
        let mut changed = selected.clone();
        changed.token_code_hash = [20; 32];
        assert!(changed.check(&terms).is_err());
        let mut changed = selected.clone();
        changed.escrow_code_hash = [20; 32];
        assert!(changed.check(&terms).is_err());
        let mut changed = terms.clone();
        if let nam::External::Evm {
            asset: nam::EvmAsset::Erc20 { implementation, .. },
            ..
        } = &mut changed.external
        {
            *implementation = nam::TokenImplementation::Proxy {
                address: [20; 20],
                code_hash: [21; 32],
            };
        }
        assert!(selected.check(&changed).is_err());
        let mut changed = terms;
        changed.execution_policy = [20; 32];
        assert!(selected.check(&changed).is_err());
    }
    fn attempt(nonce: u64, max_fee: u128) -> Attempt {
        Attempt {
            id: [nonce as u8; 32],
            action: ExternalAction::Approve,
            fee_class: FeeClass::Funding,
            plan: TransactionPlan {
                chain: LOCAL_CHAIN,
                signer: [1; 20],
                to: [2; 20],
                value: 0,
                nonce,
                calldata_digest: [3; 32],
                gas: 100,
                max_fee,
                priority_fee: 1,
                l1_fee_cap: 0,
            },
            input: vec![],
            signed: None,
            charge: None,
            replacement_of: None,
            dispatch_attempted: false,
        }
    }
    #[test]
    fn tagged_financial_commands_decode_exact_wei_without_float_or_aliases() {
        #[derive(Deserialize, Serialize)]
        #[serde(tag = "operation")]
        enum Command {
            Prepare {
                #[serde(with = "wei")]
                fee: u128,
            },
        }
        for value in [
            json!({"operation":"Prepare","fee":2000000000u64}),
            json!({"operation":"Prepare","fee":u128::MAX.to_string()}),
        ] {
            let command: Command = serde_json::from_value(value).unwrap();
            let encoded = serde_json::to_vec(&command).unwrap();
            let _: Command = serde_json::from_slice(&encoded).unwrap();
        }
        for value in [
            json!(1.5),
            json!(-1),
            json!("01"),
            json!("1e3"),
            json!("340282366920938463463374607431768211456"),
        ] {
            assert!(
                serde_json::from_value::<Command>(json!({"operation":"Prepare","fee":value}))
                    .is_err()
            );
        }
    }
    #[test]
    fn expired_quote_refuses_new_funding_without_revoking_fresh_observation() {
        let (_, terms) = selected_terms();
        // Original quote expired at100. Authenticated-observation freshness at
        //110 can still diagnose protective state; it cannot authorize funding.
        let latest = observation_latest(
            110,
            110,
            0,
            &terms.timing,
            110,
            ObservationStage::Observation,
        )
        .unwrap();
        assert_eq!(latest, 111);
        assert!(terms.check_negotiation_time(latest).is_err());
        assert!(
            observation_latest(
                110,
                110,
                60,
                &terms.timing,
                110,
                ObservationStage::Observation
            )
            .is_err()
        );
    }
    // These deterministic policy tests deliberately do not fabricate NativeFunding
    // or claim protected-owner integration. NativeFunding still requires genuine
    // authenticated history, funding proof, approval and current selected lease.
    #[test]
    fn freshness_predicates_preserve_below_equal_above_boundaries() {
        let (_, terms) = selected_terms();
        let mut timing = terms.timing;
        timing.max_observation_age = 300;
        timing.native_clock_lag = 300;
        timing.clock_uncertainty = 2;
        let check = |native_time, observed, elapsed, wall| {
            FreshnessSample {
                native_time,
                observed,
                elapsed,
                timing: &timing,
                wall,
            }
            .latest()
        };
        // Lifetime equality refuses, whereas native lag and future-time equality pass.
        assert_eq!(check(1_000, 1_000, 299, 1_000), Ok(1_299));
        assert_eq!(
            check(1_000, 1_000, 300, 1_000),
            Err(FreshnessRefusal::ObservationLifetime)
        );
        assert_eq!(
            check(1_000, 1_000, 301, 1_000),
            Err(FreshnessRefusal::ObservationLifetime)
        );
        assert_eq!(check(703, 1_000, 0, 1_000), Ok(1_002));
        assert_eq!(check(702, 1_000, 0, 1_000), Ok(1_002));
        assert_eq!(
            check(701, 1_000, 0, 1_000),
            Err(FreshnessRefusal::NativeClockLag)
        );
        assert_eq!(check(1_001, 1_000, 0, 1_000), Ok(1_002));
        assert_eq!(check(1_002, 1_000, 0, 1_000), Ok(1_002));
        assert_eq!(
            check(1_003, 1_000, 0, 1_000),
            Err(FreshnessRefusal::FutureNativeTime)
        );
    }

    #[test]
    fn freshness_initial_aging_and_post_external_aging_are_distinct_samples() {
        let (_, terms) = selected_terms();
        let mut timing = terms.timing;
        timing.max_observation_age = 300;
        timing.native_clock_lag = 300;
        timing.clock_uncertainty = 2;
        // Virtual installation takes 299s: a newly issued observation is only
        // 2s old by policy, but its unchanged signed header is already 301s old.
        let installed = FreshnessSample {
            native_time: 1_000,
            observed: 1_299,
            elapsed: 0,
            timing: &timing,
            wall: 1_299,
        };
        assert_eq!(installed.latest(), Err(FreshnessRefusal::NativeClockLag));
        let initial = FreshnessSample {
            native_time: 1_000,
            observed: 1_000,
            elapsed: 0,
            timing: &timing,
            wall: 1_000,
        };
        assert_eq!(initial.latest(), Ok(1_002));
        let external = FreshnessSample {
            elapsed: 298,
            wall: 1_298,
            ..initial
        };
        assert_eq!(
            external.latest(),
            Err(FreshnessRefusal::ObservationLifetime)
        );
        // Reissuing on the same old view must not turn stale source DATA fresh.
        let reissued = FreshnessSample {
            observed: 1_299,
            elapsed: 0,
            wall: 1_299,
            ..external
        };
        assert_eq!(reissued.latest(), Err(FreshnessRefusal::NativeClockLag));
        // Separate consumption sample can cross equality after the prior join.
        let before = FreshnessSample {
            elapsed: 297,
            wall: 1_297,
            ..reissued
        };
        let before = FreshnessSample {
            observed: 1_000,
            ..before
        };
        assert_eq!(before.latest(), Ok(1_299));
        let after = FreshnessSample {
            elapsed: 298,
            wall: 1_298,
            ..before
        };
        assert_eq!(after.latest(), Err(FreshnessRefusal::ObservationLifetime));
    }

    #[test]
    fn freshness_ceil_rollback_overflow_and_first_refusal_are_preserved() {
        use std::time::Duration;
        assert_eq!(elapsed_seconds(Duration::ZERO), 0);
        assert_eq!(elapsed_seconds(Duration::from_nanos(1)), 1);
        assert_eq!(elapsed_seconds(Duration::from_secs(299)), 299);
        assert_eq!(elapsed_seconds(Duration::new(299, 1)), 300);
        assert_eq!(elapsed_seconds(Duration::MAX), u64::MAX);
        let (_, terms) = selected_terms();
        let mut timing = terms.timing;
        timing.max_observation_age = 300;
        timing.native_clock_lag = 300;
        timing.clock_uncertainty = 2;
        let sample = FreshnessSample {
            native_time: 1_000,
            observed: 1_000,
            elapsed: 299,
            timing: &timing,
            wall: 999,
        };
        assert_eq!(sample.latest(), Ok(1_299));
        let rollback = FreshnessSample {
            wall: 997,
            ..sample
        };
        assert_eq!(rollback.latest(), Err(FreshnessRefusal::FutureNativeTime));
        let expired = FreshnessSample {
            elapsed: 300,
            ..rollback
        };
        assert_eq!(expired.latest(), Err(FreshnessRefusal::ObservationLifetime));
        let wall_overflow = FreshnessSample {
            wall: u64::MAX,
            ..expired
        };
        assert_eq!(wall_overflow.latest(), Err(FreshnessRefusal::WallOverflow));
        let elapsed_overflow = FreshnessSample {
            elapsed: u64::MAX,
            ..expired
        };
        assert_eq!(
            elapsed_overflow.latest(),
            Err(FreshnessRefusal::ElapsedOverflow)
        );
        let expiry_overflow = FreshnessSample {
            observed: u64::MAX - 299,
            elapsed: 0,
            ..expired
        };
        assert_eq!(
            expiry_overflow.latest(),
            Err(FreshnessRefusal::ExpiryOverflow)
        );
        for reason in [
            FreshnessRefusal::WallOverflow,
            FreshnessRefusal::ElapsedOverflow,
            FreshnessRefusal::ExpiryOverflow,
        ] {
            assert!(matches!(reason.error(), cec_swap_core::Error::Deadline));
        }
        for reason in [
            FreshnessRefusal::ObservationLifetime,
            FreshnessRefusal::FutureNativeTime,
            FreshnessRefusal::NativeClockLag,
        ] {
            assert!(matches!(reason.error(), cec_swap_core::Error::Stale));
        }
        // Formatting a diagnostic consumes no new time and cannot change verdict.
        expiry_overflow.record(
            ObservationStage::CurrentConsumption,
            &expiry_overflow.latest(),
        );
        assert_eq!(
            expiry_overflow.latest(),
            Err(FreshnessRefusal::ExpiryOverflow)
        );
    }

    #[test]
    fn aggregate_budget_counts_nonce_max_failed_gas_and_removed_receipt() {
        let mut attempts = vec![attempt(0, 5), attempt(0, 8), attempt(1, 3)];
        let a = accounting(&attempts, FeeClass::Funding, 2000).unwrap();
        assert_eq!((a.actual_paid, a.unresolved_reserved), (0, 1100));
        attempts[0].charge = Some(CanonicalCharge {
            transaction: [4; 32],
            block: Header {
                number: 1,
                hash: [5; 32],
                parent: [0; 32],
                timestamp: 1,
            },
            success: false,
            gas_used: 70,
            effective_gas_price: 4,
            paid: 280,
        });
        let a = accounting(&attempts, FeeClass::Funding, 2000).unwrap();
        assert_eq!((a.actual_paid, a.unresolved_reserved), (280, 300));
        attempts[0].charge = None;
        let a = accounting(&attempts, FeeClass::Funding, 2000).unwrap();
        assert_eq!((a.actual_paid, a.unresolved_reserved), (0, 1100));
    }
    #[test]
    fn nonce_group_cannot_change_economic_action_budget() {
        let mut a = attempt(0, 5);
        a.action = ExternalAction::Claim;
        a.fee_class = FeeClass::Claim;
        assert!(accounting(&[a, attempt(0, 8)], FeeClass::Funding, 2000).is_err());
    }
    #[test]
    fn budgets_are_separate_and_overflow_refuses() {
        let mut claim = attempt(1, 8);
        claim.action = ExternalAction::Claim;
        claim.fee_class = FeeClass::Claim;
        let a = accounting(&[attempt(0, 5), claim], FeeClass::Claim, 2000).unwrap();
        assert_eq!((a.actual_paid, a.unresolved_reserved), (0, 800));
        assert!(accounting(&[attempt(0, u128::MAX)], FeeClass::Funding, u128::MAX).is_err());
    }
    #[test]
    fn native_eth_selection_binds_route_and_distinct_delivery_fee_policy() {
        let (mut selected, mut terms) = selected_terms();
        selected.route = LocalRoute::NativeEth;
        selected.token = [0; 20];
        selected.token_code_hash = [0; 32];
        terms.external = nam::External::Evm {
            chain_id: LOCAL_CHAIN,
            genesis: selected.genesis,
            asset: nam::EvmAsset::NativeCoin {},
            escrow: selected.escrow,
            escrow_code_hash: selected.escrow_code_hash,
            template: selected.selected_template(),
        };
        terms.execution_policy = selected.selected_execution_digest();
        terms.asset_behavior_policy = selected.selected_asset_behavior_digest();
        terms.finality_policy = selected.selected_finality_digest();
        terms.fees.external_withdrawal.ceiling = 1000000;
        assert_eq!(
            selected.check(&terms).unwrap().offer,
            terms.digest().unwrap()
        );
        let mut wrong = selected.clone();
        wrong.route = LocalRoute::DirectToken {
            expected_decimals: 18,
        };
        assert!(wrong.check(&terms).is_err());
        let mut wrong = selected.clone();
        wrong.token = [1; 20];
        assert!(wrong.check(&terms).is_err());
        let mut wrong = terms.clone();
        wrong.execution_policy = SelectedLocalPolicy::execution_digest();
        assert!(selected.check(&wrong).is_err());
        let mut wrong = terms;
        wrong.finality_policy = selected.finality().digest(LOCAL_CHAIN);
        assert!(selected.check(&wrong).is_err());
        let encoded = serde_json::to_value(selected).unwrap();
        let mut old = encoded.as_object().unwrap().clone();
        old.remove("route");
        assert!(serde_json::from_value::<SelectedLocalPolicy>(Value::Object(old)).is_err());
    }
    #[test]
    fn eth_principal_is_not_a_gas_fee_and_refund_withdrawal_is_aggregate() {
        let mut fund = attempt(0, 5);
        fund.action = ExternalAction::Fund;
        fund.plan.value = 1_000_000;
        assert_eq!(
            accounting(&[fund], FeeClass::Funding, 1000)
                .unwrap()
                .unresolved_reserved,
            500
        );
        let mut refund = attempt(1, 5);
        refund.action = ExternalAction::Refund;
        refund.fee_class = FeeClass::Refund;
        let mut withdraw = attempt(2, 8);
        withdraw.action = ExternalAction::Withdraw;
        withdraw.fee_class = FeeClass::Refund;
        let a = accounting(&[refund, withdraw], FeeClass::Refund, 2000).unwrap();
        assert_eq!(a.unresolved_reserved, 1300);
    }
    #[test]
    fn public_amounts_are_lossless_decimal_strings_above_u64() {
        let a = Accounting {
            class: FeeClass::Funding,
            actual_paid: u128::MAX,
            unresolved_reserved: 0,
            ceiling: u128::MAX,
        };
        let v = serde_json::to_value(a).unwrap();
        assert_eq!(v["actual_paid"], u128::MAX.to_string());
        let a = native_eth::Accounting {
            balance: u128::MAX,
            active_liabilities: 0,
            unpaid_credits: 0,
            donations: u128::MAX,
        };
        let v = serde_json::to_value(a).unwrap();
        assert_eq!(v["balance"], u128::MAX.to_string());
        let _: native_eth::Accounting = serde_json::from_value(v).unwrap();
    }
}
