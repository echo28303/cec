//! Immutable external originals carried by the native protected recovery package.
//! There is no journal installation, signer activation, or RPC entry point.
use crate::native_swap_signer::{
    ExternalAccountIdentity, ExternalAddress, ExternalChain, ExternalSigner,
};
use crate::swap_recovery::{Backend, CaptureInputs};
use crate::{Id, Result, WalletError};
use cec_swap_core::{
    nam_terms::{EvmAsset, ExpectedTerms, External, ExternalDestination, Role, SignedTerms, Terms},
    store::{EncryptedJournal, JournalCheckpoint, PortableJournal},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const PRE_FUND_SCHEMA: &str = "cec-native-external-pre-fund-original-v1";
const MAX_PRE_FUND_BYTES: usize = 1024 * 1024;

#[cfg(test)]
#[path = "native_swap_original_fixture_tests.rs"]
pub(crate) mod fixture;

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreFundSwapPolicy {
    Bitcoin(cec_swap_btc::nam::SelectedLocalPolicy),
    Evm {
        policy: cec_swap_base::nam::SelectedLocalPolicy,
        #[serde(with = "cec_swap_base::nam::wei")]
        emergency_reserve: u128,
    },
}

impl PreFundSwapPolicy {
    pub fn digest(&self) -> Result<Id> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?);
        let mut digest = Sha256::new();
        digest.update(b"CEC-NATIVE-EXTERNAL-PRE-FUND-POLICY-v1\0");
        digest.update(bytes.as_slice());
        Ok(digest.finalize().into())
    }

    fn validate(
        &self,
        journal: &PortableJournal,
        inputs: &CaptureInputs,
        account: &ExternalAccountIdentity,
        preimage: Option<&Zeroizing<Id>>,
    ) -> Result<(JournalCheckpoint, OriginalPreimageCoverage)> {
        let signed = read_terms(inputs)?;
        let expected =
            ExpectedTerms::decode_private(&inputs.expected_terms, inputs.role, inputs.identity)
                .map_err(|_| WalletError::RecoveryGuarded)?;
        check_swap_beneficiaries(inputs.role, inputs.owner, &signed.offer.terms, account)?;
        require(
            signed
                .offer
                .terms
                .digest()
                .map_err(|_| WalletError::RecoveryGuarded)?
                == inputs.trade,
        )?;
        let preimage = check_preimage(inputs.role, signed.offer.terms.hashlock, preimage)?;
        let journal = match (self, &account.chain) {
            (Self::Bitcoin(policy), ExternalChain::BitcoinRegtest { .. })
                if inputs.backend == Backend::Bitcoin =>
            {
                cec_swap_btc::nam::LocalNamAdapter::validate_pre_fund_portable(
                    journal,
                    &signed,
                    &expected,
                    &inputs.native_context,
                    policy,
                )
                .map_err(|_| WalletError::RecoveryGuarded)
            }
            (
                Self::Evm {
                    policy,
                    emergency_reserve,
                },
                ExternalChain::EvmLocal { identity },
            ) if inputs.backend == Backend::LocalEvm => {
                require(policy.is_native_eth() && &policy.eth_identity() == identity)?;
                cec_swap_base::nam::LocalNamAdapter::validate_pre_fund_portable(
                    journal,
                    &signed,
                    &expected,
                    &inputs.native_context,
                    policy,
                    *emergency_reserve,
                )
                .map_err(|_| WalletError::RecoveryGuarded)
            }
            _ => Err(WalletError::RecoveryGuarded),
        }?;
        Ok((journal, preimage))
    }
}

/// Independently selected before capture and retained outside the package.
/// At this stage `inputs.trade` is the exact bilateral agreement's terms
/// digest. A native escrow-derived trade ID requires the native original.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreFundSwapExpectation {
    pub inputs: CaptureInputs,
    pub policy_digest: Id,
    pub journal: JournalCheckpoint,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreFundPayload {
    schema: String,
    source: Id,
    account: Id,
    inputs: CaptureInputs,
    policy: PreFundSwapPolicy,
    journal: PortableJournal,
    #[serde(with = "protected_preimage")]
    preimage: Option<Zeroizing<Id>>,
}

mod protected_preimage {
    use super::*;

    pub(super) fn serialize<S: serde::Serializer>(
        value: &Option<Zeroizing<Id>>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.as_deref().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Zeroizing<Id>>, D::Error> {
        Ok(Option::<Id>::deserialize(deserializer)?.map(Zeroizing::new))
    }
}

/// Coverage of the exact original secret where this role is its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginalPreimageCoverage {
    NotOwned,
    Retained,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSwapOriginalSummary {
    pub trade: Id,
    pub account: Id,
    pub role: Role,
    pub journal: JournalCheckpoint,
    /// A pre-Fund journal does not establish an original native checkpoint.
    pub native_checkpoint: Option<Id>,
    pub owned_preimage: OriginalPreimageCoverage,
}

pub(crate) struct NativeSwapOriginal {
    retained: Zeroizing<Vec<u8>>,
    summary: NativeSwapOriginalSummary,
}

impl NativeSwapOriginal {
    /// The caller holds the actual external journal's sole writer lease and
    /// authenticated selected native custody while recording the original cut.
    pub(crate) fn capture_pre_fund(
        journal: &EncryptedJournal,
        policy: PreFundSwapPolicy,
        intended: &PreFundSwapExpectation,
        account: &ExternalAccountIdentity,
        signer: &ExternalSigner,
        expected_source: Id,
        expected_owner: Id,
        preimage: Option<&Zeroizing<Id>>,
    ) -> Result<Self> {
        require(
            journal.sequence() == 1
                && journal.head() == intended.journal.head
                && journal
                    .restored_checkpoint()
                    .map_err(|_| WalletError::RecoveryGuarded)?
                    .is_none(),
        )?;
        let payload = PreFundPayload {
            schema: PRE_FUND_SCHEMA.into(),
            source: expected_source,
            account: account.id,
            inputs: intended.inputs.clone(),
            policy,
            journal: journal
                .capture_complete()
                .map_err(|_| WalletError::RecoveryGuarded)?,
            preimage: preimage.cloned(),
        };
        let summary = validate_pre_fund(
            &payload,
            intended,
            account,
            signer,
            expected_source,
            expected_owner,
        )?;
        let retained = encode_pre_fund(&payload)?;
        journal
            .check_current()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(Self { retained, summary })
    }

    pub(crate) fn reopen_pre_fund(
        retained: Zeroizing<Vec<u8>>,
        intended: &PreFundSwapExpectation,
        account: &ExternalAccountIdentity,
        signer: &ExternalSigner,
        expected_source: Id,
        expected_owner: Id,
    ) -> Result<Self> {
        require(retained.len() <= MAX_PRE_FUND_BYTES)?;
        let payload: PreFundPayload =
            serde_json::from_slice(&retained).map_err(|_| WalletError::Artifact)?;
        require(encode_pre_fund(&payload)?.as_slice() == retained.as_slice())?;
        let summary = validate_pre_fund(
            &payload,
            intended,
            account,
            signer,
            expected_source,
            expected_owner,
        )?;
        Ok(Self { retained, summary })
    }

    pub(crate) fn retained_bytes(&self) -> &[u8] {
        &self.retained
    }

    pub(crate) fn summary(&self) -> NativeSwapOriginalSummary {
        self.summary
    }
}

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

fn encode_pre_fund(payload: &PreFundPayload) -> Result<Zeroizing<Vec<u8>>> {
    let retained = Zeroizing::new(serde_json::to_vec(payload).map_err(|_| WalletError::Artifact)?);
    require(retained.len() <= MAX_PRE_FUND_BYTES)?;
    Ok(retained)
}

fn validate_pre_fund(
    payload: &PreFundPayload,
    intended: &PreFundSwapExpectation,
    account: &ExternalAccountIdentity,
    signer: &ExternalSigner,
    expected_source: Id,
    expected_owner: Id,
) -> Result<NativeSwapOriginalSummary> {
    require(
        payload.schema == PRE_FUND_SCHEMA
            && payload.source == expected_source
            && payload.account == account.id
            && expected_owner != [0; 32]
            && payload.inputs.owner == expected_owner
            && payload.inputs == intended.inputs
            && signer.identity(expected_source, &account.chain)? == *account
            && payload.policy.digest()? == intended.policy_digest,
    )?;
    let (journal, owned_preimage) = payload.policy.validate(
        &payload.journal,
        &payload.inputs,
        account,
        payload.preimage.as_ref(),
    )?;
    require(journal == intended.journal)?;
    Ok(NativeSwapOriginalSummary {
        trade: payload.inputs.trade,
        account: account.id,
        role: payload.inputs.role,
        journal,
        native_checkpoint: None,
        owned_preimage,
    })
}

fn check_preimage(
    role: Role,
    hashlock: Id,
    preimage: Option<&Zeroizing<Id>>,
) -> Result<OriginalPreimageCoverage> {
    match (role, preimage) {
        (Role::NativeContributor, Some(preimage)) => {
            let digest: Id = Sha256::digest(preimage.as_slice()).into();
            require(digest == hashlock)?;
            Ok(OriginalPreimageCoverage::Retained)
        }
        (Role::NativeContributor, None) => Ok(OriginalPreimageCoverage::Missing),
        (Role::ExternalContributor, None) => Ok(OriginalPreimageCoverage::NotOwned),
        (Role::ExternalContributor, Some(_)) => Err(WalletError::RecoveryGuarded),
    }
}

#[cfg(test)]
#[test]
fn original_preimage_requires_matching_hashlock_and_owning_role() {
    let native = Role::NativeContributor;
    let external = Role::ExternalContributor;
    let original = Zeroizing::new([0x45; 32]);
    let wrong = Zeroizing::new([0x46; 32]);
    let hashlock = Sha256::digest(original.as_slice()).into();
    assert_eq!(
        check_preimage(native, hashlock, Some(&original)).unwrap(),
        OriginalPreimageCoverage::Retained
    );
    assert_eq!(
        check_preimage(native, hashlock, None).unwrap(),
        OriginalPreimageCoverage::Missing
    );
    assert_eq!(
        check_preimage(external, hashlock, None).unwrap(),
        OriginalPreimageCoverage::NotOwned
    );
    assert!(check_preimage(native, hashlock, Some(&wrong)).is_err());
    assert!(check_preimage(external, hashlock, Some(&original)).is_err());
}

fn read_terms(inputs: &CaptureInputs) -> Result<SignedTerms> {
    SignedTerms::from_canonical(&inputs.signed_terms).map_err(|_| WalletError::RecoveryGuarded)
}

pub(crate) fn check_swap_beneficiaries(
    role: Role,
    owner: Id,
    terms: &Terms,
    account: &ExternalAccountIdentity,
) -> Result<()> {
    let (native_owner, destination) = match role {
        Role::NativeContributor => (
            terms.beneficiaries.native_refund,
            &terms.beneficiaries.external_claim,
        ),
        Role::ExternalContributor => (
            terms.beneficiaries.native_claim,
            &terms.beneficiaries.external_refund,
        ),
    };
    require(native_owner == owner)?;
    let compatible = match (
        &account.chain,
        &account.address,
        &terms.external,
        destination,
    ) {
        (
            ExternalChain::BitcoinRegtest { genesis },
            ExternalAddress::BitcoinP2wpkh { script_pubkey, .. },
            External::Bitcoin {
                genesis: actual, ..
            },
            ExternalDestination::BitcoinScript(script),
        ) => genesis == actual && script_pubkey == script,
        (
            ExternalChain::EvmLocal { identity },
            ExternalAddress::Evm { address },
            External::Evm {
                chain_id,
                genesis,
                asset: EvmAsset::NativeCoin {},
                escrow,
                escrow_code_hash,
                ..
            },
            ExternalDestination::EvmAddress(beneficiary),
        ) => {
            identity.chain == *chain_id
                && identity.genesis == *genesis
                && identity.escrow == *escrow
                && identity.escrow_code_hash == *escrow_code_hash
                && address == beneficiary
        }
        _ => false,
    };
    require(compatible)
}
