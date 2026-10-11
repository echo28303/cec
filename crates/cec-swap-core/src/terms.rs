use crate::{Error, Hash, Result, Secret, hash};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    CecContributor,
    ExternalContributor,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ExternalNetwork {
    Bitcoin {
        genesis: Hash,
        script_template: Hash,
    },
    EthereumEth {
        chain_id: u64,
        genesis: Hash,
        contract: [u8; 20],
        bytecode: Hash,
        template: Hash,
    },
    BaseUsdc {
        chain_id: u64,
        token: [u8; 20],
        contract: [u8; 20],
        bytecode: Hash,
        template: Hash,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeePolicy {
    pub cec_native_fee: u64,
    pub external_funding_max: u128,
    pub external_claim_max: u128,
    pub external_refund_max: u128,
    /// Gas budget for delivery of resolved native ETH credit; never principal.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub external_withdrawal_max: u128,
    pub cec_payer: Role,
    pub external_payer: Role,
}

fn is_zero(value: &u128) -> bool {
    *value == 0
}

/// Agreed conservative envelopes in common seconds, certified by adapters at
/// execution. Lag limits cover TOTAL native-to-true-common lag, including local
/// clock calibration. `clock_uncertainty` bounds each of local calibration error
/// and native future skew relative to that clock; simultaneous worst cases cost
/// twice this bound when mapping earliest native maturity. These liveness/clock
/// assumptions must be qualified explicitly; a fresh RPC does not prove them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeadlinePolicy {
    pub cec_refund_earliest: u64,
    pub external_refund_earliest: u64,
    pub external_refund_latest: u64,
    pub external_resolution_budget: u64,
    pub secret_observation_budget: u64,
    pub cec_claim_budget: u64,
    pub cec_recovery_budget: u64,
    pub external_claim_budget: u64,
    pub safety_margin: u64,
    pub max_observation_age: u64,
    pub cec_clock_lag_max: u64,
    pub external_clock_lag_max: u64,
    pub clock_uncertainty: u64,
    pub latest_new_exposure: u64,
}
impl DeadlinePolicy {
    pub fn validate(&self) -> Result<()> {
        if self.max_observation_age == 0
            || self.cec_clock_lag_max == 0
            || self.external_clock_lag_max == 0
            || self.clock_uncertainty == 0
            || self.clock_uncertainty > 3600
            || self.safety_margin == 0
            || self.external_resolution_budget == 0
            || self.external_claim_budget == 0
            || self.cec_claim_budget == 0
            || self.external_refund_latest < self.external_refund_earliest
        {
            return Err(Error::Deadline);
        }
        let sum = [
            self.external_refund_latest,
            self.external_resolution_budget,
            self.secret_observation_budget,
            self.cec_claim_budget,
            self.cec_recovery_budget,
            self.safety_margin,
        ]
        .into_iter()
        .try_fold(0u64, |a, b| a.checked_add(b))
        .ok_or(Error::Deadline)?;
        let cutoff = self
            .external_refund_earliest
            .checked_sub(self.external_claim_budget)
            .and_then(|v| v.checked_sub(self.safety_margin))
            .ok_or(Error::Deadline)?;
        if self.cec_refund_earliest <= sum || self.latest_new_exposure >= cutoff {
            return Err(Error::Deadline);
        }
        Ok(())
    }
}

/// Every field below participates in the signed canonical binary encoding.
/// Destinations are chain-specific canonical bytes, verified by each adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    pub schema: u16,
    pub protocol: u16,
    pub cec_genesis: Hash,
    pub cec_network: Hash,
    pub cec_configuration: Hash,
    pub native_suite: u32,
    pub native_profile: Hash,
    pub external: ExternalNetwork,
    pub cec_gross: u64,
    pub cec_min_receive: u64,
    pub external_gross: u128,
    pub external_min_receive: u128,
    pub fees: FeePolicy,
    pub cec_claim_destination: Vec<u8>,
    pub cec_refund_destination: Vec<u8>,
    pub external_claim_destination: Vec<u8>,
    pub external_refund_destination: Vec<u8>,
    pub hashlock: Hash,
    pub cec_expiry: u64,
    pub cec_activation_cutoff: u64,
    pub cec_minimum_remaining: u64,
    pub cec_fee_policy: Hash,
    pub external_expiry: u64,
    pub quote_expiry: u64,
    pub confirmation_policy: Hash,
    pub deadlines: DeadlinePolicy,
    pub nonce: Hash,
    pub cec_identity: Hash,
    pub external_identity: Hash,
    pub adapter_version: u32,
}
impl Agreement {
    pub fn validate(&self) -> Result<()> {
        let native_eth = matches!(self.external, ExternalNetwork::EthereumEth { .. });
        if self.schema != if native_eth { 2 } else { 1 }
            || (!native_eth && self.fees.external_withdrawal_max != 0)
            || (native_eth
                && (self.fees.external_withdrawal_max == 0
                    || self.external_min_receive != self.external_gross
                    || self.external_claim_destination.len() != 20
                    || self.external_refund_destination.len() != 20
                    || self.external_claim_destination.iter().all(|b| *b == 0)
                    || self.external_refund_destination.iter().all(|b| *b == 0)))
            || self.protocol != 1
            || self.native_suite != 1
            || self.adapter_version != 1
            || self.cec_gross == 0
            || self.external_gross == 0
            || self.cec_min_receive == 0
            || self.external_min_receive == 0
            || self.cec_min_receive > self.cec_gross
            || self.external_min_receive > self.external_gross
            || self.cec_identity == self.external_identity
            || self.fees.cec_payer != Role::CecContributor
            || self.fees.external_payer != Role::ExternalContributor
            || self.cec_expiry == 0
            || self.external_expiry == 0
            || self.quote_expiry == 0
            || self.cec_expiry <= self.cec_activation_cutoff
            || self.cec_minimum_remaining == 0
            || self.cec_minimum_remaining > self.cec_expiry - self.cec_activation_cutoff
        {
            return Err(Error::Terms);
        }
        if matches!(self.external, ExternalNetwork::Bitcoin { .. })
            && self.external_expiry < 500_000_000
        {
            return Err(Error::Terms);
        }
        if self.cec_min_receive
            != self
                .cec_gross
                .checked_sub(self.fees.cec_native_fee)
                .ok_or(Error::Terms)?
        {
            return Err(Error::Terms);
        }
        for d in [
            &self.cec_claim_destination,
            &self.cec_refund_destination,
            &self.external_claim_destination,
            &self.external_refund_destination,
        ] {
            if d.is_empty() || d.len() > 512 {
                return Err(Error::Terms);
            }
        }
        self.deadlines.validate()?;
        // Signed envelopes must conservatively cover actual native thresholds.
        // BTC timestamp CLTV inclusion needs previous-block MTP strictly > T;
        // integer MTP therefore first qualifies at T+1. Base/CEC use >= T.
        let p = &self.deadlines;
        let strict = if matches!(self.external, ExternalNetwork::Bitcoin { .. }) {
            1
        } else {
            0
        };
        let external_threshold = self
            .external_expiry
            .checked_add(strict)
            .ok_or(Error::Deadline)?;
        let future_skew = p.clock_uncertainty.checked_mul(2).ok_or(Error::Deadline)?;
        let cec_earliest = self
            .cec_expiry
            .checked_sub(future_skew)
            .ok_or(Error::Deadline)?;
        let external_earliest = external_threshold
            .checked_sub(future_skew)
            .ok_or(Error::Deadline)?;
        let external_latest = external_threshold
            .checked_add(p.external_clock_lag_max)
            .ok_or(Error::Deadline)?;
        if p.cec_refund_earliest > cec_earliest
            || p.external_refund_earliest > external_earliest
            || p.external_refund_latest < external_latest
        {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    pub fn canonical(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut b = if self.schema == 1 {
            b"CEC-SWAP-WHOLE-ORDER-v1\0".to_vec()
        } else {
            b"CEC-SWAP-WHOLE-ORDER-v2\0".to_vec()
        };
        macro_rules! n {
            ($v:expr) => {
                b.extend_from_slice(&$v.to_be_bytes())
            };
        }
        n!(self.schema);
        n!(self.protocol);
        b.extend(self.cec_genesis);
        b.extend(self.cec_network);
        b.extend(self.cec_configuration);
        n!(self.native_suite);
        b.extend(self.native_profile);
        match &self.external {
            ExternalNetwork::Bitcoin {
                genesis,
                script_template,
            } => {
                b.push(0);
                b.extend(genesis);
                b.extend(script_template);
            }
            ExternalNetwork::EthereumEth {
                chain_id,
                genesis,
                contract,
                bytecode,
                template,
            } => {
                b.push(2);
                n!(chain_id);
                b.extend(genesis);
                b.extend(contract);
                b.extend(bytecode);
                b.extend(template);
            }
            ExternalNetwork::BaseUsdc {
                chain_id,
                token,
                contract,
                bytecode,
                template,
            } => {
                b.push(1);
                n!(chain_id);
                b.extend(token);
                b.extend(contract);
                b.extend(bytecode);
                b.extend(template);
            }
        }
        n!(self.cec_gross);
        n!(self.cec_min_receive);
        n!(self.external_gross);
        n!(self.external_min_receive);
        n!(self.fees.cec_native_fee);
        n!(self.fees.external_funding_max);
        n!(self.fees.external_claim_max);
        n!(self.fees.external_refund_max);
        if self.schema == 2 {
            n!(self.fees.external_withdrawal_max);
        }
        b.push(self.fees.cec_payer as u8);
        b.push(self.fees.external_payer as u8);
        for d in [
            &self.cec_claim_destination,
            &self.cec_refund_destination,
            &self.external_claim_destination,
            &self.external_refund_destination,
        ] {
            n!(d.len() as u32);
            b.extend(d);
        }
        b.extend(self.hashlock);
        n!(self.cec_expiry);
        n!(self.external_expiry);
        n!(self.quote_expiry);
        n!(self.cec_activation_cutoff);
        n!(self.cec_minimum_remaining);
        b.extend(self.cec_fee_policy);
        b.extend(self.confirmation_policy);
        let p = &self.deadlines;
        for v in [
            p.cec_refund_earliest,
            p.external_refund_earliest,
            p.external_refund_latest,
            p.external_resolution_budget,
            p.secret_observation_budget,
            p.cec_claim_budget,
            p.cec_recovery_budget,
            p.external_claim_budget,
            p.safety_margin,
            p.max_observation_age,
            p.cec_clock_lag_max,
            p.external_clock_lag_max,
            p.clock_uncertainty,
            p.latest_new_exposure,
        ] {
            n!(v);
        }
        b.extend(self.nonce);
        b.extend(self.cec_identity);
        b.extend(self.external_identity);
        n!(self.adapter_version);
        Ok(b)
    }
    pub fn digest(&self) -> Result<Hash> {
        Ok(hash(&self.canonical()?))
    }
    pub fn private_commitment(&self, salt: &Secret) -> Result<Hash> {
        // Exact native cec_crypto::swap::private_agreement_commitment framing;
        // no heavy proof dependency needed by external-chain adapters.
        use sha2::{Digest, Sha256};
        let tag = b"SWAP-PRIVATE-AGREEMENT-v1";
        let canonical = self.canonical()?;
        let mut h = Sha256::new();
        h.update(b"CEC\0");
        h.update((tag.len() as u16).to_le_bytes());
        h.update(tag);
        h.update(2u16.to_le_bytes());
        for f in [salt.as_bytes().as_slice(), canonical.as_slice()] {
            h.update((f.len() as u64).to_le_bytes());
            h.update(f);
        }
        Ok(h.finalize().into())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAgreement {
    pub terms: Agreement,
    pub cec_signature: Vec<u8>,
    pub external_signature: Vec<u8>,
}
impl SignedAgreement {
    /// CLI callers supply bytes from owner-only files, never command arguments.
    pub fn sign_from_private_bytes(
        terms: Agreement,
        cec: &[u8; 32],
        external: &[u8; 32],
    ) -> Result<Self> {
        Self::sign(
            terms,
            &SigningKey::from_bytes(cec),
            &SigningKey::from_bytes(external),
        )
    }
    pub fn sign(terms: Agreement, cec: &SigningKey, external: &SigningKey) -> Result<Self> {
        use ed25519_dalek::Signer;
        if cec.verifying_key().to_bytes() != terms.cec_identity
            || external.verifying_key().to_bytes() != terms.external_identity
        {
            return Err(Error::Signature);
        }
        let bytes = terms.canonical()?;
        Ok(Self {
            terms,
            cec_signature: cec.sign(&bytes).to_bytes().to_vec(),
            external_signature: external.sign(&bytes).to_bytes().to_vec(),
        })
    }
    pub fn verify(&self) -> Result<Hash> {
        let bytes = self.terms.canonical()?;
        for (key, signature) in [
            (&self.terms.cec_identity, &self.cec_signature),
            (&self.terms.external_identity, &self.external_signature),
        ] {
            let vk = VerifyingKey::from_bytes(key).map_err(|_| Error::Signature)?;
            let sig = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
            vk.verify_strict(&bytes, &sig)
                .map_err(|_| Error::Signature)?;
        }
        Ok(hash(&bytes))
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 16 * 1024 {
            return Err(Error::Limit);
        }
        let quote: Self = serde_json::from_slice(bytes).map_err(|_| Error::Terms)?;
        quote.verify()?;
        Ok(quote)
    }
}
