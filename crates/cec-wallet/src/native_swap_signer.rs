//! External-account key material for the native protected swap owner.
use crate::{Id, Result, WalletError};
use cec_swap_base::{native_eth, transaction};
use cec_swap_btc::bitcoin::{
    self, Network,
    hashes::Hash,
    secp256k1::{self, Secp256k1, SecretKey},
};
use p256::elliptic_curve::subtle::ConstantTimeEq;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalChain {
    BitcoinRegtest { genesis: Id },
    EvmLocal { identity: native_eth::Identity },
}

impl ExternalChain {
    pub fn bitcoin_regtest() -> Self {
        Self::BitcoinRegtest {
            genesis: bitcoin::blockdata::constants::genesis_block(Network::Regtest)
                .block_hash()
                .to_byte_array(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::BitcoinRegtest { .. } if *self == Self::bitcoin_regtest() => Ok(()),
            Self::EvmLocal { identity } => identity.validate().map_err(|_| WalletError::Network),
            _ => Err(WalletError::Network),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalAddress {
    BitcoinP2wpkh {
        address: String,
        script_pubkey: Vec<u8>,
    },
    Evm {
        address: [u8; 20],
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAccountIdentity {
    pub id: Id,
    pub chain: ExternalChain,
    pub address: ExternalAddress,
}

/// One independently generated secp256k1 key. Only the protected custody owner
/// can persist or reopen its bytes. There is no production signing method here.
pub(crate) struct ExternalSigner(Zeroizing<[u8; 32]>);

impl ExternalSigner {
    pub(crate) fn generate() -> Result<Self> {
        loop {
            let mut bytes = Zeroizing::new([0u8; 32]);
            OsRng
                .try_fill_bytes(&mut *bytes)
                .map_err(|_| WalletError::Crypto)?;
            if let Ok(signer) = Self::from_bytes(bytes) {
                return Ok(signer);
            }
        }
    }

    pub(crate) fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Result<Self> {
        let mut key = SecretKey::from_slice(&*bytes).map_err(|_| WalletError::Crypto)?;
        key.non_secure_erase();
        Ok(Self(bytes))
    }

    pub(crate) fn protected_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn matches_retained_key(&self, other: &[u8; 32]) -> bool {
        bool::from(self.0.as_slice().ct_eq(other))
    }

    pub(crate) fn bitcoin_public_key(&self) -> Result<bitcoin::PublicKey> {
        let mut key = SecretKey::from_slice(&*self.0).map_err(|_| WalletError::Crypto)?;
        let public = secp256k1::PublicKey::from_secret_key(&Secp256k1::signing_only(), &key);
        key.non_secure_erase();
        Ok(bitcoin::PublicKey::new(public))
    }

    pub(crate) fn identity(
        &self,
        source: Id,
        chain: &ExternalChain,
    ) -> Result<ExternalAccountIdentity> {
        if source == [0; 32] {
            return Err(WalletError::RecoveryGuarded);
        }
        chain.validate()?;
        let mut id = Sha256::new();
        id.update(b"CEC-NATIVE-EXTERNAL-ACCOUNT-V1\0");
        id.update(source);
        let address = match chain {
            ExternalChain::BitcoinRegtest { genesis } => {
                let key = bitcoin::CompressedPublicKey(self.bitcoin_public_key()?.inner);
                let address = bitcoin::Address::p2wpkh(&key, Network::Regtest);
                let script_pubkey = address.script_pubkey().into_bytes();
                id.update([0]);
                id.update(genesis);
                id.update(&script_pubkey);
                ExternalAddress::BitcoinP2wpkh {
                    address: address.to_string(),
                    script_pubkey,
                }
            }
            ExternalChain::EvmLocal { identity } => {
                let address =
                    transaction::address_for_key(&self.0).map_err(|_| WalletError::Crypto)?;
                id.update([1]);
                id.update(identity.chain.to_be_bytes());
                id.update(identity.genesis);
                id.update(identity.escrow);
                id.update(identity.escrow_code_hash);
                id.update(address);
                ExternalAddress::Evm { address }
            }
        };
        Ok(ExternalAccountIdentity {
            id: id.finalize().into(),
            chain: chain.clone(),
            address,
        })
    }
}

// These methods prove custody using disposable candidates with no route to a
// submission service. Trusted fixture approvals are selected before candidates.
#[cfg(test)]
mod offline {
    use super::*;
    use cec_swap_base::TransactionPlan;
    use cec_swap_btc::{FundingCoin, SoftwareSigner};
    use cec_swap_core::nam_terms::Role;

    #[derive(Clone)]
    pub(crate) struct OfflineApproval {
        pub account: Id,
        pub chain: ExternalChain,
        pub role: Role,
        pub valid_before: u64,
    }

    #[derive(Clone)]
    pub(crate) struct BitcoinSigningApproval {
        pub scope: OfflineApproval,
        pub outpoint: bitcoin::OutPoint,
        pub transaction_digest: Id,
        pub maximum_fee_sats: u64,
    }

    #[derive(Clone)]
    pub(crate) struct BitcoinSigningCandidate<'a> {
        pub chain: &'a ExternalChain,
        pub role: Role,
        pub now: u64,
        pub transaction: &'a bitcoin::Transaction,
        pub coin: &'a FundingCoin,
    }

    #[derive(Clone)]
    pub(crate) struct EvmSigningApproval {
        pub scope: OfflineApproval,
        pub original: Id,
        pub refund_at: u64,
        pub plan: TransactionPlan,
        pub maximum_fee_wei: u128,
    }

    #[derive(Clone)]
    pub(crate) struct EvmSigningCandidate<'a> {
        pub chain: &'a ExternalChain,
        pub role: Role,
        pub now: u64,
        pub contract_code: &'a [u8],
        pub plan: &'a TransactionPlan,
        pub calldata: &'a [u8],
    }

    impl ExternalSigner {
        pub(crate) fn prove_bitcoin_offline(
            &self,
            source: Id,
            selected: &ExternalAccountIdentity,
            approval: &BitcoinSigningApproval,
            candidate: &BitcoinSigningCandidate<'_>,
        ) -> Result<bitcoin::Transaction> {
            self.check_offline_scope(
                source,
                selected,
                &approval.scope,
                candidate.chain,
                candidate.role,
                candidate.now,
            )?;
            let ExternalAddress::BitcoinP2wpkh { script_pubkey, .. } = &selected.address else {
                return Err(WalletError::RecoveryGuarded);
            };
            let tx = candidate.transaction;
            let ([input], [output]) = (tx.input.as_slice(), tx.output.as_slice()) else {
                return Err(WalletError::RecoveryGuarded);
            };
            let prevout = candidate
                .coin
                .output()
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let fee = prevout
                .value
                .to_sat()
                .checked_sub(output.value.to_sat())
                .ok_or(WalletError::RecoveryGuarded)?;
            if candidate.coin.outpoint() != approval.outpoint
                || input.previous_output != approval.outpoint
                || !input.script_sig.is_empty()
                || !input.witness.is_empty()
                || prevout.script_pubkey.as_bytes() != script_pubkey
                || output.script_pubkey.as_bytes() != script_pubkey
                || output.value.to_sat() == 0
                || fee == 0
                || fee > approval.maximum_fee_sats
                || Sha256::digest(bitcoin::consensus::serialize(tx)).as_slice()
                    != approval.transaction_digest
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let key = SecretKey::from_slice(&*self.0).map_err(|_| WalletError::Crypto)?;
            SoftwareSigner::new(key)
                .sign_p2wpkh(tx, std::slice::from_ref(candidate.coin))
                .map_err(|_| WalletError::Crypto)
        }

        pub(crate) fn prove_evm_offline(
            &self,
            source: Id,
            selected: &ExternalAccountIdentity,
            approval: &EvmSigningApproval,
            candidate: &EvmSigningCandidate<'_>,
        ) -> Result<Vec<u8>> {
            self.check_offline_scope(
                source,
                selected,
                &approval.scope,
                candidate.chain,
                candidate.role,
                candidate.now,
            )?;
            let (ExternalChain::EvmLocal { identity }, ExternalAddress::Evm { address }) =
                (&selected.chain, &selected.address)
            else {
                return Err(WalletError::RecoveryGuarded);
            };
            let plan = candidate.plan;
            if approval.original == [0; 32]
                || approval.refund_at == 0
                || candidate.now < approval.refund_at
                || plan != &approval.plan
                || plan.chain != identity.chain
                || plan.to != identity.escrow
                || plan.signer != *address
                || plan.value != 0
                || plan.l1_fee_cap != 0
                || plan.max_fee == 0
                || candidate.contract_code.is_empty()
                || native_eth::code_hash(candidate.contract_code) != identity.escrow_code_hash
                || native_eth::refund_calldata(approval.original) != candidate.calldata
                || native_eth::digest(candidate.calldata) != plan.calldata_digest
                || plan
                    .maximum_cost()
                    .map_err(|_| WalletError::RecoveryGuarded)?
                    > approval.maximum_fee_wei
            {
                return Err(WalletError::RecoveryGuarded);
            }
            transaction::sign_local(plan, candidate.calldata, &self.0)
                .map_err(|_| WalletError::Crypto)
        }

        fn check_offline_scope(
            &self,
            source: Id,
            selected: &ExternalAccountIdentity,
            approval: &OfflineApproval,
            chain: &ExternalChain,
            role: Role,
            now: u64,
        ) -> Result<()> {
            if now == 0
                || now >= approval.valid_before
                || role != Role::ExternalContributor
                || role != approval.role
                || approval.account != selected.id
                || approval.chain != selected.chain
                || chain != &selected.chain
                || self.identity(source, chain)? != *selected
            {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) use offline::{
    BitcoinSigningApproval, BitcoinSigningCandidate, EvmSigningApproval, EvmSigningCandidate,
    OfflineApproval,
};

#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::*;
    use bitcoin::{
        Amount, EcdsaSighashType, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness, absolute,
        secp256k1::Message, sighash::SighashCache,
    };
    use cec_swap_base::TransactionPlan;
    use cec_swap_btc::FundingCoin;
    use cec_swap_core::nam_terms::Role;

    const SOURCE: Id = [0x53; 32];

    fn evm_chain(code: &[u8]) -> ExternalChain {
        ExternalChain::EvmLocal {
            identity: native_eth::Identity {
                chain: native_eth::LOCAL_CHAIN,
                genesis: [0x45; 32],
                escrow: [0x24; 20],
                escrow_code_hash: native_eth::code_hash(code),
                local_fixture: true,
            },
        }
    }

    fn approved(account: &ExternalAccountIdentity) -> OfflineApproval {
        OfflineApproval {
            account: account.id,
            chain: account.chain.clone(),
            role: Role::ExternalContributor,
            valid_before: 12,
        }
    }

    #[test]
    fn external_swap_signer_keys_reopen_with_independent_scopes() {
        let btc = ExternalSigner::generate().unwrap();
        let evm = ExternalSigner::generate().unwrap();
        assert!(!btc.matches_retained_key(evm.protected_bytes()));
        let btc_chain = ExternalChain::bitcoin_regtest();
        let evm_chain = evm_chain(&[0]);
        let btc_identity = btc.identity(SOURCE, &btc_chain).unwrap();
        let evm_identity = evm.identity(SOURCE, &evm_chain).unwrap();
        assert_ne!(btc_identity.id, evm_identity.id);
        assert_ne!(evm_identity, btc.identity(SOURCE, &evm_chain).unwrap());
        assert_ne!(btc_identity, btc.identity([0x54; 32], &btc_chain).unwrap());
        assert!(btc.identity([0; 32], &btc_chain).is_err());
        assert!(ExternalSigner::from_bytes(Zeroizing::new([0; 32])).is_err());
        assert!(ExternalSigner::from_bytes(Zeroizing::new([0xff; 32])).is_err());
        for (signer, identity) in [(btc, btc_identity), (evm, evm_identity)] {
            let protected = Zeroizing::new(*signer.protected_bytes());
            drop(signer);
            let reopened = ExternalSigner::from_bytes(protected).unwrap();
            assert_eq!(
                reopened.identity(SOURCE, &identity.chain).unwrap(),
                identity
            );
        }
        assert!(
            ExternalChain::BitcoinRegtest { genesis: [1; 32] }
                .validate()
                .is_err()
        );
        let ExternalChain::EvmLocal { mut identity } = evm_chain else {
            unreachable!()
        };
        identity.chain = cec_swap_base::BASE_CHAIN;
        assert!(ExternalChain::EvmLocal { identity }.validate().is_err());
    }

    fn bitcoin_fixture(
        selected: &ExternalAccountIdentity,
    ) -> Result<(FundingCoin, bitcoin::Transaction, BitcoinSigningApproval)> {
        let ExternalAddress::BitcoinP2wpkh {
            address,
            script_pubkey,
        } = &selected.address
        else {
            return Err(WalletError::RecoveryGuarded);
        };
        let address = address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|_| WalletError::Address)?
            .require_network(Network::Regtest)
            .map_err(|_| WalletError::Address)?;
        if address.script_pubkey().as_bytes() != script_pubkey {
            return Err(WalletError::Address);
        }

        let coin = FundingCoin {
            parent: bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::from_bytes(vec![1, 0x53]),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(25_000),
                    script_pubkey: address.script_pubkey(),
                }],
            },
            vout: 0,
        };
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: coin.outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(24_800),
                script_pubkey: address.script_pubkey(),
            }],
        };
        let approval = BitcoinSigningApproval {
            scope: approved(selected),
            outpoint: coin.outpoint(),
            transaction_digest: Sha256::digest(bitcoin::consensus::serialize(&tx)).into(),
            maximum_fee_sats: 200,
        };
        Ok((coin, tx, approval))
    }

    fn verify_bitcoin(
        selected: &ExternalAccountIdentity,
        candidate: &BitcoinSigningCandidate<'_>,
        signed: bitcoin::Transaction,
    ) -> Result<()> {
        let ExternalAddress::BitcoinP2wpkh { script_pubkey, .. } = &selected.address else {
            return Err(WalletError::RecoveryGuarded);
        };
        let tx = candidate.transaction;
        let [signed_input] = signed.input.as_slice() else {
            return Err(WalletError::Crypto);
        };
        let mut witness = signed_input.witness.iter();
        let signature = witness.next().ok_or(WalletError::Crypto)?;
        let signature =
            bitcoin::ecdsa::Signature::from_slice(signature).map_err(|_| WalletError::Crypto)?;
        let public = witness.next().ok_or(WalletError::Crypto)?;
        let public = secp256k1::PublicKey::from_slice(public).map_err(|_| WalletError::Crypto)?;
        if signed.compute_txid() != tx.compute_txid()
            || witness.next().is_some()
            || signature.sighash_type != EcdsaSighashType::All
            || bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(public), Network::Regtest)
                .script_pubkey()
                .as_bytes()
                != script_pubkey
        {
            return Err(WalletError::Crypto);
        }
        let prevout = candidate
            .coin
            .output()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let sighash = SighashCache::new(tx)
            .p2wpkh_signature_hash(
                0,
                &prevout.script_pubkey,
                prevout.value,
                EcdsaSighashType::All,
            )
            .map_err(|_| WalletError::Crypto)?;
        Secp256k1::verification_only()
            .verify_ecdsa(
                &Message::from_digest(sighash.to_byte_array()),
                &signature.signature,
                &public,
            )
            .map_err(|_| WalletError::Crypto)
    }

    fn bitcoin_candidate<'a>(
        chain: &'a ExternalChain,
        tx: &'a bitcoin::Transaction,
        coin: &'a FundingCoin,
    ) -> BitcoinSigningCandidate<'a> {
        BitcoinSigningCandidate {
            chain,
            role: Role::ExternalContributor,
            now: 11,
            transaction: tx,
            coin,
        }
    }

    pub(crate) fn prove_bitcoin_fixture(
        signer: &ExternalSigner,
        source: Id,
        selected: &ExternalAccountIdentity,
    ) -> Result<()> {
        let (coin, tx, approval) = bitcoin_fixture(selected)?;
        let candidate = bitcoin_candidate(&selected.chain, &tx, &coin);
        let signed = signer.prove_bitcoin_offline(source, selected, &approval, &candidate)?;
        verify_bitcoin(selected, &candidate, signed)
    }

    #[test]
    fn external_swap_signer_bitcoin_scope_and_witness() {
        let signer = ExternalSigner::generate().unwrap();
        let chain = ExternalChain::bitcoin_regtest();
        let selected = signer.identity(SOURCE, &chain).unwrap();
        let (coin, tx, approval) = bitcoin_fixture(&selected).unwrap();
        let candidate = bitcoin_candidate(&chain, &tx, &coin);
        let signed = signer
            .prove_bitcoin_offline(SOURCE, &selected, &approval, &candidate)
            .unwrap();
        verify_bitcoin(&selected, &candidate, signed).unwrap();

        let reject = |changed| {
            assert!(
                signer
                    .prove_bitcoin_offline(SOURCE, &selected, &approval, &changed)
                    .is_err()
            )
        };
        let wrong_chain = ExternalChain::BitcoinRegtest { genesis: [2; 32] };
        reject(BitcoinSigningCandidate {
            chain: &wrong_chain,
            ..candidate.clone()
        });
        reject(BitcoinSigningCandidate {
            role: Role::NativeContributor,
            ..candidate.clone()
        });
        reject(BitcoinSigningCandidate {
            now: approval.scope.valid_before,
            ..candidate.clone()
        });
        let mut changed_tx = tx.clone();
        changed_tx.input[0].previous_output.vout = 1;
        reject(BitcoinSigningCandidate {
            transaction: &changed_tx,
            ..candidate.clone()
        });
        let mut changed_tx = tx.clone();
        changed_tx.output[0].value = Amount::from_sat(24_900);
        reject(BitcoinSigningCandidate {
            transaction: &changed_tx,
            ..candidate.clone()
        });

        let lower_fee = BitcoinSigningApproval {
            maximum_fee_sats: 199,
            ..approval.clone()
        };
        assert!(
            signer
                .prove_bitcoin_offline(SOURCE, &selected, &lower_fee, &candidate)
                .is_err()
        );
        assert!(
            ExternalSigner::generate()
                .unwrap()
                .prove_bitcoin_offline(SOURCE, &selected, &approval, &candidate)
                .is_err()
        );
        let mut changed_tx = tx.clone();
        changed_tx.output[0].script_pubkey = ScriptBuf::new();
        let changed_approval = BitcoinSigningApproval {
            transaction_digest: Sha256::digest(bitcoin::consensus::serialize(&changed_tx)).into(),
            ..approval
        };
        let changed_candidate = BitcoinSigningCandidate {
            transaction: &changed_tx,
            ..candidate
        };
        assert!(
            signer
                .prove_bitcoin_offline(SOURCE, &selected, &changed_approval, &changed_candidate)
                .is_err()
        );
    }

    fn evm_fixture(selected: &ExternalAccountIdentity) -> Result<(Vec<u8>, EvmSigningApproval)> {
        let (ExternalChain::EvmLocal { identity }, ExternalAddress::Evm { address }) =
            (&selected.chain, &selected.address)
        else {
            return Err(WalletError::RecoveryGuarded);
        };
        let original = [0x2a; 32];
        let data = native_eth::refund_calldata(original);
        let plan = TransactionPlan {
            chain: identity.chain,
            signer: *address,
            to: identity.escrow,
            value: 0,
            nonce: 5,
            calldata_digest: Sha256::digest(&data).into(),
            gas: 55_000,
            max_fee: 10,
            priority_fee: 1,
            l1_fee_cap: 0,
        };
        let approval = EvmSigningApproval {
            scope: approved(selected),
            original,
            refund_at: 10,
            plan,
            maximum_fee_wei: 550_000,
        };
        Ok((data, approval))
    }

    fn evm_candidate<'a>(
        chain: &'a ExternalChain,
        code: &'a [u8],
        plan: &'a TransactionPlan,
        data: &'a [u8],
    ) -> EvmSigningCandidate<'a> {
        EvmSigningCandidate {
            chain,
            role: Role::ExternalContributor,
            now: 10,
            contract_code: code,
            plan,
            calldata: data,
        }
    }

    pub(crate) fn prove_evm_fixture(
        signer: &ExternalSigner,
        source: Id,
        selected: &ExternalAccountIdentity,
        code: &[u8],
    ) -> Result<()> {
        let (data, approval) = evm_fixture(selected)?;
        let candidate = evm_candidate(&selected.chain, code, &approval.plan, &data);
        let signed =
            Zeroizing::new(signer.prove_evm_offline(source, selected, &approval, &candidate)?);
        transaction::verify_signed(&signed, candidate.plan, candidate.calldata)
            .map_err(|_| WalletError::Crypto)
    }

    #[test]
    fn external_swap_signer_evm_scope_and_wire_signature() {
        let signer = ExternalSigner::generate().unwrap();
        let code = [0x60, 0, 0x60, 0, 0xfd];
        let chain = evm_chain(&code);
        let selected = signer.identity(SOURCE, &chain).unwrap();
        let ExternalChain::EvmLocal { identity } = &chain else {
            unreachable!()
        };
        let ExternalAddress::Evm { address } = selected.address else {
            unreachable!()
        };
        let public = signer
            .bitcoin_public_key()
            .unwrap()
            .inner
            .serialize_uncompressed();
        assert_eq!(native_eth::code_hash(&public[1..])[12..], address);

        let (data, approval) = evm_fixture(&selected).unwrap();
        let plan = approval.plan.clone();
        let candidate = evm_candidate(&chain, &code, &plan, &data);
        let signed = signer
            .prove_evm_offline(SOURCE, &selected, &approval, &candidate)
            .unwrap();
        transaction::verify_signed(&signed, &plan, &data).unwrap();

        let reject = |changed| {
            assert!(
                signer
                    .prove_evm_offline(SOURCE, &selected, &approval, &changed)
                    .is_err()
            )
        };
        let mut wrong_identity = identity.clone();
        wrong_identity.genesis[0] ^= 1;
        let wrong_chain = ExternalChain::EvmLocal {
            identity: wrong_identity,
        };
        reject(EvmSigningCandidate {
            chain: &wrong_chain,
            ..candidate.clone()
        });
        reject(EvmSigningCandidate {
            role: Role::NativeContributor,
            ..candidate.clone()
        });
        reject(EvmSigningCandidate {
            now: approval.scope.valid_before,
            ..candidate.clone()
        });
        reject(EvmSigningCandidate {
            now: approval.refund_at - 1,
            ..candidate.clone()
        });
        reject(EvmSigningCandidate {
            contract_code: &[0],
            ..candidate.clone()
        });
        reject(EvmSigningCandidate {
            calldata: &[],
            ..candidate.clone()
        });
        let changed_plans = [
            TransactionPlan {
                chain: cec_swap_base::BASE_CHAIN,
                ..plan.clone()
            },
            TransactionPlan {
                nonce: 6,
                ..plan.clone()
            },
            TransactionPlan {
                signer: [0x44; 20],
                ..plan.clone()
            },
            TransactionPlan {
                to: [0x55; 20],
                ..plan.clone()
            },
            TransactionPlan {
                max_fee: 11,
                ..plan.clone()
            },
        ];
        for changed_plan in &changed_plans {
            reject(EvmSigningCandidate {
                plan: changed_plan,
                ..candidate.clone()
            });
            assert!(transaction::verify_signed(&signed, changed_plan, &data).is_err());
        }
        let lower_fee = EvmSigningApproval {
            maximum_fee_wei: 549_999,
            ..approval
        };
        assert!(
            signer
                .prove_evm_offline(SOURCE, &selected, &lower_fee, &candidate)
                .is_err()
        );
        assert!(
            signer
                .prove_evm_offline([0x54; 32], &selected, &lower_fee, &candidate)
                .is_err()
        );
    }
}
