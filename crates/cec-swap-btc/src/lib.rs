//! Bitcoin swap primitives. RPC observations are trust-dependent; production execution is disabled.
use bitcoin::{
    Amount, BlockHash, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness, absolute, consensus,
    hashes::Hash,
    opcodes::all::*,
    psbt::Psbt,
    script::Builder,
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, SighashCache},
    transaction,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid escrow terms")]
    Terms,
    #[error("transaction or PSBT differs from approved intent")]
    Intent,
    #[error("signer lacks required authority or capability")]
    Signer,
    #[error("fee policy prevents safe spend")]
    Fee,
    #[error("invalid secret or witness")]
    Secret,
    #[error("funding evidence is stale, conflicting or noncanonical")]
    Funding,
    #[error("invalid bitcoin encoding")]
    Encoding,
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Escrow {
    pub hash: [u8; 32],
    pub claim_key: PublicKey,
    pub refund_key: PublicKey,
    pub expiry: u32,
}
impl Escrow {
    pub fn validate(&self) -> Result<()> {
        if self.expiry < 500_000_000
            || !self.claim_key.compressed
            || !self.refund_key.compressed
            || self.claim_key == self.refund_key
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
    pub fn witness_script(&self) -> Result<ScriptBuf> {
        self.validate()?;
        Ok(Builder::new()
            .push_opcode(OP_IF)
            .push_opcode(OP_SIZE)
            .push_int(32)
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_SHA256)
            .push_slice(self.hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_key(&self.claim_key)
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ELSE)
            .push_int(i64::from(self.expiry))
            .push_opcode(OP_CLTV)
            .push_opcode(OP_DROP)
            .push_key(&self.refund_key)
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ENDIF)
            .into_script())
    }
    pub fn script_pubkey(&self) -> Result<ScriptBuf> {
        Ok(self.witness_script()?.to_p2wsh())
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Path {
    Claim,
    Refund,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeePolicy {
    pub maximum_sats: u64,
    pub minimum_net_sats: u64,
    pub minimum_sat_vbyte: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpendIntent {
    pub escrow: Escrow,
    pub outpoint: OutPoint,
    pub gross_sats: u64,
    pub destination: ScriptBuf,
    pub fee_sats: u64,
    pub policy: FeePolicy,
    pub path: Path,
}
impl SpendIntent {
    /// Conservative fee quote uses the maximum DER+SIGHASH_ALL witness size;
    /// finalized transactions enforce the policy against their actual vsize.
    pub fn estimate_fee_sats(&self, sat_per_vbyte: u64) -> Result<u64> {
        if sat_per_vbyte == 0 {
            return Err(Error::Fee);
        };
        let mut tx = self.transaction()?;
        let mut witness = Witness::new();
        witness.push([0u8; 73]);
        match self.path {
            Path::Claim => {
                witness.push([0u8; 32]);
                witness.push([1])
            }
            Path::Refund => witness.push([]),
        };
        witness.push(self.escrow.witness_script()?.as_bytes());
        tx.input[0].witness = witness;
        let fee = sat_per_vbyte
            .checked_mul(tx.vsize() as u64)
            .ok_or(Error::Fee)?;
        if fee > self.policy.maximum_sats
            || self
                .gross_sats
                .checked_sub(fee)
                .is_none_or(|net| net < self.policy.minimum_net_sats || net < 330)
        {
            return Err(Error::Fee);
        };
        Ok(fee)
    }
    pub fn transaction(&self) -> Result<Transaction> {
        self.escrow.validate()?;
        let net = self
            .gross_sats
            .checked_sub(self.fee_sats)
            .ok_or(Error::Fee)?;
        // v1 uses standard native SegWit destinations; Core applies its current dust policy too.
        if self.fee_sats > self.policy.maximum_sats
            || net < self.policy.minimum_net_sats
            || net < 330
            || (!self.destination.is_p2wpkh()
                && !self.destination.is_p2wsh()
                && !self.destination.is_p2tr())
        {
            return Err(Error::Fee);
        }
        Ok(Transaction {
            version: transaction::Version::TWO,
            lock_time: if self.path == Path::Refund {
                absolute::LockTime::from_time(self.escrow.expiry).map_err(|_| Error::Terms)?
            } else {
                absolute::LockTime::ZERO
            },
            input: vec![TxIn {
                previous_output: self.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xfffffffd),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(net),
                script_pubkey: self.destination.clone(),
            }],
        })
    }
    pub fn psbt(&self) -> Result<Psbt> {
        let mut p = Psbt::from_unsigned_tx(self.transaction()?).map_err(|_| Error::Encoding)?;
        p.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(self.gross_sats),
            script_pubkey: self.escrow.script_pubkey()?,
        });
        p.inputs[0].witness_script = Some(self.escrow.witness_script()?);
        p.inputs[0].sighash_type = Some(EcdsaSighashType::All.into());
        Ok(p)
    }
    pub fn validate_psbt(&self, p: &Psbt) -> Result<()> {
        let expected = self.psbt()?;
        if p.unsigned_tx != expected.unsigned_tx
            || p.inputs.len() != 1
            || p.outputs.len() != 1
            || p.inputs[0].witness_utxo != expected.inputs[0].witness_utxo
            || p.inputs[0].witness_script != expected.inputs[0].witness_script
            || p.inputs[0].sighash_type != expected.inputs[0].sighash_type
            || p.inputs[0].non_witness_utxo.is_some()
            || p.inputs[0].redeem_script.is_some()
            || p.inputs[0].final_script_sig.is_some()
            || p.inputs[0].final_script_witness.is_some()
            || !p.inputs[0].sha256_preimages.is_empty()
            || !p.inputs[0].hash256_preimages.is_empty()
            || !p.inputs[0].ripemd160_preimages.is_empty()
            || !p.inputs[0].hash160_preimages.is_empty()
            || !p.inputs[0].unknown.is_empty()
            || !p.inputs[0].proprietary.is_empty()
            || !p.unknown.is_empty()
            || !p.proprietary.is_empty()
        {
            return Err(Error::Intent);
        }
        let mut canonical = p.clone();
        canonical.inputs[0].partial_sigs.clear();
        if canonical != expected {
            return Err(Error::Intent);
        };
        let key = match self.path {
            Path::Claim => self.escrow.claim_key,
            Path::Refund => self.escrow.refund_key,
        };
        if p.inputs[0]
            .partial_sigs
            .iter()
            .any(|(k, s)| *k != key || s.sighash_type != EcdsaSighashType::All)
        {
            return Err(Error::Intent);
        }
        Ok(())
    }
    pub fn finalize(&self, p: &Psbt, secret: Option<&[u8]>) -> Result<Transaction> {
        self.validate_psbt(p)?;
        let key = match self.path {
            Path::Claim => self.escrow.claim_key,
            Path::Refund => self.escrow.refund_key,
        };
        let sig = p.inputs[0].partial_sigs.get(&key).ok_or(Error::Signer)?;
        let mut tx = self.transaction()?;
        let hash = SighashCache::new(&tx)
            .p2wsh_signature_hash(
                0,
                &self.escrow.witness_script()?,
                Amount::from_sat(self.gross_sats),
                EcdsaSighashType::All,
            )
            .map_err(|_| Error::Encoding)?;
        Secp256k1::verification_only()
            .verify_ecdsa(
                &Message::from_digest(hash.to_byte_array()),
                &sig.signature,
                &key.inner,
            )
            .map_err(|_| Error::Signer)?;
        let mut w = Witness::new();
        w.push(sig.to_vec());
        match self.path {
            Path::Claim => {
                let s = secret.ok_or(Error::Secret)?;
                if s.len() != 32 || Sha256::digest(s).as_slice() != self.escrow.hash {
                    return Err(Error::Secret);
                };
                w.push(s);
                w.push([1]);
            }
            Path::Refund => {
                if secret.is_some() {
                    return Err(Error::Secret);
                };
                w.push([]);
            }
        }
        w.push(self.escrow.witness_script()?.as_bytes());
        tx.input[0].witness = w;
        if self.fee_sats
            < self
                .policy
                .minimum_sat_vbyte
                .checked_mul(tx.vsize() as u64)
                .ok_or(Error::Fee)?
        {
            return Err(Error::Fee);
        };
        Ok(tx)
    }
    pub fn replace(&self, fee_sats: u64) -> Result<Self> {
        if fee_sats <= self.fee_sats {
            return Err(Error::Fee);
        };
        let mut next = self.clone();
        next.fee_sats = fee_sats;
        next.transaction()?;
        Ok(next)
    }
}
/// This signer only supports the exact v1 HTLC. Authentication devices are not signers.
pub struct SoftwareSigner(SecretKey);
impl SoftwareSigner {
    pub fn new(key: SecretKey) -> Self {
        Self(key)
    }
    pub fn public_key(&self) -> PublicKey {
        PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(
            &Secp256k1::new(),
            &self.0,
        ))
    }
    pub fn sign(&self, intent: &SpendIntent, psbt: &mut Psbt) -> Result<()> {
        intent.validate_psbt(psbt)?;
        let expected = match intent.path {
            Path::Claim => intent.escrow.claim_key,
            Path::Refund => intent.escrow.refund_key,
        };
        if self.public_key() != expected {
            return Err(Error::Signer);
        };
        let hash = SighashCache::new(&psbt.unsigned_tx)
            .p2wsh_signature_hash(
                0,
                &intent.escrow.witness_script()?,
                Amount::from_sat(intent.gross_sats),
                EcdsaSighashType::All,
            )
            .map_err(|_| Error::Encoding)?;
        let sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(hash.to_byte_array()), &self.0);
        psbt.inputs[0]
            .partial_sigs
            .insert(expected, bitcoin::ecdsa::Signature::sighash_all(sig));
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FundingEvidence {
    pub network: Network,
    pub genesis: BlockHash,
    pub tx: Transaction,
    pub vout: u32,
    pub block_hash: BlockHash,
    pub block_height: u32,
    pub tip_height: u32,
    pub canonical_block_hash: BlockHash,
    pub unspent: bool,
    pub view_fresh: bool,
}
pub fn verify_funding(
    e: &FundingEvidence,
    expected_outpoint: OutPoint,
    escrow: &Escrow,
    gross: u64,
    confirmations: u32,
) -> Result<()> {
    if e.network != Network::Regtest
        || e.genesis != bitcoin::blockdata::constants::genesis_block(Network::Regtest).block_hash()
        || confirmations == 0
        || !e.unspent
        || !e.view_fresh
        || e.block_hash != e.canonical_block_hash
        || e.tx.compute_txid() != expected_outpoint.txid
        || e.vout != expected_outpoint.vout
        || e.tip_height
            .checked_sub(e.block_height)
            .and_then(|v| v.checked_add(1))
            .unwrap_or(0)
            < confirmations
    {
        return Err(Error::Funding);
    };
    let out = e.tx.output.get(e.vout as usize).ok_or(Error::Funding)?;
    if out.value.to_sat() != gross || out.script_pubkey != escrow.script_pubkey()? {
        return Err(Error::Funding);
    };
    Ok(())
}
pub fn refund_eligible(expiry: u32, preceding_mtp: u64) -> bool {
    expiry >= 500_000_000 && preceding_mtp > u64::from(expiry)
}
/// Decimal RPC BTC values must not pass through binary floats.
pub fn parse_btc_sats(s: &str) -> Result<u64> {
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty()
        || !whole.bytes().all(|v| v.is_ascii_digit())
        || fraction.len() > 8
        || !fraction.bytes().all(|v| v.is_ascii_digit())
    {
        return Err(Error::Encoding);
    };
    let w: u64 = whole.parse().map_err(|_| Error::Encoding)?;
    let mut f = fraction.to_owned();
    while f.len() < 8 {
        f.push('0')
    }
    w.checked_mul(100_000_000)
        .and_then(|v| v.checked_add(f.parse::<u64>().ok()?))
        .ok_or(Error::Encoding)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cursor {
    pub height: u32,
    pub hash: BlockHash,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservedSpend {
    pub txid: Txid,
    pub height: u32,
    pub block_hash: BlockHash,
    pub path: Path,
}
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct ObservationState {
    pub cursor: Option<Cursor>,
    pub replacements: Vec<OutPoint>,
    pub canonical_spend: Option<ObservedSpend>,
    pub secret_exposed: bool,
    pub learned_secret: Option<[u8; 32]>,
    #[serde(default)]
    pub public_claim: Option<Transaction>,
}
impl ObservationState {
    /// A fetched public transaction can disclose the hash preimage even when
    /// its eventual canonical inclusion is unknown. Exposure is monotonic.
    pub fn learn_public_claim(&mut self, tx: &Transaction, escrow: &Escrow) -> Result<bool> {
        let script = escrow.witness_script()?;
        for input in &tx.input {
            if self.replacements.contains(&input.previous_output) {
                let w: Vec<_> = input.witness.iter().collect();
                if w.len() == 4
                    && w[2] == [1]
                    && w[3] == script.as_bytes()
                    && w[1].len() == 32
                    && Sha256::digest(w[1]).as_slice() == escrow.hash
                {
                    let mut secret = [0; 32];
                    secret.copy_from_slice(w[1]);
                    self.learned_secret = Some(secret);
                    self.secret_exposed = true;
                    self.public_claim = Some(tx.clone());
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    /// Caller must commit state durably before broadcasting the replacement.
    pub fn record_replacement(&mut self, point: OutPoint) {
        if !self.replacements.contains(&point) {
            self.replacements.push(point);
            self.canonical_spend = None;
            self.cursor = None;
        };
    }
    /// Rewinds canonical outcomes only; knowledge and exposure never roll back.
    pub fn rewind(&mut self, ancestor: Cursor) {
        if self
            .canonical_spend
            .as_ref()
            .is_some_and(|s| s.height > ancestor.height)
        {
            self.canonical_spend = None
        };
        self.cursor = Some(ancestor)
    }
    pub fn scan_block(
        &mut self,
        height: u32,
        block: &bitcoin::Block,
        escrow: &Escrow,
    ) -> Result<()> {
        if !block.check_merkle_root() || !block.check_witness_commitment() {
            return Err(Error::Funding);
        };
        if let Some(cursor) = &self.cursor {
            if height != cursor.height + 1 || block.header.prev_blockhash != cursor.hash {
                return Err(Error::Funding);
            }
        };
        for tx in &block.txdata {
            for input in &tx.input {
                if !self.replacements.contains(&input.previous_output) {
                    continue;
                };
                let items: Vec<&[u8]> = input.witness.iter().collect();
                let script = escrow.witness_script()?;
                let path = if items.len() == 4
                    && items[2] == [1]
                    && items[3] == script.as_bytes()
                    && items[1].len() == 32
                    && Sha256::digest(items[1]).as_slice() == escrow.hash
                {
                    let mut secret = [0; 32];
                    secret.copy_from_slice(items[1]);
                    self.learned_secret = Some(secret);
                    self.public_claim = Some(tx.clone());
                    self.secret_exposed = true;
                    Path::Claim
                } else if items.len() == 3 && items[1].is_empty() && items[2] == script.as_bytes() {
                    Path::Refund
                } else {
                    return Err(Error::Secret);
                };
                self.canonical_spend = Some(ObservedSpend {
                    txid: tx.compute_txid(),
                    height,
                    block_hash: block.block_hash(),
                    path,
                });
            }
        }
        self.cursor = Some(Cursor {
            height,
            hash: block.block_hash(),
        });
        Ok(())
    }
}
pub fn transaction_hex(tx: &Transaction) -> String {
    hex::encode(consensus::serialize(tx))
}
pub mod rpc;
/// Engine-facing claim boundary: finalized bytes are secret-bearing and require
/// a permit issued after the durable exposure record.
pub fn finalize_authorized_claim(
    intent: &SpendIntent,
    psbt: &Psbt,
    agreement_digest: [u8; 32],
    permit: &cec_swap_core::adapter::ExposurePermit<'_>,
) -> Result<Transaction> {
    if intent.path != Path::Claim
        || permit.agreement_digest() != agreement_digest
        || permit.journal_sequence() == 0
    {
        return Err(Error::Intent);
    };
    permit.check_disclosure_time().map_err(|_| Error::Intent)?;
    intent.finalize(psbt, Some(permit.secret()))
}
pub mod pair;
