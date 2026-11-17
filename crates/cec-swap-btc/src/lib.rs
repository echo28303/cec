//! Bitcoin swap primitives and a selected local current-NAM engine.
pub use bitcoin;
use bitcoin::{
    Amount, BlockHash, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute, consensus,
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
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
/// Full parent bytes are retained, and authenticated against Core by the engine.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FundingCoin {
    #[serde(with = "raw_parent")]
    pub parent: Transaction,
    pub vout: u32,
}
mod raw_parent {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        tx: &Transaction,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&transaction_hex(tx))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Transaction, D::Error> {
        let raw = String::deserialize(d)?;
        consensus::deserialize(&hex::decode(raw).map_err(serde::de::Error::custom)?)
            .map_err(serde::de::Error::custom)
    }
}
impl FundingCoin {
    pub fn from_raw(raw: &[u8], vout: u32) -> Result<Self> {
        let coin = Self {
            parent: consensus::deserialize(raw).map_err(|_| Error::Encoding)?,
            vout,
        };
        coin.output()?;
        Ok(coin)
    }
    pub fn outpoint(&self) -> OutPoint {
        OutPoint {
            txid: self.parent.compute_txid(),
            vout: self.vout,
        }
    }
    pub fn output(&self) -> Result<&TxOut> {
        let out = self
            .parent
            .output
            .get(self.vout as usize)
            .ok_or(Error::Intent)?;
        checked_outputs(&self.parent.output)?;
        if out.value.to_sat() == 0 {
            return Err(Error::Intent);
        }
        Ok(out)
    }
}
pub fn checked_outputs(outputs: &[TxOut]) -> Result<u64> {
    outputs.iter().try_fold(0u64, |sum, o| {
        sum.checked_add(o.value.to_sat())
            .filter(|s| *s <= MAX_MONEY)
            .ok_or(Error::Fee)
    })
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FeePolicy {
    pub maximum_sats: u64,
    pub minimum_sat_vbyte: u64,
    /// P2WPKH threshold selected from the actual Core dust relay policy.
    pub dust_sats: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpendIntent {
    pub escrow: Escrow,
    pub principal: FundingCoin,
    pub fee_coin: FundingCoin,
    pub destination: ScriptBuf,
    pub fee_sats: u64,
    pub policy: FeePolicy,
    pub path: Path,
}
impl SpendIntent {
    pub fn actor(&self) -> PublicKey {
        match self.path {
            Path::Claim => self.escrow.claim_key,
            Path::Refund => self.escrow.refund_key,
        }
    }
    pub fn actor_script(&self) -> Result<ScriptBuf> {
        Ok(ScriptBuf::new_p2wpkh(
            &self.actor().wpubkey_hash().map_err(|_| Error::Signer)?,
        ))
    }
    pub fn transaction(&self) -> Result<Transaction> {
        self.escrow.validate()?;
        let principal = self.principal.output()?;
        let reserve = self.fee_coin.output()?;
        let own = self.actor_script()?;
        let change = reserve
            .value
            .to_sat()
            .checked_sub(self.fee_sats)
            .ok_or(Error::Fee)?;
        if self.principal.outpoint() == self.fee_coin.outpoint()
            || principal.script_pubkey != self.escrow.script_pubkey()?
            || reserve.script_pubkey != own
            || self.destination != own
            || principal.value.to_sat() < self.policy.dust_sats
            || self.policy.dust_sats == 0
            || self.policy.minimum_sat_vbyte == 0
            || self.fee_sats == 0
            || self.fee_sats > self.policy.maximum_sats
            || (change > 0 && change < self.policy.dust_sats)
            || principal
                .value
                .to_sat()
                .checked_add(reserve.value.to_sat())
                .is_none_or(|s| s > MAX_MONEY)
        {
            return Err(Error::Fee);
        }
        let mut outputs = vec![TxOut {
            value: principal.value,
            script_pubkey: self.destination.clone(),
        }];
        if change > 0 {
            outputs.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: own,
            });
        }
        checked_outputs(&outputs)?;
        Ok(Transaction {
            version: transaction::Version::TWO,
            lock_time: if self.path == Path::Refund {
                absolute::LockTime::from_time(self.escrow.expiry).map_err(|_| Error::Terms)?
            } else {
                absolute::LockTime::ZERO
            },
            input: [self.principal.outpoint(), self.fee_coin.outpoint()]
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence(0xfffffffd),
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs,
        })
    }
    pub fn psbt(&self) -> Result<Psbt> {
        let mut p = Psbt::from_unsigned_tx(self.transaction()?).map_err(|_| Error::Encoding)?;
        p.inputs[0].witness_utxo = Some(self.principal.output()?.clone());
        p.inputs[0].witness_script = Some(self.escrow.witness_script()?);
        p.inputs[1].witness_utxo = Some(self.fee_coin.output()?.clone());
        for i in &mut p.inputs {
            i.sighash_type = Some(EcdsaSighashType::All.into());
        }
        Ok(p)
    }
    pub fn validate_psbt(&self, p: &Psbt) -> Result<()> {
        let expected = self.psbt()?;
        let mut unsigned = p.clone();
        for input in &mut unsigned.inputs {
            input.partial_sigs.clear();
        }
        if unsigned != expected
            || p.inputs.iter().any(|i| {
                i.partial_sigs
                    .iter()
                    .any(|(k, s)| *k != self.actor() || s.sighash_type != EcdsaSighashType::All)
            })
        {
            return Err(Error::Intent);
        }
        Ok(())
    }
    fn signature_hash(&self, tx: &Transaction, index: usize) -> Result<[u8; 32]> {
        let mut cache = SighashCache::new(tx);
        let h = if index == 0 {
            cache
                .p2wsh_signature_hash(
                    0,
                    &self.escrow.witness_script()?,
                    self.principal.output()?.value,
                    EcdsaSighashType::All,
                )
                .map_err(|_| Error::Encoding)?
        } else {
            cache
                .p2wpkh_signature_hash(
                    1,
                    &self.actor_script()?,
                    self.fee_coin.output()?.value,
                    EcdsaSighashType::All,
                )
                .map_err(|_| Error::Encoding)?
        };
        Ok(h.to_byte_array())
    }
    pub fn estimate_fee_sats(&self, rate: u64) -> Result<u64> {
        let mut tx = self.transaction()?;
        let mut witness = Witness::new();
        witness.push([0; 73]);
        match self.path {
            Path::Claim => {
                witness.push([0; 32]);
                witness.push([1]);
            }
            Path::Refund => witness.push([]),
        }
        witness.push(self.escrow.witness_script()?.as_bytes());
        tx.input[0].witness = witness;
        tx.input[1].witness = Witness::from_slice(&[vec![0; 73], self.actor().to_bytes()]);
        let fee = rate
            .checked_mul(tx.vsize() as u64)
            .filter(|v| *v > 0 && *v <= self.policy.maximum_sats)
            .ok_or(Error::Fee)?;
        let mut quoted = self.clone();
        quoted.fee_sats = fee;
        quoted.transaction()?;
        Ok(fee)
    }
    pub fn finalize(&self, p: &Psbt, secret: Option<&[u8]>) -> Result<Transaction> {
        self.validate_psbt(p)?;
        let mut tx = self.transaction()?;
        for i in 0..2 {
            let sig = p.inputs[i]
                .partial_sigs
                .get(&self.actor())
                .ok_or(Error::Signer)?;
            Secp256k1::verification_only()
                .verify_ecdsa(
                    &Message::from_digest(self.signature_hash(&tx, i)?),
                    &sig.signature,
                    &self.actor().inner,
                )
                .map_err(|_| Error::Signer)?;
        }
        let mut witness = Witness::new();
        witness.push(p.inputs[0].partial_sigs[&self.actor()].to_vec());
        match self.path {
            Path::Claim => {
                let s = secret.ok_or(Error::Secret)?;
                if s.len() != 32 || Sha256::digest(s).as_slice() != self.escrow.hash {
                    return Err(Error::Secret);
                }
                witness.push(s);
                witness.push([1]);
            }
            Path::Refund => {
                if secret.is_some() {
                    return Err(Error::Secret);
                }
                witness.push([]);
            }
        }
        witness.push(self.escrow.witness_script()?.as_bytes());
        tx.input[0].witness = witness;
        tx.input[1].witness = Witness::from_slice(&[
            p.inputs[1].partial_sigs[&self.actor()].to_vec(),
            self.actor().to_bytes(),
        ]);
        if self.fee_sats
            < self
                .policy
                .minimum_sat_vbyte
                .checked_mul(tx.vsize() as u64)
                .ok_or(Error::Fee)?
        {
            return Err(Error::Fee);
        }
        Ok(tx)
    }
    pub fn validate_finalized(&self, tx: &Transaction) -> Result<()> {
        if tx.input.len() != 2 {
            return Err(Error::Intent);
        }
        let mut p = self.psbt()?;
        for i in 0..2 {
            let bytes = tx.input[i].witness.iter().next().ok_or(Error::Signer)?;
            let sig = bitcoin::ecdsa::Signature::from_slice(bytes).map_err(|_| Error::Signer)?;
            p.inputs[i].partial_sigs.insert(self.actor(), sig);
        }
        let secret = if self.path == Path::Claim {
            tx.input[0].witness.iter().nth(1)
        } else {
            None
        };
        if self.finalize(&p, secret)? != *tx {
            return Err(Error::Intent);
        }
        Ok(())
    }
    pub fn replace(&self, fee_sats: u64) -> Result<Self> {
        if fee_sats <= self.fee_sats {
            return Err(Error::Fee);
        }
        let mut next = self.clone();
        next.fee_sats = fee_sats;
        next.transaction()?;
        Ok(next)
    }
}
/// A locally pinned dedicated compressed branch key; it signs both exact inputs.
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
    pub fn sign(&self, intent: &SpendIntent, p: &mut Psbt) -> Result<()> {
        intent.validate_psbt(p)?;
        if self.public_key() != intent.actor() {
            return Err(Error::Signer);
        }
        for i in 0..2 {
            let sig = Secp256k1::new().sign_ecdsa(
                &Message::from_digest(intent.signature_hash(&p.unsigned_tx, i)?),
                &self.0,
            );
            p.inputs[i]
                .partial_sigs
                .insert(intent.actor(), bitcoin::ecdsa::Signature::sighash_all(sig));
        }
        Ok(())
    }
    pub fn sign_p2wpkh(&self, tx: &Transaction, coins: &[FundingCoin]) -> Result<Transaction> {
        if tx.input.len() != coins.len() {
            return Err(Error::Intent);
        }
        let own = ScriptBuf::new_p2wpkh(
            &self
                .public_key()
                .wpubkey_hash()
                .map_err(|_| Error::Signer)?,
        );
        let mut result = tx.clone();
        for (i, coin) in coins.iter().enumerate() {
            if tx.input[i].previous_output != coin.outpoint() || coin.output()?.script_pubkey != own
            {
                return Err(Error::Signer);
            }
            let h = SighashCache::new(tx)
                .p2wpkh_signature_hash(i, &own, coin.output()?.value, EcdsaSighashType::All)
                .map_err(|_| Error::Encoding)?;
            let sig =
                Secp256k1::new().sign_ecdsa(&Message::from_digest(h.to_byte_array()), &self.0);
            result.input[i].witness = Witness::from_slice(&[
                bitcoin::ecdsa::Signature::sighash_all(sig).to_vec(),
                self.public_key().to_bytes(),
            ]);
        }
        Ok(result)
    }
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
        .filter(|v| *v <= MAX_MONEY)
        .ok_or(Error::Encoding)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cursor {
    pub height: u32,
    pub hash: BlockHash,
}
/// Public knowledge only. This helper never certifies transaction validity or payment.
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ObservationState {
    pub cursor: Option<Cursor>,
    pub tracked_outpoint: Option<OutPoint>,
    pub secret_exposed: bool,
    pub learned_secret: Option<[u8; 32]>,
    pub public_claim: Option<Transaction>,
}
impl ObservationState {
    pub fn new(outpoint: OutPoint) -> Self {
        Self {
            tracked_outpoint: Some(outpoint),
            ..Self::default()
        }
    }
    /// Knowledge is valid even from an invalid or removed public transaction.
    /// Monetary confirmation belongs to the full current engine verifier.
    pub fn learn_public_claim(&mut self, tx: &Transaction, escrow: &Escrow) -> Result<bool> {
        let script = escrow.witness_script()?;
        for input in &tx.input {
            if Some(input.previous_output) != self.tracked_outpoint {
                continue;
            }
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
        Ok(false)
    }
    pub fn rewind(&mut self, ancestor: Cursor) {
        self.cursor = Some(ancestor);
    }
    pub fn scan_block(
        &mut self,
        height: u32,
        block: &bitcoin::Block,
        escrow: &Escrow,
    ) -> Result<()> {
        if !block.check_merkle_root() || !block.check_witness_commitment() {
            return Err(Error::Funding);
        }
        if self.cursor.as_ref().is_some_and(|c| {
            c.height.checked_add(1) != Some(height) || block.header.prev_blockhash != c.hash
        }) {
            return Err(Error::Funding);
        }
        for tx in &block.txdata {
            self.learn_public_claim(tx, escrow)?;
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

#[cfg(feature = "engine-boundary")]
pub mod core_process;
#[cfg(feature = "engine-boundary")]
pub mod nam;
