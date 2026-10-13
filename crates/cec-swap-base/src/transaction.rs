//! Strict bounded EIP-1559 local transaction parser. Empty access list only.
use crate::*;
use secp256k1::{
    Message, PublicKey, Secp256k1, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
fn item(input: &[u8]) -> Result<(&[u8], bool, usize), Error> {
    let first = *input.first().ok_or(Error::Terms)?;
    let (offset, length, list) = match first {
        0..=0x7f => return Ok((&input[..1], false, 1)),
        0x80..=0xb7 => (1, (first - 0x80) as usize, false),
        0xc0..=0xf7 => (1, (first - 0xc0) as usize, true),
        _ => {
            let list = first >= 0xf8;
            let width = (if list { first - 0xf7 } else { first - 0xb7 }) as usize;
            if width > 4 || input.len() <= width || input[1] == 0 {
                return Err(Error::Terms);
            }
            let mut length = 0usize;
            for b in &input[1..=width] {
                length = length
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(*b as usize))
                    .ok_or(Error::Terms)?;
            }
            if length < 56 {
                return Err(Error::Terms);
            }
            (1 + width, length, list)
        }
    };
    let end = offset.checked_add(length).ok_or(Error::Terms)?;
    if end > input.len() || (!list && length == 1 && input[offset] < 0x80) {
        return Err(Error::Terms);
    }
    Ok((&input[offset..end], list, end))
}
fn integer(b: &[u8]) -> Result<u128, Error> {
    if b.len() > 16 || b.first() == Some(&0) {
        return Err(Error::Terms);
    }
    let mut n = 0;
    for v in b {
        n = (n << 8) | (*v as u128);
    }
    Ok(n)
}
fn list_prefix(length: usize) -> Vec<u8> {
    if length < 56 {
        return vec![0xc0 + length as u8];
    }
    let bytes = length.to_be_bytes();
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut out = vec![0xf7 + (bytes.len() - first) as u8];
    out.extend(&bytes[first..]);
    out
}

/// Address of a supported ordinary secp256k1 EOA. Never formats private input.
pub fn address_for_key(key: &[u8; 32]) -> Result<Address, Error> {
    let key = SecretKey::from_slice(key).map_err(|_| Error::Terms)?;
    let public = PublicKey::from_secret_key(&Secp256k1::new(), &key).serialize_uncompressed();
    Ok(code_hash(&public[1..])[12..]
        .try_into()
        .map_err(|_| Error::Terms)?)
}

fn encode_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    let mut prefix = list_prefix(bytes.len());
    prefix[0] -= 0x40;
    prefix.extend(bytes);
    prefix
}

fn encode_number(n: u128) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    encode_bytes(&bytes[first..])
}

/// Local EOA signing for an exact type-2 plan, with no access list. Callers must
/// first durably retain intent/nonce and obtain any required exposure permit.
/// The same independent wire validator used for external signers checks output.
pub fn sign_local(plan: &TransactionPlan, data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    if data.len() > 1_000_000 || plan.chain != LOCAL_CHAIN || address_for_key(key)? != plan.signer {
        return Err(Error::Terms);
    }
    sign_exact(plan, data, key)
}
/// Disabled-candidate signer. A capability can only be minted by the durable
/// public-policy engine; a chain ID or caller-supplied digest is not authority.
/// The existing local entry point keeps its 31337 restriction unchanged.
pub fn sign_public_candidate(
    plan: &TransactionPlan,
    data: &[u8],
    key: &[u8; 32],
    permit: &cec_swap_core::public_policy::PublicPermit<'_>,
    agreement: &cec_swap_core::terms::Agreement,
) -> Result<Vec<u8>, Error> {
    use cec_swap_core::{
        adapter::Action,
        public_policy::{CHAIN_ID, PolicyVersion},
    };
    permit.check().map_err(|_| Error::Terms)?;
    agreement.validate().map_err(|_| Error::Terms)?;
    if agreement.digest().map_err(|_| Error::Terms)? != permit.agreement_digest() {
        return Err(Error::Terms);
    }
    let recipient: Address = agreement
        .external_claim_destination
        .as_slice()
        .try_into()
        .map_err(|_| Error::Terms)?;
    let funder: Address = agreement
        .external_refund_destination
        .as_slice()
        .try_into()
        .map_err(|_| Error::Terms)?;
    let domain = code_hash(b"CEC-NATIVE-ETH-SWAP-V1");
    let id = code_hash(
        &[
            domain,
            word(1),
            word(plan.chain as u128),
            addr(plan.to),
            addr(funder),
            addr(recipient),
            addr(funder),
            word(agreement.external_gross),
            agreement.hashlock,
            word(agreement.external_expiry as u128),
            agreement.nonce,
            permit.agreement_digest(),
        ]
        .concat(),
    );
    let (expected, index) = match permit.action() {
        Action::FundExternal => (
            calldata(
                "fund(address,address,uint256,bytes32,uint64,bytes32,bytes32)",
                &[
                    addr(recipient),
                    addr(funder),
                    word(agreement.external_gross),
                    agreement.hashlock,
                    word(agreement.external_expiry as u128),
                    agreement.nonce,
                    permit.agreement_digest(),
                ],
            ),
            0,
        ),
        Action::ClaimExternal => {
            let secret = permit.secret().ok_or(Error::Terms)?;
            if hash_secret(secret)? != agreement.hashlock {
                return Err(Error::Terms);
            }
            (claim_calldata(id, secret)?, 1)
        }
        Action::RefundExternal => (refund_calldata(id), 2),
        Action::WithdrawExternal { destination } => (
            calldata("withdrawTo(bytes32,address)", &[id, addr(destination)]),
            3,
        ),
        _ => return Err(Error::Terms),
    };
    use cec_swap_core::public_policy::{MAX_FEE_PER_GAS, MAX_PRIORITY_FEE};
    let version = PolicyVersion::from_agreement(agreement).map_err(|_| Error::Terms)?;
    let gas = version.gas();
    let action_fee = version.action_fee();
    if plan.chain != CHAIN_ID
        || plan.to != permit.destination()
        || expected != data
        || plan.gas == 0
        || plan.gas > gas[index]
        || (index == 1 || index == 3) && plan.gas != gas[index]
        || plan.max_fee > MAX_FEE_PER_GAS
        || plan.priority_fee > MAX_PRIORITY_FEE
        || plan.l1_fee_cap != 0
        || (plan.gas as u128)
            .checked_mul(plan.max_fee)
            .ok_or(Error::Reserve)?
            > action_fee[index]
        || permit.policy_digest() != version.digest()
        || permit.value() != plan.value
        || data.len() > 1_000_000
        || <sha2::Sha256 as sha2::Digest>::digest(data).as_slice() != plan.calldata_digest
        || address_for_key(key)? != plan.signer
        || permit
            .authorization()
            .nonce
            .is_some_and(|n| n != plan.nonce)
        || !matches!(
            permit.action(),
            Action::FundExternal
                | Action::ClaimExternal
                | Action::RefundExternal
                | Action::WithdrawExternal { .. }
        )
    {
        return Err(Error::Terms);
    }
    sign_exact(plan, data, key)
}
fn sign_exact(plan: &TransactionPlan, data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    plan.maximum_cost()?;
    let key = SecretKey::from_slice(key).map_err(|_| Error::Terms)?;
    let unsigned = [
        encode_number(plan.chain as u128),
        encode_number(plan.nonce as u128),
        encode_number(plan.priority_fee),
        encode_number(plan.max_fee),
        encode_number(plan.gas as u128),
        encode_bytes(&plan.to),
        encode_number(plan.value),
        encode_bytes(data),
        vec![0xc0],
    ]
    .concat();
    let mut message = vec![2];
    message.extend(list_prefix(unsigned.len()));
    message.extend(&unsigned);
    let signature =
        Secp256k1::new().sign_ecdsa_recoverable(&Message::from_digest(code_hash(&message)), &key);
    let (parity, compact) = signature.serialize_compact();
    let mut body = unsigned;
    body.extend(encode_number(parity.to_i32() as u128));
    for component in compact.chunks_exact(32) {
        let first = component.iter().position(|b| *b != 0).unwrap_or(32);
        body.extend(encode_bytes(&component[first..]));
    }
    let mut raw = vec![2];
    raw.extend(list_prefix(body.len()));
    raw.extend(body);
    verify_signed(&raw, plan, data)?;
    Ok(raw)
}
pub fn verify_signed(raw: &[u8], plan: &TransactionPlan, data: &[u8]) -> Result<(), Error> {
    if raw.len() > 1_048_576 || raw.first() != Some(&2) {
        return Err(Error::Terms);
    }
    let (body, list, total) = item(&raw[1..])?;
    if !list || total + 1 != raw.len() {
        return Err(Error::Terms);
    }
    let mut fields = vec![];
    let mut encoded = vec![];
    let mut offset = 0;
    while offset < body.len() {
        let (content, list, length) = item(&body[offset..])?;
        fields.push((content, list));
        encoded.push(&body[offset..offset + length]);
        offset += length;
        if fields.len() > 12 {
            return Err(Error::Terms);
        }
    }
    if fields.len() != 12
        || fields
            .iter()
            .enumerate()
            .any(|(i, (_, list))| *list != (i == 8))
        || !fields[8].0.is_empty()
    {
        return Err(Error::Terms);
    }
    let numbers = [
        (0, plan.chain as u128),
        (1, plan.nonce as u128),
        (2, plan.priority_fee),
        (3, plan.max_fee),
        (4, plan.gas as u128),
        (6, plan.value),
    ];
    for (index, expected) in numbers {
        if integer(fields[index].0)? != expected {
            return Err(Error::Terms);
        }
    }
    if fields[5].0 != plan.to
        || fields[7].0 != data
        || Sha256::digest(data).as_slice() != plan.calldata_digest
    {
        return Err(Error::Terms);
    }
    let parity = integer(fields[9].0)?;
    if parity > 1 {
        return Err(Error::Terms);
    }
    let mut compact = [0; 64];
    for (i, index) in [10, 11].into_iter().enumerate() {
        let bytes = fields[index].0;
        if bytes.is_empty() || bytes.len() > 32 || bytes[0] == 0 {
            return Err(Error::Terms);
        }
        compact[(i + 1) * 32 - bytes.len()..(i + 1) * 32].copy_from_slice(bytes);
    }
    let signature = RecoverableSignature::from_compact(
        &compact,
        RecoveryId::from_i32(parity as i32).map_err(|_| Error::Terms)?,
    )
    .map_err(|_| Error::Terms)?;
    let standard = signature.to_standard();
    let mut normalized = standard;
    normalized.normalize_s();
    if normalized != standard {
        return Err(Error::Terms);
    }
    let unsigned = encoded[..9].concat();
    let mut signed = vec![2];
    signed.extend(list_prefix(unsigned.len()));
    signed.extend(unsigned);
    let message = Message::from_digest(code_hash(&signed));
    let pubkey = Secp256k1::new()
        .recover_ecdsa(&message, &signature)
        .map_err(|_| Error::Terms)?;
    let public = pubkey.serialize_uncompressed();
    let address = code_hash(&public[1..]);
    if address[12..] != plan.signer {
        return Err(Error::Terms);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// Disposable, owner-private fixture export. This is a unit-test-only
    /// primitive; no production constructor or public signer bypass exists.
    #[test]
    fn emit_public_policy_signature_vectors() {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let Ok(request_path) = std::env::var("CEC_PUBLIC_VECTOR_REQUEST") else {
            return;
        };
        let output_path = std::env::var("CEC_PUBLIC_VECTOR_OUTPUT").expect("output path required");
        let metadata = std::fs::symlink_metadata(&request_path).expect("fixture request metadata");
        assert!(metadata.is_file() && metadata.len() <= 1_048_576);
        assert_eq!(metadata.permissions().mode() & 0o077, 0);
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(request_path).unwrap())
                .expect("fixture request schema");
        let key: [u8; 32] =
            serde_json::from_value(value["key"].clone()).expect("fixture key shape");
        let plans = value["plans"].as_array_mut().expect("fixture plans array");
        assert!(plans.len() <= 32);
        for entry in plans {
            let plan: TransactionPlan =
                serde_json::from_value(entry["plan"].clone()).expect("fixture plan schema");
            let input: Vec<u8> =
                serde_json::from_value(entry["input"].clone()).expect("fixture calldata schema");
            assert_eq!(plan.chain, 11_155_111);
            let signed = super::sign_exact(&plan, &input, &key).expect("fixture signature");
            super::verify_signed(&signed, &plan, &input).expect("fixture signature verification");
            entry["signed"] = serde_json::to_value(signed).unwrap();
        }
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(output_path)
            .expect("exclusive private fixture output");
        output
            .write_all(&serde_json::to_vec(&value).unwrap())
            .unwrap();
        output.sync_all().unwrap();
    }
    use super::*;
    use secp256k1::{PublicKey, SecretKey};
    fn encode(bytes: &[u8]) -> Vec<u8> {
        if bytes.len() == 1 && bytes[0] < 0x80 {
            return bytes.to_vec();
        }
        let mut prefix = list_prefix(bytes.len());
        prefix[0] -= 0x40;
        prefix.extend(bytes);
        prefix
    }
    fn num(n: u128) -> Vec<u8> {
        let b = n.to_be_bytes();
        let i = b.iter().position(|v| *v != 0).unwrap_or(16);
        encode(&b[i..])
    }
    fn signed_fixture() -> (Vec<u8>, TransactionPlan, Vec<u8>) {
        let secp = Secp256k1::new();
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let public = PublicKey::from_secret_key(&secp, &key).serialize_uncompressed();
        let signer: Address = code_hash(&public[1..])[12..].try_into().unwrap();
        let data = calldata("refund(bytes32)", &[[7; 32]]);
        let plan = TransactionPlan {
            chain: 31337,
            signer,
            to: [2; 20],
            value: 0,
            nonce: 4,
            calldata_digest: Sha256::digest(&data).into(),
            gas: 100000,
            max_fee: 100,
            priority_fee: 10,
            l1_fee_cap: 0,
        };
        let fields = [
            num(31337),
            num(4),
            num(10),
            num(100),
            num(100000),
            encode(&plan.to),
            num(0),
            encode(&data),
            vec![0xc0],
        ];
        let unsigned = fields.concat();
        let mut message = vec![2];
        message.extend(list_prefix(unsigned.len()));
        message.extend(&unsigned);
        let sig = secp.sign_ecdsa_recoverable(&Message::from_digest(code_hash(&message)), &key);
        let (parity, compact) = sig.serialize_compact();
        let mut body = unsigned;
        body.extend(num(parity.to_i32() as u128));
        for b in compact.chunks_exact(32) {
            let i = b.iter().position(|v| *v != 0).unwrap_or(32);
            body.extend(encode(&b[i..]));
        }
        let mut raw = vec![2];
        raw.extend(list_prefix(body.len()));
        raw.extend(body);
        (raw, plan, data)
    }
    #[test]
    fn type2_signature_terms_and_signer_checked_before_send() {
        let (raw, mut plan, data) = signed_fixture();
        verify_signed(&raw, &plan, &data).unwrap();
        plan.to = [3; 20];
        assert_eq!(verify_signed(&raw, &plan, &data), Err(Error::Terms));
        plan.to = [2; 20];
        plan.signer = [3; 20];
        assert_eq!(verify_signed(&raw, &plan, &data), Err(Error::Terms));
    }
    #[test]
    fn type2_rejects_changed_nonce_chain_and_corrupt_wire() {
        let (raw, mut plan, data) = signed_fixture();
        plan.nonce += 1;
        assert_eq!(verify_signed(&raw, &plan, &data), Err(Error::Terms));
        plan.nonce -= 1;
        plan.chain = 8453;
        assert_eq!(verify_signed(&raw, &plan, &data), Err(Error::Terms));
        plan.chain = 31337;
        let mut corrupt = raw.clone();
        corrupt.push(0);
        assert_eq!(verify_signed(&corrupt, &plan, &data), Err(Error::Terms));
        let mut corrupt = raw;
        corrupt[0] = 0;
        assert_eq!(verify_signed(&corrupt, &plan, &data), Err(Error::Terms));
    }

    #[test]
    fn native_value_and_fee_caps_are_bound_in_local_signed_bytes() {
        let (historical, mut plan, data) = signed_fixture();
        assert_eq!(sign_local(&plan, &data, &[1; 32]).unwrap(), historical);
        plan.value = 1_000_000_000_000_000_000;
        let raw = sign_local(&plan, &data, &[1; 32]).unwrap();
        verify_signed(&raw, &plan, &data).unwrap();
        assert_ne!(raw, historical);
        for changed in [
            TransactionPlan {
                value: plan.value - 1,
                ..plan.clone()
            },
            TransactionPlan {
                gas: plan.gas + 1,
                ..plan.clone()
            },
            TransactionPlan {
                max_fee: plan.max_fee + 1,
                ..plan.clone()
            },
            TransactionPlan {
                priority_fee: plan.priority_fee + 1,
                ..plan.clone()
            },
        ] {
            assert_eq!(verify_signed(&raw, &changed, &data), Err(Error::Terms));
        }
        assert!(sign_local(&plan, &data, &[2; 32]).is_err());
        assert!(sign_local(&plan, b"different", &[1; 32]).is_err());
    }
}
