//! Frozen native branches. This module grants only verified deferred effects;
//! consensus owns fencing, permanent consumption, time and exact-once release.
use super::*;
use orchard::builder::{InProgress, Unauthorized};

const MAGIC: &[u8] = b"CEC-SWAP-LOCK-v1\0";
pub const SWAP_CAPABILITY_VERSION: u16 = 1;
/// Last second representable by the authenticated CEC consensus timestamp.
/// Ledger tests compare this dependency-free bound with the core time limit.
pub const MAX_SWAP_DEADLINE_UNIX_SECONDS: u64 = 253_402_300_799;
pub const SWAP_TERMS_BYTES: usize = 290;
pub const SWAP_LOCK_BYTES: usize = MAGIC.len() + SWAP_TERMS_BYTES + 2 * GENESIS_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapPublicTerms {
    pub context: PaymentContext,
    pub genesis_hash: [u8; 32],
    pub capability_version: u16,
    pub nonce: [u8; 32],
    pub secret_hash: [u8; 32],
    pub expiry_unix_seconds: u64,
    pub activation_cutoff_unix_seconds: u64,
    pub minimum_remaining_seconds: u64,
    pub fee_policy_id: [u8; 32],
    pub private_terms_commitment: [u8; 32],
}
impl SwapPublicTerms {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.capability_version != SWAP_CAPABILITY_VERSION
            || self.expiry_unix_seconds > MAX_SWAP_DEADLINE_UNIX_SECONDS
            || self.expiry_unix_seconds <= self.activation_cutoff_unix_seconds
            || self.minimum_remaining_seconds == 0
            || self.minimum_remaining_seconds
                > self.expiry_unix_seconds - self.activation_cutoff_unix_seconds
        {
            return Err(CryptoError::WrongContext);
        }
        self.context.header_bytes()?;
        let mut out = Vec::with_capacity(SWAP_TERMS_BYTES);
        out.extend_from_slice(&self.capability_version.to_le_bytes());
        for field in [
            &self.context.network_id,
            &self.context.config_hash,
            &self.context.profile_id,
            &self.genesis_hash,
            &self.nonce,
            &self.secret_hash,
            &self.fee_policy_id,
            &self.private_terms_commitment,
        ] {
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&self.context.fee.to_le_bytes());
        out.extend_from_slice(&self.expiry_unix_seconds.to_le_bytes());
        out.extend_from_slice(&self.activation_cutoff_unix_seconds.to_le_bytes());
        out.extend_from_slice(&self.minimum_remaining_seconds.to_le_bytes());
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SWAP_TERMS_BYTES {
            return Err(CryptoError::Malformed("swap terms length"));
        }
        let mut r = Reader {
            input: bytes,
            position: 0,
        };
        let capability_version = u16::from_le_bytes(r.array()?);
        let network_id = r.array()?;
        let config_hash = r.array()?;
        let profile_id = r.array()?;
        let genesis_hash = r.array()?;
        let nonce = r.array()?;
        let secret_hash = r.array()?;
        let fee_policy_id = r.array()?;
        let private_terms_commitment = r.array()?;
        let fee = u64::from_le_bytes(r.array()?);
        let expiry_unix_seconds = u64::from_le_bytes(r.array()?);
        let activation_cutoff_unix_seconds = u64::from_le_bytes(r.array()?);
        let minimum_remaining_seconds = u64::from_le_bytes(r.array()?);
        let terms = Self {
            context: PaymentContext {
                network_id,
                config_hash,
                profile_id,
                fee,
            },
            genesis_hash,
            capability_version,
            nonce,
            secret_hash,
            expiry_unix_seconds,
            fee_policy_id,
            private_terms_commitment,
            activation_cutoff_unix_seconds,
            minimum_remaining_seconds,
        };
        if terms.encode()? != bytes {
            return Err(CryptoError::Malformed("swap terms encoding"));
        }
        Ok(terms)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SwapBranch {
    Claim = 1,
    Refund = 2,
}
impl SwapBranch {
    fn index(self) -> usize {
        self as usize - 1
    }
}

/// The salt remains private and must be freshly generated with OS entropy.
pub fn private_agreement_commitment(agreement: &[u8], salt: &[u8; 32]) -> [u8; 32] {
    hash("SWAP-PRIVATE-AGREEMENT-v1", &[salt, agreement])
}
pub fn secret_hash(secret: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(secret).into()
}
fn joint_commitment(terms: &[u8], claim: &[u8], refund: &[u8]) -> [u8; 32] {
    hash("SWAP-JOINT-v1", &[terms, claim, refund])
}
fn lock_id(terms: &[u8], joint: &[u8; 32]) -> [u8; 32] {
    hash("SWAP-LOCK-ID-v1", &[terms, joint])
}
fn authorization_digest(
    terms: &[u8],
    joint: &[u8; 32],
    id: &[u8; 32],
    branch: SwapBranch,
    body: &[u8],
) -> [u8; 32] {
    hash(
        "SWAP-NATIVE-AUTH-v1",
        &[terms, joint, id, &[branch as u8], body],
    )
}
fn canonical_nullifiers(bundle: &Bundle<Authorized, i64>) -> [[u8; 32]; ACTIONS] {
    let mut n = effects(bundle).0;
    n.sort_unstable();
    n
}

/// Canonical structural hints for fallible paged-root lookup. These carry no
/// proof, authorization, membership, lock or payout authority.
pub fn unverified_swap_anchor_hints(
    bytes: &[u8],
    context: &PaymentContext,
    genesis_hash: &[u8; 32],
) -> Result<[[u8; 32]; 2]> {
    if bytes.len() != SWAP_LOCK_BYTES || !bytes.starts_with(MAGIC) {
        return Err(CryptoError::Malformed("swap lock envelope"));
    }
    let end = MAGIC.len() + SWAP_TERMS_BYTES;
    let terms = SwapPublicTerms::decode(&bytes[MAGIC.len()..end])?;
    if &terms.context != context || &terms.genesis_hash != genesis_hash {
        return Err(CryptoError::WrongContext);
    }
    let claim = parse_bundle(&bytes[end..end + GENESIS_BYTES], PAYMENT_FLAGS)?;
    let refund = parse_bundle(&bytes[end + GENESIS_BYTES..], PAYMENT_FLAGS)?;
    for bundle in [&claim, &refund] {
        let n = canonical_nullifiers(bundle);
        if n[0] == n[1] {
            return Err(CryptoError::DuplicateNullifier);
        }
        if *bundle.value_balance()
            != i64::try_from(context.fee).map_err(|_| CryptoError::InvalidFee)?
        {
            return Err(CryptoError::InvalidFee);
        }
    }
    if canonical_nullifiers(&claim) != canonical_nullifiers(&refund) {
        return Err(CryptoError::Malformed("swap input set"));
    }
    Ok([claim.anchor().to_bytes(), refund.anchor().to_bytes()])
}

#[derive(Clone)]
pub struct VerifiedSwapLock {
    terms: SwapPublicTerms,
    joint: [u8; 32],
    id: [u8; 32],
    nullifiers: [[u8; 32]; ACTIONS],
    bytes: Arc<[u8]>,
    bundles: [Arc<Bundle<Authorized, i64>>; 2],
}
impl VerifiedSwapLock {
    pub fn terms(&self) -> &SwapPublicTerms {
        &self.terms
    }
    pub fn joint_commitment(&self) -> &[u8; 32] {
        &self.joint
    }
    pub fn lock_id(&self) -> &[u8; 32] {
        &self.id
    }
    pub fn nullifiers(&self) -> &[[u8; 32]; ACTIONS] {
        &self.nullifiers
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn anchor(&self, branch: SwapBranch) -> [u8; 32] {
        self.bundles[branch.index()].anchor().to_bytes()
    }
    pub fn commitments(&self, branch: SwapBranch) -> [[u8; 32]; ACTIONS] {
        effects(&self.bundles[branch.index()]).1
    }
    /// The exact native branch artifact includes its swap-domain authorizations;
    /// it is never an ordinary payment or a standalone issuance.
    pub fn branch_bytes(&self, branch: SwapBranch) -> &[u8] {
        let start = MAGIC.len() + SWAP_TERMS_BYTES + branch.index() * GENESIS_BYTES;
        &self.bytes[start..start + GENESIS_BYTES]
    }
    pub fn trial_decrypt(&self, branch: SwapBranch, key: &IncomingViewingKey) -> Vec<ReceivedNote> {
        decrypt(&self.bundles[branch.index()], key)
    }
    /// Validated native decryption already checks the recovered commitment;
    /// explicitly recompute it here before comparing the private negotiated payout.
    pub fn check_private_output(
        &self,
        branch: SwapBranch,
        key: &IncomingViewingKey,
        address: &Address,
        value: u64,
    ) -> Result<ReceivedNote> {
        let bundle = &self.bundles[branch.index()];
        let mut matches = decrypt(bundle, key).into_iter().filter(|n| {
            n.address == *address
                && n.note.value().inner() == value
                && ExtractedNoteCommitment::from(n.note.commitment()).to_bytes()
                    == bundle.actions()[n.action_index].cmx().to_bytes()
        });
        let found = matches.next().ok_or(CryptoError::Build)?;
        if matches.next().is_some() {
            return Err(CryptoError::Build);
        }
        Ok(found)
    }
}

impl NativeCrypto {
    pub fn build_swap_lock(
        &self,
        terms: &SwapPublicTerms,
        inputs: &[SpendInput],
        claim_outputs: &[PaymentOutput],
        refund_outputs: &[PaymentOutput],
        anchor: Anchor,
    ) -> Result<Vec<u8>> {
        let t = terms.encode()?;
        if inputs.len() != ACTIONS || inputs.iter().any(|i| i.note.value().inner() == 0) {
            return Err(CryptoError::Build);
        }
        if inputs[0]
            .note
            .nullifier(&FullViewingKey::from(&inputs[0].spending_key))
            == inputs[1]
                .note
                .nullifier(&FullViewingKey::from(&inputs[1].spending_key))
        {
            return Err(CryptoError::DuplicateNullifier);
        }
        let mut rng = native_rng();
        let (claim, uc, keys) =
            self.prepare_swap_branch(terms, inputs, claim_outputs, anchor, &mut rng)?;
        let (refund, ur, _) =
            self.prepare_swap_branch(terms, inputs, refund_outputs, anchor, &mut rng)?;
        let joint = joint_commitment(&t, &uc, &ur);
        let id = lock_id(&t, &joint);
        let claim = claim
            .apply_signatures(
                &mut rng,
                authorization_digest(&t, &joint, &id, SwapBranch::Claim, &uc),
                &keys,
            )
            .map_err(|_| CryptoError::Build)?;
        let refund = refund
            .apply_signatures(
                &mut rng,
                authorization_digest(&t, &joint, &id, SwapBranch::Refund, &ur),
                &keys,
            )
            .map_err(|_| CryptoError::Build)?;
        if canonical_nullifiers(&claim) != canonical_nullifiers(&refund) {
            return Err(CryptoError::Build);
        }
        let mut out = Vec::with_capacity(SWAP_LOCK_BYTES);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&t);
        for bundle in [&claim, &refund] {
            out.extend_from_slice(&encode_unsigned(bundle));
            append_signatures(&mut out, bundle);
        }
        Ok(out)
    }

    fn prepare_swap_branch(
        &self,
        terms: &SwapPublicTerms,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
        rng: &mut (impl Rng + CryptoRng),
    ) -> Result<(
        Bundle<InProgress<Proof, Unauthorized>, i64>,
        Vec<u8>,
        Vec<SpendAuthorizingKey>,
    )> {
        if outputs.len() != ACTIONS {
            return Err(CryptoError::Build);
        }
        let input_total: i128 = inputs
            .iter()
            .map(|i| i128::from(i.note.value().inner()))
            .sum();
        let output_total: i128 = outputs.iter().map(|o| i128::from(o.value)).sum();
        if input_total - output_total != i128::from(terms.context.fee) {
            return Err(CryptoError::InvalidFee);
        }
        let mut builder = Builder::new(
            BundleType::Transactional {
                bundle_required: true,
                pad_to_minimum: Some(2),
            },
            VERSION,
            PAYMENT_FLAGS,
            anchor,
        )
        .map_err(|_| CryptoError::Build)?;
        let mut keys = Vec::with_capacity(ACTIONS);
        for input in inputs {
            builder
                .add_spend(
                    FullViewingKey::from(&input.spending_key),
                    input.note,
                    input.path.clone(),
                )
                .map_err(|_| CryptoError::Build)?;
            keys.push(SpendAuthorizingKey::from(&input.spending_key));
        }
        for output in outputs {
            builder
                .add_output(
                    None,
                    output.address,
                    NoteValue::from_raw(output.value),
                    output.memo,
                )
                .map_err(|_| CryptoError::Build)?;
        }
        let (unsigned, _) = builder
            .build::<i64>(&mut *rng)
            .map_err(|_| CryptoError::Build)?
            .ok_or(CryptoError::Build)?;
        if unsigned.actions().len() != ACTIONS
            || unsigned.circuit_version() != VERSION.circuit_version()
        {
            return Err(CryptoError::Build);
        }
        let proven = unsigned
            .create_proof(self.proving_key(), &mut *rng)
            .map_err(|_| CryptoError::Build)?;
        // Upstream exposes proof bytes only after authorization. Fresh preview
        // signatures over an unrelated zero digest stay in memory and are dropped.
        let preview = proven
            .clone()
            .apply_signatures(&mut *rng, [0; 32], &keys)
            .map_err(|_| CryptoError::Build)?;
        Ok((proven, encode_unsigned(&preview), keys))
    }

    pub fn verify_swap_lock<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        genesis_hash: &[u8; 32],
        accepted_roots: &R,
    ) -> Result<VerifiedSwapLock> {
        if bytes.len() != SWAP_LOCK_BYTES || !bytes.starts_with(MAGIC) {
            return Err(CryptoError::Malformed("swap lock envelope"));
        }
        let terms_end = MAGIC.len() + SWAP_TERMS_BYTES;
        let t = &bytes[MAGIC.len()..terms_end];
        let terms = SwapPublicTerms::decode(t)?;
        if &terms.context != context || &terms.genesis_hash != genesis_hash {
            return Err(CryptoError::WrongContext);
        }
        let claim = parse_bundle(&bytes[terms_end..terms_end + GENESIS_BYTES], PAYMENT_FLAGS)?;
        let refund = parse_bundle(&bytes[terms_end + GENESIS_BYTES..], PAYMENT_FLAGS)?;
        let nullifiers = canonical_nullifiers(&claim);
        if nullifiers[0] == nullifiers[1]
            || canonical_nullifiers(&refund)[0] == canonical_nullifiers(&refund)[1]
        {
            return Err(CryptoError::DuplicateNullifier);
        }
        if nullifiers != canonical_nullifiers(&refund) {
            return Err(CryptoError::Malformed("swap input set"));
        }
        for bundle in [&claim, &refund] {
            if *bundle.value_balance()
                != i64::try_from(context.fee).map_err(|_| CryptoError::InvalidFee)?
            {
                return Err(CryptoError::InvalidFee);
            }
            if !accepted_roots.contains_root(&bundle.anchor().to_bytes()) {
                return Err(CryptoError::UnknownAnchor);
            }
        }
        let uc = encode_unsigned(&claim);
        let ur = encode_unsigned(&refund);
        let joint = joint_commitment(t, &uc, &ur);
        let id = lock_id(t, &joint);
        let _permit = self.verification.permit(Lane::Consensus)?;
        self.verify_bundle(
            &claim,
            &authorization_digest(t, &joint, &id, SwapBranch::Claim, &uc),
        )?;
        self.verify_bundle(
            &refund,
            &authorization_digest(t, &joint, &id, SwapBranch::Refund, &ur),
        )?;
        Ok(VerifiedSwapLock {
            terms,
            joint,
            id,
            nullifiers,
            bytes: Arc::from(bytes),
            bundles: [Arc::new(claim), Arc::new(refund)],
        })
    }
}

#[cfg(test)]
#[path = "swap_tests.rs"]
mod tests;
