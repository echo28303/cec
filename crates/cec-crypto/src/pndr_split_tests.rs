//! S03 component experiment only. These formats are NOT a CEC payment profile.
//! One cached real two-action proof, no wallets, services, or network state.
//! Private values have no Debug implementation and never enter case-status output.

use super::*;
use orchard::note::{NoteVersion, RandomSeed, Rho};
use std::sync::{
    OnceLock,
    atomic::{AtomicUsize, Ordering},
};

// Deliberately isolated imports: this verifier cannot consume a Bundle, Note,
// private package, viewing key, cached VerifiedPayment, or fixture callback.
mod candidate {
    use crate::{
        ACTIONS, AUTH_BYTES, HEADER_BYTES, PAYMENT_FLAGS, PROOF_BYTES, PaymentContext, PaymentKind,
        Reader, VERSION, hash,
    };
    use orchard::{
        Proof,
        bundle::Flags,
        circuit::{Instance, VerifyingKey},
        note::{ExtractedNoteCommitment, Nullifier},
        primitives::redpallas,
        tree::Anchor,
        value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
    };

    pub(super) const E_TAG: &[u8; 15] = b"CEC-PNDR-S03-E\x01";
    pub(super) const T_TAG: &[u8; 15] = b"CEC-PNDR-S03-T\x01";
    pub(super) const E_LEN: usize = 15 + 1 + HEADER_BYTES + 32 + 1 + 1 + 8 + 32 + 128 * ACTIONS;
    pub(super) const T_LEN: usize = 15 + E_LEN + 4 + PROOF_BYTES + AUTH_BYTES;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Reject {
        Length,
        Format,
        Canonical,
        Version,
        Flags,
        ActionCount,
        ProofLength,
        DuplicateNullifier,
        IdentityRk,
        Network,
        ConfigGenesis,
        Profile,
        Context,
        Kind,
        Fee,
        Anchor,
        ActionSignature(usize),
        BindingSignature,
        Proof,
    }
    type R<T> = std::result::Result<T, Reject>;

    #[derive(Clone)]
    pub(super) struct Action {
        pub cv: [u8; 32],
        pub nf: [u8; 32],
        pub rk: [u8; 32],
        pub cmx: [u8; 32],
    }
    #[derive(Clone)]
    pub(super) struct Effects {
        pub native_version: u8,
        pub header: [u8; HEADER_BYTES],
        pub genesis: [u8; 32],
        pub flags: u8,
        pub count: u8,
        pub balance: i64,
        pub anchor: [u8; 32],
        pub actions: [Action; ACTIONS],
    }
    impl Effects {
        pub fn encode(&self) -> Vec<u8> {
            let mut out = Vec::with_capacity(E_LEN);
            out.extend_from_slice(E_TAG);
            out.push(self.native_version); // 3 means precisely BundleVersion::ironwood_v3().
            out.extend_from_slice(&self.header);
            out.extend_from_slice(&self.genesis);
            out.push(self.flags);
            out.push(self.count);
            out.extend_from_slice(&self.balance.to_le_bytes());
            out.extend_from_slice(&self.anchor);
            for a in &self.actions {
                for field in [&a.cv, &a.nf, &a.rk, &a.cmx] {
                    out.extend_from_slice(field);
                }
            }
            out
        }
        pub fn id(&self) -> [u8; 32] {
            hash("PNDR-S03-EXPERIMENT-EFFECTS-v1", &[&self.encode()])
        }
    }
    #[derive(Clone)]
    pub(super) struct Candidate {
        pub effects: Effects,
        pub proof: Vec<u8>,
        pub signatures: [[u8; 64]; ACTIONS],
        pub binding: [u8; 64],
    }
    impl Candidate {
        pub fn digest(&self) -> [u8; 32] {
            authorization_digest(&self.effects, &self.proof)
        }
        pub fn encode(&self) -> Vec<u8> {
            let mut out = Vec::with_capacity(T_LEN);
            out.extend_from_slice(T_TAG);
            out.extend_from_slice(&self.effects.encode());
            out.extend_from_slice(&(self.proof.len() as u32).to_le_bytes());
            out.extend_from_slice(&self.proof);
            for sig in &self.signatures {
                out.extend_from_slice(sig);
            }
            out.extend_from_slice(&self.binding);
            out
        }
    }
    pub(super) fn authorization_digest(e: &Effects, q: &[u8]) -> [u8; 32] {
        hash("PNDR-S03-EXPERIMENT-AUTH-v1", &[&e.encode(), q])
    }
    pub(super) fn transaction_id(t: &[u8]) -> [u8; 32] {
        hash("PNDR-S03-EXPERIMENT-TXID-v1", &[t])
    }
    fn read<const N: usize>(r: &mut Reader<'_>) -> R<[u8; N]> {
        r.array().map_err(|_| Reject::Length)
    }
    pub(super) fn parse(bytes: &[u8]) -> R<Candidate> {
        // Bound all reads and allocation before parsing any attacker-controlled length.
        if bytes.len() != T_LEN {
            return Err(Reject::Length);
        }
        let mut r = Reader {
            input: bytes,
            position: 0,
        };
        if &read::<15>(&mut r)? != T_TAG || &read::<15>(&mut r)? != E_TAG {
            return Err(Reject::Format);
        }
        let native_version = read::<1>(&mut r)?[0];
        if native_version != 3 {
            return Err(Reject::Version);
        }
        let header = read(&mut r)?;
        let genesis = read(&mut r)?;
        let flags = read::<1>(&mut r)?[0];
        if Some(flags) != PAYMENT_FLAGS.to_byte(VERSION) {
            return Err(Reject::Flags);
        }
        let count = read::<1>(&mut r)?[0];
        if count != ACTIONS as u8 {
            return Err(Reject::ActionCount);
        }
        let balance = i64::from_le_bytes(read(&mut r)?);
        let anchor = read(&mut r)?;
        let mut actions = Vec::with_capacity(ACTIONS);
        for _ in 0..ACTIONS {
            actions.push(Action {
                cv: read(&mut r)?,
                nf: read(&mut r)?,
                rk: read(&mut r)?,
                cmx: read(&mut r)?,
            });
        }
        if u32::from_le_bytes(read(&mut r)?) as usize != PROOF_BYTES {
            return Err(Reject::ProofLength);
        }
        let proof = read::<PROOF_BYTES>(&mut r)?.to_vec();
        let signatures = [read(&mut r)?, read(&mut r)?];
        let binding = read(&mut r)?;
        let effects = Effects {
            native_version,
            header,
            genesis,
            flags,
            count,
            balance,
            anchor,
            actions: actions.try_into().map_err(|_| Reject::ActionCount)?,
        };
        if effects.actions[0].nf == effects.actions[1].nf {
            return Err(Reject::DuplicateNullifier);
        }
        instances(&effects)?; // checked canonical points/fields, including nonidentity rk
        let c = Candidate {
            effects,
            proof,
            signatures,
            binding,
        };
        if r.position != bytes.len() || c.encode() != bytes {
            return Err(Reject::Canonical);
        }
        Ok(c)
    }
    pub(super) fn instances(e: &Effects) -> R<Vec<Instance>> {
        if e.native_version != 3 {
            return Err(Reject::Version);
        }
        if e.count != ACTIONS as u8 {
            return Err(Reject::ActionCount);
        }
        if Some(e.flags) != PAYMENT_FLAGS.to_byte(VERSION) {
            return Err(Reject::Flags);
        }
        let flags = Flags::from_byte(e.flags, VERSION).ok_or(Reject::Flags)?;
        let anchor =
            Option::<Anchor>::from(Anchor::from_bytes(e.anchor)).ok_or(Reject::Canonical)?;
        e.actions
            .iter()
            .map(|a| {
                let cv = Option::<ValueCommitment>::from(ValueCommitment::from_bytes(&a.cv))
                    .ok_or(Reject::Canonical)?;
                let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&a.nf))
                    .ok_or(Reject::Canonical)?;
                let rk =
                    redpallas::VerificationKey::try_from(a.rk).map_err(|_| Reject::Canonical)?;
                if rk.is_identity() {
                    return Err(Reject::IdentityRk);
                }
                let cmx = Option::<ExtractedNoteCommitment>::from(
                    ExtractedNoteCommitment::from_bytes(&a.cmx),
                )
                .ok_or(Reject::Canonical)?;
                Instance::from_parts(anchor, cv, nf, rk, cmx, flags).ok_or(Reject::IdentityRk)
            })
            .collect()
    }
    // No Bundle constructor or fabricated ciphertext. Call this directly in T04/T05
    // to distinguish native proof binding from policy, parser and signature refusal.
    pub(super) fn direct_proof(e: &Effects, q: &[u8], vk: &VerifyingKey) -> R<()> {
        if q.len() != PROOF_BYTES {
            return Err(Reject::ProofLength);
        }
        Proof::new(q.to_vec())
            .verify(vk, &instances(e)?)
            .map_err(|_| Reject::Proof)
    }
    pub(super) fn binding_key(e: &Effects) -> R<redpallas::VerificationKey<redpallas::Binding>> {
        let commitments = e
            .actions
            .iter()
            .map(|a| {
                Option::<ValueCommitment>::from(ValueCommitment::from_bytes(&a.cv))
                    .ok_or(Reject::Canonical)
            })
            .collect::<R<Vec<_>>>()?;
        // Public equivalent of Bundle::binding_validating_key. into_bvk,
        // ValueSum::from_raw and trapdoor::zero are all crate-private upstream.
        let magnitude = NoteValue::from_raw(e.balance.unsigned_abs());
        let value = if e.balance >= 0 {
            magnitude - NoteValue::ZERO
        } else {
            NoteValue::ZERO - magnitude
        };
        let zero = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes([0; 32]))
            .ok_or(Reject::Canonical)?;
        let key_bytes = (commitments.iter().sum::<ValueCommitment>()
            - ValueCommitment::derive(value, zero))
        .to_bytes();
        redpallas::VerificationKey::try_from(key_bytes).map_err(|_| Reject::Canonical)
    }
    #[derive(Clone)]
    pub(super) struct Policy {
        pub context: PaymentContext,
        pub genesis: [u8; 32],
    }
    // A component validity result only: no inclusion/finality/spent-set/credit claim.
    pub(super) struct Verified {
        effects: Effects,
        tid: [u8; 32],
    }
    impl Verified {
        pub fn effects(&self) -> &Effects {
            &self.effects
        }
        pub fn tid(&self) -> [u8; 32] {
            self.tid
        }
    }
    pub(super) fn verify(
        bytes: &[u8],
        vk: &VerifyingKey,
        policy: &Policy,
        roots: &[[u8; 32]],
    ) -> R<Verified> {
        let c = parse(bytes)?;
        let e = &c.effects;
        let h = &e.header;
        let expected = policy
            .context
            .header_bytes_for(PaymentKind::Ordinary)
            .map_err(|_| Reject::Fee)?;
        if h[2..34] != expected[2..34] {
            return Err(Reject::Network);
        }
        if h[34..66] != expected[34..66] || e.genesis != policy.genesis {
            return Err(Reject::ConfigGenesis);
        }
        if h[66..98] != expected[66..98] {
            return Err(Reject::Profile);
        }
        if h[114] != PaymentKind::Ordinary as u8 {
            return Err(Reject::Kind);
        }
        if h[..2] != expected[..2] || h[98..106] != expected[98..106] {
            return Err(Reject::Context);
        }
        if h[106..114] != expected[106..114]
            || e.balance < 0
            || u64::try_from(e.balance).ok() != Some(policy.context.fee)
        {
            return Err(Reject::Fee);
        }
        if !roots.contains(&e.anchor) {
            return Err(Reject::Anchor);
        }
        let ad = c.digest();
        for (i, a) in e.actions.iter().enumerate() {
            let rk = redpallas::VerificationKey::<redpallas::SpendAuth>::try_from(a.rk)
                .map_err(|_| Reject::Canonical)?;
            rk.verify(&ad, &c.signatures[i].into())
                .map_err(|_| Reject::ActionSignature(i))?;
        }
        binding_key(e)?
            .verify(&ad, &c.binding.into())
            .map_err(|_| Reject::BindingSignature)?;
        direct_proof(e, &c.proof, vk)?;
        Ok(Verified {
            effects: c.effects,
            tid: transaction_id(bytes),
        })
    }
}

// Output-scoped, unencrypted experimental packages. This module has no wallet
// credit operation. Expected owner/role are private local policy, not a ZK claim.
mod private_import {
    use super::candidate::Verified;
    use crate::{Address, FullViewingKey, Note, Reader, Scope};
    use orchard::{
        note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    };
    pub(super) const TAG: &[u8; 15] = b"CEC-PNDR-S03-P\x01";
    pub(super) const REF_TAG: &[u8; 15] = b"CEC-PNDR-S03-R\x01";
    pub(super) const LEN: usize = 15 + 1 + 32 + 1 + 1 + 43 + 8 + 32 + 32 + 512;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Reject {
        Missing,
        Encoding,
        Effects,
        SlotRole,
        Owner,
        Opening,
        FinalReference,
    }
    pub(super) struct Expected {
        pub address: Address,
        pub scope: Scope,
        pub role: u8,
        pub slot: u8,
    }
    #[derive(Clone)]
    pub(super) struct LaterRef {
        pub tid: [u8; 32],
        pub eid: [u8; 32],
        pub slot: u8,
    }
    impl LaterRef {
        pub fn encode(&self) -> Vec<u8> {
            let mut out = REF_TAG.to_vec();
            out.extend_from_slice(&self.tid);
            out.extend_from_slice(&self.eid);
            out.push(self.slot);
            out
        }
    }
    pub(super) struct Imported {
        pub note: Note,
        pub nullifier: [u8; 32],
        pub memo: [u8; 512],
    }
    pub(super) fn package(
        note: &Note,
        memo: &[u8; 512],
        eid: [u8; 32],
        expected: &Expected,
    ) -> Vec<u8> {
        let mut out = TAG.to_vec();
        out.push(expected.role);
        out.extend_from_slice(&eid);
        out.push(expected.slot);
        out.push(match note.version() {
            NoteVersion::V2 => 2,
            NoteVersion::V3 => 3,
        });
        out.extend_from_slice(&note.recipient().to_raw_address_bytes());
        out.extend_from_slice(&note.value().inner().to_le_bytes());
        out.extend_from_slice(&note.rho().to_bytes());
        out.extend_from_slice(note.rseed().as_bytes());
        out.extend_from_slice(memo);
        out
    }
    fn read<const N: usize>(r: &mut Reader<'_>) -> std::result::Result<[u8; N], Reject> {
        r.array().map_err(|_| Reject::Encoding)
    }
    pub(super) fn import(
        bytes: Option<&[u8]>,
        verified: &Verified,
        final_ref: &[u8],
        expected: &Expected,
        owner: &FullViewingKey,
    ) -> std::result::Result<Imported, Reject> {
        let bytes = bytes.ok_or(Reject::Missing)?;
        if bytes.len() != LEN {
            return Err(Reject::Encoding);
        }
        let mut r = Reader {
            input: bytes,
            position: 0,
        };
        if &read::<15>(&mut r)? != TAG {
            return Err(Reject::Encoding);
        }
        let role = read::<1>(&mut r)?[0];
        let eid = read::<32>(&mut r)?;
        let slot = read::<1>(&mut r)?[0];
        if eid != verified.effects().id() {
            return Err(Reject::Effects);
        }
        if slot != expected.slot || role != expected.role || !(1..=2).contains(&role) || slot >= 2 {
            return Err(Reject::SlotRole);
        }
        // The supplied final reference is checked against the exact independently
        // verified T, EID and slot; it is never a server-supplied authority.
        let want = LaterRef {
            tid: verified.tid(),
            eid,
            slot,
        }
        .encode();
        if final_ref != want {
            return Err(Reject::FinalReference);
        }
        let version = read::<1>(&mut r)?[0];
        if version != 3 {
            return Err(Reject::Opening);
        }
        let address = Option::<Address>::from(Address::from_raw_address_bytes(&read(&mut r)?))
            .ok_or(Reject::Opening)?;
        let value = NoteValue::from_raw(u64::from_le_bytes(read(&mut r)?));
        let rho = Option::<Rho>::from(Rho::from_bytes(&read(&mut r)?)).ok_or(Reject::Opening)?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(read(&mut r)?, &rho))
            .ok_or(Reject::Opening)?;
        let memo = read(&mut r)?;
        if r.position != bytes.len() {
            return Err(Reject::Encoding);
        }
        if address != expected.address || owner.scope_for_address(&address) != Some(expected.scope)
        {
            return Err(Reject::Owner);
        }
        let a = &verified.effects().actions[usize::from(slot)];
        if rho.to_bytes() != a.nf {
            return Err(Reject::Opening);
        }
        let note = Option::<Note>::from(Note::from_parts(
            address,
            value,
            rho,
            rseed,
            NoteVersion::V3,
        ))
        .ok_or(Reject::Opening)?;
        if ExtractedNoteCommitment::from(note.commitment()).to_bytes() != a.cmx {
            return Err(Reject::Opening);
        }
        Ok(Imported {
            nullifier: note.nullifier(owner).to_bytes(),
            note,
            memo,
        })
    }
}

use candidate::{Candidate, Effects};
use private_import::{Expected, LaterRef};
type Setup<T> = std::result::Result<T, &'static str>;
static PROOF_CALLS: AtomicUsize = AtomicUsize::new(0);
static FIXTURE: OnceLock<Setup<Fixture>> = OnceLock::new();
struct Fixture {
    crypto: NativeCrypto,
    policy: candidate::Policy,
    roots: [[u8; 32]; 1],
    legacy: Vec<u8>,
    candidate: Vec<u8>,
    resigned: Vec<u8>,
    native_bvk: [u8; 32],
    packages: [Vec<u8>; 2],
    expected: [Expected; 2],
    owners: [FullViewingKey; 2],
    original_cmx: [[u8; 32]; 2],
    original_nf: [[u8; 32]; 2],
    references: [Vec<u8>; 2],
}
fn fixture() -> &'static Fixture {
    FIXTURE
        .get_or_init(|| {
            // Cache an error AND a constructor panic as failure. Neither permits a
            // later selector to regenerate a proof or renew the attempt allowance.
            std::panic::catch_unwind(build_fixture).unwrap_or(Err("cached setup panic"))
        })
        .as_ref()
        .expect("S03 shared fixture unavailable; no retry")
}
fn make_owned_note(address: Address) -> Setup<Note> {
    // Artificial component funding only; this root has no consensus provenance.
    for _ in 0..128 {
        let mut rho = [0; 32];
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut rho);
        OsRng.fill_bytes(&mut seed);
        if let Some(rho) = Option::<Rho>::from(Rho::from_bytes(&rho)) {
            if let Some(rseed) = Option::<RandomSeed>::from(RandomSeed::from_bytes(seed, &rho)) {
                if let Some(note) = Option::<Note>::from(Note::from_parts(
                    address,
                    NoteValue::from_raw(1000),
                    rho,
                    rseed,
                    NoteVersion::V3,
                )) {
                    return Ok(note);
                }
            }
        }
    }
    Err("owned note construction")
}
fn public_effects<A: Authorization>(
    b: &Bundle<A, i64>,
    policy: &candidate::Policy,
) -> Setup<Effects> {
    if b.actions().len() != ACTIONS {
        return Err("builder action count");
    }
    Ok(Effects {
        native_version: 3,
        header: policy.context.header_bytes().map_err(|_| "header")?,
        genesis: policy.genesis,
        flags: b.flag_byte(),
        count: ACTIONS as u8,
        balance: *b.value_balance(),
        anchor: b.anchor().to_bytes(),
        actions: std::array::from_fn(|i| {
            let a = &b.actions()[i];
            candidate::Action {
                cv: a.cv_net().to_bytes(),
                nf: a.nullifier().to_bytes(),
                rk: a.rk().into(),
                cmx: a.cmx().to_bytes(),
            }
        }),
    })
}
fn from_signed(b: &Bundle<Authorized, i64>, e: Effects) -> Candidate {
    Candidate {
        effects: e,
        proof: b.authorization().proof().as_ref().to_vec(),
        signatures: std::array::from_fn(|i| b.actions()[i].authorization().into()),
        binding: b.authorization().binding_signature().into(),
    }
}
fn build_fixture() -> Setup<Fixture> {
    let setup_start = Instant::now();
    let crypto = NativeCrypto::checked_new().map_err(|_| "maintained profile/KAT check")?;
    println!(
        "S03_PROFILE_KAT PASS elapsed_ms={}",
        setup_start.elapsed().as_millis()
    );
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let sender_fvk = FullViewingKey::from(&sender);
    let recipient_fvk = FullViewingKey::from(&recipient);
    let input = make_owned_note(sender_fvk.address_at(0_u32, Scope::External))?;
    let cmx = ExtractedNoteCommitment::from(input.commitment()).to_bytes();
    let tree = CommitmentTree::from_commitments(&[cmx]).map_err(|_| "component tree")?;
    let anchor = tree.root();
    let mut network = [0; 32];
    OsRng.fill_bytes(&mut network);
    let genesis = hash(
        "PNDR-S03-EXPERIMENT-GENESIS-v1",
        &[&network, &anchor.to_bytes()],
    );
    let profile = reference_profile_id();
    let policy = candidate::Policy {
        context: PaymentContext {
            network_id: network,
            config_hash: hash(
                "PNDR-S03-EXPERIMENT-CONFIG-v1",
                &[&network, &genesis, &profile, &1_u64.to_le_bytes()],
            ),
            profile_id: profile,
            fee: 1,
        },
        genesis,
    };
    let owners = [recipient_fvk, sender_fvk];
    let addresses = [
        owners[0].address_at(0_u32, Scope::External),
        owners[1].address_at(0_u32, Scope::Internal),
    ];
    let mut builder = Builder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(2),
        },
        VERSION,
        PAYMENT_FLAGS,
        anchor,
    )
    .map_err(|_| "builder")?;
    builder
        .add_spend(
            owners[1].clone(),
            input,
            tree.witness(0).map_err(|_| "witness")?,
        )
        .map_err(|_| "owned spend")?;
    // Labeled artificial values/memos; neither is emitted by the fixture.
    builder
        .add_output(None, addresses[0], NoteValue::from_raw(600), [0x52; 512])
        .map_err(|_| "recipient output")?;
    builder
        .add_output(None, addresses[1], NoteValue::from_raw(399), [0x43; 512])
        .map_err(|_| "change output")?;
    let mut rng = native_rng();
    let (unsigned, meta) = builder
        .build::<i64>(&mut rng)
        .map_err(|_| "unsigned build")?
        .ok_or("empty bundle")?;
    if unsigned.circuit_version() != VERSION.circuit_version() {
        return Err("circuit version");
    }
    let e = public_effects(&unsigned, &policy)?;
    if e.balance != 1
        || !e
            .actions
            .iter()
            .any(|a| a.nf == input.nullifier(&owners[1]).to_bytes())
    {
        return Err("owned spend/value relation");
    }
    let slots = [
        meta.output_action_index(0).ok_or("recipient slot")?,
        meta.output_action_index(1).ok_or("change slot")?,
    ];
    if slots[0] == slots[1] || slots.iter().any(|&s| s >= ACTIONS) {
        return Err("randomized output mapping");
    }
    let expected = [
        Expected {
            address: addresses[0],
            scope: Scope::External,
            role: 1,
            slot: slots[0] as u8,
        },
        Expected {
            address: addresses[1],
            scope: Scope::Internal,
            role: 2,
            slot: slots[1] as u8,
        },
    ];
    let mut packages = [Vec::new(), Vec::new()];
    let mut original_cmx = [[0; 32]; 2];
    let mut original_nf = [[0; 32]; 2];
    // Native decryption validates the complete actual outputs before serializing
    // independent package bytes. No retained Note is used by the importer.
    for i in 0..2 {
        let (note, address, memo) = unsigned
            .decrypt_output_with_key(slots[i], &owners[i].to_ivk(expected[i].scope))
            .ok_or("native output decryption")?;
        if address != expected[i].address || note.version() != NoteVersion::V3 {
            return Err("decrypted output identity");
        }
        original_cmx[i] = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        original_nf[i] = note.nullifier(&owners[i]).to_bytes();
        packages[i] = private_import::package(&note, &memo, e.id(), &expected[i]);
    }
    println!("S03_PACKAGES_BEFORE_PROOF_AND_SIGNATURES PASS");
    let call = PROOF_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    if call > 1 {
        return Err("proof allowance");
    }
    println!("S03_PROOF call={call} START");
    let prove_start = Instant::now();
    let proven = unsigned
        .create_proof(&crypto.proving_key, &mut rng)
        .map_err(|_| "native proof generation")?;
    println!(
        "S03_PROOF call={call} PASS elapsed_ms={}",
        prove_start.elapsed().as_millis()
    );
    let signing_keys = [SpendAuthorizingKey::from(&sender)];
    let preview = proven
        .clone()
        .apply_signatures(&mut rng, [0; 32], &signing_keys)
        .map_err(|_| "preview signatures")?;
    println!("S03_SIGNATURES preview actions=2 binding=1");
    let mut legacy_unsigned = policy
        .context
        .header_bytes()
        .map_err(|_| "legacy header")?
        .to_vec();
    legacy_unsigned.extend_from_slice(&encode_unsigned(&preview));
    let legacy_bundle = proven
        .clone()
        .apply_signatures(&mut rng, wallet_digest(&legacy_unsigned), &signing_keys)
        .map_err(|_| "legacy signatures")?;
    println!("S03_SIGNATURES legacy actions=2 binding=1");
    let mut legacy = legacy_unsigned;
    append_signatures(&mut legacy, &legacy_bundle);
    let q = preview.authorization().proof().as_ref();
    let ad = candidate::authorization_digest(&e, q);
    let signed = proven
        .clone()
        .apply_signatures(&mut rng, ad, &signing_keys)
        .map_err(|_| "candidate signatures")?;
    println!("S03_SIGNATURES candidate actions=2 binding=1");
    let resigned = proven
        .apply_signatures(&mut rng, ad, &signing_keys)
        .map_err(|_| "resigned candidate")?;
    println!("S03_SIGNATURES resigned actions=2 binding=1");
    if public_effects(&legacy_bundle, &policy)?.encode() != e.encode()
        || public_effects(&signed, &policy)?.encode() != e.encode()
        || legacy_bundle.authorization().proof().as_ref() != q
        || signed.authorization().proof().as_ref() != q
    {
        return Err("shared financial effects");
    }
    let candidate = from_signed(&signed, e.clone()).encode();
    let resigned = from_signed(&resigned, e.clone()).encode();
    let references = std::array::from_fn(|i| {
        LaterRef {
            tid: candidate::transaction_id(&candidate),
            eid: e.id(),
            slot: expected[i].slot,
        }
        .encode()
    });
    println!(
        "S03_SIZES legacy={} candidate={} effects={} proof={} recipient_package={} change_package={} later_reference={}",
        legacy.len(),
        candidate.len(),
        e.encode().len(),
        q.len(),
        packages[0].len(),
        packages[1].len(),
        references[0].len()
    );
    println!(
        "S03_SETUP PASS elapsed_ms={} proof_calls={}",
        setup_start.elapsed().as_millis(),
        PROOF_CALLS.load(Ordering::SeqCst)
    );
    Ok(Fixture {
        crypto,
        policy,
        roots: [anchor.to_bytes()],
        legacy,
        candidate,
        resigned,
        native_bvk: signed.binding_validating_key().into(),
        packages,
        expected,
        owners,
        original_cmx,
        original_nf,
        references,
    })
}
fn checked(f: &Fixture) -> candidate::Verified {
    candidate::verify(&f.candidate, &f.crypto.verifying_key, &f.policy, &f.roots)
        .expect("candidate verification")
}
fn case(name: &'static str, check: impl FnOnce()) {
    println!("S03_CASE {name} START");
    check();
    println!("S03_CASE {name} PASS");
}
fn rejection(c: &Candidate, f: &Fixture, expected: candidate::Reject) {
    assert_eq!(
        candidate::verify(&c.encode(), &f.crypto.verifying_key, &f.policy, &f.roots).err(),
        Some(expected)
    );
}

#[test]
fn t01_control_and_codec() {
    let f = fixture();
    case("T01.legacy_control", || {
        let verified = f
            .crypto
            .verify_payment(&f.legacy, &f.policy.context, &f.roots)
            .expect("legacy verification");
        let c = candidate::parse(&f.candidate).unwrap();
        assert!(verified.nullifiers() == &std::array::from_fn(|i| c.effects.actions[i].nf));
        assert!(verified.commitments() == &std::array::from_fn(|i| c.effects.actions[i].cmx));
        assert!(verified.anchor() == &c.effects.anchor);
        assert!(<[u8; 32]>::from(candidate::binding_key(&c.effects).unwrap()) == f.native_bvk);
    });
    case("T01.codec_and_nonadmission", || {
        assert!(candidate::parse(&f.candidate).unwrap().encode() == f.candidate);
        assert!(matches!(
            anchor_hint::parse_payment(&f.candidate, &f.policy.context),
            Err(CryptoError::Malformed("payment length"))
        ));
    });
}
#[test]
fn t02_public_only_verification() {
    let f = fixture();
    case("T02.public_only", || {
        // Explicitly pass only four public inputs across the worker boundary.
        let (bytes, vk, policy, roots) =
            (&f.candidate, &f.crypto.verifying_key, &f.policy, &f.roots);
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    assert!(candidate::verify(bytes, vk, policy, roots).is_ok());
                    assert_eq!(
                        candidate::verify(bytes, vk, policy, &[]).err(),
                        Some(candidate::Reject::Anchor)
                    );
                })
                .join()
                .expect("public verifier worker")
        });
    });
}
#[test]
fn t03_recipient_change_identity() {
    let f = fixture();
    let verified = checked(f);
    for (i, name) in ["T03.recipient_identity", "T03.change_identity"]
        .into_iter()
        .enumerate()
    {
        case(name, || {
            let imported = private_import::import(
                Some(&f.packages[i]),
                &verified,
                &f.references[i],
                &f.expected[i],
                &f.owners[i],
            )
            .expect("independent package import");
            assert!(
                ExtractedNoteCommitment::from(imported.note.commitment()).to_bytes()
                    == f.original_cmx[i]
            );
            assert!(imported.nullifier == f.original_nf[i]);
            assert!(imported.note.version() == NoteVersion::V3);
            assert!(imported.memo == [if i == 0 { 0x52 } else { 0x43 }; 512]);
        });
    }
}
#[test]
fn t04_proof_input_mutations() {
    let f = fixture();
    let c = candidate::parse(&f.candidate).unwrap();
    for (i, name) in [
        "T04.cv_net",
        "T04.input_nullifier",
        "T04.rk",
        "T04.output_cmx",
        "T04.anchor",
    ]
    .into_iter()
    .enumerate()
    {
        case(name, || {
            let mut e = c.effects.clone();
            match i {
                0 => {
                    assert!(e.actions[0].cv != e.actions[1].cv);
                    e.actions[0].cv = e.actions[1].cv;
                }
                1 => {
                    assert!(e.actions[0].nf != e.actions[1].nf);
                    e.actions[0].nf = e.actions[1].nf;
                }
                2 => {
                    assert!(e.actions[0].rk != e.actions[1].rk);
                    e.actions[0].rk = e.actions[1].rk;
                }
                3 => {
                    assert!(e.actions[0].cmx != e.actions[1].cmx);
                    e.actions[0].cmx = e.actions[1].cmx;
                }
                _ => {
                    assert!(e.anchor != Anchor::empty_tree().to_bytes());
                    e.anchor = Anchor::empty_tree().to_bytes();
                }
            }
            assert!(
                candidate::instances(&e).is_ok(),
                "mutated instances must be well formed"
            );
            assert_eq!(
                candidate::direct_proof(&e, &c.proof, &f.crypto.verifying_key),
                Err(candidate::Reject::Proof)
            );
        });
    }
}
#[test]
fn t05_authorization_and_proof_mutations() {
    let f = fixture();
    let c = candidate::parse(&f.candidate).unwrap();
    for (i, name) in [
        "T05.action_signature_0",
        "T05.action_signature_1",
        "T05.binding_signature",
        "T05.same_length_proof",
    ]
    .into_iter()
    .enumerate()
    {
        case(name, || {
            let mut bad = c.clone();
            match i {
                0 | 1 => {
                    bad.signatures[i] = [0; 64];
                    rejection(&bad, f, candidate::Reject::ActionSignature(i));
                }
                2 => {
                    bad.binding = [0; 64];
                    rejection(&bad, f, candidate::Reject::BindingSignature);
                }
                _ => {
                    bad.proof[0] ^= 1;
                    assert!(bad.proof.len() == PROOF_BYTES && bad.digest() != c.digest());
                    assert_eq!(
                        candidate::direct_proof(&bad.effects, &bad.proof, &f.crypto.verifying_key),
                        Err(candidate::Reject::Proof)
                    );
                    rejection(&bad, f, candidate::Reject::ActionSignature(0));
                }
            }
        });
    }
}
#[test]
fn t06_context_and_policy() {
    let f = fixture();
    let c = candidate::parse(&f.candidate).unwrap();
    case("T06.network", || {
        let mut bad = c.clone();
        bad.effects.header[2] ^= 1;
        rejection(&bad, f, candidate::Reject::Network);
        let mut altered_policy = f.policy.clone();
        altered_policy.context.network_id[0] ^= 1;
        // Even accepting the altered context locally cannot recover the signatures.
        assert_eq!(
            candidate::verify(
                &bad.encode(),
                &f.crypto.verifying_key,
                &altered_policy,
                &f.roots
            )
            .err(),
            Some(candidate::Reject::ActionSignature(0))
        );
    });
    case("T06.config_genesis", || {
        let mut bad = c.clone();
        bad.effects.header[34] ^= 1;
        rejection(&bad, f, candidate::Reject::ConfigGenesis);
        let mut bad = c.clone();
        bad.effects.genesis[0] ^= 1;
        rejection(&bad, f, candidate::Reject::ConfigGenesis);
    });
    case("T06.profile", || {
        let mut bad = c.clone();
        bad.effects.header[66] ^= 1;
        rejection(&bad, f, candidate::Reject::Profile);
    });
    case("T06.fee_value_balance", || {
        let mut bad = c.clone();
        bad.effects.header[106..114].copy_from_slice(&2_u64.to_le_bytes());
        rejection(&bad, f, candidate::Reject::Fee);
        let mut bad = c.clone();
        bad.effects.balance = 2;
        rejection(&bad, f, candidate::Reject::Fee);
    });
    case("T06.kind", || {
        let mut bad = c.clone();
        bad.effects.header[114] = PaymentKind::Recovery as u8;
        rejection(&bad, f, candidate::Reject::Kind);
    });
    case("T06.flags", || {
        let mut bad = c.clone();
        bad.effects.flags = GENESIS_FLAGS.to_byte(VERSION).unwrap();
        rejection(&bad, f, candidate::Reject::Flags);
    });
}
#[test]
fn t07_canonical_and_bounds() {
    let f = fixture();
    case("T07.truncation", || {
        assert_eq!(
            candidate::parse(&f.candidate[..f.candidate.len() - 1]).err(),
            Some(candidate::Reject::Length)
        )
    });
    case("T07.trailing_bytes", || {
        let mut bad = f.candidate.clone();
        bad.push(0);
        assert_eq!(
            candidate::parse(&bad).err(),
            Some(candidate::Reject::Length)
        );
    });
    case("T07.proof_length", || {
        let mut bad = f.candidate.clone();
        let offset = candidate::T_TAG.len() + candidate::E_LEN;
        bad[offset..offset + 4].copy_from_slice(&((PROOF_BYTES - 1) as u32).to_le_bytes());
        assert_eq!(
            candidate::parse(&bad).err(),
            Some(candidate::Reject::ProofLength)
        );
    });
    case("T07.action_count", || {
        let mut bad = candidate::parse(&f.candidate).unwrap();
        bad.effects.count = 3;
        rejection(&bad, f, candidate::Reject::ActionCount);
    });
    case("T07.duplicate_nullifier", || {
        let mut bad = candidate::parse(&f.candidate).unwrap();
        bad.effects.actions[0].nf = bad.effects.actions[1].nf;
        rejection(&bad, f, candidate::Reject::DuplicateNullifier);
    });
    case("T07.identity_rk", || {
        let mut bad = candidate::parse(&f.candidate).unwrap();
        bad.effects.actions[0].rk = [0; 32];
        rejection(&bad, f, candidate::Reject::IdentityRk);
    });
}
#[test]
fn t08_transcript_and_final_reference() {
    let f = fixture();
    let verified = checked(f);
    case("T08.acyclic_construction", || {
        let other = candidate::verify(&f.resigned, &f.crypto.verifying_key, &f.policy, &f.roots)
            .expect("resigned verification");
        assert!(verified.effects().id() == other.effects().id());
        assert!(verified.tid() != other.tid());
        for i in 0..2 {
            assert!(
                private_import::import(
                    Some(&f.packages[i]),
                    &verified,
                    &f.references[i],
                    &f.expected[i],
                    &f.owners[i]
                )
                .is_ok()
            );
            let new_ref = LaterRef {
                tid: other.tid(),
                eid: other.effects().id(),
                slot: f.expected[i].slot,
            }
            .encode();
            let imported = private_import::import(
                Some(&f.packages[i]),
                &other,
                &new_ref,
                &f.expected[i],
                &f.owners[i],
            )
            .unwrap();
            assert!(imported.nullifier == f.original_nf[i]); // re-signing cannot create another note
        }
        assert_eq!(PROOF_CALLS.load(Ordering::SeqCst), 1);
    });
    case("T08.substituted_final_reference", || {
        let c = candidate::parse(&f.resigned).unwrap();
        let wrong = LaterRef {
            tid: candidate::transaction_id(&f.resigned),
            eid: c.effects.id(),
            slot: f.expected[0].slot,
        }
        .encode();
        assert_eq!(
            private_import::import(
                Some(&f.packages[0]),
                &verified,
                &wrong,
                &f.expected[0],
                &f.owners[0]
            )
            .err(),
            Some(private_import::Reject::FinalReference)
        );
        let mut wrong = f.references[0].clone();
        wrong[15 + 32] ^= 1;
        assert_eq!(
            private_import::import(
                Some(&f.packages[0]),
                &verified,
                &wrong,
                &f.expected[0],
                &f.owners[0]
            )
            .err(),
            Some(private_import::Reject::FinalReference)
        );
    });
}
#[test]
fn t09_private_package_substitution() {
    let f = fixture();
    let verified = checked(f);
    case("T09.note_opening", || {
        let mut bad = f.packages[0].clone();
        let value_offset = 15 + 1 + 32 + 1 + 1 + 43;
        bad[value_offset] ^= 1;
        assert_eq!(
            private_import::import(
                Some(&bad),
                &verified,
                &f.references[0],
                &f.expected[0],
                &f.owners[0]
            )
            .err(),
            Some(private_import::Reject::Opening)
        );
    });
    case("T09.owner", || {
        assert_eq!(
            private_import::import(
                Some(&f.packages[0]),
                &verified,
                &f.references[0],
                &f.expected[0],
                &f.owners[1]
            )
            .err(),
            Some(private_import::Reject::Owner)
        );
    });
    case("T09.output_slot", || {
        let mut bad = f.packages[0].clone();
        bad[15 + 1 + 32] = f.expected[1].slot;
        assert_eq!(
            private_import::import(
                Some(&bad),
                &verified,
                &f.references[0],
                &f.expected[0],
                &f.owners[0]
            )
            .err(),
            Some(private_import::Reject::SlotRole)
        );
    });
    case("T09.effects_identifier", || {
        let mut bad = f.packages[0].clone();
        bad[15 + 1] ^= 1;
        assert_eq!(
            private_import::import(
                Some(&bad),
                &verified,
                &f.references[0],
                &f.expected[0],
                &f.owners[0]
            )
            .err(),
            Some(private_import::Reject::Effects)
        );
    });
}
#[test]
fn t10_delivery_limit() {
    let f = fixture();
    case("T10.missing_package", || {
        let verified = checked(f);
        assert_eq!(
            private_import::import(
                None,
                &verified,
                &f.references[0],
                &f.expected[0],
                &f.owners[0]
            )
            .err(),
            Some(private_import::Reject::Missing)
        );
    });
    case("T10.incorrect_package", || {
        let verified = checked(f);
        assert_eq!(
            private_import::import(
                Some(&f.packages[1]),
                &verified,
                &f.references[0],
                &f.expected[0],
                &f.owners[0]
            )
            .err(),
            Some(private_import::Reject::SlotRole)
        );
    });
}
