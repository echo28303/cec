//! Bounded plaintext selected snapshots. Decoding never creates verification authority.
use crate::{
    AuthenticatedControl, AuthenticatedReceipt, ControlVerificationError, ReceiptError,
    SELECTED_OUTPUT_DISCLOSURE_V1_LEN, SelectedOutputDisclosureV1, SpentStatus, control,
    verify_control, verify_transfer_receipt,
};
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_core::wire::Context;
use cec_nam::{Id, operation::Context as NamContext};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub const MAX_ROWS: usize = 4;
pub const MAX_ASSETS: usize = 4;
pub const MAX_MANIFEST_BYTES: usize =
    365 + 32 * MAX_ASSETS + 32 + (SELECTED_OUTPUT_DISCLOSURE_V1_LEN + 1) * MAX_ROWS;
pub const MAX_BUNDLE_BYTES: usize =
    8 + 4 + MAX_MANIFEST_BYTES + MAX_ROWS * (4 + control::MAX_ATTACHMENT_BYTES);
const MANIFEST_TAG: &[u8; 8] = b"CECVSM01";
const BUNDLE_TAG: &[u8; 8] = b"CECVSB01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    ReceiptOnly = 0,
    ControlOnly = 1,
    Nullifier = 2,
}
impl Mode {
    pub fn byte(self) -> u8 {
        self as u8
    }
    pub fn from_byte(value: u8) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::ReceiptOnly),
            1 => Ok(Self::ControlOnly),
            2 => Ok(Self::Nullifier),
            _ => Err(Error::Encoding),
        }
    }
    pub fn control_mode(self) -> Option<control::Mode> {
        match self {
            Self::ReceiptOnly => None,
            Self::ControlOnly => Some(control::Mode::ControlOnly),
            Self::Nullifier => Some(control::Mode::Nullifier),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Coverage {
    SelectedRecords = 0,
    OwnerAssertedSnapshot = 1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    OutgoingRecipient = 0,
    IncomingOutput = 1,
    Change = 2,
}

/// Untrusted exporter assertion and mandatory selected opening. No private Debug dump.
#[derive(Clone)]
pub struct Row {
    pub disclosure: SelectedOutputDisclosureV1,
    pub role: Role,
}

/// Untrusted canonical content; only `verify` authenticates its rows and totals.
#[derive(Clone)]
pub struct Manifest {
    pub mode: Mode,
    pub coverage: Coverage,
    pub context: Context,
    pub nam_context: NamContext,
    pub engine_genesis_sha256: Id,
    pub cut_height: u64,
    pub cut_state_hash: Id,
    pub anchor_height: u64,
    pub anchor_block_hash: Id,
    pub creation_start: u64,
    pub creation_end: u64,
    pub assets: Vec<Id>,
    pub control_profile: Option<Id>,
    pub rows: Vec<Row>,
}
impl Manifest {
    pub fn validate(&self) -> Result<(), Error> {
        if self.rows.is_empty() {
            return Err(Error::NoMatchingRows);
        }
        if self.rows.len() > MAX_ROWS || self.assets.is_empty() || self.assets.len() > MAX_ASSETS {
            return Err(Error::Capacity);
        }
        if self.assets.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::NonCanonical);
        }
        if self
            .rows
            .windows(2)
            .any(|pair| identity(&pair[0]) >= identity(&pair[1]))
        {
            return Err(Error::NonCanonical);
        }
        if self.creation_start == 0
            || self.creation_start > self.creation_end
            || self.creation_end > self.cut_height
            || self.cut_height.checked_add(1) != Some(self.anchor_height)
        {
            return Err(Error::Scope);
        }
        if self.mode.control_mode().is_some() != self.control_profile.is_some()
            || (self.mode == Mode::ReceiptOnly && self.coverage != Coverage::SelectedRecords)
        {
            return Err(Error::Mode);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.validate()?;
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_MANIFEST_BYTES));
        out.extend_from_slice(MANIFEST_TAG);
        out.extend([self.mode.byte(), self.coverage as u8, 0]);
        for id in [
            self.context.network,
            self.context.config,
            self.context.profile,
            self.nam_context.bootstrap,
            self.nam_context.genesis,
            self.nam_context.proof,
            self.nam_context.policy,
            self.engine_genesis_sha256,
        ] {
            out.extend(id);
        }
        out.extend(self.cut_height.to_le_bytes());
        out.extend(self.cut_state_hash);
        out.extend(self.anchor_height.to_le_bytes());
        out.extend(self.anchor_block_hash);
        out.extend(self.creation_start.to_le_bytes());
        out.extend(self.creation_end.to_le_bytes());
        out.push(self.assets.len() as u8);
        for asset in &self.assets {
            out.extend(asset);
        }
        if let Some(profile) = self.control_profile {
            out.extend(profile);
        }
        out.push(self.rows.len() as u8);
        for row in &self.rows {
            out.extend_from_slice(&row.disclosure.encode().map_err(|_| Error::Record)?);
            out.push(row.role as u8);
        }
        if out.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Capacity);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Capacity);
        }
        let mut r = Reader { bytes, offset: 0 };
        if r.take(8)? != MANIFEST_TAG {
            return Err(Error::Encoding);
        }
        let mode = Mode::from_byte(r.byte()?)?;
        let coverage = match r.byte()? {
            0 => Coverage::SelectedRecords,
            1 => Coverage::OwnerAssertedSnapshot,
            _ => return Err(Error::Encoding),
        };
        if r.byte()? != 0 {
            return Err(Error::Encoding);
        }
        let context = Context {
            network: r.id()?,
            config: r.id()?,
            profile: r.id()?,
        };
        let nam_context = NamContext {
            bootstrap: r.id()?,
            genesis: r.id()?,
            proof: r.id()?,
            policy: r.id()?,
        };
        let engine_genesis_sha256 = r.id()?;
        let cut_height = r.u64()?;
        let cut_state_hash = r.id()?;
        let anchor_height = r.u64()?;
        let anchor_block_hash = r.id()?;
        let creation_start = r.u64()?;
        let creation_end = r.u64()?;
        let count = usize::from(r.byte()?);
        if count == 0 || count > MAX_ASSETS {
            return Err(Error::Capacity);
        }
        let mut assets = Vec::with_capacity(count);
        for _ in 0..count {
            assets.push(r.id()?);
        }
        let control_profile = if mode == Mode::ReceiptOnly {
            None
        } else {
            Some(r.id()?)
        };
        let count = usize::from(r.byte()?);
        if count == 0 {
            return Err(Error::NoMatchingRows);
        }
        if count > MAX_ROWS {
            return Err(Error::Capacity);
        }
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            let disclosure =
                SelectedOutputDisclosureV1::decode(r.take(SELECTED_OUTPUT_DISCLOSURE_V1_LEN)?)
                    .map_err(|_| Error::Record)?;
            let role = match r.byte()? {
                0 => Role::OutgoingRecipient,
                1 => Role::IncomingOutput,
                2 => Role::Change,
                _ => return Err(Error::Encoding),
            };
            rows.push(Row { disclosure, role });
        }
        r.finish()?;
        let manifest = Self {
            mode,
            coverage,
            context,
            nam_context,
            engine_genesis_sha256,
            cut_height,
            cut_state_hash,
            anchor_height,
            anchor_block_hash,
            creation_start,
            creation_end,
            assets,
            control_profile,
            rows,
        };
        manifest.validate()?;
        Ok(manifest)
    }
    pub fn digest(&self) -> Result<Id, Error> {
        Ok(cec_nam::digest(
            b"CEC-VIEW/snapshot-manifest/v1",
            &[&self.encode()?],
        ))
    }
}
fn identity(row: &Row) -> (Id, u16) {
    (row.disclosure.transaction, row.disclosure.output_index)
}

/// Untrusted full bundle, with positional unchanged S04 attachments in proof modes.
#[derive(Clone)]
pub struct Bundle {
    pub manifest: Manifest,
    pub attachments: Vec<Zeroizing<Vec<u8>>>,
}
impl Bundle {
    pub fn new(manifest: Manifest, attachments: Vec<Zeroizing<Vec<u8>>>) -> Result<Self, Error> {
        let bundle = Self {
            manifest,
            attachments,
        };
        bundle.validate_attachments()?;
        Ok(bundle)
    }
    fn validate_attachments(&self) -> Result<(), Error> {
        self.manifest.validate()?;
        let count = if self.manifest.mode == Mode::ReceiptOnly {
            0
        } else {
            self.manifest.rows.len()
        };
        if self.attachments.len() != count {
            return Err(Error::Mode);
        }
        for bytes in &self.attachments {
            if bytes.len() > control::MAX_ATTACHMENT_BYTES {
                return Err(Error::Capacity);
            }
            let attachment = control::Attachment::decode(bytes).map_err(Error::Attachment)?;
            if Some(attachment.mode()) != self.manifest.mode.control_mode()
                || Some(attachment.profile_identity()) != self.manifest.control_profile
            {
                return Err(Error::Mode);
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.validate_attachments()?;
        let manifest = self.manifest.encode()?;
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_BUNDLE_BYTES));
        out.extend_from_slice(BUNDLE_TAG);
        out.extend((manifest.len() as u32).to_le_bytes());
        out.extend_from_slice(&manifest);
        for attachment in &self.attachments {
            out.extend((attachment.len() as u32).to_le_bytes());
            out.extend_from_slice(attachment);
        }
        if out.len() > MAX_BUNDLE_BYTES {
            return Err(Error::Capacity);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(Error::Capacity);
        }
        let mut r = Reader { bytes, offset: 0 };
        if r.take(8)? != BUNDLE_TAG {
            return Err(Error::Encoding);
        }
        let length = r.u32()? as usize;
        if length > MAX_MANIFEST_BYTES {
            return Err(Error::Capacity);
        }
        let manifest = Manifest::decode(r.take(length)?)?;
        let count = if manifest.mode == Mode::ReceiptOnly {
            0
        } else {
            manifest.rows.len()
        };
        let mut attachments = Vec::with_capacity(count);
        for _ in 0..count {
            let length = r.u32()? as usize;
            if length > control::MAX_ATTACHMENT_BYTES {
                return Err(Error::Capacity);
            }
            attachments.push(Zeroizing::new(r.take(length)?.to_vec()));
        }
        r.finish()?;
        Self::new(manifest, attachments)
    }
}

pub fn row_challenge(base: Id, manifest: Id, ordinal: u32) -> Id {
    cec_nam::digest(
        b"CEC-VIEW/snapshot-row-challenge/v1",
        &[&base, &manifest, &ordinal.to_le_bytes()],
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Capacity,
    NoMatchingRows,
    NonCanonical,
    Record,
    Scope,
    Mode,
    ExpectedManifest,
    Challenge,
    Profile,
    Context,
    DuplicatePosition,
    Arithmetic,
    CreatingComponent,
    Attachment(control::ControlError),
    Receipt(ReceiptError),
    Control(ControlVerificationError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SNAPSHOT_{self:?}")
    }
}
impl std::error::Error for Error {}

/// Descriptive exact-asset totals. Status totals are absent unless every row has NF evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetTotals {
    pub asset: Id,
    pub selected_output_total: u128,
    pub selected_unspent_at_cut: Option<u128>,
    pub selected_spent_by_cut: Option<u128>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatingComponentFee {
    pub transaction: Id,
    pub fee: u64,
}
enum Evidence {
    Receipt(AuthenticatedReceipt),
    Control(AuthenticatedControl),
}
pub struct VerifiedRow {
    evidence: Evidence,
    role: Role,
}
impl VerifiedRow {
    pub fn receipt(&self) -> &AuthenticatedReceipt {
        match &self.evidence {
            Evidence::Receipt(receipt) => receipt,
            Evidence::Control(control) => control.receipt(),
        }
    }
    pub fn spent_status(&self) -> SpentStatus {
        match &self.evidence {
            Evidence::Receipt(_) => SpentStatus::NotChecked,
            Evidence::Control(control) => control.spent_status(),
        }
    }
    pub fn role(&self) -> Role {
        self.role
    }
}
/// Immutable authenticated collection; no unchecked constructor, deserializer or mutable getters.
/// ```compile_fail
/// use cec_disclosure::snapshot::AuthenticatedSnapshot;
/// fn forge() -> AuthenticatedSnapshot { AuthenticatedSnapshot {} }
/// ```
pub struct AuthenticatedSnapshot {
    manifest: Manifest,
    digest: Id,
    rows: Vec<VerifiedRow>,
    totals: Vec<AssetTotals>,
    fees: Vec<CreatingComponentFee>,
    public_cec_fee_total: u128,
}
impl AuthenticatedSnapshot {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn digest(&self) -> Id {
        self.digest
    }
    pub fn rows(&self) -> &[VerifiedRow] {
        &self.rows
    }
    pub fn totals(&self) -> &[AssetTotals] {
        &self.totals
    }
    pub fn fees(&self) -> &[CreatingComponentFee] {
        &self.fees
    }
    pub fn public_cec_fee_total(&self) -> u128 {
        self.public_cec_fee_total
    }
}

/// Authenticate all rows with the same independently initialized production replay.
/// Required mode, approved M and proof-mode base challenge are independent expectations.
/// No totals or partial verified result escape on any selected-row failure.
pub fn verify(
    bytes: &[u8],
    expected_manifest: Id,
    required_mode: Mode,
    challenge: Option<Id>,
    replay: &VerifiedReplay,
    expected: &ApplicationGenesis,
) -> Result<AuthenticatedSnapshot, Error> {
    let bundle = Bundle::decode(bytes)?;
    let manifest = bundle.manifest;
    if manifest.mode != required_mode {
        return Err(Error::Mode);
    }
    if (required_mode == Mode::ReceiptOnly) != challenge.is_none() {
        return Err(Error::Challenge);
    }
    let digest = manifest.digest()?;
    if digest != expected_manifest {
        return Err(Error::ExpectedManifest);
    }
    if let Some(profile) = manifest.control_profile {
        if profile != control::profile_identity().map_err(Error::Attachment)? {
            return Err(Error::Profile);
        }
    }
    let mut rows = Vec::with_capacity(manifest.rows.len());
    let mut positions = BTreeSet::new();
    let mut totals: Vec<_> = manifest
        .assets
        .iter()
        .map(|asset| AssetTotals {
            asset: *asset,
            selected_output_total: 0,
            selected_unspent_at_cut: (required_mode == Mode::Nullifier).then_some(0),
            selected_spent_by_cut: (required_mode == Mode::Nullifier).then_some(0),
        })
        .collect();
    let mut creating_fees = BTreeMap::new();
    for (ordinal, row) in manifest.rows.iter().enumerate() {
        let record = row.disclosure.encode().map_err(|_| Error::Record)?;
        let evidence = match required_mode.control_mode() {
            None => Evidence::Receipt(
                verify_transfer_receipt(&record, replay, expected).map_err(Error::Receipt)?,
            ),
            Some(mode) => Evidence::Control(
                verify_control(
                    &record,
                    &bundle.attachments[ordinal],
                    mode,
                    row_challenge(challenge.ok_or(Error::Challenge)?, digest, ordinal as u32),
                    replay,
                    expected,
                )
                .map_err(Error::Control)?,
            ),
        };
        let verified = VerifiedRow {
            evidence,
            role: row.role,
        };
        let receipt = verified.receipt();
        if receipt.context() != manifest.context
            || receipt.disclosure().context != manifest.nam_context
            || receipt.engine_genesis_sha256() != manifest.engine_genesis_sha256
            || receipt.cut_height() != manifest.cut_height
            || receipt.cut_state_hash() != manifest.cut_state_hash
            || receipt.anchor_height() != manifest.anchor_height
            || receipt.anchor_block_hash() != manifest.anchor_block_hash
        {
            return Err(Error::Context);
        }
        if receipt.committed_height() < manifest.creation_start
            || receipt.committed_height() > manifest.creation_end
        {
            return Err(Error::Scope);
        }
        if !positions.insert(receipt.position()) {
            return Err(Error::DuplicatePosition);
        }
        let opening = &receipt.disclosure().opening;
        let asset_index = manifest
            .assets
            .binary_search(&opening.asset)
            .map_err(|_| Error::Scope)?;
        add_amount(
            &mut totals[asset_index],
            u128::from(opening.amount),
            verified.spent_status(),
            manifest.cut_height,
        )?;
        let transaction = receipt.disclosure().transaction;
        if let std::collections::btree_map::Entry::Vacant(entry) = creating_fees.entry(transaction)
        {
            let mut matches = replay
                .ledger()
                .committed_payments()
                .iter()
                .filter(|c| c.payment().tx_id() == &transaction);
            let committed = matches.next().ok_or(Error::CreatingComponent)?;
            if matches.next().is_some()
                || committed.height() != receipt.committed_height()
                || committed.index() != receipt.transaction_index()
            {
                return Err(Error::CreatingComponent);
            }
            let monetary = committed.payment().nam().ok_or(Error::CreatingComponent)?;
            if monetary.identity() != transaction {
                return Err(Error::CreatingComponent);
            }
            entry.insert(monetary.body().fee);
        }
        rows.push(verified);
    }
    for total in &totals {
        if let (Some(unspent), Some(spent)) =
            (total.selected_unspent_at_cut, total.selected_spent_by_cut)
        {
            if unspent.checked_add(spent) != Some(total.selected_output_total) {
                return Err(Error::Arithmetic);
            }
        }
    }
    let mut public_cec_fee_total = 0u128;
    let mut fees = Vec::with_capacity(creating_fees.len());
    for (transaction, fee) in creating_fees {
        public_cec_fee_total = public_cec_fee_total
            .checked_add(u128::from(fee))
            .ok_or(Error::Arithmetic)?;
        fees.push(CreatingComponentFee { transaction, fee });
    }
    Ok(AuthenticatedSnapshot {
        manifest,
        digest,
        rows,
        totals,
        fees,
        public_cec_fee_total,
    })
}
fn add_amount(
    total: &mut AssetTotals,
    amount: u128,
    status: SpentStatus,
    cut: u64,
) -> Result<(), Error> {
    total.selected_output_total = total
        .selected_output_total
        .checked_add(amount)
        .ok_or(Error::Arithmetic)?;
    match (
        total.selected_unspent_at_cut.as_mut(),
        total.selected_spent_by_cut.as_mut(),
        status,
    ) {
        (None, None, SpentStatus::NotChecked) => {}
        (Some(unspent), Some(_), SpentStatus::Unspent { cut_height }) if cut_height == cut => {
            *unspent = unspent.checked_add(amount).ok_or(Error::Arithmetic)?
        }
        (
            Some(_),
            Some(spent),
            SpentStatus::Spent {
                cut_height, height, ..
            },
        ) if cut_height == cut && height > 0 && height <= cut => {
            *spent = spent.checked_add(amount).ok_or(Error::Arithmetic)?
        }
        _ => return Err(Error::Mode),
    }
    Ok(())
}
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.offset.checked_add(length).ok_or(Error::Encoding)?;
        let bytes = self.bytes.get(self.offset..end).ok_or(Error::Encoding)?;
        self.offset = end;
        Ok(bytes)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn id(&mut self) -> Result<Id, Error> {
        self.take(32)?.try_into().map_err(|_| Error::Encoding)
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Encoding)?,
        ))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Error::Encoding)?,
        ))
    }
    fn finish(self) -> Result<(), Error> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_nam::note::{FieldBytes, Opening};
    use pasta_curves::Fp;

    fn manifest(mode: Mode) -> Manifest {
        let nam_context = NamContext {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let rows = (0..MAX_ROWS)
            .map(|i| Row {
                disclosure: SelectedOutputDisclosureV1 {
                    context: nam_context.clone(),
                    transaction: [i as u8; 32],
                    output_index: i as u16,
                    opening: Opening {
                        asset: [i as u8; 32],
                        amount: u64::MAX,
                        owner: FieldBytes::from_field(Fp::from(11)),
                        rho: FieldBytes::from_field(Fp::from(31 + i as u64)),
                    },
                },
                role: Role::IncomingOutput,
            })
            .collect();
        Manifest {
            mode,
            coverage: Coverage::SelectedRecords,
            context: Context {
                network: [5; 32],
                config: [6; 32],
                profile: [7; 32],
            },
            nam_context,
            engine_genesis_sha256: [8; 32],
            cut_height: 2,
            cut_state_hash: [9; 32],
            anchor_height: 3,
            anchor_block_hash: [10; 32],
            creation_start: 1,
            creation_end: 2,
            assets: (0..MAX_ASSETS).map(|i| [i as u8; 32]).collect(),
            control_profile: mode.control_mode().map(|_| [12; 32]),
            rows,
        }
    }

    #[test]
    fn strict_manifest_roundtrip_and_exact_limits() {
        let m = manifest(Mode::Nullifier);
        let bytes = m.encode().unwrap();
        assert_eq!(bytes.len(), MAX_MANIFEST_BYTES);
        assert_eq!(MAX_MANIFEST_BYTES, 1625);
        assert_eq!(MAX_BUNDLE_BYTES, 18473);
        assert_eq!(Manifest::decode(&bytes).unwrap().encode().unwrap(), bytes);
        for end in 0..bytes.len() {
            assert!(Manifest::decode(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(Manifest::decode(&trailing).is_err());
        for (offset, bad) in [(0, 0), (8, 3), (9, 2), (10, 1), (363, 0), (363, 5)] {
            let mut corrupt = bytes.to_vec();
            corrupt[offset] = bad;
            assert!(Manifest::decode(&corrupt).is_err());
        }
        let mut too_many = m.clone();
        too_many.rows.push(m.rows[0].clone());
        assert_eq!(too_many.validate(), Err(Error::Capacity));
        let mut empty = m.clone();
        empty.rows.clear();
        assert_eq!(empty.validate(), Err(Error::NoMatchingRows));
        let mut no_assets = m.clone();
        no_assets.assets.clear();
        assert_eq!(no_assets.validate(), Err(Error::Capacity));
    }

    #[test]
    fn canonical_identity_order_and_duplicates_are_never_fixed_up() {
        let m = manifest(Mode::ReceiptOnly);
        let mut changed = m.clone();
        changed.rows.swap(0, 1);
        assert_eq!(changed.validate(), Err(Error::NonCanonical));
        changed = m.clone();
        changed.rows[1] = changed.rows[0].clone();
        // Role/source aliases cannot count a single output twice.
        changed.rows[1].role = Role::OutgoingRecipient;
        assert_eq!(changed.validate(), Err(Error::NonCanonical));
        changed = m.clone();
        changed.assets.swap(0, 1);
        assert_eq!(changed.validate(), Err(Error::NonCanonical));
        changed = m.clone();
        changed.assets[1] = changed.assets[0];
        assert_eq!(changed.validate(), Err(Error::NonCanonical));
        let mut bytes = m.encode().unwrap();
        let row_start = 364 + 32 * MAX_ASSETS + 1;
        let first = bytes[row_start..row_start + SELECTED_OUTPUT_DISCLOSURE_V1_LEN].to_vec();
        let second_start = row_start + SELECTED_OUTPUT_DISCLOSURE_V1_LEN + 1;
        bytes[second_start..second_start + SELECTED_OUTPUT_DISCLOSURE_V1_LEN]
            .copy_from_slice(&first);
        assert!(matches!(Manifest::decode(&bytes), Err(Error::NonCanonical)));
    }

    #[test]
    fn complete_receipt_bundle_has_no_proof_slots_or_trailing_extension() {
        let m = manifest(Mode::ReceiptOnly);
        let bundle = Bundle::new(m.clone(), Vec::new()).unwrap();
        let bytes = bundle.encode().unwrap();
        assert_eq!(Bundle::decode(&bytes).unwrap().encode().unwrap(), bytes);
        for end in 0..bytes.len() {
            assert!(Bundle::decode(&bytes[..end]).is_err());
        }
        let mut extra = bytes.to_vec();
        extra.extend([0; 4]);
        assert!(matches!(Bundle::decode(&extra), Err(Error::Encoding)));
        assert!(matches!(
            Bundle::new(m, vec![Zeroizing::new(vec![1])]),
            Err(Error::Mode)
        ));
        let mut asserted = manifest(Mode::ReceiptOnly);
        asserted.coverage = Coverage::OwnerAssertedSnapshot;
        assert_eq!(asserted.validate(), Err(Error::Mode));
        let mut missing = manifest(Mode::ControlOnly);
        missing.control_profile = None;
        assert_eq!(missing.validate(), Err(Error::Mode));
        let mut wrong_cut = manifest(Mode::ReceiptOnly);
        wrong_cut.anchor_height = 4;
        assert_eq!(wrong_cut.validate(), Err(Error::Scope));
        wrong_cut.cut_height = u64::MAX;
        assert_eq!(wrong_cut.validate(), Err(Error::Scope));
    }

    #[test]
    fn manifest_and_ordinal_bind_each_row_challenge_without_proof_bytes() {
        let m = manifest(Mode::ControlOnly);
        let digest = m.digest().unwrap();
        let base = [23; 32];
        assert_ne!(row_challenge(base, digest, 0), base);
        assert_ne!(
            row_challenge(base, digest, 0),
            row_challenge(base, digest, 1)
        );
        assert_ne!(
            row_challenge(base, digest, 0),
            row_challenge([24; 32], digest, 0)
        );
        let mut changed = m.clone();
        changed.rows[0].role = Role::Change;
        assert_ne!(digest, changed.digest().unwrap());
        assert_ne!(
            row_challenge(base, digest, 0),
            row_challenge(base, changed.digest().unwrap(), 0)
        );
        changed = m.clone();
        changed.creation_end = 1;
        assert_ne!(digest, changed.digest().unwrap());
        // Codec permits structurally valid filters; authenticated membership is
        // independently checked by verify, exercised by the genuine history test.
        changed.assets = vec![[99; 32]];
        assert!(changed.encode().is_ok());
    }

    #[test]
    fn accounting_uses_u128_and_distinguishes_unchecked_from_zero() {
        let mut total = AssetTotals {
            asset: [0; 32],
            selected_output_total: 0,
            selected_unspent_at_cut: Some(0),
            selected_spent_by_cut: Some(0),
        };
        for _ in 0..MAX_ROWS {
            add_amount(
                &mut total,
                u128::from(u64::MAX),
                SpentStatus::Unspent { cut_height: 2 },
                2,
            )
            .unwrap();
        }
        assert_eq!(total.selected_output_total, u128::from(u64::MAX) * 4);
        assert_eq!(
            total.selected_unspent_at_cut,
            Some(total.selected_output_total)
        );
        assert_eq!(total.selected_spent_by_cut, Some(0));
        let mut unchecked = AssetTotals {
            asset: [1; 32],
            selected_output_total: 0,
            selected_unspent_at_cut: None,
            selected_spent_by_cut: None,
        };
        add_amount(&mut unchecked, 500, SpentStatus::NotChecked, 2).unwrap();
        assert_eq!(unchecked.selected_output_total, 500);
        assert_eq!(unchecked.selected_unspent_at_cut, None);
        assert!(add_amount(&mut unchecked, 1, SpentStatus::Unspent { cut_height: 2 }, 2).is_err());
        total.selected_output_total = u128::MAX;
        assert_eq!(
            add_amount(&mut total, 1, SpentStatus::Unspent { cut_height: 2 }, 2),
            Err(Error::Arithmetic)
        );
        total.selected_output_total = 0;
        total.selected_unspent_at_cut = Some(u128::MAX);
        assert_eq!(
            add_amount(&mut total, 1, SpentStatus::Unspent { cut_height: 2 }, 2),
            Err(Error::Arithmetic)
        );
        total.selected_unspent_at_cut = Some(0);
        assert!(add_amount(&mut total, 1, SpentStatus::Unspent { cut_height: 3 }, 2).is_err());
        add_amount(
            &mut total,
            100,
            SpentStatus::Spent {
                cut_height: 2,
                height: 2,
                transaction_index: 0,
                transaction: [1; 32],
            },
            2,
        )
        .unwrap();
        assert_eq!(total.selected_spent_by_cut, Some(100));
    }

    #[test]
    fn maximum_raw_bundle_has_bounded_worst_case_json_expansion() {
        // A JSON byte is at most three decimal digits plus one comma. The
        // owner result also includes fixed small metadata; the production IPC
        // harness measures its complete actual result envelope separately.
        let worst_bytes = vec![255u8; MAX_BUNDLE_BYTES];
        let encoded = serde_json::to_vec(&worst_bytes).unwrap();
        assert_eq!(encoded.len(), 4 * MAX_BUNDLE_BYTES + 1);
        assert!(encoded.len() + 4096 < 128 * 1024);
    }
}
