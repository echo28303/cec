//! Exact history DATA from the authenticated, bounded S01 Activity capture.
use super::*;
use serde_json::{Value, json};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeHistoryExportFormat {
    Csv,
    Json,
}

/// An exact key restricts selection to that activity and its descendants.
/// Typed filters further restrict each activity. A private Activity search
/// cannot serve as an export selector.
#[derive(Default)]
pub struct NativeHistoryExportScope {
    pub filter: NativeActivityFilter,
    pub exact_key: Option<NativeActivityKey>,
}

const SCHEMA: &str = "cec_activity_history";
const FIELDS: &[&str] = &[
    "record_type",
    "activity_key",
    "original_id",
    "request_hash",
    "transaction_id",
    "direction",
    "kind",
    "status",
    "gap",
    "freshness_at_capture",
    "split_group_key",
    "split_batch_id",
    "split_part",
    "split_part_state",
    "contribution_target_key",
    "contribution_target_transaction_id",
    "recipient_index",
    "output_index",
    "incoming_output_status",
    "amount_role",
    "asset_id",
    "amount_atoms",
    "fee_asset_id",
    "approved_fee_atoms",
    "collected_fee_atoms",
    "fee_state",
    "network_reserve_at_capture",
    "local_funding_restriction_at_capture",
    "pndr_service_funding",
    "fee_collection_height",
    "fee_release_height",
    "retained_at_local_unix",
    "observed_at_local_unix",
    "authenticated_height",
    "authenticated_settlement_time_seconds",
    "authenticated_settlement_time_nanos",
    "observation_height",
];

/// Only these fields leave the native Activity window. Never serialize the
/// Activity DTO itself. Per-leg principal and per-original collected fees
/// have distinct accounting roles and are absent from split group rows.
#[derive(Default, Serialize)]
struct HistoryRow<'a> {
    record_type: &'static str,
    activity_key: Option<NativeActivityKey>,
    original_id: Option<&'a str>,
    request_hash: Option<String>,
    transaction_id: Option<&'a str>,
    direction: Option<NativeActivityDirection>,
    kind: Option<NativeLogicalActivityKind>,
    status: Option<NativeLogicalActivityStatus>,
    gap: Option<NativeActivityGap>,
    freshness_at_capture: Option<NativeActivityFreshness>,
    split_group_key: Option<NativeActivityKey>,
    split_batch_id: Option<String>,
    split_part: Option<String>,
    split_part_state: Option<NativeActivitySplitPartState>,
    contribution_target_key: Option<NativeActivityKey>,
    contribution_target_transaction_id: Option<&'a str>,
    recipient_index: Option<String>,
    output_index: Option<String>,
    incoming_output_status: Option<NativeIncomingStatus>,
    amount_role: Option<&'static str>,
    asset_id: Option<String>,
    amount_atoms: Option<Amount>,
    fee_asset_id: Option<String>,
    approved_fee_atoms: Option<Amount>,
    collected_fee_atoms: Option<Amount>,
    fee_state: Option<&'static str>,
    network_reserve_at_capture: Option<&'static str>,
    local_funding_restriction_at_capture: Option<&'static str>,
    pndr_service_funding: Option<PndrServiceFunding>,
    fee_collection_height: Option<String>,
    fee_release_height: Option<String>,
    retained_at_local_unix: Option<String>,
    observed_at_local_unix: Option<String>,
    authenticated_height: Option<String>,
    authenticated_settlement_time_seconds: Option<String>,
    authenticated_settlement_time_nanos: Option<String>,
    observation_height: Option<String>,
}

#[derive(Clone, Copy)]
struct SplitPart {
    group: NativeActivityKey,
    batch: Id,
    number: usize,
    state: NativeActivitySplitPartState,
}

#[derive(Clone, Copy, Default)]
struct Lineage {
    split: Option<SplitPart>,
    target: Option<NativeActivityKey>,
}

impl<'a> HistoryRow<'a> {
    fn linked(
        record_type: &'static str,
        activity_key: Option<NativeActivityKey>,
        lineage: Lineage,
    ) -> Self {
        Self {
            record_type,
            activity_key,
            split_group_key: lineage.split.map(|part| part.group),
            split_batch_id: lineage.split.map(|part| hex::encode(part.batch)),
            split_part: lineage.split.map(|part| part.number.to_string()),
            split_part_state: lineage.split.map(|part| part.state),
            contribution_target_key: lineage.target,
            ..Default::default()
        }
    }
}

type ConsensusTime = cec_core::block_context::ConsensusTime;

#[derive(Default)]
struct KnownDates {
    retained: Option<(u64, u64)>,
    observed: Option<(u64, u64)>,
    height: Option<(u64, u64)>,
    settlement: Option<(ConsensusTime, ConsensusTime)>,
}

impl KnownDates {
    fn include(&mut self, dates: NativeActivityDates) {
        extend(&mut self.retained, dates.retained_at_local_unix);
        extend(&mut self.observed, dates.observed_at_local_unix);
        extend(&mut self.height, dates.authenticated_height);
        extend(&mut self.settlement, dates.authenticated_settlement_time);
    }

    fn metadata(&self) -> Value {
        let time = |value: ConsensusTime| json!({"seconds": decimal(value.seconds), "nanos": decimal(value.nanos)});
        json!({
            "retained_at_local_unix": self.retained.map(decimal_range),
            "observed_at_local_unix": self.observed.map(decimal_range),
            "authenticated_height": self.height.map(decimal_range),
            "authenticated_settlement_time": self.settlement.map(
                |(from, through)| json!({"from": time(from), "through": time(through)})
            ),
        })
    }
}

fn extend<T: Copy + Ord>(range: &mut Option<(T, T)>, value: Option<T>) {
    if let Some(value) = value {
        *range = Some(match *range {
            Some((from, through)) => (from.min(value), through.max(value)),
            None => (value, value),
        });
    }
}

fn decimal(value: impl ToString) -> String {
    value.to_string()
}

fn decimal_range((from, through): (u64, u64)) -> Value {
    json!({"from": decimal(from), "through": decimal(through)})
}

fn context_value(context: AccountContext) -> Value {
    json!({
        "network": hex::encode(context.network),
        "configuration": hex::encode(context.configuration),
        "profile": hex::encode(context.profile),
        "genesis": hex::encode(context.genesis),
    })
}

fn cut_value(cut: &FeeCut) -> Value {
    json!({
        "height": decimal(cut.height),
        "state_hash": cut.state_hash_hex,
        "block_hash": cut.block_hash_hex,
    })
}

fn collectable_fee(kind: NativeLogicalActivityKind) -> bool {
    use NativeLogicalActivityKind as Kind;
    matches!(
        kind,
        Kind::Payment | Kind::ReserveOnly | Kind::FeeContribution | Kind::CertifyOnlyContribution
    )
}

fn is_contribution(kind: NativeLogicalActivityKind) -> bool {
    matches!(
        kind,
        NativeLogicalActivityKind::FeeContribution
            | NativeLogicalActivityKind::CertifyOnlyContribution
    )
}

fn check_id(value: Option<&str>, digits: usize) -> Result<()> {
    if value.is_none_or(|id| crate::pndr_api::hex_id(id, digits)) {
        Ok(())
    } else {
        Err(WalletError::Artifact)
    }
}

fn exact_amount(value: &DisplayValue<Amount>) -> Result<Amount> {
    value.exact().copied().ok_or(WalletError::RecoveryGuarded)
}

fn observed_or_unknown(observed: bool) -> &'static str {
    if observed { "observed" } else { "unknown" }
}

struct HistoryRows<'a, 's> {
    scope: &'s NativeHistoryExportScope,
    asset: Option<String>,
    rows: Vec<HistoryRow<'a>>,
    known_dates: KnownDates,
    found_exact: bool,
    selected_logical: usize,
    selected_top_level: usize,
    missing_local_date: usize,
}

impl<'a, 's> HistoryRows<'a, 's> {
    fn select(
        roots: &'a [NativeLogicalActivityDetail],
        scope: &'s NativeHistoryExportScope,
    ) -> Result<Self> {
        if !scope.filter.search.is_empty()
            || matches!(
                (scope.filter.local_from_unix, scope.filter.local_through_unix),
                (Some(from), Some(through)) if from > through
            )
        {
            return Err(WalletError::Request);
        }
        let mut result = Self {
            scope,
            asset: scope.filter.asset.map(hex::encode),
            rows: Vec::new(),
            known_dates: KnownDates::default(),
            found_exact: scope.exact_key.is_none(),
            selected_logical: 0,
            selected_top_level: 0,
            missing_local_date: 0,
        };
        for root in roots {
            let before = result.selected_logical;
            result.visit(root, scope.exact_key.is_none(), Lineage::default())?;
            result.selected_top_level += usize::from(result.selected_logical != before);
        }
        if !result.found_exact {
            return Err(WalletError::UnknownOperation);
        }
        Ok(result)
    }

    fn visit(
        &mut self,
        detail: &'a NativeLogicalActivityDetail,
        in_branch: bool,
        lineage: Lineage,
    ) -> Result<()> {
        let exact = self.scope.exact_key == Some(detail.row.key);
        self.found_exact |= exact;
        let in_branch = in_branch || exact;
        let selected = in_branch && self.matches_row(&detail.row);
        if selected {
            self.push_activity(detail, lineage)?;
        }
        if let NativeActivityBody::Split(split) = &detail.body {
            for part in &split.parts {
                let lineage = Lineage {
                    split: Some(SplitPart {
                        group: detail.row.key,
                        batch: split.batch_id,
                        number: part.assigned_part,
                        state: part.state,
                    }),
                    target: None,
                };
                if let Some(child) = &part.operation {
                    self.visit(child, in_branch, lineage)?;
                } else if selected && self.scope_includes_unobserved_parts() {
                    self.push_missing_part(part, lineage)?;
                }
            }
        }
        for related in &detail.follow_ups {
            self.visit(
                related,
                in_branch,
                Lineage {
                    split: lineage.split,
                    target: Some(detail.row.key),
                },
            )?;
        }
        Ok(())
    }

    /// Unobserved parts have no dates, assets or Activity status to filter on.
    fn scope_includes_unobserved_parts(&self) -> bool {
        let filter = &self.scope.filter;
        filter.kind.is_none()
            && filter.status.is_none()
            && filter.asset.is_none()
            && filter.local_from_unix.is_none()
            && filter.local_through_unix.is_none()
    }

    fn matches_row(&mut self, row: &NativeActivityRow) -> bool {
        let filter = &self.scope.filter;
        if !(filter
            .direction
            .is_none_or(|direction| direction == row.direction)
            && filter.kind.is_none_or(|kind| kind == row.kind)
            && filter
                .status
                .is_none_or(|status| matches_status(row.status, status))
            && self
                .asset
                .as_ref()
                .is_none_or(|asset| row.assets.contains(asset)))
        {
            return false;
        }
        if filter.local_from_unix.is_none() && filter.local_through_unix.is_none() {
            return true;
        }
        let Some(date) = row.dates.retained_at_local_unix else {
            self.missing_local_date += 1;
            return false;
        };
        filter.local_from_unix.is_none_or(|from| date >= from)
            && filter
                .local_through_unix
                .is_none_or(|through| date <= through)
    }

    fn push_missing_part(
        &mut self,
        part: &'a NativeActivitySplitPart,
        lineage: Lineage,
    ) -> Result<()> {
        check_id(Some(&part.original_id), 32)?;
        let unavailable = part.state == NativeActivitySplitPartState::OriginalUnavailable;
        let mut row = HistoryRow::linked("child", None, lineage);
        row.original_id = Some(&part.original_id);
        row.request_hash = part.request_hash.map(hex::encode);
        row.direction = Some(NativeActivityDirection::Sent);
        row.kind = Some(NativeLogicalActivityKind::Payment);
        row.status = unavailable.then_some(NativeLogicalActivityStatus::Unavailable);
        row.gap = unavailable.then_some(NativeActivityGap::ExactOriginalUnavailable);
        row.fee_state = unavailable.then_some("unknown");
        self.rows.push(row);
        Ok(())
    }

    fn push_activity(
        &mut self,
        detail: &'a NativeLogicalActivityDetail,
        lineage: Lineage,
    ) -> Result<()> {
        let source = &detail.row;
        let record_type = match source.kind {
            _ if matches!(&detail.body, NativeActivityBody::Split(_)) => "group",
            kind if is_contribution(kind) => "contribution",
            _ if lineage.split.is_some() => "child",
            _ => "operation",
        };
        let mut row = HistoryRow::linked(record_type, Some(source.key), lineage);
        row.original_id = source.original_id.as_deref();
        row.transaction_id = source.transaction_id.as_deref();
        check_id(row.original_id, 32)?;
        check_id(row.transaction_id, 64)?;
        row.direction = Some(source.direction);
        row.kind = Some(source.kind);
        row.status = Some(source.status);
        row.retained_at_local_unix = source.dates.retained_at_local_unix.map(decimal);
        row.observed_at_local_unix = source.dates.observed_at_local_unix.map(decimal);
        let mut dates = source.dates;
        if let Some(time) = source.dates.authenticated_settlement_time {
            row.authenticated_settlement_time_seconds = Some(decimal(time.seconds));
            row.authenticated_settlement_time_nanos = Some(decimal(time.nanos));
        }

        match &detail.body {
            NativeActivityBody::Outgoing(outgoing) => {
                row.request_hash = Some(hex::encode(outgoing.request_hash));
                row.freshness_at_capture = Some(outgoing.freshness_at_acquisition);
                row.observation_height = outgoing
                    .observation
                    .as_ref()
                    .map(|cut| decimal(cut.checkpoint.height));
                row.contribution_target_transaction_id =
                    outgoing.fees.contribution_target_transaction.as_deref();
                check_id(row.contribution_target_transaction_id, 64)?;
                row.fee_asset_id = Some(hex::encode(cec_nam::note::NATIVE));
                row.approved_fee_atoms = Some(exact_amount(&outgoing.fees.approved_cec)?);
                row.network_reserve_at_capture =
                    Some(observed_or_unknown(outgoing.fees.network_reserve_observed));
                row.local_funding_restriction_at_capture = Some(observed_or_unknown(
                    outgoing.fees.funding_restriction.is_some(),
                ));
                row.pndr_service_funding = Some(outgoing.fees.pndr_service_funding);
                let collection = &outgoing.fees.collected;
                let release = &outgoing.fees.released_uncollected_at;
                row.fee_state = Some(match (collection, release) {
                    (Some(collection), None) => {
                        row.collected_fee_atoms = Some(exact_amount(&collection.fee_cec)?);
                        row.fee_collection_height = Some(decimal(collection.checkpoint.height));
                        "collected"
                    }
                    (None, Some(release)) => {
                        row.fee_release_height = Some(decimal(release.height));
                        "released_uncollected"
                    }
                    (None, None) => "unknown",
                    (Some(_), Some(_)) => return Err(WalletError::Artifact),
                });
            }
            NativeActivityBody::Split(split) => {
                row.split_batch_id = Some(hex::encode(split.batch_id));
            }
            NativeActivityBody::Incoming(incoming) => {
                // The selected output rows carry their own authenticated heights.
                // The Activity aggregate also includes heights of unselected assets.
                dates.authenticated_height = None;
                row.observation_height = Some(decimal(incoming.observation_height));
            }
            NativeActivityBody::Unavailable(gap) => {
                row.gap = Some(*gap);
                if collectable_fee(source.kind) {
                    row.fee_state = Some("unknown");
                }
            }
        }

        row.authenticated_height = dates.authenticated_height.map(decimal);
        self.selected_logical += 1;
        self.known_dates.include(dates);
        self.rows.push(row);
        self.push_legs(detail, lineage)
    }

    fn push_legs(
        &mut self,
        detail: &'a NativeLogicalActivityDetail,
        lineage: Lineage,
    ) -> Result<()> {
        let key = Some(detail.row.key);
        match &detail.body {
            NativeActivityBody::Outgoing(outgoing) => {
                let amount_role = match detail.row.kind {
                    NativeLogicalActivityKind::ReserveOnly => "reserve_intent",
                    _ if outgoing.confirmation.is_some() => "confirmed_payment_recipient",
                    _ => "approved_payment_recipient",
                };
                for (index, recipient) in outgoing.recipients.iter().enumerate() {
                    if self
                        .asset
                        .as_ref()
                        .is_some_and(|asset| asset != &recipient.asset)
                    {
                        continue;
                    }
                    check_id(Some(&recipient.asset), 64)?;
                    let mut leg = HistoryRow::linked("leg", key, lineage);
                    leg.recipient_index = Some(decimal(index));
                    leg.amount_role = Some(amount_role);
                    leg.asset_id = Some(recipient.asset.clone());
                    leg.amount_atoms = Some(exact_amount(&recipient.amount)?);
                    self.rows.push(leg);
                }
            }
            NativeActivityBody::Incoming(incoming) => {
                for output in &incoming.outputs {
                    let asset = hex::encode(output.asset);
                    if self
                        .asset
                        .as_ref()
                        .is_some_and(|selected| selected != &asset)
                    {
                        continue;
                    }
                    let mut leg = HistoryRow::linked("leg", key, lineage);
                    leg.output_index = Some(decimal(output.output_index));
                    leg.incoming_output_status = Some(output.status);
                    leg.amount_role = Some("authenticated_incoming_output");
                    leg.asset_id = Some(asset);
                    leg.amount_atoms = Some(exact_amount(&output.amount)?);
                    leg.authenticated_height = Some(decimal(output.received_height));
                    extend(&mut self.known_dates.height, Some(output.received_height));
                    self.rows.push(leg);
                }
            }
            NativeActivityBody::Split(_) | NativeActivityBody::Unavailable(_) => {}
        }
        Ok(())
    }
}

pub(super) fn prepare_history(
    data: &ActivityData,
    scope: &NativeHistoryExportScope,
    format: NativeHistoryExportFormat,
) -> Result<(Value, Vec<u8>)> {
    let filter = &scope.filter;
    require(
        filter
            .account
            .is_none_or(|account| account == data.source.account)
            && filter
                .context
                .is_none_or(|context| context == data.source.context),
    )?;
    let selected = HistoryRows::select(&data.rows, scope)?;
    let coverage = &data.coverage;
    let metadata = json!({
        "schema": SCHEMA,
        "version": 1,
        "format": format,
        "wallet_id": hex::encode(data.source.wallet),
        "account_id": hex::encode(data.source.account),
        "context": context_value(data.source.context),
        "scope": {
            "exact_key": scope.exact_key,
            "direction": filter.direction,
            "kind": filter.kind,
            "status": filter.status,
            "asset_id": selected.asset,
            "account_id": filter.account.map(hex::encode),
            "context": filter.context.map(context_value),
            "retained_at_local_from_unix": filter.local_from_unix.map(decimal),
            "retained_at_local_through_unix": filter.local_through_unix.map(decimal),
            "selection_rule": "typed_filters_match_each_activity; an exact key includes its descendants; an asset filter also narrows legs, while CEC fees remain on selected originals",
            "split_retention_basis": "earliest locally retained observed child in the captured split group",
        },
        "coverage": {
            "status": "partial",
            "checkpoint": coverage.checkpoint.as_ref().map(cut_value),
            "observation_basis": "captured_activity_at_checked_financial_head",
            "may_have_more_owner_history": coverage.may_have_more_owner_history,
            "owner_traversal_limit_reached": coverage.traversal_limit_reached,
            "exact_originals_partial": coverage.exact_originals_partial,
            "incoming_partial": coverage.incoming_partial,
            "unsupported_families": {
                "staking": coverage.staking,
                "swaps": coverage.swaps,
                "supply": coverage.supply,
            },
        },
        "known_dates": selected.known_dates.metadata(),
        "counts": {
            "selected_top_level_activities": decimal(selected.selected_top_level),
            "selected_logical_activities": decimal(selected.selected_logical),
            "records": decimal(selected.rows.len()),
            "excluded_unknown_local_retention_date": decimal(selected.missing_local_date),
        },
        "fields": FIELDS,
        "csv_metadata_column": (format == NativeHistoryExportFormat::Csv).then_some("metadata_json"),
        "csv_text_encoding": (format == NativeHistoryExportFormat::Csv).then_some(
            "one reversible apostrophe before cells starting outside ASCII letters or digits; strip one leading apostrophe to recover"
        ),
        "spreadsheet_import": "Import identifiers and exact integer columns as text.",
        "accounting": "Principal appears only on leg records. The amount role distinguishes confirmed payment, authenticated incoming output, approved payment intent and reserve intent. Only collected_fee_atoms records a collected fee. Reserve and restricted funding observations establish separate facts.",
        "exclusions": [
            "annotations", "contact names and notes", "private messages", "recipient roots",
            "nullifiers", "keys", "openings", "proofs", "signed requests",
            "private paths", "service credentials", "witnesses"
        ],
    });
    #[derive(Serialize)]
    struct HistoryFile<'a> {
        metadata: &'a Value,
        rows: &'a [HistoryRow<'a>],
    }

    let bytes = match format {
        NativeHistoryExportFormat::Json => encode(&HistoryFile {
            metadata: &metadata,
            rows: &selected.rows,
        })?,
        NativeHistoryExportFormat::Csv => encode_csv(&metadata, &selected.rows)?,
    };
    Ok((metadata, bytes))
}

fn encode_csv(metadata: &Value, rows: &[HistoryRow<'_>]) -> Result<Vec<u8>> {
    let mut csv = String::new();
    csv_line(&mut csv, FIELDS.iter().copied().chain(["metadata_json"]));
    let metadata = serde_json::to_string(metadata).map_err(refused)?;
    csv_line(
        &mut csv,
        ["metadata"]
            .into_iter()
            .chain(std::iter::repeat_n("", FIELDS.len() - 1))
            .chain([metadata.as_str()]),
    );
    for row in rows {
        let fields = serde_json::to_value(row).map_err(refused)?;
        let fields = fields.as_object().ok_or(WalletError::Artifact)?;
        if fields.len() != FIELDS.len() {
            return Err(WalletError::Artifact);
        }
        let cells = FIELDS
            .iter()
            .map(|field| match fields.get(*field) {
                Some(Value::String(value)) => Ok(value.as_str()),
                Some(Value::Null) => Ok(""),
                _ => Err(WalletError::Artifact),
            })
            .collect::<Result<Vec<_>>>()?;
        csv_line(&mut csv, cells.into_iter().chain([""]));
    }
    Ok(csv.into_bytes())
}

/// Quote every field. Leading apostrophes are themselves escaped, making
/// the formula defense unambiguous. Valid decimal and hex fields never need
/// it. Escaping all other initial non-ASCII or punctuation also covers
/// leading whitespace, controls and spreadsheet-normalized variants.
fn csv_line<'a>(csv: &mut String, cells: impl IntoIterator<Item = &'a str>) {
    for (index, cell) in cells.into_iter().enumerate() {
        if index != 0 {
            csv.push(',');
        }
        csv.push('"');
        if cell
            .as_bytes()
            .first()
            .is_some_and(|byte| !byte.is_ascii_alphanumeric())
        {
            csv.push('\'');
        }
        for ch in cell.chars() {
            if ch == '"' {
                csv.push('"');
            }
            csv.push(ch);
        }
        csv.push('"');
    }
    csv.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    const LARGE: u128 = 9_007_199_254_740_993;
    const PRIVATE_TEXT: &str = "=HYPERLINK(\"private-label\")";

    fn amount(value: u128) -> DisplayValue<Amount> {
        DisplayValue::project(cec_nam::amount::Atomic(value).into(), false)
    }

    fn operation(
        marker: u8,
        kind: NativeLogicalActivityKind,
        local_time: Option<u64>,
    ) -> NativeLogicalActivityDetail {
        let cut = FeeCut {
            height: LARGE as u64,
            state_hash_hex: hex::encode([3; 32]),
            block_hash_hex: Some(hex::encode([4; 32])),
        };
        let asset = hex::encode([marker; 32]);
        let recipient = NativeActivityRecipient {
            recipient_root: "private-recipient-root".to_string(),
            amount: amount(LARGE),
            asset: asset.clone(),
            advisory_contact_name: Some(PRIVATE_TEXT.to_string()),
        };
        NativeLogicalActivityDetail {
            row: NativeActivityRow {
                key: NativeActivityKey([marker; 32]),
                batch_id: None,
                direction: NativeActivityDirection::Sent,
                kind,
                status: NativeLogicalActivityStatus::Confirmed,
                original_id: Some(hex::encode([marker; 16])),
                transaction_id: Some(hex::encode([marker.wrapping_add(1); 32])),
                assets: vec![asset],
                dates: NativeActivityDates {
                    retained_at_local_unix: local_time,
                    observed_at_local_unix: Some(23),
                    authenticated_height: Some(cut.height),
                    authenticated_settlement_time: None,
                },
            },
            body: NativeActivityBody::Outgoing(NativeActivityOutgoingDetail {
                request_hash: [marker.wrapping_add(2); 32],
                payment_request_id: None,
                recipients: if kind == NativeLogicalActivityKind::Payment {
                    vec![recipient]
                } else {
                    Vec::new()
                },
                retained_admission_policy: None,
                fees: NativeLogicalActivityFees {
                    owning_cut: None,
                    approved_cec: amount(7),
                    approved_quote_valid_until_local_unix: Some(32),
                    collected: Some(NativeFeeCollection {
                        checkpoint: cut.clone(),
                        fee_cec: amount(7),
                    }),
                    released_uncollected_at: None,
                    funding_restriction: None,
                    network_reserve_observed: true,
                    contribution_target_transaction: is_contribution(kind)
                        .then(|| hex::encode([2; 32])),
                    pndr_service_funding: PndrServiceFunding::Separate,
                },
                initial_protection: InitialProtection::Established,
                current_protection_health: None,
                confirmation: Some(NativeConfirmation {
                    inclusion: cut.clone(),
                    observation: cut,
                }),
                observation: None,
                freshness_at_acquisition: NativeActivityFreshness::Current,
                historical_transport: None,
                proof_dispatched: false,
                submitted: true,
                submission_uncertain: false,
                can_check_this_original: true,
            }),
            annotation: DisplayValue::project(
                Some(ActivityAnnotation::Present {
                    revision: [5; 32],
                    text: activity_annotations::ActivityAnnotationText {
                        friendly_label: Some(PRIVATE_TEXT.to_owned()),
                        note: "private-note".to_owned(),
                    },
                }),
                false,
            ),
            annotation_key: None,
            repeat_source: None,
            follow_ups: Vec::new(),
        }
    }

    fn scope_fixture() -> NativeLogicalActivityDetail {
        let mut first = operation(1, NativeLogicalActivityKind::Payment, Some(11));
        first.follow_ups.push(operation(
            5,
            NativeLogicalActivityKind::FeeContribution,
            None,
        ));
        let second = operation(2, NativeLogicalActivityKind::Payment, Some(19));
        let mut group = operation(3, NativeLogicalActivityKind::SplitPayment, Some(11));
        group.row.original_id = None;
        group.row.transaction_id = None;
        group.row.dates = NativeActivityDates {
            retained_at_local_unix: Some(11),
            ..Default::default()
        };
        group.row.assets = first
            .row
            .assets
            .iter()
            .chain(&second.row.assets)
            .cloned()
            .collect();
        group.body = NativeActivityBody::Split(NativeActivitySplitDetail {
            batch_id: [9; 32],
            parts: [first, second]
                .into_iter()
                .enumerate()
                .map(|(index, operation)| {
                    let NativeActivityBody::Outgoing(outgoing) = &operation.body else {
                        unreachable!()
                    };
                    NativeActivitySplitPart {
                        assigned_part: index + 1,
                        original_id: operation.row.original_id.clone().unwrap(),
                        request_hash: Some(outgoing.request_hash),
                        state: NativeActivitySplitPartState::Observed,
                        operation: Some(Box::new(operation)),
                    }
                })
                .collect(),
            collected_fee_cec: Some(amount(14)),
        });
        group
    }

    #[test]
    fn history_export_groups_canonical_amounts_and_contributions_without_private_text() {
        let roots = [scope_fixture()];
        let scope = NativeHistoryExportScope::default();
        let selection = HistoryRows::select(&roots, &scope).unwrap();
        assert_eq!(selection.selected_top_level, 1);
        assert_eq!(selection.selected_logical, 4);
        assert_eq!(selection.rows.len(), 6);

        let rows = serde_json::to_value(&selection.rows).unwrap();
        assert_eq!(rows[0]["record_type"], "group");
        assert_eq!(rows[0]["split_batch_id"], hex::encode([9; 32]));
        assert!(rows[0]["collected_fee_atoms"].is_null());
        assert_eq!(rows[1]["record_type"], "child");
        assert_eq!(rows[1]["collected_fee_atoms"], "7");
        assert_eq!(rows[1]["network_reserve_at_capture"], "observed");
        assert_eq!(rows[1]["local_funding_restriction_at_capture"], "unknown");
        assert_eq!(rows[1]["pndr_service_funding"], "separate");
        assert_eq!(rows[1]["split_group_key"], rows[0]["activity_key"]);
        assert_eq!(rows[1]["authenticated_height"], LARGE.to_string());
        assert!(rows[1]["authenticated_settlement_time_seconds"].is_null());
        assert_eq!(rows[2]["record_type"], "leg");
        assert_eq!(rows[2]["amount_atoms"], LARGE.to_string());
        assert_eq!(rows[2]["recipient_index"], "0");
        assert!(rows[2]["collected_fee_atoms"].is_null());
        assert_eq!(rows[3]["record_type"], "contribution");
        assert_eq!(rows[3]["contribution_target_key"], rows[1]["activity_key"]);
        assert_eq!(
            rows[3]["contribution_target_transaction_id"],
            rows[1]["transaction_id"]
        );
        assert_eq!(rows[4]["split_part"], "2");
        assert_eq!(rows[5]["asset_id"], hex::encode([2; 32]));
        let date_ranges = selection.known_dates.metadata();
        assert_eq!(
            date_ranges["retained_at_local_unix"],
            json!({"from": "11", "through": "19"})
        );
        assert_eq!(
            date_ranges["observed_at_local_unix"],
            json!({"from": "23", "through": "23"})
        );
        assert!(date_ranges["authenticated_settlement_time"].is_null());

        let serialized = rows.to_string();
        let csv = String::from_utf8(encode_csv(&json!({"name": SCHEMA}), &selection.rows).unwrap())
            .unwrap();
        assert_eq!(csv.lines().count(), 8);
        assert!(csv.lines().nth(1).unwrap().contains("\"'{\"\"name\"\""));
        assert!(csv.contains(&format!("\"{LARGE}\"")));
        for output in [&serialized, &csv] {
            for private in [
                "private-label",
                "private-note",
                "private-recipient-root",
                "request_bytes",
            ] {
                assert!(!output.contains(private));
            }
        }
    }

    #[test]
    fn history_export_exact_child_and_typed_date_select_only_the_matching_branch() {
        let roots = [scope_fixture()];
        let scope = NativeHistoryExportScope {
            exact_key: Some(NativeActivityKey([1; 32])),
            filter: NativeActivityFilter {
                local_from_unix: Some(10),
                local_through_unix: Some(12),
                ..Default::default()
            },
        };
        let selection = HistoryRows::select(&roots, &scope).unwrap();
        assert_eq!(selection.selected_logical, 1);
        assert_eq!(selection.selected_top_level, 1);
        assert_eq!(selection.rows.len(), 2);
        assert_eq!(selection.missing_local_date, 1);
        assert!(selection.rows[0].activity_key == scope.exact_key);
        assert_eq!(selection.rows[0].split_batch_id, Some(hex::encode([9; 32])));

        let private_filter = NativeHistoryExportScope {
            filter: NativeActivityFilter {
                search: PRIVATE_TEXT.to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(matches!(
            HistoryRows::select(&roots, &private_filter),
            Err(WalletError::Request)
        ));
        let out_of_window = NativeHistoryExportScope {
            exact_key: Some(NativeActivityKey([8; 32])),
            ..Default::default()
        };
        assert!(matches!(
            HistoryRows::select(&roots, &out_of_window),
            Err(WalletError::UnknownOperation)
        ));
    }

    #[test]
    fn history_export_csv_quotes_and_reversibly_escapes_dangerous_initial_text() {
        let mut line = String::new();
        csv_line(
            &mut line,
            [
                "=SUM(1,2)",
                "+1",
                "-2",
                "@x",
                " \t\u{200b}=x",
                "\u{200b}+x",
                "\u{ff1d}1",
                "\rx",
                "'literal",
                "a,\"b\"\nc",
                "9007199254740993",
                "0123456789abcdef",
            ],
        );
        assert_eq!(
            line,
            concat!(
                "\"'=SUM(1,2)\",\"'+1\",\"'-2\",\"'@x\",\"' \t\u{200b}=x\",",
                "\"'\u{200b}+x\",\"'\u{ff1d}1\",\"'\rx\",\"''literal\",\"a,\"\"b\"\"\nc\",",
                "\"9007199254740993\",\"0123456789abcdef\"\r\n"
            )
        );
    }

    #[test]
    fn history_export_cannot_recover_a_hidden_amount() {
        let mut root = operation(1, NativeLogicalActivityKind::Payment, Some(11));
        let NativeActivityBody::Outgoing(detail) = &mut root.body else {
            unreachable!()
        };
        detail.recipients[0].amount = DisplayValue::Hidden;
        assert!(matches!(
            HistoryRows::select(&[root], &NativeHistoryExportScope::default()),
            Err(WalletError::RecoveryGuarded)
        ));
    }
}
