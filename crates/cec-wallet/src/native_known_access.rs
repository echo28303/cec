//! Explicit bounded observation of the original protected exchange records.
//! This module never reconciles, imports, publishes carriers, or cleans records.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
};

/// Hard acquisition limits, separate from each owning format's decoding limits.
pub const KNOWN_ACCESS_SCAN_LIMIT: usize = 512;
pub const KNOWN_ACCESS_ROW_LIMIT: usize = 32;
pub const KNOWN_ACCESS_BYTE_LIMIT: u64 = 256 * 1024 * 1024;
pub const KNOWN_ACCESS_SCOPE_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum KnownAccessDirection {
    Outgoing,
    Incoming,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum KnownAccessRole {
    AccountViewer,
    AccountSpender,
    FullWallet,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum KnownAccessStage {
    LiveRequest,
    ExportAdmitted,
    CandidateRetained,
    LocallyPublished,
    ImportPending,
    LocalInactiveAcceptance,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum KnownAccessOrigin {
    Derived,
    ImportedViewing,
    ImportedSpending,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct KnownAccessAccount {
    /// Installation-scoped annotation reference, never a public root identity.
    pub reference: Id,
    pub origin: KnownAccessOrigin,
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct KnownAccessRow {
    pub reference: Id,
    pub direction: KnownAccessDirection,
    pub role: KnownAccessRole,
    pub stage: KnownAccessStage,
    pub captured_scope_established: bool,
    pub accounts: Vec<KnownAccessAccount>,
    pub omitted_accounts: usize,
    pub known_uncovered_accounts: usize,
    pub personal_snapshot_included: bool,
    pub original_root_capability: bool,
    /// Source publication never establishes receiver acceptance or delivery.
    pub delivery_established: bool,
    pub writer_authority_established: bool,
    pub installation_root_adopted: bool,
    /// False retains the last authenticated facts at their original cut.
    pub originals_available: bool,
    #[serde(skip)]
    pub observed: Instant,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct KnownAccessView {
    pub rows: Vec<KnownAccessRow>,
    /// Complete only for the bounded local record domain, never all key copies.
    pub local_records_complete: bool,
    pub refresh_failed: bool,
    pub limit_reached: bool,
    pub exhaustive_copy_inventory: bool,
    pub rollback_or_total_deletion_detectable: bool,
    pub standalone_imports_attributed: bool,
    pub scan_limit: usize,
    pub row_limit: usize,
    pub byte_limit: u64,
    pub scope_limit: usize,
    pub limitations: &'static str,
    #[serde(skip)]
    pub attempted: Instant,
}
/// Private original references are available only through a live native check.
/// No carriers, keys, paths, trust objects or root fingerprint are returned.
#[derive(Clone)]
pub struct KnownAccessAccountDetail {
    pub owner: Id,
    pub account: KnownAccessAccount,
}
pub struct KnownAccessDetail {
    pub accounts: Vec<KnownAccessAccountDetail>,
    pub original_request_id: Id,
    pub capture: Option<Id>,
    pub source_generation: Option<u64>,
}
struct Original {
    accounts: Vec<KnownAccessAccountDetail>,
    request: Id,
    direction: KnownAccessDirection,
    capture: Option<Id>,
    generation: Option<u64>,
    row: KnownAccessRow,
}
/// Opaque in-memory authenticated facts. Never serializable or Debug-printable.
pub struct KnownAccessObservation {
    session: Session,
    authority: Arc<InteractiveAuthority>,
    originals: Vec<Original>,
    view: KnownAccessView,
}

fn stage_order(stage: KnownAccessStage) -> u8 {
    match stage {
        KnownAccessStage::LiveRequest => 0,
        KnownAccessStage::ExportAdmitted => 1,
        KnownAccessStage::CandidateRetained => 2,
        KnownAccessStage::LocallyPublished => 3,
        KnownAccessStage::ImportPending => 1,
        KnownAccessStage::LocalInactiveAcceptance => 2,
    }
}
fn role(kind: ExchangeKind) -> KnownAccessRole {
    match kind {
        ExchangeKind::SelectedViewing => KnownAccessRole::AccountViewer,
        ExchangeKind::SelectedSpending => KnownAccessRole::AccountSpender,
        ExchangeKind::FullWallet => KnownAccessRole::FullWallet,
    }
}
fn reference(installation: Id, domain: &[u8], id: Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-KNOWN-ACCESS-LOCAL-REFERENCE-v1");
    h.update(installation);
    h.update(domain);
    h.update(id);
    h.finalize().into()
}
fn account(
    installation: Id,
    identity: cec_wallet_catalog::ImportedIdentity,
    origin: KnownAccessOrigin,
    details: &mut Vec<KnownAccessAccountDetail>,
) -> KnownAccessAccount {
    let value = KnownAccessAccount {
        reference: reference(installation, b"account", identity.digest()),
        origin,
        network: identity.network,
        configuration: identity.configuration,
        profile: identity.profile,
        genesis: identity.genesis,
    };
    if details.len() < KNOWN_ACCESS_SCOPE_LIMIT {
        details.push(KnownAccessAccountDetail {
            owner: identity.owner,
            account: value.clone(),
        });
    }
    value
}
fn row(
    installation: Id,
    request: Id,
    direction: KnownAccessDirection,
    kind: ExchangeKind,
    stage: KnownAccessStage,
) -> KnownAccessRow {
    KnownAccessRow {
        reference: reference(
            installation,
            match direction {
                KnownAccessDirection::Outgoing => b"outgoing",
                KnownAccessDirection::Incoming => b"incoming",
            },
            request,
        ),
        direction,
        role: role(kind),
        stage,
        captured_scope_established: false,
        accounts: Vec::new(),
        omitted_accounts: 0,
        known_uncovered_accounts: 0,
        personal_snapshot_included: false,
        original_root_capability: kind == ExchangeKind::FullWallet
            && stage != KnownAccessStage::LiveRequest,
        delivery_established: false,
        writer_authority_established: false,
        installation_root_adopted: false,
        originals_available: true,
        observed: Instant::now(),
    }
}
fn scope(
    installation: Id,
    kind: ExchangeKind,
    raw: &[u8],
    row: &mut KnownAccessRow,
    details: &mut Vec<KnownAccessAccountDetail>,
) -> Result<()> {
    if kind == ExchangeKind::FullWallet {
        let expected = FullWalletExchangeExpectation::decode(raw)?;
        let preview = expected.preview();
        let mut accounts = Vec::new();
        for a in &preview.accounts {
            accounts.push(account(
                installation,
                cec_wallet_catalog::ImportedIdentity {
                    owner: a.owner,
                    network: a.native_context[0],
                    configuration: a.native_context[1],
                    profile: a.native_context[2],
                    genesis: a.native_context[3],
                },
                KnownAccessOrigin::Derived,
                details,
            ));
        }
        row.known_uncovered_accounts = preview.known_uncovered.len();
        if let Some(current) = &preview.current {
            for a in &current.imports {
                let m = &a.receipt.command.metadata;
                accounts.push(account(
                    installation,
                    m.identity,
                    match m.origin {
                        cec_wallet_catalog::ImportedOrigin::Viewing => {
                            KnownAccessOrigin::ImportedViewing
                        }
                        cec_wallet_catalog::ImportedOrigin::Spending => {
                            KnownAccessOrigin::ImportedSpending
                        }
                    },
                    details,
                ));
            }
            row.known_uncovered_accounts += current.known_uncovered_imports.len();
        }
        row.personal_snapshot_included = preview.personal.is_some();
        row.omitted_accounts = accounts.len().saturating_sub(KNOWN_ACCESS_SCOPE_LIMIT);
        accounts.truncate(KNOWN_ACCESS_SCOPE_LIMIT);
        row.accounts = accounts;
    } else {
        let expected = selected_expectation(kind, raw)?;
        let approval = expected.import_approval();
        row.accounts.push(account(
            installation,
            approval.identity,
            match (row.direction, kind) {
                (KnownAccessDirection::Outgoing, _) => KnownAccessOrigin::Derived,
                (_, ExchangeKind::SelectedViewing) => KnownAccessOrigin::ImportedViewing,
                _ => KnownAccessOrigin::ImportedSpending,
            },
            details,
        ));
    }
    row.captured_scope_established = true;
    Ok(())
}

// Names discover candidates only. Protected readers below authenticate purpose,
// custody, exact request and every owning transcript/result/material join.
#[derive(PartialEq, Eq)]
struct Scan {
    records: BTreeMap<Id, BTreeSet<String>>,
    metadata: BTreeMap<String, (u64, u64, u64, i64, i64, i64, i64)>,
    complete: bool,
    limited: bool,
}
fn scan(directory: &Path) -> Result<Scan> {
    let mut value = Scan {
        records: BTreeMap::new(),
        metadata: BTreeMap::new(),
        complete: true,
        limited: false,
    };
    let mut bytes = 0u64;
    for (n, entry) in std::fs::read_dir(directory)
        .map_err(|_| WalletError::Io)?
        .enumerate()
    {
        if n == KNOWN_ACCESS_SCAN_LIMIT {
            value.complete = false;
            value.limited = true;
            break;
        }
        let entry = entry.map_err(|_| WalletError::Io)?;
        let name = entry.file_name();
        if !name.as_bytes().starts_with(b".exchange-") {
            continue;
        }
        let Some(name) = name.to_str() else {
            value.complete = false;
            continue;
        };
        if !name.starts_with(".exchange-") {
            continue;
        }
        let Some((id, part)) = name
            .strip_prefix(".exchange-")
            .and_then(|s| s.split_once('-'))
        else {
            value.complete = false;
            continue;
        };
        let decoded = hex::decode(id).ok().and_then(|b| <Id>::try_from(b).ok());
        let Some(id) = decoded.filter(|_| {
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) else {
            value.complete = false;
            continue;
        };
        if ![
            "seen",
            "export",
            "candidate",
            "published",
            "admission",
            "result",
        ]
        .contains(&part)
        {
            value.complete = false;
            continue;
        }
        let m = std::fs::symlink_metadata(entry.path()).map_err(|_| WalletError::Io)?;
        if !m.is_file() || m.file_type().is_symlink() || m.nlink() != 1 {
            value.complete = false;
            continue;
        }
        bytes = bytes.checked_add(m.len()).ok_or(WalletError::Limit)?;
        if bytes > KNOWN_ACCESS_BYTE_LIMIT {
            value.complete = false;
            value.limited = true;
            break;
        }
        value.metadata.insert(
            name.into(),
            (
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            ),
        );
        value.records.entry(id).or_default().insert(part.into());
    }
    Ok(value)
}

impl NativeWallet {
    /// Explicit I/O, credential authentication and owning offline validation.
    /// A prior observation may preserve missing facts only in this same session.
    pub fn acquire_known_access(
        &self,
        session: &Session,
        current: Credential<'_>,
        checks: ExchangeCheckers<'_>,
        previous: Option<&KnownAccessObservation>,
    ) -> Result<KnownAccessObservation> {
        self.authority.check_session(session).map_err(refused)?;
        if let Some(previous) = previous {
            require(Arc::ptr_eq(&self.authority, &previous.authority))?;
            self.authority
                .check_session(&previous.session)
                .map_err(refused)?;
        }
        let attempted = Instant::now();
        // Failure to authenticate this explicit request grants no publication,
        // including publication of earlier facts retained by the same session.
        let custody = self.exchange_custody(session, &current)?;
        let mut originals = Vec::new();
        let mut complete = true;
        let mut limited = false;
        let mut failed = false;
        let acquisition = (|| -> Result<()> {
            let installation = custody.import_destination()?;
            let records = self.exchange_records(&custody)?;
            records.limit_reads(KNOWN_ACCESS_BYTE_LIMIT as usize);
            let before = scan(&self.directory)?;
            complete = before.complete;
            limited = before.limited;
            for (id, parts) in &before.records {
                if originals.len() >= KNOWN_ACCESS_ROW_LIMIT {
                    complete = false;
                    limited = true;
                    break;
                }
                let found = (|| -> Result<Original> {
                    let outgoing = parts.contains("export");
                    let incoming = parts.contains("admission");
                    require(outgoing != incoming)?;
                    if outgoing {
                        require(!parts.contains("result"))?;
                        let export = records.export(*id)?;
                        let kind = export.request.kind;
                        if kind == ExchangeKind::FullWallet {
                            let expected =
                                FullWalletExchangeExpectation::decode(&export.expectations)?;
                            require(
                                expected.intended.catalog.scope
                                    == custody.exchange_import_scope()?,
                            )?;
                        } else {
                            let expected = selected_expectation(kind, &export.expectations)?;
                            expected.check_request(
                                *id,
                                export.request.destination_token,
                                &export.request.recipient,
                            )?;
                            require(expected.source() == (export.capture, export.generation))?;
                        }
                        let mut row = row(
                            installation,
                            *id,
                            KnownAccessDirection::Outgoing,
                            kind,
                            KnownAccessStage::ExportAdmitted,
                        );
                        let mut accounts = Vec::new();
                        scope(
                            installation,
                            kind,
                            &export.expectations,
                            &mut row,
                            &mut accounts,
                        )?;
                        if parts.contains("candidate") {
                            let saved = records.candidate(*id)?;
                            let confirmation = PairingConfirmation::for_saved(
                                &export.request,
                                export.capture,
                                export.generation,
                                &export.expectations,
                                &saved,
                            )
                            .map_err(refused)?;
                            row.stage = if records.check_publication(*id, &confirmation)? {
                                KnownAccessStage::LocallyPublished
                            } else {
                                KnownAccessStage::CandidateRetained
                            };
                        } else {
                            require(!parts.contains("published"))?;
                        }
                        Ok(Original {
                            accounts,
                            request: *id,
                            direction: row.direction,
                            capture: Some(export.capture),
                            generation: Some(export.generation),
                            row,
                        })
                    } else {
                        require(!parts.contains("candidate") && !parts.contains("published"))?;
                        let (receive, confirmation, saved) = records.admission(*id)?;
                        require(
                            custody.import_destination()? == receive.destination
                                && custody.exchange_import_scope()? == receive.scope,
                        )?;
                        let opened = check_offer(&receive, &confirmation, &saved)?;
                        let kind = receive.request.kind;
                        let mut row = row(
                            installation,
                            *id,
                            KnownAccessDirection::Incoming,
                            kind,
                            KnownAccessStage::ImportPending,
                        );
                        let mut accounts = Vec::new();
                        scope(
                            installation,
                            kind,
                            &opened.expectations,
                            &mut row,
                            &mut accounts,
                        )?;
                        if let Some(completed) = records.result(*id)? {
                            let result_id = match kind {
                                ExchangeKind::FullWallet => {
                                    let expected = FullWalletExchangeExpectation::decode(
                                        &opened.expectations,
                                    )?;
                                    let secret = opened
                                        .opening_secret
                                        .as_ref()
                                        .ok_or(WalletError::RecoveryGuarded)?;
                                    expected
                                        .open(
                                            &opened.inner,
                                            secret.as_slice(),
                                            checks.checker,
                                            checks.helpers,
                                        )?
                                        .package_id()
                                }
                                _ => {
                                    let expected =
                                        selected_expectation(kind, &opened.expectations)?;
                                    let receipt = match &expected {
                                        SelectedExchangeExpectation::Spending(transfer) => custody
                                            .reopen_imported_spending(
                                                borrow_credential(&current),
                                                &transfer.expected,
                                                checks.checker,
                                            )?
                                            .receipt()
                                            .clone(),
                                        SelectedExchangeExpectation::Viewing {
                                            preview, ..
                                        } => custody
                                            .reopen_imported_viewing(
                                                borrow_credential(&current),
                                                &view_expectations(preview),
                                                checks
                                                    .helpers
                                                    .ok_or(WalletError::RecoveryGuarded)?,
                                            )?
                                            .receipt()
                                            .clone(),
                                    };
                                    require(
                                        receipt.command.request_id == *id
                                            && receipt.command.scope == receive.scope,
                                    )?;
                                    imported_result_id(&receipt)?
                                }
                            };
                            require(
                                inactive_receipt_id(&confirmation, receive.destination, result_id)
                                    == completed,
                            )?;
                            row.stage = KnownAccessStage::LocalInactiveAcceptance;
                        }
                        Ok(Original {
                            accounts,
                            request: *id,
                            direction: row.direction,
                            capture: Some(opened.source_capture),
                            generation: Some(opened.source_generation),
                            row,
                        })
                    }
                })();
                match found {
                    Ok(original) => originals.push(original),
                    Err(error) => {
                        complete = false;
                        failed = true;
                        if matches!(error, WalletError::Limit)
                            || records
                                .read_budget
                                .get()
                                .is_some_and(|remaining| remaining <= 1)
                        {
                            limited = true;
                        }
                    }
                }
            }
            // A bounded second metadata census detects concurrent admission,
            // completion, replacement or removal. It never rereads originals.
            require(before == scan(&self.directory)?)?;
            // Transient receive requests are not persisted for history.
            if originals.len() < KNOWN_ACCESS_ROW_LIMIT {
                let live = self.exchange.lock().map_err(refused)?;
                if let Some(LivePairing {
                    deadline,
                    role: LiveRole::Receive(receive),
                    ..
                }) = live.as_ref()
                {
                    if *deadline > Instant::now()
                        && !originals
                            .iter()
                            .any(|o| o.request == receive.record.request.request_id)
                    {
                        let request = &receive.record.request;
                        let row = row(
                            installation,
                            request.request_id,
                            KnownAccessDirection::Incoming,
                            request.kind,
                            KnownAccessStage::LiveRequest,
                        );
                        originals.push(Original {
                            accounts: Vec::new(),
                            request: request.request_id,
                            direction: row.direction,
                            capture: None,
                            generation: None,
                            row,
                        });
                    }
                }
            }
            Ok(())
        })();
        if acquisition.is_err() {
            originals.clear();
            complete = false;
            failed = true;
        }
        if let Some(previous) = previous {
            for old in &previous.originals {
                if old.row.stage == KnownAccessStage::LiveRequest {
                    continue;
                }
                let present = originals
                    .iter()
                    .position(|new| new.request == old.request && new.direction == old.direction);
                let regressed = present.is_some_and(|index| {
                    let new = &originals[index];
                    stage_order(new.row.stage) < stage_order(old.row.stage)
                        || new.capture != old.capture
                        || new.generation != old.generation
                        || new.row.role != old.row.role
                        || new.row.accounts != old.row.accounts
                });
                if present.is_none() || regressed {
                    if let Some(index) = present {
                        originals.remove(index);
                    }
                    let mut row = old.row.clone();
                    row.originals_available = false;
                    originals.push(Original {
                        accounts: old.accounts.clone(),
                        request: old.request,
                        direction: old.direction,
                        capture: old.capture,
                        generation: old.generation,
                        row,
                    });
                    complete = false;
                    failed = true;
                }
            }
        }
        // A previous acquisition contains at most the row bound; retained facts
        // take priority over newly sampled rows when their combined set grows.
        if originals.len() > KNOWN_ACCESS_ROW_LIMIT {
            originals.sort_by_key(|o| {
                previous.is_none_or(|p| {
                    !p.originals
                        .iter()
                        .any(|old| old.request == o.request && old.direction == o.direction)
                })
            });
            originals.truncate(KNOWN_ACCESS_ROW_LIMIT);
            complete = false;
            limited = true;
        }
        let view = KnownAccessView {
            rows: originals.iter().map(|o| o.row.clone()).collect(),
            local_records_complete: complete,
            refresh_failed: failed,
            limit_reached: limited,
            exhaustive_copy_inventory: false,
            rollback_or_total_deletion_detectable: false,
            standalone_imports_attributed: false,
            scan_limit: KNOWN_ACCESS_SCAN_LIMIT,
            row_limit: KNOWN_ACCESS_ROW_LIMIT,
            byte_limit: KNOWN_ACCESS_BYTE_LIMIT,
            scope_limit: KNOWN_ACCESS_SCOPE_LIMIT,
            attempted,
            limitations: "Locally retained exchange evidence only; backups and external copies are unknown. Pairing peers are exchange-specific, not device identities. Publication is delivery-unknown; missing completion may hide an installed import. Inactive acceptance establishes no writer or root adoption. Full Wallet carries original-root capability with capture-specific operational coverage, not complete financial recovery. No revocation, liveness or synchronization is established. Complete rollback/deletion without an independent anchor is undetectable.",
        };
        self.authority
            .publish_session(session, || {
                Ok(KnownAccessObservation {
                    session: session.clone(),
                    authority: self.authority.clone(),
                    originals,
                    view,
                })
            })
            .map_err(refused)?
    }
    /// Explicit CURRENT/lifecycle sampling immediately before host publication.
    /// Repeated rendering below is pure; the host must sample here again before
    /// publishing cached frontend data after any external configuration change.
    pub fn authorize_known_access_publication(
        &self,
        observation: &KnownAccessObservation,
    ) -> Result<()> {
        require(Arc::ptr_eq(&self.authority, &observation.authority))?;
        self.authority
            .check_session(&observation.session)
            .map_err(refused)
    }
    /// Pure cached display: no filesystem, KDF, helpers or clock-source reads.
    pub fn known_access_view<'a>(
        &self,
        observation: &'a KnownAccessObservation,
    ) -> Result<&'a KnownAccessView> {
        require(Arc::ptr_eq(&self.authority, &observation.authority))?;
        self.authority
            .publish_session_cached(&observation.session, || Ok(&observation.view))
            .map_err(refused)?
    }
    pub fn known_access_detail(
        &self,
        observation: &KnownAccessObservation,
        reference: Id,
    ) -> Result<KnownAccessDetail> {
        require(Arc::ptr_eq(&self.authority, &observation.authority))?;
        self.authority
            .publish_session_cached(&observation.session, || {
                let original = observation
                    .originals
                    .iter()
                    .find(|o| o.row.reference == reference)
                    .ok_or(WalletError::RecoveryGuarded)?;
                Ok(KnownAccessDetail {
                    accounts: original.accounts.clone(),
                    original_request_id: original.request,
                    capture: original.capture,
                    source_generation: original.generation,
                })
            })
            .map_err(refused)?
    }
}

#[cfg(test)]
#[path = "native_known_access_selected_tests.rs"]
mod selected_tests;
