//! One exact local financial snapshot service. The native wallet remains the
//! durable continuity owner; this process reacquires independent history and
//! never supplies live consensus or accepts a report as authority.
use crate::runtime::{Config, private};
use cec_abci::{
    client_trust::{ClientClock, ClientTrust, IndependentHeaderPin, SystemClock},
    genesis::ApplicationGenesis,
};
use cec_api::{Code, Result};

use cec_store::{B06FinancialAuthority, DurableWriter, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::Instant,
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinancialHistory {
    pub schema: String,
    pub acquisition_source: String,
    pub blocks: PathBuf,
    pub independent_pin: PathBuf,
    pub independent_pin_sha256_hex: String,
    pub expected_anchor_height: u64,
    pub verification_budget_ms: u64,
}

impl FinancialHistory {
    pub(crate) fn check_selection(&self, root: &str, schema: &str) -> Result<()> {
        let lifetime = schema == "cec-dpos-b10-lifetime-financial-history-v1";
        let integrated = schema == "cec-dpos-b10-integrated-financial-history-v1";
        let max_anchor = if lifetime {
            cec_core::pndr_dpos_b10_p7_binding::MAX_NATIVE_HEIGHT
        } else if integrated {
            cec_core::pndr_dpos_b10_p6_binding::MAX_NATIVE_HEIGHT
        } else {
            64
        };
        self.check_selection_bound(root, schema, max_anchor)
    }
    pub(crate) fn check_retained_selection(&self, root: &Path, maximum: u64) -> Result<()> {
        if maximum == 0 || maximum > cec_core::pndr_dpos_b10_a6_binding::WIDE_MAX_HEIGHT {
            return Err(Code::WrongProfile);
        }
        self.check_selection_bound(
            root.to_str().ok_or(Code::WrongProfile)?,
            cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA,
            maximum,
        )
    }
    fn check_selection_bound(&self, root: &str, schema: &str, max_anchor: u64) -> Result<()> {
        let unified = schema == "cec-dpos-b10-lifetime-financial-history-v1"
            || schema == "cec-dpos-b10-integrated-financial-history-v1"
            || schema
                == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA;
        let native = if unified {
            PathBuf::from(root)
        } else {
            Path::new(root).join("native")
        };
        if self.schema != schema
            || self.acquisition_source != "native-selected-independent-header-pin"
            || !(2..=max_anchor).contains(&self.expected_anchor_height)
            || !(100..=60_000).contains(&self.verification_budget_ms)
            || self.blocks.as_os_str() != native.join("public/blocks").as_os_str()
            || self.independent_pin.as_os_str()
                != native
                    .join(format!(
                        "independent-pin-{}.json",
                        self.expected_anchor_height
                    ))
                    .as_os_str()
        {
            return Err(Code::WrongProfile);
        }
        Ok(())
    }
}

/// Exact V2 route derived from independently configured engine bytes and the
/// already fully verified local capability. Raw manifest schema is insufficient.
pub(crate) fn checked_retained_selection(
    config: &Config,
    genesis: &ApplicationGenesis,
) -> Result<(PathBuf, u64)> {
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        let descriptor = genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(Code::WrongProfile)?;
        if !descriptor.dpos_b10_retained_frontier_local()
            || permit.retained_owner_frontier_authorization().is_none()
            || !descriptor.network_admission_allowed()
        {
            return Err(Code::WrongProfile);
        }
        let root = cec_abci::genesis::retained_configured_root(&config.engine_genesis)
            .map_err(|_| Code::WrongProfile)?;
        if permit.manifest()["run_root"].as_str() != root.to_str() {
            return Err(Code::WrongProfile);
        }
        Ok((
            root.to_path_buf(),
            permit
                .retained_execution_limit()
                .ok_or(Code::WrongProfile)?,
        ))
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    {
        let _ = (config, genesis);
        Err(Code::FastPathDisabled)
    }
}

struct TrustedCut {
    height: u64,
    state_hash: cec_core::Id,
    context: cec_core::wire::Context,
    genesis: cec_core::Id,
    descriptor: cec_core::Id,
}
impl TrustedCut {
    fn matches(&self, ledger: &cec_ledger::Ledger) -> Result<()> {
        if ledger.height() != self.height
            || ledger.state_hash() != self.state_hash
            || ledger.context() != self.context
            || ledger.genesis_hash() != self.genesis
            || cec_ledger::descriptor_digest(ledger.descriptor().bytes()) != self.descriptor
        {
            return Err(Code::NotReady);
        }
        Ok(())
    }
}

pub(crate) struct Selection {
    trust: Mutex<ClientTrust>,
}
impl Selection {
    pub fn open(
        config: &Config,
        genesis: &ApplicationGenesis,
        writer: &DurableWriter,
        deadline: Instant,
    ) -> Result<Self> {
        Self::open_with_clock(config, genesis, writer, deadline, &mut SystemClock)
    }
    fn open_with_clock(
        config: &Config,
        genesis: &ApplicationGenesis,
        writer: &DurableWriter,
        deadline: Instant,
        clock: &mut impl ClientClock,
    ) -> Result<Self> {
        let selection = Self::bootstrap_with_clock(config, genesis, deadline, clock)?;
        selection.check_with_clock(writer, clock)?;
        Ok(selection)
    }
    fn bootstrap_with_clock(
        config: &Config,
        genesis: &ApplicationGenesis,
        deadline: Instant,
        clock: &mut impl ClientClock,
    ) -> Result<Self> {
        let selected = config
            .selected_financial_history()?
            .ok_or(Code::WrongProfile)?;
        let descriptor = genesis.ledger().descriptor();
        let retained = if config.current_financial_history.is_some()
            && descriptor.dpos_b10_retained_frontier_local()
        {
            Some(checked_retained_selection(config, genesis)?)
        } else {
            None
        };
        let (root, schema) = if let Some((root, _)) = &retained {
            (
                root.to_str().ok_or(Code::WrongProfile)?,
                cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA,
            )
        } else if config.current_financial_history.is_some() && descriptor.dpos_b10_lifetime_local()
        {
            (
                cec_core::pndr_dpos_b10_p7_binding::RUN_ROOT,
                "cec-dpos-b10-lifetime-financial-history-v1",
            )
        } else if config.current_financial_history.is_some()
            && descriptor.dpos_b10_integrated_local()
        {
            (
                cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT,
                "cec-dpos-b10-integrated-financial-history-v1",
            )
        } else if config.dpos_b04_financial_history.is_some() && descriptor.dpos_b04_local() {
            (
                cec_core::pndr_dpos_b04_binding::RUN_ROOT,
                "cec-dpos-b04-financial-history-v1",
            )
        } else if config.dpos_b06_financial_history.is_some() && descriptor.dpos_b06_local() {
            (
                cec_core::pndr_dpos_b06_binding::RUN_ROOT,
                "cec-dpos-b06-f1-financial-history-v1",
            )
        } else {
            return Err(Code::WrongProfile);
        };
        if !descriptor.network_admission_allowed() {
            return Err(Code::WrongProfile);
        }
        if let Some((root, maximum)) = &retained {
            selected.check_retained_selection(root, *maximum)?;
        } else {
            selected.check_selection(root, schema)?;
        }
        let raw = private(&selected.independent_pin, 4096)?;
        if cec_api::id(&selected.independent_pin_sha256_hex)?
            != <[u8; 32]>::from(Sha256::digest(&raw))
        {
            return Err(Code::WrongNetwork);
        }
        let pin = IndependentHeaderPin::from_json(&raw).map_err(|_| Code::WrongNetwork)?;
        if pin.header_height() != selected.expected_anchor_height {
            return Err(Code::WrongNetwork);
        }
        // Each selected descriptor reaches its own closed trust constructor.
        // Generic clock constructors have distinct function-item types, so call
        // them explicitly after the unchanged config/descriptor/path checks.
        let trust = if retained.is_some() {
            ClientTrust::bootstrap_b10_retained_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                clock,
                deadline,
            )
        } else if descriptor.dpos_b10_lifetime_local() {
            ClientTrust::bootstrap_b10_lifetime_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                clock,
                deadline,
            )
        } else if descriptor.dpos_b10_integrated_local() {
            ClientTrust::bootstrap_b10_integrated_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                clock,
                deadline,
            )
        } else if descriptor.dpos_b04_local() {
            ClientTrust::bootstrap_b04_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                clock,
                deadline,
            )
        } else {
            ClientTrust::bootstrap_b06_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                clock,
                deadline,
            )
        }
        .map_err(|_| Code::NotReady)?;
        let selection = Self {
            trust: Mutex::new(trust),
        };
        Ok(selection)
    }

    fn current_cut_with_clock(&self, clock: &mut impl ClientClock) -> Result<TrustedCut> {
        self.trust
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .with_current(clock, |ledger| TrustedCut {
                height: ledger.height(),
                state_hash: ledger.state_hash(),
                context: ledger.context(),
                genesis: ledger.genesis_hash(),
                descriptor: cec_ledger::descriptor_digest(ledger.descriptor().bytes()),
            })
            .map_err(|_| Code::NotReady)
    }

    fn check_ledger_with_clock(
        &self,
        ledger: &cec_ledger::Ledger,
        clock: &mut impl ClientClock,
    ) -> Result<()> {
        self.current_cut_with_clock(clock)?.matches(ledger)
    }
    /// Never retain the trust mutex while acquiring the original writer lock.
    /// The store invokes the same check in the opposite direction immediately
    /// before intent persistence, signing and current vote emission.
    pub fn check(&self, writer: &DurableWriter) -> Result<()> {
        self.check_with_clock(writer, &mut SystemClock)
    }
    fn check_with_clock(&self, writer: &DurableWriter, clock: &mut impl ClientClock) -> Result<()> {
        let cut = self.current_cut_with_clock(clock)?;
        let current = writer.snapshot().map_err(crate::error::store)?;
        cut.matches(&current)?;
        if writer
            .health_snapshot()
            .map_err(crate::error::store)?
            .status
            .signing_halted
        {
            return Err(Code::NotReady);
        }
        self.current_cut_with_clock(clock)?.matches(&current)
    }
}
/// Exercise the actual normal selector over signed-offline component time.
/// This returns no authority object and cannot bind or sign for a writer.
#[cfg(feature = "local-fault-tests")]
pub fn test_current_financial_selection(
    config: &Config,
    genesis: &ApplicationGenesis,
    writer: &DurableWriter,
    deadline: Instant,
    clock: &mut impl ClientClock,
) -> Result<()> {
    let selection = Selection::open_with_clock(config, genesis, writer, deadline, clock)?;
    selection.check_with_clock(writer, clock)
}
/// Public cut comparison for the same full normal selector. Test DATA only:
/// no Selection, writer authority, credential or ready flag is returned.
#[cfg(feature = "local-fault-tests")]
pub fn test_current_financial_cut(
    config: &Config,
    genesis: &ApplicationGenesis,
    ledger: &cec_ledger::Ledger,
    deadline: Instant,
    clock: &mut impl ClientClock,
) -> Result<()> {
    let selection = Selection::bootstrap_with_clock(config, genesis, deadline, clock)?;
    selection.current_cut_with_clock(clock)?.matches(ledger)
}
impl B06FinancialAuthority for Selection {
    fn check(&self, ledger: &cec_ledger::Ledger) -> std::result::Result<(), StoreError> {
        self.check_ledger_with_clock(ledger, &mut SystemClock)
            .map_err(|_| StoreError::FastPathDisabled)
    }
}

/// Test-only clock adapter around the genuine normal Selection. Every writer
/// effect invokes the SAME current-cut/state checks as production, using the
/// explicitly signed-offline clock; no ready flag or cached DATA grants access.
#[cfg(feature = "local-fault-tests")]
struct SignedOfflineSelection<C> {
    selected: Selection,
    clock: std::sync::Arc<Mutex<C>>,
    helper: PathBuf,
    engine: PathBuf,
    blocks: PathBuf,
    maximum: u64,
}
/// Closed signed-offline fixture handle. It can renew only its genuine checked
/// native prefix; it has no setter for a cut, ready flag, ledger or trust DATA.
#[cfg(feature = "local-fault-tests")]
pub struct TestCurrentFinancialSelection<C> {
    inner: std::sync::Arc<SignedOfflineSelection<C>>,
}
#[cfg(feature = "local-fault-tests")]
impl<C> Clone for TestCurrentFinancialSelection<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}
#[cfg(feature = "local-fault-tests")]
impl<C: ClientClock + Send + 'static> TestCurrentFinancialSelection<C> {
    /// Reuse the existing authenticated suffix renewal. No writer lock is
    /// acquired while holding the clock/trust locks: effect checks run in the
    /// opposite order under each independently guarded writer.
    pub fn renew_to_header(
        &self,
        genesis: &ApplicationGenesis,
        header_height: u64,
        deadline: Instant,
    ) -> Result<()> {
        if !(2..=self.inner.maximum).contains(&header_height) {
            return Err(Code::WrongProfile);
        }
        let mut clock = self.inner.clock.lock().map_err(|_| Code::SafetyHalt)?;
        let mut trust = self
            .inner
            .selected
            .trust
            .lock()
            .map_err(|_| Code::SafetyHalt)?;
        if header_height == trust.selected_header_height() {
            return trust
                .with_current(&mut *clock, |_| ())
                .map_err(|_| Code::NotReady);
        }
        trust
            .renew(
                genesis,
                &self.inner.helper,
                &self.inner.engine,
                &self.inner.blocks,
                header_height,
                &mut *clock,
                deadline,
            )
            .map_err(|_| Code::NotReady)
    }
    /// Expired current trust requires a NEW independent pin and the existing
    /// full genesis verification. Preserve its monotonic clock and old fork
    /// facts; resupplying an old pin cannot make its anchor fresh again.
    pub fn rebootstrap_to_pin(
        &self,
        genesis: &ApplicationGenesis,
        pin: IndependentHeaderPin,
        deadline: Instant,
    ) -> Result<()> {
        if !(2..=self.inner.maximum).contains(&pin.header_height()) {
            return Err(Code::WrongProfile);
        }
        let mut clock = self.inner.clock.lock().map_err(|_| Code::SafetyHalt)?;
        self.inner
            .selected
            .trust
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .rebootstrap(
                genesis,
                &self.inner.helper,
                &self.inner.engine,
                &self.inner.blocks,
                pin,
                &mut *clock,
                deadline,
            )
            .map_err(|_| Code::NotReady)
    }
    // Called only once by the constructor for its actual destination Guard.
    // Reopening or another private signer must reacquire its own Selection.
    fn bind(&self, writer: &DurableWriter) -> Result<()> {
        writer
            .bind_b06_financial_authority(self.inner.clone())
            .map_err(crate::error::store)
    }
}
#[cfg(feature = "local-fault-tests")]
impl<C: ClientClock + Send> B06FinancialAuthority for SignedOfflineSelection<C> {
    fn check(&self, ledger: &cec_ledger::Ledger) -> std::result::Result<(), StoreError> {
        let mut clock = self
            .clock
            .lock()
            .map_err(|_| StoreError::FastPathDisabled)?;
        self.selected
            .check_ledger_with_clock(ledger, &mut *clock)
            .map_err(|_| StoreError::FastPathDisabled)
    }
}
#[cfg(feature = "local-fault-tests")]
pub fn test_bind_current_financial_selection<C: ClientClock + Send + 'static>(
    config: &Config,
    genesis: &ApplicationGenesis,
    writer: &DurableWriter,
    deadline: Instant,
    clock: std::sync::Arc<Mutex<C>>,
) -> Result<TestCurrentFinancialSelection<C>> {
    let (_, maximum) = checked_retained_selection(config, genesis)?;
    let selected = {
        let mut sample = clock.lock().map_err(|_| Code::SafetyHalt)?;
        Selection::open_with_clock(config, genesis, writer, deadline, &mut *sample)?
    };
    let blocks = config
        .selected_financial_history()?
        .ok_or(Code::WrongProfile)?
        .blocks
        .clone();
    let handle = TestCurrentFinancialSelection {
        inner: std::sync::Arc::new(SignedOfflineSelection {
            selected,
            clock,
            helper: config.native_observer.clone(),
            engine: config.engine_genesis.clone(),
            blocks,
            maximum,
        }),
    };
    handle.bind(writer)?;
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn history(root: &str, schema: &str) -> FinancialHistory {
        let native = Path::new(root).join("native");
        FinancialHistory {
            schema: schema.into(),
            acquisition_source: "native-selected-independent-header-pin".into(),
            blocks: native.join("public/blocks"),
            independent_pin: native.join("independent-pin-12.json"),
            independent_pin_sha256_hex: hex::encode([1; 32]),
            expected_anchor_height: 12,
            verification_budget_ms: 60_000,
        }
    }
    #[test]
    fn retained_current_history_uses_configured_root_exact_schema_and_checked_height() {
        use cec_core::pndr_dpos_b10_a6_binding as a6;
        let root = Path::new("/independently/configured/fresh-v2");
        let mut selected = history(
            root.to_str().unwrap(),
            a6::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA,
        );
        selected.blocks = root.join("public/blocks");
        selected.independent_pin = root.join("independent-pin-12.json");
        selected.check_retained_selection(root, 64).unwrap();
        assert!(
            selected
                .check_retained_selection(Path::new("/manifest-appointed/other"), 64)
                .is_err()
        );
        assert!(selected.check_retained_selection(root, 11).is_err());
        assert!(selected.check_retained_selection(root, 97).is_err());
        selected.schema = "cec-dpos-b10-lifetime-financial-history-v1".into();
        assert!(selected.check_retained_selection(root, 64).is_err());
    }
    #[test]
    fn b04_history_requires_its_exact_paths_and_keeps_b06_selection() {
        use cec_core::{pndr_dpos_b04_binding as b04, pndr_dpos_b06_binding as b06};
        let valid = history(b04::RUN_ROOT, "cec-dpos-b04-financial-history-v1");
        assert!(
            valid
                .check_selection(b04::RUN_ROOT, "cec-dpos-b04-financial-history-v1")
                .is_ok()
        );
        let old = history(b06::RUN_ROOT, "cec-dpos-b06-f1-financial-history-v1");
        assert!(
            old.check_selection(b06::RUN_ROOT, "cec-dpos-b06-f1-financial-history-v1")
                .is_ok()
        );
        assert!(
            old.check_selection(b04::RUN_ROOT, "cec-dpos-b04-financial-history-v1")
                .is_err()
        );
        assert!(
            valid
                .check_selection(b06::RUN_ROOT, "cec-dpos-b06-f1-financial-history-v1")
                .is_err()
        );
        for pointer in 0..7 {
            let mut wrong = valid.clone();
            match pointer {
                0 => wrong.blocks = PathBuf::from(format!("{}/.", wrong.blocks.display())),
                1 => {
                    wrong.independent_pin = wrong
                        .independent_pin
                        .with_file_name("independent-pin-13.json")
                }
                2 => wrong.expected_anchor_height = 1,
                3 => wrong.verification_budget_ms = 60_001,
                4 => wrong.acquisition_source = "backup-supplied-pin".into(),
                5 => wrong.schema = old.schema.clone(),
                6 => wrong.blocks = old.blocks.clone(),
                _ => unreachable!(),
            }
            assert!(
                wrong
                    .check_selection(b04::RUN_ROOT, "cec-dpos-b04-financial-history-v1")
                    .is_err(),
                "case {pointer}"
            );
        }
    }
    #[test]
    fn integrated_history_has_distinct_schema_paths_and_anchor_bound() {
        let root = cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT;
        let schema = "cec-dpos-b10-integrated-financial-history-v1";
        let mut valid = history(root, schema);
        valid.blocks = Path::new(root).join("public/blocks");
        valid.independent_pin = Path::new(root).join("independent-pin-12.json");
        assert!(valid.check_selection(root, schema).is_ok());
        for case in 0..4 {
            let mut wrong = valid.clone();
            match case {
                0 => wrong.schema = "cec-dpos-b06-f1-financial-history-v1".into(),
                1 => wrong.blocks = Path::new(root).join("native/public/blocks"),
                2 => wrong.independent_pin = Path::new(root).join("native/independent-pin-12.json"),
                3 => wrong.expected_anchor_height = 33,
                _ => unreachable!(),
            }
            assert!(wrong.check_selection(root, schema).is_err(), "case {case}");
        }
        assert!(
            valid
                .check_selection(
                    cec_core::pndr_dpos_b06_binding::RUN_ROOT,
                    "cec-dpos-b06-f1-financial-history-v1"
                )
                .is_err()
        );
    }
    #[test]
    fn lifetime_history_keeps_exact_schema_root_and_aggregate_anchor() {
        let root = cec_core::pndr_dpos_b10_p7_binding::RUN_ROOT;
        let schema = "cec-dpos-b10-lifetime-financial-history-v1";
        let mut valid = history(root, schema);
        valid.blocks = Path::new(root).join("public/blocks");
        valid.expected_anchor_height = 32;
        valid.independent_pin = Path::new(root).join("independent-pin-32.json");
        valid.check_selection(root, schema).unwrap();
        for case in 0..6 {
            let mut wrong = valid.clone();
            match case {
                0 => wrong.schema = "cec-dpos-b10-integrated-financial-history-v1".into(),
                1 => {
                    wrong.blocks = Path::new(cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT)
                        .join("public/blocks")
                }
                2 => wrong.blocks = Path::new(root).join("native/public/blocks"),
                3 => wrong.expected_anchor_height = 33,
                4 => wrong.independent_pin = Path::new(root).join("independent-pin-31.json"),
                5 => wrong.acquisition_source = "snapshot".into(),
                _ => unreachable!(),
            }
            assert!(wrong.check_selection(root, schema).is_err(), "case {case}");
        }
        assert!(
            valid
                .check_selection(
                    cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT,
                    "cec-dpos-b10-integrated-financial-history-v1"
                )
                .is_err()
        );
    }
}
