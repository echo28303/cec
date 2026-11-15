//! One exact local financial snapshot service. The native wallet remains the
//! durable continuity owner; this process reacquires independent history and
//! never supplies live consensus or accepts a report as authority.
use crate::runtime::{Config, private};
use cec_abci::{
    client_trust::{ClientTrust, IndependentHeaderPin, SystemClock},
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
        let unified = lifetime || integrated;
        let native = if unified {
            PathBuf::from(root)
        } else {
            Path::new(root).join("native")
        };
        let max_anchor = if lifetime {
            cec_core::pndr_dpos_b10_p7_binding::MAX_NATIVE_HEIGHT
        } else if integrated {
            cec_core::pndr_dpos_b10_p6_binding::MAX_NATIVE_HEIGHT
        } else {
            64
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
        let selected = config
            .selected_financial_history()?
            .ok_or(Code::WrongProfile)?;
        let descriptor = genesis.ledger().descriptor();
        let (root, schema) =
            if config.current_financial_history.is_some() && descriptor.dpos_b10_lifetime_local() {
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
        selected.check_selection(root, schema)?;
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
        let trust = if descriptor.dpos_b10_lifetime_local() {
            ClientTrust::bootstrap_b10_lifetime_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                &mut SystemClock,
                deadline,
            )
        } else if descriptor.dpos_b10_integrated_local() {
            ClientTrust::bootstrap_b10_integrated_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                &mut SystemClock,
                deadline,
            )
        } else if descriptor.dpos_b04_local() {
            ClientTrust::bootstrap_b04_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                &mut SystemClock,
                deadline,
            )
        } else {
            ClientTrust::bootstrap_b06_local(
                genesis,
                &config.native_observer,
                &config.engine_genesis,
                &selected.blocks,
                pin,
                &mut SystemClock,
                deadline,
            )
        }
        .map_err(|_| Code::NotReady)?;
        let selection = Self {
            trust: Mutex::new(trust),
        };
        selection.check(writer)?;
        Ok(selection)
    }

    fn current_cut(&self) -> Result<TrustedCut> {
        self.trust
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .with_current(&mut SystemClock, |ledger| TrustedCut {
                height: ledger.height(),
                state_hash: ledger.state_hash(),
                context: ledger.context(),
                genesis: ledger.genesis_hash(),
                descriptor: cec_ledger::descriptor_digest(ledger.descriptor().bytes()),
            })
            .map_err(|_| Code::NotReady)
    }

    /// Never retain the trust mutex while acquiring the original writer lock.
    /// The store invokes the same check in the opposite direction immediately
    /// before intent persistence, signing and current vote emission.
    pub fn check(&self, writer: &DurableWriter) -> Result<()> {
        let cut = self.current_cut()?;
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
        self.current_cut()?.matches(&current)
    }
}
impl B06FinancialAuthority for Selection {
    fn check(&self, ledger: &cec_ledger::Ledger) -> std::result::Result<(), StoreError> {
        self.current_cut()
            .and_then(|cut| cut.matches(ledger))
            .map_err(|_| StoreError::FastPathDisabled)
    }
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
