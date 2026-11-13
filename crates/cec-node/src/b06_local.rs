//! One exact local financial snapshot service. The native wallet remains the
//! durable continuity owner; this process reacquires independent history and
//! never supplies live consensus or accepts a report as authority.
use crate::runtime::{Config, private};
use cec_abci::{
    client_trust::{ClientTrust, IndependentHeaderPin, SystemClock},
    genesis::ApplicationGenesis,
};
use cec_api::{Code, Result};
use cec_core::pndr_dpos_b06_binding as binding;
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
            .dpos_b06_financial_history
            .as_ref()
            .ok_or(Code::WrongProfile)?;
        let native = Path::new(binding::RUN_ROOT).join("native");
        if !genesis.ledger().descriptor().dpos_b06_local()
            || !genesis.ledger().descriptor().network_admission_allowed()
            || selected.schema != "cec-dpos-b06-f1-financial-history-v1"
            || selected.acquisition_source != "native-selected-independent-header-pin"
            || !(2..=64).contains(&selected.expected_anchor_height)
            || !(100..=60_000).contains(&selected.verification_budget_ms)
            || selected.blocks.as_os_str() != native.join("public/blocks").as_os_str()
            || selected.independent_pin.as_os_str()
                != native
                    .join(format!(
                        "independent-pin-{}.json",
                        selected.expected_anchor_height
                    ))
                    .as_os_str()
        {
            return Err(Code::WrongProfile);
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
        let trust = ClientTrust::bootstrap_b06_local(
            genesis,
            &config.native_observer,
            &config.engine_genesis,
            &selected.blocks,
            pin,
            &mut SystemClock,
            deadline,
        )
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
