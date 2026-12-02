//! Explicit isolated local-network authority. Never part of descriptor bytes,
//! consensus hashes or public replay state; reconstructed against verified
//! genesis at each startup. Compilation and caller assertions grant no permit.
use crate::{Ledger, LedgerError, Result, descriptor};
use cec_core::{
    Id, cj, dpos_synthetic_candidate::SyntheticCandidate, pndr_dpos_b10_a7_binding as a7,
    pndr_dpos_b10_a8_binding as a8,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug)]
struct HistoricalLiveLimits {
    not_before_unix: u64,
    expires_unix: u64,
    max_native_height: u64,
    max_fresh_work: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct RetainedLiveExecution {
    historical: Option<HistoricalLiveLimits>,
    min_free_bytes: u64,
    min_free_inodes: u64,
}

impl RetainedLiveExecution {
    fn parse(value: &Value, candidate: bool) -> Result<Self> {
        let fields = if candidate {
            cj::exact_fields(value, &["min_free_bytes", "min_free_inodes"])?
        } else {
            cj::exact_fields(
                value,
                &[
                    "not_before_unix",
                    "expires_unix",
                    "max_native_height",
                    "max_fresh_work",
                    "min_free_bytes",
                    "min_free_inodes",
                ],
            )?
        };
        let positive = |name: &str| {
            fields[name]
                .as_u64()
                .filter(|v| *v != 0)
                .ok_or(LedgerError::Descriptor)
        };
        let historical = if candidate {
            None
        } else {
            let limits = HistoricalLiveLimits {
                not_before_unix: positive("not_before_unix")?,
                expires_unix: positive("expires_unix")?,
                max_native_height: positive("max_native_height")?,
                max_fresh_work: usize::try_from(positive("max_fresh_work")?)
                    .map_err(|_| LedgerError::Descriptor)?,
            };
            if limits.expires_unix <= limits.not_before_unix
                || limits.expires_unix > i64::MAX as u64
                || limits.max_native_height > i64::MAX as u64 - 7
                || limits.max_fresh_work
                    > cec_core::handover::Capacity::DposB03Local.max_local_payments()
            {
                return Err(LedgerError::Descriptor);
            }
            Some(limits)
        };
        Ok(Self {
            historical,
            min_free_bytes: positive("min_free_bytes")?,
            min_free_inodes: positive("min_free_inodes")?,
        })
    }

    /// Live effect owners enforce any historical operating lease against the
    /// wall clock. Synthetic candidates independently check current native trust.
    pub fn check_clock(self) -> Result<()> {
        if self.historical.is_none() {
            return Ok(());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| LedgerError::Descriptor)?
            .as_secs();
        self.check_at(now)
    }

    fn check_at(self, now: u64) -> Result<()> {
        if self
            .historical
            .is_some_and(|limits| now < limits.not_before_unix || now >= limits.expires_unix)
        {
            return Err(LedgerError::RetainedExecutionAuthorizationRequired);
        }
        Ok(())
    }

    pub fn max_native_height(self) -> Option<u64> {
        self.historical.map(|limits| limits.max_native_height)
    }

    fn max_fresh_work(self) -> Option<usize> {
        self.historical.map(|limits| limits.max_fresh_work)
    }

    pub fn resource_floor(self) -> (u64, u64) {
        (self.min_free_bytes, self.min_free_inodes)
    }
}

#[derive(Clone, Debug)]
pub struct LocalPndrAuthorization {
    manifest: Value,
    owner_frontier_authorization: Option<Id>,
    retained_live: Option<RetainedLiveExecution>,
}
impl LocalPndrAuthorization {
    /// Immutable, public configuration pins. Contains no signing material.
    pub fn manifest(&self) -> &Value {
        &self.manifest
    }
    /// Present only after a checked retained execution selection. This
    /// is a run stop bound, never the protocol's terminal height.
    pub fn retained_execution_limit(&self) -> Option<u64> {
        if let Some(live) = self.retained_live() {
            return live.max_native_height();
        }
        (self.manifest["schema_version"]
            == cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
            || self.manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
            || self.manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA)
            .then(|| self.manifest["execution"]["max_native_height"].as_u64())
            .flatten()
    }
    pub fn retained_fresh_work_limit(&self) -> Option<usize> {
        if let Some(live) = self.retained_live() {
            return live.max_fresh_work();
        }
        self.retained_execution_limit()?;
        usize::try_from(self.manifest["execution"]["max_fresh_work"].as_u64()?).ok()
    }
    /// Enrollment pin for the fresh owner-frontier format, available only from
    /// the immutable fully checked retained v2 capability. Raw schema parsing
    /// cannot construct this type or turn a v1 owner into a v2 owner.
    pub fn retained_owner_frontier_authorization(&self) -> Option<Id> {
        self.owner_frontier_authorization
    }
    pub fn b10_a7_live(&self) -> Option<RetainedLiveExecution> {
        if self.manifest["schema_version"] == a7::AUTHORIZATION_SCHEMA {
            self.retained_live
        } else {
            None
        }
    }
    pub fn retained_live(&self) -> Option<RetainedLiveExecution> {
        self.retained_live
    }
    /// Called only after the full owning verifier. Canonical immutable bytes
    /// are hashed once here and the pin is reused by subsequent wallet gates.
    fn checked(manifest: Value) -> Result<Self> {
        let candidate = manifest["schema_version"]
            .as_str()
            .and_then(SyntheticCandidate::from_authorization_schema)
            .is_some();
        let retained_live = (manifest["schema_version"] == a7::AUTHORIZATION_SCHEMA
            || manifest["schema_version"] == a8::AUTHORIZATION_SCHEMA
            || candidate)
            .then(|| RetainedLiveExecution::parse(&manifest["execution"], candidate))
            .transpose()?;
        let owner_frontier_authorization = if retained_live.is_some()
            || manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
        {
            Some(Sha256::digest(cj::encode(&manifest)?).into())
        } else {
            None
        };
        Ok(Self {
            manifest,
            owner_frontier_authorization,
            retained_live,
        })
    }
    /// Exact selected encrypted owner namespace; present only on a checked P2,
    /// P3, P4 or P5 permit. Consumers still authenticate the current writable
    /// owner account.
    pub fn b10_owner(&self) -> Option<(Id, &str)> {
        if self.manifest["schema_version"]
            != cec_core::pndr_dpos_b10_p2_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p3_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p3_f1_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p4_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p5_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
            && self.retained_live.is_none()
        {
            return None;
        }
        Some((
            descriptor::hex_id(&self.manifest["owner_key_hex"]).ok()?,
            self.manifest["owner_root"].as_str()?,
        ))
    }
    /// Exact two-owner P5 native-only namespace. The caller supplies its actual
    /// authenticated NAM owner key, then checks its opened canonical root.
    /// Permit presence or a caller-selected role cannot appoint this lane.
    pub fn b10_swap_owner(&self, actual_key: Id) -> Option<&str> {
        if self.manifest["schema_version"]
            != cec_core::pndr_dpos_b10_p5_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
            && self.manifest["schema_version"]
                != cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
        {
            return None;
        }
        for (key, root) in [
            ("owner_key_hex", "owner_root"),
            ("claimant_key_hex", "claimant_root"),
        ] {
            if descriptor::hex_id(&self.manifest[key]).ok()? == actual_key {
                return self.manifest[root].as_str();
            }
        }
        None
    }
}

/// The used v1 primary cannot be enrolled in place. The separately selected
/// fresh v2 fixture cannot be opened through the v1 owner-format route either.
fn retained_root_matches_owner_format(root: &str, owner_frontier: bool) -> bool {
    if owner_frontier {
        root != cec_core::pndr_dpos_b10_a6_binding::FIRST_RUN_ROOT
    } else {
        root != cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT
            && root != cec_core::pndr_dpos_b10_a6_binding::CURRENT_AUTHORITY_RUN_ROOT
            && root != cec_core::pndr_dpos_b10_a6_binding::CURRENT_HISTORY_RUN_ROOT
            && root != cec_core::pndr_dpos_b10_a6_binding::CURRENT_REPLAY_RUN_ROOT
            && root != cec_core::pndr_dpos_b10_a6_binding::OWNER_HISTORY_RUN_ROOT
            && root != cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT
            && root != cec_core::pndr_dpos_b10_a6_binding::ENROLLMENT_RUN_ROOT
    }
}

/// Only height and fresh-work have consumers for narrower admission limits.
/// The other fields must match the selected trace/launcher shape: they do not
/// install lower original/marker quotas or independently shorten actor clocks.
/// The locked writer still prices actual completion debt and journal headroom.
fn validate_synthetic_execution(
    value: &Value,
    expected_root: &Path,
    owner_frontier: bool,
) -> Result<()> {
    use cec_core::pndr_dpos_b10_a1_binding as ceiling;
    let fields = cj::exact_fields(
        value,
        &[
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "work_seconds",
            "cleanup_seconds",
        ],
    )?;
    let bounded = |name: &str, maximum: u64| -> Result<u64> {
        fields[name]
            .as_u64()
            .filter(|v| *v > 0 && *v <= maximum)
            .ok_or(LedgerError::Descriptor)
    };
    let height_limit = if owner_frontier
        && expected_root == Path::new(cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT)
    {
        cec_core::pndr_dpos_b10_a6_binding::WIDE_MAX_HEIGHT
    } else {
        ceiling::PRIMARY_MAX_HEIGHT
    };
    let height = bounded("max_native_height", height_limit)?;
    let originals = bounded("max_originals", ceiling::PRIMARY_MAX_ORIGINALS as u64)?;
    let fresh_limit = if owner_frontier
        && expected_root == Path::new(cec_core::pndr_dpos_b10_a6_binding::ENROLLMENT_RUN_ROOT)
    {
        cec_core::pndr_dpos_b10_a6_binding::ENROLLMENT_MAX_FRESH_WORK
    } else {
        ceiling::PRIMARY_MAX_FRESH_WORK
    };
    let fresh = bounded("max_fresh_work", fresh_limit as u64)?;
    let markers = bounded(
        "max_admission_markers",
        ceiling::PRIMARY_MAX_ADMISSION_MARKERS as u64,
    )?;
    let work = bounded("work_seconds", ceiling::PRIMARY_WORK_SECONDS)?;
    let cleanup = bounded("cleanup_seconds", ceiling::PRIMARY_CLEANUP_SECONDS)?;
    if originals != ceiling::PRIMARY_MAX_ORIGINALS as u64
        || markers != ceiling::PRIMARY_MAX_ADMISSION_MARKERS as u64
        || work != ceiling::PRIMARY_WORK_SECONDS
        || cleanup != ceiling::PRIMARY_CLEANUP_SECONDS
        || fresh > originals
        || originals > cec_core::handover::Capacity::DposB03Local.max_local_payments() as u64
        || height.checked_add(1).is_none()
        || work.checked_add(cleanup).is_none()
    {
        return Err(LedgerError::Descriptor);
    }
    Ok(())
}

fn endpoint(value: &Value) -> Result<SocketAddr> {
    let address: SocketAddr = descriptor::text(value)?
        .parse()
        .map_err(|_| LedgerError::Descriptor)?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(LedgerError::Descriptor);
    }
    Ok(address)
}

impl Ledger {
    /// Install operational authority only against an independently selected canonical root.
    /// The descriptor selects economics; the permit cannot change those semantics.
    pub fn authorize_dpos_b10_integrated_local(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
    ) -> Result<()> {
        if !self.descriptor().dpos_b10_integrated_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify_integrated(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            self.height(),
            expected_root,
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact prospective lifetime context; no historical profile is extended.
    pub fn authorize_dpos_b10_lifetime_local(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
    ) -> Result<()> {
        if !self.descriptor().dpos_b10_lifetime_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify_integrated(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            self.height(),
            expected_root,
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Historical selections keep their exact roots. The current closed synthetic
    /// capability binds the independently configured canonical root instead.
    /// Neither changes retained semantics or grants public-network authority.
    pub fn authorize_dpos_b10_retained_local(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
    ) -> Result<()> {
        if !self.descriptor().dpos_b10_retained_local()
            || self.descriptor().dpos_b10_retained_live_local()
        {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify_integrated(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            self.height(),
            expected_root,
        )?;
        self.staking()
            .ok_or(LedgerError::PublicStateCorrupt)?
            .retained_interval_resources()
            .map_err(LedgerError::Staking)?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Live permission is installed only on the independently selected, exact
    /// A7 genesis. Public descriptor decoding alone never installs it.
    pub fn authorize_dpos_b10_a7_live_local(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_b10_a7_live_local() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_dpos_b10_retained_live_local(raw, expected_root, native_genesis_sha256)
    }

    pub fn authorize_dpos_b10_a8_live_local(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_b10_a8_live_local() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_dpos_b10_retained_live_local(raw, expected_root, native_genesis_sha256)
    }

    pub fn authorize_dpos_s01_candidate(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_s01_candidate() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_dpos_b10_retained_live_local(raw, expected_root, native_genesis_sha256)
    }

    pub fn authorize_dpos_s02_candidate(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_s02_candidate() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_dpos_b10_retained_live_local(raw, expected_root, native_genesis_sha256)
    }

    fn authorize_dpos_b10_retained_live_local(
        &mut self,
        raw: &[u8],
        expected_root: &Path,
        native_genesis_sha256: Id,
    ) -> Result<()> {
        let checked_root = if let Some(candidate) = self.descriptor().synthetic_candidate() {
            candidate.checked_run_root(expected_root)
        } else if self.descriptor().dpos_b10_a8_live_local() {
            a8::checked_run_root(expected_root)
        } else {
            a7::checked_run_root(expected_root)
        };
        if !checked_root
            || native_genesis_sha256 == [0; 32]
            || self.descriptor().native_genesis_sha() != Some(native_genesis_sha256)
        {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify_service(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
            Some(expected_root),
        )?;
        self.staking()
            .ok_or(LedgerError::PublicStateCorrupt)?
            .retained_interval_resources()
            .map_err(LedgerError::Staking)?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Fresh in-process B10 component permit. It authorizes the ordinary locked
    /// writer only in the exact public context; it grants no native engine run.
    pub fn authorize_dpos_b10_local(&mut self, raw: &[u8]) -> Result<()> {
        if !self.descriptor().dpos_b10_local() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_b10_selected(raw)
    }

    pub fn authorize_dpos_b10_owner_local(&mut self, raw: &[u8]) -> Result<()> {
        if !self.descriptor().dpos_b10_owner_local() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_b10_selected(raw)
    }

    pub fn authorize_dpos_b10_supply_vesting_local(&mut self, raw: &[u8]) -> Result<()> {
        if !self.descriptor().dpos_b10_supply_vesting_local() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_b10_selected(raw)
    }

    pub fn authorize_dpos_b10_conditional_local(&mut self, raw: &[u8]) -> Result<()> {
        if !self.descriptor().dpos_b10_conditional_local() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_b10_selected(raw)
    }

    pub fn authorize_dpos_b10_swap_local(&mut self, raw: &[u8]) -> Result<()> {
        if !self.descriptor().dpos_b10_swap_local() {
            return Err(LedgerError::Descriptor);
        }
        self.authorize_b10_selected(raw)
    }

    fn authorize_b10_selected(&mut self, raw: &[u8]) -> Result<()> {
        let authorization = LocalPndrAuthorization::verify_b10(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact ordinary B08 service permit, retaining current economics and limits.
    pub fn authorize_dpos_b08_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_b08_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact ordinary B07 service permit, retaining current economics and limits.
    pub fn authorize_dpos_b07_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_b07_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// B04's distinct exact permit, retaining authority-continuity economics.
    pub fn authorize_dpos_b04_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_b04_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact B06 local selection over unchanged current authority-continuity economics.
    pub fn authorize_dpos_b06_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_b06_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Independently pinned permission for a fresh fixed-four-member native
    /// reward-only network. It never permits client operations or CEC signing.
    pub fn authorize_dpos_p3_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if !self.descriptor().dpos_reward_only() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact fresh S07 swaps permit; historical profiles cannot select these actions.
    pub fn authorize_swaps_s08_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().swaps_s08_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }
    pub fn authorize_swaps_s18_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().swaps_s18_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }
    pub fn authorize_swaps_s09_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().swaps_s09_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }
    pub fn authorize_swaps_s07_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().swaps_s07_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact fresh S06 swaps permit; older profiles cannot select these actions.
    pub fn authorize_swaps_s06_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().swaps_s06_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact fresh S05 swaps permit; older profiles cannot select these actions.
    pub fn authorize_swaps_s05_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().swaps_s05_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact fresh S04 swaps permit; older profiles cannot select these actions.
    pub fn authorize_swaps_s04_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().swaps_s04_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact fresh S06 permit; older profiles cannot select these actions.
    pub fn authorize_dpos_s06_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_s06_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact fresh S12 shared-fee authority. Prior NAM/DPoS permits refuse.
    pub fn authorize_nam_s12_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if !self.descriptor().nam_s12_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact fresh S10 shared-fee authority. Prior NAM/DPoS permits refuse.
    pub fn authorize_nam_s10_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if !self.descriptor().nam_s10_local() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Independently pinned permission for a fresh fixed-four-member native
    /// financial network. Ordinary NAM, P3 and I5 permits cannot open it.
    pub fn authorize_dpos_p5_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if self.descriptor().staking_config().map(|c| c.local_profile)
            != Some(cec_core::pndr_s28_capacity::DposP5Local::identity())
        {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Distinct original P6 owner-network permission; P5 permits cannot open it.
    pub fn authorize_dpos_p6_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if !self.descriptor().dpos_owner_transfer() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact P7 share-only owner-network authority; earlier permits cannot open it.
    pub fn authorize_dpos_p7_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if !self.descriptor().dpos_commission_share() || self.descriptor().dpos_share_recovery() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact P11 existing-SHARE recovery authority; no earlier permit admits it.
    pub fn authorize_dpos_p11_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_share_recovery() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact P10 original-kit recovery owner-network authority; earlier permits cannot open it.
    pub fn authorize_dpos_p10_local(
        &mut self,
        raw: &[u8],
        native_genesis_sha256: Id,
    ) -> Result<()> {
        if !self.descriptor().dpos_reserve_recovery() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Exact P9 capture/realization owner-network authority; earlier permits cannot open it.
    pub fn authorize_dpos_p9_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if !self.descriptor().dpos_reserve_capture() || self.descriptor().dpos_reserve_recovery() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Separate owner-bound I5 local authority. An ordinary NAM permit cannot enter here.
    pub fn authorize_dpos_i5_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if self.descriptor().staking_config().map(|c| c.local_profile)
            != Some(cec_core::pndr_s28_capacity::DposI5Local::identity())
        {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }

    /// Install a checked, non-serializable permit on a freshly verified genesis
    /// ledger. Reopened writers receive this genesis ledger and replay their
    /// complete original signing history; they never reset history to opt in.
    pub fn authorize_pndr_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        if self.descriptor().dpos_enabled() {
            return Err(LedgerError::Descriptor);
        }
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }
}

impl LocalPndrAuthorization {
    fn verify_integrated(
        raw: &[u8],
        descriptor: &crate::NetworkDescriptor,
        config: Id,
        genesis: Id,
        height: u64,
        expected_root: &Path,
    ) -> Result<Self> {
        use cec_core::pndr_dpos_b10_p6_binding as selected;
        let manifest = cj::parse(raw, descriptor::MAX_DESCRIPTOR_BYTES)?;
        let owner_frontier = manifest["schema_version"]
            == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA;
        // Private owner-format selection and authenticated ledger codecs must
        // agree. A schema-only permit cannot reinterpret an A1/V1 context.
        if descriptor.dpos_b10_retained_local()
            && descriptor.dpos_b10_retained_frontier_local() != owner_frontier
        {
            return Err(LedgerError::Descriptor);
        }
        let current_synthetic = descriptor.dpos_b10_retained_local()
            && (manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
                || owner_frontier);
        let (schema, profile) = if descriptor.dpos_b10_retained_local() {
            (
                if owner_frontier {
                    cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
                } else if current_synthetic {
                    cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
                } else {
                    cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
                },
                if owner_frontier {
                    cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile()
                } else {
                    cec_core::pndr_dpos_b10_a1_binding::profile()
                },
            )
        } else if descriptor.dpos_b10_lifetime_local() {
            (
                cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA,
                cec_core::pndr_dpos_b10_p7_binding::profile(),
            )
        } else if descriptor.dpos_b10_integrated_local() {
            (selected::AUTHORIZATION_SCHEMA, selected::profile())
        } else {
            return Err(LedgerError::Descriptor);
        };
        // Canonicalization concerns only the separately selected operational root.
        // No descriptor/protocol identity contains this path.
        let canonical =
            std::fs::canonicalize(expected_root).map_err(|_| LedgerError::Descriptor)?;
        if !expected_root.is_absolute() || canonical != expected_root {
            return Err(LedgerError::Descriptor);
        }
        let root = canonical.to_str().ok_or(LedgerError::Descriptor)?;
        if descriptor.dpos_b10_retained_local() {
            let historical_root = [
                cec_core::pndr_dpos_b10_a1_binding::RUN_ROOT,
                cec_core::pndr_dpos_b10_a2_binding::RUN_ROOT,
                cec_core::pndr_dpos_b10_a3_binding::RUN_ROOT,
                cec_core::pndr_dpos_b10_a4_binding::RUN_ROOT,
                cec_core::pndr_dpos_b10_a5_binding::RUN_ROOT,
            ]
            .contains(&root);
            // A current capability cannot relabel historical custody in place;
            // the old schema cannot acquire a fresh independently selected root.
            if current_synthetic == historical_root
                || (current_synthetic && !retained_root_matches_owner_format(root, owner_frontier))
            {
                return Err(LedgerError::Descriptor);
            }
        }
        let mut required_fields = vec![
            "schema_version",
            "run_root",
            "local_profile_hex",
            "network_id_hex",
            "config_hash_hex",
            "genesis_hash_hex",
            "proof_profile_id_hex",
            "genesis_artifact_hex",
            "resource_policy_id_hex",
            "descriptor_id_hex",
            "owner_root",
            "owner_key_hex",
            "claimant_root",
            "claimant_key_hex",
            "nodes",
        ];
        if descriptor.dpos_b10_retained_local() {
            required_fields.extend(["engine_genesis_sha256", "execution"]);
            if current_synthetic {
                required_fields.push("capability");
            }
        }
        let m = cj::exact_fields(&manifest, &required_fields)?;
        if descriptor.dpos_b10_retained_local() {
            use cec_core::pndr_dpos_b10_a1_binding as a1;
            let expected = serde_json::json!({
                "max_native_height":a1::PRIMARY_MAX_HEIGHT,
                "max_fresh_work":a1::PRIMARY_MAX_FRESH_WORK,
                "max_originals":a1::PRIMARY_MAX_ORIGINALS,
                "max_admission_markers":a1::PRIMARY_MAX_ADMISSION_MARKERS,
                "work_seconds":a1::PRIMARY_WORK_SECONDS,
                "cleanup_seconds":a1::PRIMARY_CLEANUP_SECONDS
            });
            if current_synthetic {
                if m["capability"] != "inactive-synthetic-local-only" {
                    return Err(LedgerError::Descriptor);
                }
                validate_synthetic_execution(&m["execution"], expected_root, owner_frontier)?;
            } else if m["execution"] != expected {
                return Err(LedgerError::Descriptor);
            }
            if descriptor
                .native_genesis_sha()
                .is_none_or(|id| id == [0; 32])
                || Some(descriptor::hex_id(&m["engine_genesis_sha256"])?)
                    != descriptor.native_genesis_sha()
            {
                return Err(LedgerError::Descriptor);
            }
        }
        if height != 0
            || m["schema_version"] != schema
            || descriptor::text(&m["run_root"])? != root
            || descriptor::hex_id(&m["local_profile_hex"])? != profile
            || descriptor.members().len() != selected::MEMBERS
            || !descriptor.nam_genesis().partition().is_dpos()
            || !descriptor.staking_config().is_some_and(|c| {
                c.integrated_admission()
                    && c.local_profile == profile
                    && c.initial_height == selected::INITIAL_HEIGHT
                    && c.epoch_blocks() == selected::EPOCH_BLOCKS
            })
            || descriptor::hex_id(&m["network_id_hex"])? != descriptor.network_id()
            || descriptor::hex_id(&m["config_hash_hex"])? != config
            || descriptor::hex_id(&m["genesis_hash_hex"])? != genesis
            || descriptor::hex_id(&m["proof_profile_id_hex"])? != descriptor.profile_id()
            || descriptor::hex_id(&m["genesis_artifact_hex"])?
                != descriptor.nam_genesis().artifact_identity()
            || descriptor::hex_id(&m["resource_policy_id_hex"])? != descriptor.nam_context().policy
            || descriptor::hex_id(&m["descriptor_id_hex"])?
                != crate::descriptor_digest(descriptor.bytes())
            || descriptor::text(&m["owner_root"])? != format!("{root}/owner")
            || descriptor::text(&m["claimant_root"])? != format!("{root}/claimant")
        {
            return Err(LedgerError::Descriptor);
        }
        let owner = descriptor::hex_id(&m["owner_key_hex"])?;
        let claimant = descriptor::hex_id(&m["claimant_key_hex"])?;
        if owner == [0; 32] || claimant == [0; 32] || owner == claimant {
            return Err(LedgerError::Descriptor);
        }
        let nodes = m["nodes"]
            .as_array()
            .filter(|n| !n.is_empty() && n.len() <= selected::MEMBERS)
            .ok_or(LedgerError::Descriptor)?;
        let mut addresses = BTreeSet::new();
        for node in nodes {
            let row = cj::exact_fields(node, &["api_address"])?;
            if !addresses.insert(endpoint(&row["api_address"])?) {
                return Err(LedgerError::Descriptor);
            }
        }
        Self::checked(manifest)
    }

    fn verify_b10(
        raw: &[u8],
        descriptor: &crate::NetworkDescriptor,
        config: Id,
        genesis: Id,
        height: u64,
    ) -> Result<Self> {
        use cec_core::pndr_dpos_b10_binding as b10;
        use cec_core::pndr_dpos_b10_p2_binding as p2;
        use cec_core::pndr_dpos_b10_p3_binding as p3;
        let supply_vesting = descriptor.dpos_b10_supply_vesting_local();
        let owner = descriptor.dpos_b10_owner_caller();
        use cec_core::pndr_dpos_b10_p3_f1_binding as f1;
        use cec_core::pndr_dpos_b10_p4_binding as p4;
        let (schema, root, profile) = if descriptor.dpos_b10_swap_local() {
            use cec_core::pndr_dpos_b10_p5_binding as p5;
            (p5::AUTHORIZATION_SCHEMA, p5::RUN_ROOT, p5::profile())
        } else if descriptor.dpos_b10_conditional_local() {
            (p4::AUTHORIZATION_SCHEMA, p4::RUN_ROOT, p4::profile())
        } else if descriptor.dpos_b10_supply_vesting_f1_local() {
            (f1::AUTHORIZATION_SCHEMA, f1::RUN_ROOT, f1::profile())
        } else if supply_vesting {
            (p3::AUTHORIZATION_SCHEMA, p3::RUN_ROOT, p3::profile())
        } else if owner {
            (p2::AUTHORIZATION_SCHEMA, p2::RUN_ROOT, p2::profile())
        } else {
            (b10::AUTHORIZATION_SCHEMA, b10::RUN_ROOT, b10::profile())
        };
        let manifest = cj::parse(raw, descriptor::MAX_DESCRIPTOR_BYTES)?;
        let mut fields = vec![
            "schema_version",
            "run_root",
            "local_profile_hex",
            "network_id_hex",
            "config_hash_hex",
            "genesis_hash_hex",
            "proof_profile_id_hex",
            "genesis_artifact_hex",
            "resource_policy_id_hex",
            "descriptor_id_hex",
        ];
        if owner {
            fields.extend(["owner_root", "owner_key_hex", "nodes"]);
        }
        if descriptor.dpos_b10_swap_local() {
            fields.extend(["claimant_root", "claimant_key_hex"]);
        }
        let m = cj::exact_fields(&manifest, &fields)?;
        if !descriptor.admission_deadlines_enabled()
            || height != 0
            || m["schema_version"] != schema
            || descriptor::text(&m["run_root"])? != root
            || descriptor::hex_id(&m["local_profile_hex"])? != profile
            || descriptor.members().len() != b10::MEMBERS
            || !descriptor.nam_genesis().partition().is_dpos()
            || !descriptor.staking_config().is_some_and(|c| {
                c.local_profile == profile
                    && c.initial_height == b10::INITIAL_HEIGHT
                    && c.epoch_blocks() == b10::EPOCH_BLOCKS
            })
            || descriptor::hex_id(&m["network_id_hex"])? != descriptor.network_id()
            || descriptor::hex_id(&m["config_hash_hex"])? != config
            || descriptor::hex_id(&m["genesis_hash_hex"])? != genesis
            || descriptor::hex_id(&m["proof_profile_id_hex"])? != descriptor.profile_id()
            || descriptor::hex_id(&m["genesis_artifact_hex"])?
                != descriptor.nam_genesis().artifact_identity()
            || descriptor::hex_id(&m["resource_policy_id_hex"])? != descriptor.nam_context().policy
            || descriptor::hex_id(&m["descriptor_id_hex"])?
                != crate::descriptor_digest(descriptor.bytes())
        {
            return Err(LedgerError::Descriptor);
        }
        if owner
            && (descriptor::text(&m["owner_root"])? != format!("{root}/owner")
                || descriptor::hex_id(&m["owner_key_hex"])? == [0; 32])
        {
            return Err(LedgerError::Descriptor);
        }
        if descriptor.dpos_b10_swap_local()
            && (descriptor::text(&m["claimant_root"])? != format!("{root}/claimant")
                || descriptor::hex_id(&m["claimant_key_hex"])? == [0; 32]
                || descriptor::hex_id(&m["claimant_key_hex"])?
                    == descriptor::hex_id(&m["owner_key_hex"])?)
        {
            return Err(LedgerError::Descriptor);
        }
        if owner {
            // Advisory caller reads only these actual local API endpoints. A
            // route supplies no native finality, private signing or protection.
            let nodes = m["nodes"]
                .as_array()
                .filter(|nodes| !nodes.is_empty() && nodes.len() <= p2::MEMBERS)
                .ok_or(LedgerError::Descriptor)?;
            let mut addresses = BTreeSet::new();
            for node in nodes {
                let row = cj::exact_fields(node, &["api_address"])?;
                let address = endpoint(&row["api_address"])?;
                if !addresses.insert(address) {
                    return Err(LedgerError::Descriptor);
                }
            }
        }
        Self::checked(manifest)
    }

    fn verify(
        raw: &[u8],
        descriptor: &crate::NetworkDescriptor,
        config: Id,
        genesis: Id,
        native_genesis_sha256: Id,
        height: u64,
    ) -> Result<Self> {
        Self::verify_service(
            raw,
            descriptor,
            config,
            genesis,
            native_genesis_sha256,
            height,
            None,
        )
    }

    fn verify_service(
        raw: &[u8],
        descriptor: &crate::NetworkDescriptor,
        config: Id,
        genesis: Id,
        native_genesis_sha256: Id,
        height: u64,
        live_root: Option<&Path>,
    ) -> Result<Self> {
        let retained_live = live_root.is_some();
        let membership = descriptor.dpos_b10_live_membership_local();
        if retained_live != descriptor.dpos_b10_retained_live_local() {
            return Err(LedgerError::Descriptor);
        }
        let manifest = cj::parse(raw, descriptor::MAX_DESCRIPTOR_BYTES)?;
        let mut fields = vec![
            "schema_version",
            "run_id",
            "network_id_hex",
            "config_hash_hex",
            "genesis_hash_hex",
            "engine_genesis_sha256_hex",
            "proof_profile_id_hex",
            "genesis_artifact_hex",
            "resource_policy_id_hex",
            "descriptor_id_hex",
            "nodes",
        ];
        if descriptor.dpos_reward_only() || descriptor.dpos_native_financial() {
            fields.push("local_profile_hex");
        }
        if descriptor.dpos_native_financial() {
            fields.push("native_artifacts");
        }
        if retained_live {
            fields.extend([
                "run_root",
                "source_commit",
                "capability",
                "owner_root",
                "owner_key_hex",
                "execution",
            ]);
        } else if descriptor.nam_fee_local() {
            fields.push("optional_selection");
        }
        let s02_protected_owner = descriptor.dpos_s02_candidate() && manifest.get("pndr_binding").is_some();
        if s02_protected_owner
            || descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local()
            || (descriptor.nam_fee_local() && !retained_live)
            || descriptor.dpos_owner_transfer()
            || descriptor.dpos_commission_share()
            || descriptor.dpos_reserve_capture()
        {
            fields.push("pndr_binding");
        }
        // An independently selected B04 supplement changes only its local
        // writer allowance. Old permits still select their original envelope;
        // other profiles reject this field through the exact-field parser.
        if descriptor.dpos_b04_local()
            && manifest
                .get("local_capacity_extension_sha256_hex")
                .is_some()
        {
            fields.push("local_capacity_extension_sha256_hex");
            if descriptor::hex_id(&manifest["local_capacity_extension_sha256_hex"])? == [0; 32] {
                return Err(LedgerError::Descriptor);
            }
        }
        let m = cj::exact_fields(&manifest, &fields)?;
        let fixture_root = if let Some(root) = live_root {
            let source = descriptor::text(&m["source_commit"])?;
            if descriptor::text(&m["run_root"])? != root.to_str().ok_or(LedgerError::Descriptor)?
                || Path::new(descriptor::text(&m["owner_root"])?) != root.join("owner/account")
                || descriptor::hex_id(&m["owner_key_hex"])? == [0; 32]
                || source.len() != 40
                || source.bytes().all(|b| b == b'0')
                || !source
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || m["capability"] != a7::CAPABILITY
                || !descriptor
                    .staking_config()
                    .is_some_and(|s| s.retained_frontier() && s.epoch_blocks() == a7::EPOCH_BLOCKS)
            {
                return Err(LedgerError::Descriptor);
            }
            if s02_protected_owner {
                cec_core::pndr_dpos_s02_binding::verify(
                    &m["pndr_binding"],
                    root,
                    descriptor::hex_id(&m["owner_key_hex"])?,
                )
                .map_err(|_| LedgerError::Descriptor)?;
            }
            Some(root.to_path_buf())
        } else if descriptor.dpos_b08_local() {
            Some(std::path::PathBuf::from(
                cec_core::pndr_dpos_b08_binding::RUN_ROOT,
            ))
        } else if descriptor.dpos_b07_local() {
            Some(std::path::PathBuf::from(
                cec_core::pndr_dpos_b07_binding::RUN_ROOT,
            ))
        } else if descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local()
            || descriptor.dpos_s06_local()
            || descriptor.swaps_local()
        {
            // Shared worker parsing never converts a B06 selection into an S06 permit.
            if descriptor.dpos_s06_local()
                && (m["pndr_binding"]["schema_version"] == cec_core::pndr_dpos_b06_binding::SCHEMA
                    || m["pndr_binding"]["schema_version"]
                        == cec_core::pndr_dpos_b04_binding::SCHEMA)
            {
                return Err(LedgerError::Descriptor);
            }
            let binding = if descriptor.dpos_b04_local() {
                cec_core::pndr_dpos_b04_binding::verify(&m["pndr_binding"])
            } else if descriptor.dpos_b06_local() {
                cec_core::pndr_dpos_b06_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s18_local() {
                cec_core::pndr_swaps_s18_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s09_local() {
                cec_core::pndr_swaps_s09_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s08_local() {
                cec_core::pndr_swaps_s08_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s07_local() {
                cec_core::pndr_swaps_s07_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s06_local() {
                cec_core::pndr_swaps_s06_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s05_local() {
                cec_core::pndr_swaps_s05_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s04_local() {
                cec_core::pndr_swaps_s04_binding::verify(&m["pndr_binding"])
            } else {
                cec_core::pndr_dpos_s06_binding::verify(&m["pndr_binding"])
            }
            .map_err(|_| LedgerError::Descriptor)?;
            Some(
                binding.owners[0]
                    .endpoint_root
                    .parent()
                    .ok_or(LedgerError::Descriptor)?
                    .to_path_buf(),
            )
        } else {
            None
        };

        if descriptor.dpos_native_financial() {
            let mut role_fields = vec![
                "engine_sha256_hex",
                "guard_sha256_hex",
                "observer_sha256_hex",
            ];
            if retained_live {
                role_fields.push("node_sha256_hex");
            }
            let artifacts = cj::exact_fields(&m["native_artifacts"], &role_fields)?;
            for value in artifacts.values() {
                if descriptor::hex_id(value)? == [0; 32] {
                    return Err(LedgerError::Descriptor);
                }
            }
        }
        if descriptor.nam_fee_local() && !retained_live {
            if descriptor.swaps_s18_local() {
                cec_core::pndr_swaps_s18_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s09_local() {
                cec_core::pndr_swaps_s09_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s08_local() {
                cec_core::pndr_swaps_s08_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s07_local() {
                cec_core::pndr_swaps_s07_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s06_local() {
                cec_core::pndr_swaps_s06_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s05_local() {
                cec_core::pndr_swaps_s05_binding::verify(&m["pndr_binding"])
            } else if descriptor.swaps_s04_local() {
                cec_core::pndr_swaps_s04_binding::verify(&m["pndr_binding"])
            } else if descriptor.dpos_s06_local() {
                cec_core::pndr_dpos_s06_binding::verify(&m["pndr_binding"])
            } else if descriptor.nam_s12_local() {
                cec_core::pndr_nam_s12_binding::verify(&m["pndr_binding"])
            } else {
                cec_core::pndr_nam_s10_binding::verify(&m["pndr_binding"])
            }
            .map_err(|_| LedgerError::Descriptor)?;
            let selection =
                cj::exact_fields(&m["optional_selection"], &["max_public_bytes", "max_work"])?;
            let bytes = selection["max_public_bytes"]
                .as_u64()
                .ok_or(LedgerError::Descriptor)?;
            let work = crate::amount128(&selection["max_work"])?;
            if bytes == 0
                || work == 0
                || bytes > descriptor.resource_policy().max_public_bytes
                || work > descriptor.resource_policy().max_work
            {
                return Err(LedgerError::Descriptor);
            }
        }
        if descriptor.dpos_owner_transfer() {
            // Native and PNDR identities are different contracts. The outer
            // permit binds this genesis; original signed enrollment is checked
            // against these selected owners/roles by the normal owner opener.
            cec_core::pndr_p6_binding::verify(&m["pndr_binding"])
                .map_err(|_| LedgerError::Descriptor)?;
        }
        if descriptor.dpos_share_recovery() {
            cec_core::pndr_p11_binding::verify(&m["pndr_binding"])
                .map_err(|_| LedgerError::Descriptor)?;
        } else if descriptor.dpos_commission_share() {
            cec_core::pndr_p7_binding::verify(&m["pndr_binding"])
                .map_err(|_| LedgerError::Descriptor)?;
        }
        if descriptor.dpos_reserve_recovery() {
            cec_core::pndr_p10_binding::verify(&m["pndr_binding"])
                .map_err(|_| LedgerError::Descriptor)?;
        } else if descriptor.dpos_reserve_capture() {
            cec_core::pndr_p9_binding::verify(&m["pndr_binding"])
                .map_err(|_| LedgerError::Descriptor)?;
        }
        let run_id = descriptor::text(&m["run_id"])?;
        let correct_schema = if let Some(candidate) = descriptor.synthetic_candidate() {
            m["schema_version"] == candidate.authorization_schema()
                && descriptor::hex_id(&m["local_profile_hex"])? == candidate.profile()
        } else if membership {
            m["schema_version"] == a8::AUTHORIZATION_SCHEMA
                && descriptor::hex_id(&m["local_profile_hex"])? == a8::profile()
        } else if retained_live {
            m["schema_version"] == a7::AUTHORIZATION_SCHEMA
                && descriptor::hex_id(&m["local_profile_hex"])? == a7::profile()
        } else if descriptor.dpos_b08_local() {
            m["schema_version"] == cec_core::pndr_dpos_b08_binding::AUTHORIZATION_SCHEMA
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_dpos_b08_binding::profile()
        } else if descriptor.dpos_b07_local() {
            m["schema_version"] == cec_core::pndr_dpos_b07_binding::AUTHORIZATION_SCHEMA
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == crate::staking::authority_continuity_profile()
        } else if descriptor.dpos_b04_local() {
            m["schema_version"] == cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == crate::staking::authority_continuity_profile()
        } else if descriptor.dpos_b06_local() {
            m["schema_version"] == cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == crate::staking::authority_continuity_profile()
        } else if descriptor.swaps_s08_local() {
            m["schema_version"] == "cec-swaps-s08-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::SwapsS08Local::identity()
        } else if descriptor.swaps_s18_local() {
            m["schema_version"] == "cec-swaps-s18-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::SwapsS18Local::identity()
        } else if descriptor.swaps_s09_local() {
            m["schema_version"] == "cec-swaps-s09-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::SwapsS09Local::identity()
        } else if descriptor.swaps_s07_local() {
            m["schema_version"] == "cec-swaps-s07-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::SwapsS07Local::identity()
        } else if descriptor.swaps_s06_local() {
            m["schema_version"] == "cec-swaps-s06-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::SwapsS06Local::identity()
        } else if descriptor.swaps_s05_local() {
            m["schema_version"] == "cec-swaps-s05-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::SwapsS05Local::identity()
        } else if descriptor.swaps_s04_local() {
            m["schema_version"] == "cec-swaps-s04-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::SwapsS04Local::identity()
        } else if descriptor.dpos_s06_local() {
            use cec_core::pndr_wallet_installed_binding as installed;
            let schema = if m["pndr_binding"]["schema_version"] == installed::BINDING_SCHEMA {
                installed::verify_manifest(&serde_json::Value::Object(m.clone()))
                    .map_err(|_| LedgerError::Descriptor)?;
                installed::AUTHORIZATION_SCHEMA
            } else if m["pndr_binding"]["schema_version"] == cec_core::pndr_wallet_gui_s25_binding::SCHEMA {
                cec_core::pndr_wallet_gui_s25_binding::verify_manifest(&serde_json::Value::Object(
                    m.clone(),
                ))
                .map_err(|_| LedgerError::Descriptor)?;
                cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
            } else if let Some(route) = m["schema_version"]
                .as_str()
                .and_then(cec_core::pndr_wallet_w06_s09_binding::for_authorization)
            {
                cec_core::pndr_wallet_w06_s09_binding::verify_manifest(&serde_json::Value::Object(
                    m.clone(),
                ))
                .map_err(|_| LedgerError::Descriptor)?;
                route.authorization
            } else if cec_core::pndr_wallet_s10_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_w06_s06_r2_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_w06_s06_r2_binding::ROUTES
                    .iter()
                    .find(|r| m["pndr_binding"]["schema_version"] == r.schema)
                    .ok_or(LedgerError::Descriptor)?
                    .authorization
            } else if cec_core::pndr_wallet_w06_s06_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_w06_s10_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_w06_s10_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_s07r1_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_s07r1_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_s05b_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_gui_s11_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_s09_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_s08_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_s02_binding::verify(&m["pndr_binding"]).is_ok() {
                cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA
            } else if cec_core::pndr_wallet_s01b_binding::verify(&m["pndr_binding"]).is_ok() {
                "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
            } else if m["pndr_binding"]["schema_version"]
                == cec_core::pndr_dpos_s06_binding::GUI_S18_R1_BINDING_SCHEMA
            {
                cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
            } else {
                "cec-dpos-s06-local-network-authorization-v3"
            };
            m["schema_version"] == schema
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposS06Local::identity()
        } else if descriptor.nam_s12_local() {
            m["schema_version"] == "cec-nam-s12-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::NamS12Local::identity()
        } else if descriptor.nam_s10_local() {
            m["schema_version"] == "cec-nam-s10-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::NamS10Local::identity()
        } else if descriptor.dpos_share_recovery() {
            m["schema_version"] == "cec-dpos-s05-p11-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposP11Local::identity()
        } else if descriptor.dpos_reserve_recovery() {
            m["schema_version"] == "cec-dpos-s05-p10-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposP10Local::identity()
        } else if descriptor.dpos_reserve_capture() {
            m["schema_version"] == "cec-dpos-s05-p9-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposP9Local::identity()
        } else if descriptor.dpos_commission_share() {
            m["schema_version"] == "cec-dpos-s05-p7-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposP7Local::identity()
        } else if descriptor.dpos_owner_transfer() {
            m["schema_version"] == "cec-dpos-s05-p6-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposP6Local::identity()
        } else if descriptor.dpos_native_financial() {
            m["schema_version"] == "cec-dpos-s05-p5-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposP5Local::identity()
        } else if descriptor.dpos_reward_only() {
            m["schema_version"] == "cec-dpos-s05-p3-local-network-authorization-v1"
                && descriptor::hex_id(&m["local_profile_hex"])?
                    == cec_core::pndr_s28_capacity::DposP3Local::identity()
        } else if descriptor.dpos_enabled() {
            m["schema_version"] == "cec-dpos-i5-local-network-authorization-v1"
        } else {
            m["schema_version"] == "cec-nam-local-network-authorization-v1"
        };
        if !correct_schema
            || run_id.len() != 32
            || !run_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || height != 0
            || if descriptor.dpos_reward_only() || descriptor.dpos_native_financial() {
                descriptor.members().len() != cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
                    || !descriptor.nam_genesis().partition().is_dpos()
            } else if descriptor.dpos_enabled() {
                descriptor.members().len() != 1 || !descriptor.nam_genesis().partition().is_dpos()
            } else {
                !matches!(descriptor.members().len(), 4 | 9)
            }
            || descriptor::hex_id(&m["network_id_hex"])? != descriptor.network_id()
            || descriptor::hex_id(&m["config_hash_hex"])? != config
            || descriptor::hex_id(&m["genesis_hash_hex"])? != genesis
            || descriptor::hex_id(&m["engine_genesis_sha256_hex"])? != native_genesis_sha256
            || descriptor::hex_id(&m["proof_profile_id_hex"])? != descriptor.profile_id()
            || descriptor::hex_id(&m["genesis_artifact_hex"])?
                != descriptor.nam_genesis().artifact_identity()
            || descriptor::hex_id(&m["resource_policy_id_hex"])? != descriptor.nam_context().policy
            || descriptor::hex_id(&m["descriptor_id_hex"])?
                != crate::descriptor_digest(descriptor.bytes())
        {
            return Err(LedgerError::Descriptor);
        }
        let role_count = if membership {
            a8::ROLE_COUNT
        } else {
            descriptor.members().len()
        };
        let nodes = m["nodes"]
            .as_array()
            .filter(|n| n.len() == role_count)
            .ok_or(LedgerError::Descriptor)?;
        let selected_membership = descriptor.synthetic_membership();
        let mut addresses = BTreeSet::new();
        let mut engine_ids = BTreeSet::new();
        let mut config_paths = BTreeSet::new();
        let local_operator =
            retained_live || descriptor.dpos_b08_local() || descriptor.dpos_b07_local();
        let mut transport_ids = BTreeSet::new();
        let mut consensus = BTreeSet::new();
        let mut financial = BTreeSet::new();
        let mut entrant_financial = None;
        for (index, node) in nodes.iter().enumerate() {
            let member = descriptor.members().get(index);
            let mut fields = vec![
                "cec_public_key_hex",
                "comet_public_key_hex",
                "transport_peer_id",
                "engine_node_id",
                "api_address",
                "abci_address",
                "engine_rpc",
                "engine_p2p_address",
                "transport_address",
                "engine_config_path",
                "engine_config_sha256_hex",
            ];
            if !retained_live
                && (descriptor.dpos_reward_only() || descriptor.dpos_native_financial())
            {
                fields.extend(["pool_id_hex", "operator_public_key_hex", "initial_power"]);
            }
            if descriptor.dpos_b08_local() || descriptor.dpos_b07_local() {
                fields.extend(["financial_address", "financial_proxy_address"]);
            }
            let n = cj::exact_fields(node, &fields)?;
            if !retained_live
                && (descriptor.dpos_reward_only() || descriptor.dpos_native_financial())
            {
                let member = member.ok_or(LedgerError::Descriptor)?;
                let pool = descriptor
                    .nam_genesis()
                    .partition()
                    .pools()
                    .iter()
                    .find(|p| p.registration.consensus == member.comet_public_key)
                    .ok_or(LedgerError::Descriptor)?;
                if descriptor::hex_id(&n["pool_id_hex"])? != pool.registration.pool
                    || descriptor::hex_id(&n["operator_public_key_hex"])?
                        != pool.registration.operator
                    || n["initial_power"]
                        .as_u64()
                        .filter(|p| *p > 0)
                        .map(u128::from)
                        != Some(pool.power)
                    || !pool.selected
                {
                    return Err(LedgerError::Descriptor);
                }
            }
            let engine_id = descriptor::text(&n["engine_node_id"])?;
            let path = descriptor::text(&n["engine_config_path"])?;
            let cec_key = descriptor::hex_id(&n["cec_public_key_hex"])?;
            let native_key = descriptor::hex_id(&n["comet_public_key_hex"])?;
            let transport_id = descriptor::text(&n["transport_peer_id"])?;
            if let Some(member) = member {
                if cec_key != member.cec_public_key
                    || native_key != member.comet_public_key
                    || transport_id != member.transport_peer_id.to_string()
                {
                    return Err(LedgerError::Descriptor);
                }
            }
            if let Some(selected) = &selected_membership
                && index >= a8::FINANCIAL_SLOT
            {
                let expected = if index == a8::FINANCIAL_SLOT {
                    selected.entrant_consensus_key
                } else {
                    selected.successor_consensus_key
                };
                if cec_key != selected.financial_key || native_key != expected {
                    return Err(LedgerError::Descriptor);
                }
            }
            if membership {
                if cec_key == [0; 32]
                    || native_key == [0; 32]
                    || !transport_ids.insert(transport_id)
                    || !consensus.insert(native_key)
                    || !transport_id
                        .parse::<libp2p_identity::PeerId>()
                        .is_ok_and(|peer| peer.to_string() == transport_id)
                {
                    return Err(LedgerError::Descriptor);
                }
                if index <= a8::FINANCIAL_SLOT {
                    if !financial.insert(cec_key) {
                        return Err(LedgerError::Descriptor);
                    }
                    if index == a8::FINANCIAL_SLOT {
                        entrant_financial = Some(cec_key);
                    }
                } else if entrant_financial != Some(cec_key) {
                    return Err(LedgerError::Descriptor);
                }
            }
            let role = if membership {
                std::borrow::Cow::Borrowed(a8::role_home(index).ok_or(LedgerError::Descriptor)?)
            } else {
                std::borrow::Cow::Owned(format!("v{index}"))
            };
            if engine_id.len() != 40
                || !engine_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !engine_ids.insert(engine_id)
                || (local_operator
                    && Path::new(path)
                        != fixture_root
                            .as_ref()
                            .ok_or(LedgerError::Descriptor)?
                            .join(role.as_ref())
                            .join("engine/config/config.toml"))
                || (!local_operator
                    && fixture_root.as_ref().is_some_and(|root| {
                        !Path::new(path).starts_with(root.join("native/validators"))
                    }))
                || !Path::new(path).is_absolute()
                || Path::new(path).components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
                || !config_paths.insert(path)
            {
                return Err(LedgerError::Descriptor);
            }
            if descriptor::hex_id(&n["engine_config_sha256_hex"])? == [0; 32] && membership {
                return Err(LedgerError::Descriptor);
            }
            for name in [
                "api_address",
                "abci_address",
                "engine_rpc",
                "engine_p2p_address",
            ] {
                if !addresses.insert(endpoint(&n[name])?) {
                    return Err(LedgerError::Descriptor);
                }
            }
            if descriptor.dpos_b08_local() || descriptor.dpos_b07_local() {
                for name in ["financial_proxy_address"] {
                    if !addresses.insert(endpoint(&n[name])?) {
                        return Err(LedgerError::Descriptor);
                    }
                }
            }
            let transport = descriptor::text(&n["transport_address"])?;
            let parts = transport.split('/').collect::<Vec<_>>();
            let address = match parts.as_slice() {
                ["", "ip4", ip, "tcp", port] => format!("{ip}:{port}"),
                ["", "ip6", ip, "tcp", port] => format!("[{ip}]:{port}"),
                _ => return Err(LedgerError::Descriptor),
            };
            if (descriptor.dpos_b08_local() || descriptor.dpos_b07_local())
                && endpoint(&n["financial_address"])? != endpoint(&Value::String(address.clone()))?
            {
                return Err(LedgerError::Descriptor);
            }
            if !addresses.insert(endpoint(&Value::String(address))?) {
                return Err(LedgerError::Descriptor);
            }
        }
        if membership && !financial.is_disjoint(&consensus) {
            return Err(LedgerError::Descriptor);
        }
        Self::checked(manifest)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a7_execution_requires_exact_positive_bounds_and_a_live_clock() {
        let valid = serde_json::json!({
            "not_before_unix": 100,
            "expires_unix": 5000,
            "max_native_height": 200,
            "max_fresh_work": 3,
            "min_free_bytes": 64 * 1024 * 1024,
            "min_free_inodes": 1024,
        });
        let execution = super::RetainedLiveExecution::parse(&valid, false).unwrap();
        assert_eq!(execution.max_native_height(), Some(200));
        assert_eq!(execution.resource_floor(), (64 * 1024 * 1024, 1024));
        assert!(execution.check_at(99).is_err());
        assert!(execution.check_at(100).is_ok());
        assert!(execution.check_at(4999).is_ok());
        assert!(execution.check_at(5000).is_err());
        for field in valid.as_object().unwrap().keys() {
            let mut wrong = valid.clone();
            wrong[field] = serde_json::json!(0);
            assert!(
                super::RetainedLiveExecution::parse(&wrong, false).is_err(),
                "{field}"
            );
        }
        let mut wrong = valid;
        wrong["max_fresh_work"] = serde_json::json!(u64::MAX);
        assert!(super::RetainedLiveExecution::parse(&wrong, false).is_err());
    }

    #[test]
    fn s01_retained_execution_requires_only_exact_positive_resource_floors() {
        let execution = serde_json::json!({"min_free_bytes": 128, "min_free_inodes": 2});
        let permit = super::LocalPndrAuthorization::checked(serde_json::json!({
            "schema_version": cec_core::dpos_s01_candidate::AUTHORIZATION_SCHEMA,
            "execution": execution,
        }))
        .unwrap();
        let checked = permit.retained_live().unwrap();
        assert_eq!(checked.resource_floor(), (128, 2));
        assert!(checked.check_at(1).is_ok());
        assert!(checked.check_at(u64::MAX).is_ok());
        assert_eq!(permit.retained_execution_limit(), None);
        assert_eq!(permit.retained_fresh_work_limit(), None);
        assert!(permit.retained_owner_frontier_authorization().is_some());
        assert!(super::RetainedLiveExecution::parse(&execution, false).is_err());
        for (name, value) in [
            ("min_free_bytes", 0),
            ("min_free_inodes", 0),
            ("max_native_height", 800),
            ("max_fresh_work", 8),
            ("expires_unix", 800),
        ] {
            let mut wrong = execution.clone();
            wrong[name] = serde_json::json!(value);
            assert!(
                super::RetainedLiveExecution::parse(&wrong, true).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn inactive_synthetic_execution_narrows_live_limits_and_keeps_count_shape_exact() {
        let valid = serde_json::json!({"max_native_height":48,"max_fresh_work":2,
            "max_originals":12,"max_admission_markers":8,"work_seconds":1500,"cleanup_seconds":300});
        super::validate_synthetic_execution(
            &valid,
            Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT),
            true,
        )
        .unwrap();
        for field in [
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "work_seconds",
            "cleanup_seconds",
        ] {
            for value in [
                serde_json::json!(0),
                serde_json::json!(-1),
                serde_json::json!(u64::MAX),
                serde_json::json!("18446744073709551616"),
                serde_json::json!(null),
            ] {
                let mut wrong = valid.clone();
                wrong[field] = value;
                assert!(
                    super::validate_synthetic_execution(
                        &wrong,
                        Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT),
                        true
                    )
                    .is_err(),
                    "{field}"
                );
            }
        }
        let mut narrowed = valid.clone();
        narrowed["max_native_height"] = serde_json::json!(20);
        narrowed["max_fresh_work"] = serde_json::json!(1);
        super::validate_synthetic_execution(
            &narrowed,
            Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT),
            true,
        )
        .unwrap();
        for field in [
            "max_originals",
            "max_admission_markers",
            "work_seconds",
            "cleanup_seconds",
        ] {
            let mut lower_shape = valid.clone();
            lower_shape[field] = serde_json::json!(valid[field].as_u64().unwrap() - 1);
            assert!(
                super::validate_synthetic_execution(
                    &lower_shape,
                    Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT),
                    true
                )
                .is_err(),
                "{field} is a fixed shape assertion, not a lower runtime limit"
            );
        }
        let mut extra = valid;
        extra["public_activation"] = serde_json::json!(true);
        assert!(
            super::validate_synthetic_execution(
                &extra,
                Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT),
                true
            )
            .is_err()
        );
    }

    #[test]
    fn wide_execution_height_is_exact_root_and_v2_specific() {
        use cec_core::pndr_dpos_b10_a6_binding as selected;
        let mut value = serde_json::json!({"max_native_height":96,"max_fresh_work":2,
            "max_originals":12,"max_admission_markers":8,"work_seconds":1500,"cleanup_seconds":300});
        assert!(
            super::validate_synthetic_execution(
                &value,
                Path::new(selected::OWNER_FRONTIER_RUN_ROOT),
                true
            )
            .is_err()
        );
        assert!(
            super::validate_synthetic_execution(&value, Path::new(selected::RUN_ROOT), false)
                .is_err()
        );
        assert!(
            super::validate_synthetic_execution(&value, Path::new(selected::WIDE_RUN_ROOT), false)
                .is_err()
        );
        super::validate_synthetic_execution(&value, Path::new(selected::WIDE_RUN_ROOT), true)
            .unwrap();
        value["max_native_height"] = serde_json::json!(97);
        assert!(
            super::validate_synthetic_execution(&value, Path::new(selected::WIDE_RUN_ROOT), true)
                .is_err()
        );
        assert!(!super::retained_root_matches_owner_format(
            selected::WIDE_RUN_ROOT,
            false
        ));
    }

    #[test]
    fn enrollment_third_fresh_original_is_exact_root_and_v2_specific() {
        use cec_core::pndr_dpos_b10_a6_binding as selected;
        let mut value = serde_json::json!({"max_native_height":64,"max_fresh_work":3,
            "max_originals":12,"max_admission_markers":8,"work_seconds":1500,"cleanup_seconds":300});
        super::validate_synthetic_execution(&value, Path::new(selected::ENROLLMENT_RUN_ROOT), true)
            .unwrap();
        for root in [
            selected::OWNER_FRONTIER_RUN_ROOT,
            selected::WIDE_RUN_ROOT,
            "/tmp/other-fresh-v2-root",
        ] {
            assert!(super::validate_synthetic_execution(&value, Path::new(root), true).is_err());
        }
        assert!(
            super::validate_synthetic_execution(
                &value,
                Path::new(selected::ENROLLMENT_RUN_ROOT),
                false
            )
            .is_err()
        );
        assert!(!super::retained_root_matches_owner_format(
            selected::ENROLLMENT_RUN_ROOT,
            false
        ));
        value["max_fresh_work"] = serde_json::json!(4);
        assert!(
            super::validate_synthetic_execution(
                &value,
                Path::new(selected::ENROLLMENT_RUN_ROOT),
                true
            )
            .is_err()
        );
        value["max_fresh_work"] = serde_json::json!(3);
        value["max_native_height"] = serde_json::json!(65);
        assert!(
            super::validate_synthetic_execution(
                &value,
                Path::new(selected::ENROLLMENT_RUN_ROOT),
                true
            )
            .is_err()
        );
    }
    #[test]
    fn current_authority_root_preserves_used_frontier_and_has_no_extra_allowance() {
        use cec_core::pndr_dpos_b10_a6_binding as selected;
        assert!(selected::FIRST_RUN_ROOT.ends_with("/target-01"));
        assert!(selected::OWNER_FRONTIER_RUN_ROOT.ends_with("/target-02"));
        assert!(selected::CURRENT_AUTHORITY_RUN_ROOT.ends_with("/target-03"));
        assert!(selected::CURRENT_HISTORY_RUN_ROOT.ends_with("/target-04"));
        assert!(selected::CURRENT_REPLAY_RUN_ROOT.ends_with("/target-05"));
        assert!(selected::OWNER_HISTORY_RUN_ROOT.ends_with("/target-06"));
        for root in [
            selected::CURRENT_AUTHORITY_RUN_ROOT,
            selected::CURRENT_HISTORY_RUN_ROOT,
            selected::CURRENT_REPLAY_RUN_ROOT,
            selected::OWNER_HISTORY_RUN_ROOT,
        ] {
            assert!(!super::retained_root_matches_owner_format(root, false));
            assert!(super::retained_root_matches_owner_format(root, true));
            let mut value = serde_json::json!({"max_native_height":64,"max_fresh_work":2,
            "max_originals":12,"max_admission_markers":8,"work_seconds":1500,"cleanup_seconds":300});
            super::validate_synthetic_execution(&value, Path::new(root), true).unwrap();
            value["max_fresh_work"] = serde_json::json!(3);
            assert!(super::validate_synthetic_execution(&value, Path::new(root), true).is_err());
            value["max_fresh_work"] = serde_json::json!(2);
            value["max_native_height"] = serde_json::json!(65);
            assert!(super::validate_synthetic_execution(&value, Path::new(root), true).is_err());
        }
    }
    #[test]
    fn owner_frontier_cannot_relabel_used_v1_or_fall_back_at_fresh_v2_root() {
        use cec_core::pndr_dpos_b10_a6_binding as selected;
        assert!(!super::retained_root_matches_owner_format(
            selected::FIRST_RUN_ROOT,
            true
        ));
        assert!(super::retained_root_matches_owner_format(
            selected::RUN_ROOT,
            false
        ));
        assert!(super::retained_root_matches_owner_format(
            selected::OWNER_FRONTIER_RUN_ROOT,
            true
        ));
        assert!(!super::retained_root_matches_owner_format(
            selected::OWNER_FRONTIER_RUN_ROOT,
            false
        ));
        assert!(super::retained_root_matches_owner_format(
            "/tmp/fresh-explicit-v2-data-root",
            true
        ));
    }

    #[test]
    fn owner_frontier_pin_is_v2_only_and_binds_the_complete_canonical_manifest() {
        // DATA check of the accessor; executable full permit validation remains
        // the sole constructor outside this private unit-test module.
        let mut manifest = serde_json::json!({
            "schema_version":cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA,
            "execution":{"max_native_height":64}, "owner_key_hex":"owner",
            "network_id_hex":"network", "config_hash_hex":"config", "genesis_hash_hex":"genesis",
            "local_profile_hex":"profile", "nodes":[{"api_address":"127.0.0.1:1"}]
        });
        let pin = |manifest: &serde_json::Value| {
            super::LocalPndrAuthorization::checked(manifest.clone())
                .unwrap()
                .retained_owner_frontier_authorization()
        };
        let expected: cec_core::Id =
            sha2::Sha256::digest(cec_core::cj::encode(&manifest).unwrap()).into();
        assert_eq!(pin(&manifest), Some(expected));
        for field in [
            "owner_key_hex",
            "network_id_hex",
            "config_hash_hex",
            "genesis_hash_hex",
            "local_profile_hex",
            "nodes",
        ] {
            let mut changed = manifest.clone();
            changed[field] = serde_json::json!("changed");
            assert_ne!(pin(&changed), Some(expected), "{field}");
        }
        manifest["schema_version"] =
            serde_json::json!(cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA);
        assert_eq!(pin(&manifest), None);
        manifest["schema_version"] =
            serde_json::json!(cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA);
        assert_eq!(pin(&manifest), None);
    }

    use super::*;
    #[test]
    fn local_candidate_endpoints_are_concrete_loopback_only() {
        for raw in ["127.0.0.1:1", "[::1]:65535"] {
            assert!(endpoint(&Value::String(raw.into())).is_ok());
        }
        for raw in [
            "0.0.0.0:1",
            "127.0.0.1:0",
            "192.0.2.1:1",
            "localhost:1",
            "[::]:1",
        ] {
            assert!(endpoint(&Value::String(raw.into())).is_err());
        }
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use serde_json::json;
    fn candidate_descriptor(count: usize) -> crate::NetworkDescriptor {
        use cec_nam::{
            genesis,
            proof::Artifacts,
            registry::GenesisConfig,
            supply::{self, Allocation, Bootstrap, NativeSupply},
        };
        static ARTIFACTS: std::sync::OnceLock<Arc<Artifacts>> = std::sync::OnceLock::new();
        let artifacts = ARTIFACTS
            .get_or_init(|| Arc::new(Artifacts::derive().unwrap()))
            .clone();
        let authority = ed25519_dalek::SigningKey::from_bytes(&[91; 32])
            .verifying_key()
            .to_bytes();
        let bootstrap = Bootstrap {
            network: [9; 32],
            native_precision: 0,
            admission_key: authority,
        }
        .encode()
        .unwrap();
        let registry = supply::encode_registry(
            &NativeSupply {
                precision: 0,
                genesis_issued: supply::GENESIS_CEC,
                future_issued: 0,
                burned: 0,
                eligible_rewards: 0,
            },
            &[],
        )
        .unwrap();
        let mut owner = [0; 32];
        owner[0] = 1;
        let allocations = supply::encode_allocations(&[Allocation {
            asset: [0; 32],
            ordinal: 0,
            amount: supply::GENESIS_CEC as u64,
            owner: cec_nam::note::FieldBytes::new(owner).unwrap(),
        }])
        .unwrap();
        let policy = cec_nam::fees::ResourcePolicy {
            weights: cec_nam::fees::ResourceUsage {
                public_bytes: 1,
                decode_items: 1,
                monetary_proofs: 1,
                auth_signatures: 1,
                state_queries: 1,
                nullifier_writes: 1,
                output_appends: 1,
            },
            max_public_bytes: 1048576,
            max_work: 2000000,
        };
        let bytes = genesis::build(
            &GenesisConfig {
                bootstrap: &bootstrap,
                registry: &registry,
                allocations: &allocations,
            },
            artifacts.identity(),
            policy.id().unwrap(),
        )
        .unwrap();
        let genesis = genesis::Genesis::authenticate(
            &bytes,
            &genesis::Trust {
                artifact: genesis::artifact_identity(&bytes),
                proof: artifacts.identity(),
                policy: policy.id().unwrap(),
            },
        )
        .unwrap();
        let roster = (0..count).map(|i| {
            let cec = ed25519_dalek::SigningKey::from_bytes(&[1+i as u8;32]);
            let comet = ed25519_dalek::SigningKey::from_bytes(&[65+i as u8;32]);
            let peer = libp2p_identity::Keypair::generate_ed25519().public().to_peer_id();
            json!({"cec_public_key_hex":hex::encode(cec.verifying_key().as_bytes()),"comet_public_key_hex":hex::encode(comet.verifying_key().as_bytes()),"transport_peer_id":peer.to_string()})
        }).collect::<Vec<_>>();
        let bytes = cj::encode(&json!({"schema_version":"cec-network-nam-v1","genesis_artifact":hex::encode(genesis.artifact_identity()),
            "profile_id":hex::encode(artifacts.identity()),"roster":roster,
            "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
            "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":1048576,"max_work":"2000000"}})).unwrap();
        crate::NetworkDescriptor::parse_nam(
            &bytes,
            &genesis,
            artifacts,
            crate::descriptor_digest(&bytes),
        )
        .unwrap()
    }
    fn candidate_manifest(descriptor: &crate::NetworkDescriptor) -> Value {
        assert!(!descriptor.network_admission_allowed());
        let nodes = descriptor.members().iter().enumerate().map(|(i,m)| {
            let port = 40000 + i*5;
            json!({"cec_public_key_hex":hex::encode(m.cec_public_key), "comet_public_key_hex":hex::encode(m.comet_public_key),
                "transport_peer_id":m.transport_peer_id.to_string(), "engine_node_id":format!("{:040x}",i+1),
                "api_address":format!("127.0.0.1:{}",port), "abci_address":format!("127.0.0.1:{}",port+1),
                "engine_rpc":format!("127.0.0.1:{}",port+2), "engine_p2p_address":format!("127.0.0.1:{}",port+3),
                "transport_address":format!("/ip4/127.0.0.1/tcp/{}",port+4),
                "engine_config_path":format!("/public-test/config-{i}.toml"), "engine_config_sha256_hex":hex::encode([4;32])})
        }).collect::<Vec<_>>();
        json!({"schema_version":"cec-nam-local-network-authorization-v1", "run_id":"11".repeat(16),
            "network_id_hex":hex::encode(descriptor.network_id()), "config_hash_hex":hex::encode([1;32]),
            "genesis_hash_hex":hex::encode([2;32]), "engine_genesis_sha256_hex":hex::encode([3;32]),
            "proof_profile_id_hex":hex::encode(descriptor.profile_id()), "genesis_artifact_hex":hex::encode(descriptor.nam_genesis().artifact_identity()),
            "resource_policy_id_hex":hex::encode(descriptor.nam_context().policy), "descriptor_id_hex":hex::encode(crate::descriptor_digest(descriptor.bytes())),
            "nodes":nodes})
    }
    #[test]
    fn explicit_local_candidate_manifest_binds_every_admission_input() {
        for count in [4, 9] {
            let mut descriptor = candidate_descriptor(count);
            let bytes = descriptor.bytes().to_vec();
            let manifest = candidate_manifest(&descriptor);
            let verify = |m: &Value| {
                LocalPndrAuthorization::verify(
                    &cj::encode(m).unwrap(),
                    &descriptor,
                    [1; 32],
                    [2; 32],
                    [3; 32],
                    0,
                )
            };
            assert!(verify(&manifest).is_ok());
            for field in [
                "network_id_hex",
                "config_hash_hex",
                "genesis_hash_hex",
                "engine_genesis_sha256_hex",
                "proof_profile_id_hex",
                "genesis_artifact_hex",
                "resource_policy_id_hex",
                "descriptor_id_hex",
            ] {
                let mut wrong = manifest.clone();
                let mut substituted = descriptor::hex_id(&manifest[field]).unwrap();
                substituted[0] ^= 1;
                wrong[field] = json!(hex::encode(substituted));
                assert!(verify(&wrong).is_err(), "{field}");
            }
            for field in [
                "api_address",
                "abci_address",
                "engine_rpc",
                "engine_p2p_address",
            ] {
                let mut wrong = manifest.clone();
                wrong["nodes"][0][field] = json!("0.0.0.0:40000");
                assert!(verify(&wrong).is_err(), "{field}");
            }
            for field in [
                "cec_public_key_hex",
                "comet_public_key_hex",
                "transport_peer_id",
                "engine_node_id",
            ] {
                let mut wrong = manifest.clone();
                wrong["nodes"][0][field] = json!("wrong");
                assert!(verify(&wrong).is_err(), "{field}");
            }
            let mut wrong = manifest.clone();
            wrong["nodes"].as_array_mut().unwrap().pop();
            assert!(verify(&wrong).is_err());
            let mut wrong = manifest.clone();
            wrong["nodes"]
                .as_array_mut()
                .unwrap()
                .push(manifest["nodes"][0].clone());
            assert!(verify(&wrong).is_err());
            for field in [
                "cec_public_key_hex",
                "comet_public_key_hex",
                "transport_peer_id",
                "engine_node_id",
                "engine_config_path",
                "api_address",
                "abci_address",
                "engine_rpc",
                "engine_p2p_address",
                "transport_address",
            ] {
                let mut wrong = manifest.clone();
                wrong["nodes"][1][field] = manifest["nodes"][0][field].clone();
                assert!(verify(&wrong).is_err(), "duplicate {field}");
            }
            let mut wrong = manifest.clone();
            wrong["nodes"][0]["transport_address"] = json!("/ip4/192.0.2.1/tcp/40004");
            assert!(verify(&wrong).is_err());
            let permit = verify(&manifest).unwrap();
            descriptor.local_authorization = Some(Arc::new(permit));
            assert!(descriptor.network_admission_allowed());
            // Neither the bytes nor an unrelated parser acquire the in-memory permit.
            assert_eq!(descriptor.bytes(), bytes);
            assert!(
                !crate::NetworkDescriptor::parse_nam(
                    &bytes,
                    descriptor.nam_genesis(),
                    descriptor.nam_artifacts(),
                    crate::descriptor_digest(&bytes)
                )
                .unwrap()
                .network_admission_allowed()
            );
        }
    }
    #[test]
    fn otherwise_valid_unsupported_topologies_do_not_acquire_local_authority() {
        for count in [1, 3, 5, 8, 10, 16] {
            let descriptor = candidate_descriptor(count);
            let manifest = candidate_manifest(&descriptor);
            assert!(
                LocalPndrAuthorization::verify(
                    &cj::encode(&manifest).unwrap(),
                    &descriptor,
                    [1; 32],
                    [2; 32],
                    [3; 32],
                    0
                )
                .is_err(),
                "{count}"
            );
            assert!(!descriptor.network_admission_allowed());
        }
    }
}
