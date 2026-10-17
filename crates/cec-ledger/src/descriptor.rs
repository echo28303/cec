//! The exact document 05 identity descriptor. No local routing or timing fields.
use crate::{LedgerError, Result};
use cec_core::{
    Id,
    certificate::{Certificate, Roster},
    cj,
    wire::hash,
};
use cec_crypto::{PAYMENT_BYTES, reference_profile_id};
use libp2p_identity::PeerId;
use serde_json::Value;
use std::{collections::BTreeSet, str::FromStr};

/// Startup input budget, not a new consensus parameter or alternate circuit.
pub const MAX_DESCRIPTOR_BYTES: usize = 1024 * 1024;
/// Explicit consensus amendment. Included in boot, genesis and config hashes.
pub const RECOVERY_CONTRACT: &str = "cec-safe-contention-recovery-v1";
/// Historical capacity rules remain bound to existing descriptor bytes.
pub const LEGACY_SWAP_CONTRACT: &str = "cec-frozen-native-swaps-v1";
pub const SWAP_CONTRACT: &str = "cec-frozen-native-swaps-v1.1";
pub const RECOVERY_V2_CONTRACT: &str = "cec-recovery-convergence-v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Cec,
    BftControl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_transaction_bytes: usize,
    /// Payload size, excluding the frame's four-byte length prefix.
    pub max_frame_bytes: usize,
    /// Sum of the exact ABCI transaction byte lengths, including CEC framing.
    pub max_checkpoint_bytes: usize,
    pub max_checkpoint_transactions: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterMember {
    pub cec_public_key: Id,
    pub comet_public_key: Id,
    pub transport_peer_id: PeerId,
}

#[derive(Clone, Debug)]
pub struct NetworkDescriptor {
    raw: Vec<u8>,
    network_id: Id,
    boot_id: Id,
    profile_id: Id,
    pndr_evaluation: bool,
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) local_authorization:
        Option<std::sync::Arc<crate::local_authorization::LocalPndrAuthorization>>,
    mode: Mode,
    recovery_enabled: bool,
    recovery_v2_enabled: bool,
    swaps_enabled: bool,
    swap_capacity_protected: bool,
    swap_fee_policy_id: Option<Id>,
    fee: u64,
    limits: Limits,
    roster: Roster,
    members: Vec<RosterMember>,
}

pub(crate) fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or(LedgerError::Descriptor)
}
pub(crate) fn hex_id(v: &Value) -> Result<Id> {
    let s = text(v)?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LedgerError::Descriptor);
    }
    hex::decode(s)
        .map_err(|_| LedgerError::Descriptor)?
        .try_into()
        .map_err(|_| LedgerError::Descriptor)
}
fn positive(v: &Value) -> Result<usize> {
    let n = v
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or(LedgerError::Descriptor)?;
    usize::try_from(n).map_err(|_| LedgerError::ResourceLimit)
}

impl NetworkDescriptor {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        Self::parse_selected(raw, false)
    }
    /// Explicit offline evaluation only. Disk bytes and compilation alone never
    /// authorize network admission or a transition of an existing network.
    #[cfg(feature = "pndr-ledger-candidate")]
    pub fn parse_pndr_evaluation(raw: &[u8]) -> Result<Self> {
        Self::parse_selected(raw, true)
    }
    fn parse_selected(raw: &[u8], pndr_evaluation: bool) -> Result<Self> {
        let v = cj::parse(raw, MAX_DESCRIPTOR_BYTES)?;
        if pndr_evaluation && v["schema_version"] != "cec-network-descriptor-pndr-public-v1" {
            return Err(LedgerError::Descriptor);
        }
        let recovery_enabled = v["schema_version"] == "cec-network-descriptor-v1";
        let swaps_enabled = v["schema_version"] == "cec-network-descriptor-v3";
        let recovery_v2_enabled =
            v["schema_version"] == "cec-network-descriptor-v2" || swaps_enabled;
        let mut fields = vec![
            "schema_version",
            "protocol_version",
            "epoch",
            "network_nonce_hex",
            "mode",
            "profile_id_hex",
            "roster",
            "fixed_fee_atomic",
            "consensus_limits",
        ];
        if pndr_evaluation {
            fields.push("base_profile_id_hex");
        }
        if recovery_enabled || recovery_v2_enabled {
            fields.push("recovery_contract");
        }
        if swaps_enabled {
            fields.extend(["swap_contract", "swap_fee_policy_id_hex"]);
        }
        let m = cj::exact_fields(&v, &fields)?;
        if (!recovery_enabled
            && !recovery_v2_enabled
            && !pndr_evaluation
            && m["schema_version"] != "cec-network-descriptor-v0")
            || m["protocol_version"] != 0
            || m["epoch"] != 0
            || (recovery_enabled && m["recovery_contract"] != RECOVERY_CONTRACT)
            || (recovery_v2_enabled && m["recovery_contract"] != RECOVERY_V2_CONTRACT)
        {
            return Err(LedgerError::Descriptor);
        }
        if swaps_enabled
            && m["swap_contract"] != SWAP_CONTRACT
            && m["swap_contract"] != LEGACY_SWAP_CONTRACT
        {
            return Err(LedgerError::Descriptor);
        }
        let swap_capacity_protected = swaps_enabled && m["swap_contract"] == SWAP_CONTRACT;
        let swap_fee_policy_id = if swaps_enabled {
            Some(hex_id(&m["swap_fee_policy_id_hex"])?)
        } else {
            None
        };
        let nonce = hex_id(&m["network_nonce_hex"])?;
        let profile_id = hex_id(&m["profile_id_hex"])?;
        if pndr_evaluation {
            #[cfg(feature = "pndr-ledger-candidate")]
            if profile_id != cec_crypto::pndr_public::descriptor_id()
                || hex_id(&m["base_profile_id_hex"])? != reference_profile_id()
            {
                return Err(LedgerError::Profile);
            }
            #[cfg(not(feature = "pndr-ledger-candidate"))]
            return Err(LedgerError::Profile);
        } else if profile_id != reference_profile_id() {
            return Err(LedgerError::Profile);
        }
        let mode = match text(&m["mode"])? {
            "cec" => Mode::Cec,
            "bft-control" => Mode::BftControl,
            _ => return Err(LedgerError::Descriptor),
        };
        if (recovery_enabled || recovery_v2_enabled || pndr_evaluation) && mode != Mode::Cec {
            return Err(LedgerError::Descriptor);
        }
        let fee = cj::decimal_amount(text(&m["fixed_fee_atomic"])?, i64::MAX as u64)?;
        let mut keys = BTreeSet::new();
        let mut peers = BTreeSet::new();
        let members = m["roster"]
            .as_array()
            .ok_or(LedgerError::Descriptor)?
            .iter()
            .map(|v| {
                let r = cj::exact_fields(
                    v,
                    &[
                        "cec_public_key_hex",
                        "comet_public_key_hex",
                        "transport_peer_id",
                    ],
                )?;
                let cec_public_key = hex_id(&r["cec_public_key_hex"])?;
                let comet_public_key = hex_id(&r["comet_public_key_hex"])?;
                if !keys.insert(cec_public_key) || !keys.insert(comet_public_key) {
                    return Err(LedgerError::Descriptor);
                }
                let peer_text = text(&r["transport_peer_id"])?;
                let transport_peer_id =
                    PeerId::from_str(peer_text).map_err(|_| LedgerError::Descriptor)?;
                if transport_peer_id.to_string() != peer_text || !peers.insert(transport_peer_id) {
                    return Err(LedgerError::Descriptor);
                }
                Ok(RosterMember {
                    cec_public_key,
                    comet_public_key,
                    transport_peer_id,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let roster =
            Roster::from_keys(&members.iter().map(|r| r.cec_public_key).collect::<Vec<_>>())?;
        Roster::from_keys(
            &members
                .iter()
                .map(|r| r.comet_public_key)
                .collect::<Vec<_>>(),
        )?;
        let l = cj::exact_fields(
            &m["consensus_limits"],
            &[
                "max_transaction_bytes",
                "max_frame_bytes",
                "max_checkpoint_bytes",
                "max_checkpoint_transactions",
            ],
        )?;
        let limits = Limits {
            max_transaction_bytes: positive(&l["max_transaction_bytes"])?,
            max_frame_bytes: positive(&l["max_frame_bytes"])?,
            max_checkpoint_bytes: positive(&l["max_checkpoint_bytes"])?,
            max_checkpoint_transactions: positive(&l["max_checkpoint_transactions"])?,
        };
        let payment_bytes = {
            #[cfg(feature = "pndr-ledger-candidate")]
            {
                if pndr_evaluation {
                    cec_crypto::pndr_public::T_LEN
                } else {
                    PAYMENT_BYTES
                }
            }
            #[cfg(not(feature = "pndr-ledger-candidate"))]
            {
                PAYMENT_BYTES
            }
        };
        if pndr_evaluation
            && (limits.max_transaction_bytes != payment_bytes
                || limits.max_frame_bytes > 65536
                || limits.max_checkpoint_bytes > 16 * 1024 * 1024
                || limits.max_checkpoint_transactions > 1024)
        {
            return Err(LedgerError::Descriptor);
        }
        let max_receipt = payment_bytes
            .checked_add(
                Certificate::max_size(&roster)?
                    .checked_mul(2)
                    .ok_or(LedgerError::Arithmetic)?,
            )
            .and_then(|n| n.checked_add(12))
            .ok_or(LedgerError::Arithmetic)?;
        let min_entry = if mode == Mode::Cec {
            max_receipt
        } else {
            payment_bytes
        }
        .checked_add(4)
        .ok_or(LedgerError::Arithmetic)?;
        if limits.max_transaction_bytes < payment_bytes
            || limits.max_frame_bytes
                < max_receipt.checked_add(83).ok_or(LedgerError::Arithmetic)?
            || limits.max_checkpoint_bytes < min_entry
            || limits.max_transaction_bytes > u32::MAX as usize
            || limits.max_frame_bytes > u32::MAX as usize
            || limits.max_checkpoint_bytes > u32::MAX as usize
            || limits.max_checkpoint_transactions > u32::MAX as usize
        {
            return Err(LedgerError::Descriptor);
        }
        if recovery_v2_enabled {
            let recovery_entry =
                cec_core::recovery_v2::max_resolve_entry_bytes(&roster, PAYMENT_BYTES)?
                    .max(cec_core::recovery_v2::max_seal_entry_bytes(PAYMENT_BYTES)?);
            // Reserve the existing authenticated peer request framing too. API
            // transport applies its separately derived base64 response budget.
            let framed = recovery_entry
                .checked_add(256)
                .ok_or(LedgerError::Arithmetic)?;
            if framed > limits.max_frame_bytes
                || recovery_entry > limits.max_checkpoint_bytes
                || limits.max_checkpoint_bytes > 16 * 1024 * 1024
                || limits.max_checkpoint_transactions > 1024
                || framed > 32 * 1024 * 1024
                || framed > 64 * 1024 * 1024
            {
                return Err(LedgerError::Descriptor);
            }
        }
        if swaps_enabled
            && (limits.max_checkpoint_bytes < cec_crypto::swap::SWAP_LOCK_BYTES + 32
                || limits.max_frame_bytes < cec_crypto::swap::SWAP_LOCK_BYTES + 256)
        {
            return Err(LedgerError::Descriptor);
        }
        Ok(Self {
            raw: raw.to_vec(),
            network_id: hash("NETWORK", &[&nonce])?,
            boot_id: hash("BOOT", &[raw])?,
            profile_id,
            pndr_evaluation,
            #[cfg(feature = "pndr-local-network-candidate")]
            local_authorization: None,
            mode,
            recovery_enabled,
            recovery_v2_enabled,
            swaps_enabled,
            swap_capacity_protected,
            swap_fee_policy_id,
            fee,
            limits,
            roster,
            members,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn network_id(&self) -> Id {
        self.network_id
    }
    pub fn boot_id(&self) -> Id {
        self.boot_id
    }
    pub fn profile_id(&self) -> Id {
        self.profile_id
    }
    pub fn is_pndr_public_candidate(&self) -> bool {
        self.pndr_evaluation
    }
    pub fn network_admission_allowed(&self) -> bool {
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.pndr_evaluation && self.local_authorization.is_some() {
            return true;
        }
        !self.pndr_evaluation
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn local_pndr_authorization(
        &self,
    ) -> Option<&crate::local_authorization::LocalPndrAuthorization> {
        self.local_authorization.as_deref()
    }
    pub fn base_profile_id(&self) -> Id {
        reference_profile_id()
    }
    pub fn payment_bytes(&self) -> usize {
        #[cfg(feature = "pndr-ledger-candidate")]
        if self.pndr_evaluation {
            return cec_crypto::pndr_public::T_LEN;
        }
        PAYMENT_BYTES
    }
    pub fn payment_id(&self, bytes: &[u8]) -> Result<Id> {
        if bytes.len() != self.payment_bytes() {
            return Err(cec_core::Error::InvalidState.into());
        }
        #[cfg(feature = "pndr-ledger-candidate")]
        if self.pndr_evaluation {
            cec_crypto::pndr_public::parse(bytes).map_err(|_| LedgerError::PublicStateCorrupt)?;
            return Ok(cec_crypto::pndr_public::transaction_id(bytes));
        }
        Ok(hash("TX-ID", &[bytes])?)
    }
    pub fn payment_profile(&self) -> cec_crypto::PaymentProfile {
        #[cfg(feature = "pndr-ledger-candidate")]
        if self.pndr_evaluation {
            return cec_crypto::PaymentProfile::PndrPublic;
        }
        cec_crypto::PaymentProfile::Legacy
    }
    pub fn receipt_profile(&self) -> cec_core::certificate::ReceiptProfile {
        #[cfg(feature = "pndr-ledger-candidate")]
        if self.pndr_evaluation {
            return cec_core::certificate::ReceiptProfile::PndrPublic;
        }
        cec_core::certificate::ReceiptProfile::Legacy
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn recovery_enabled(&self) -> bool {
        self.recovery_enabled
    }
    pub fn recovery_v2_enabled(&self) -> bool {
        self.recovery_v2_enabled
    }
    pub fn swaps_enabled(&self) -> bool {
        self.swaps_enabled
    }
    /// v1.1 protects ordinary settlement headroom from every new swap lock.
    pub fn swap_capacity_protected(&self) -> bool {
        self.swap_capacity_protected
    }
    pub fn swap_fee_policy_id(&self) -> Option<Id> {
        self.swap_fee_policy_id
    }
    pub fn fee(&self) -> u64 {
        self.fee
    }
    pub fn limits(&self) -> Limits {
        self.limits
    }
    pub fn roster(&self) -> &Roster {
        &self.roster
    }
    pub fn members(&self) -> &[RosterMember] {
        &self.members
    }
}
