//! One independently pinned B04 local-fact supplement. It changes neither the
//! signed B03 envelope nor global, byte, handover, monetary or clock limits.
use crate::{Error, Id, Result, cj, wire::Context};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "cec-dpos-b04-local-capacity-extension-v1";
pub const MAX_BYTES: usize = 8192;
pub const PRIOR_LOCAL_PAYMENTS: usize = 16;
pub const MAX_LOCAL_PAYMENTS: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedB04LocalCapacity {
    bytes: Vec<u8>,
    identity: Id,
    context: Context,
    genesis: Id,
    descriptor: Id,
    anchor_state: Id,
    anchor_block: Id,
    authenticated_header: Id,
    original_move: Id,
    original_candidate: Id,
}
fn id(value: &Value) -> Result<Id> {
    let text = value.as_str().ok_or(Error::Malformed)?;
    let bytes: Id = hex::decode(text)
        .map_err(|_| Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    if bytes == [0; 32] || hex::encode(bytes) != text {
        return Err(Error::InvalidAuthorization);
    }
    Ok(bytes)
}
impl VerifiedB04LocalCapacity {
    /// The expected digest must come from the independently checked B04 local
    /// authorization. A caller-provided digest alone is not effect authority.
    pub fn verify(raw: &[u8], expected: Id) -> Result<Self> {
        let identity: Id = Sha256::digest(raw).into();
        if expected == [0; 32] || identity != expected {
            return Err(Error::InvalidAuthorization);
        }
        let value = cj::parse(raw, MAX_BYTES)?;
        let m = cj::exact_fields(
            &value,
            &[
                "schema_version",
                "run_root",
                "owner_decision_sha256_hex",
                "network_id_hex",
                "config_hash_hex",
                "profile_id_hex",
                "genesis_hash_hex",
                "descriptor_id_hex",
                "anchor_height",
                "anchor_state_hash_hex",
                "anchor_block_hash_hex",
                "authenticated_header_height",
                "authenticated_header_hash_hex",
                "original_move_tx_hex",
                "original_move_candidate_sha256_hex",
                "prior_local_payments",
                "max_local_payments",
                "max_global_payments",
                "max_handovers",
            ],
        )?;
        if m["schema_version"] != SCHEMA
            || m["run_root"] != crate::pndr_dpos_b04_binding::RUN_ROOT
            || m["anchor_height"] != 9
            || m["authenticated_header_height"] != 10
            || m["prior_local_payments"] != PRIOR_LOCAL_PAYMENTS
            || m["max_local_payments"] != MAX_LOCAL_PAYMENTS
            || m["max_global_payments"] != crate::handover::Capacity::DposB03Local.max_payments()
            || m["max_handovers"] != crate::handover::Capacity::DposB03Local.max_transitions()
        {
            return Err(Error::InvalidAuthorization);
        }
        id(&m["owner_decision_sha256_hex"])?;
        Ok(Self {
            bytes: raw.to_vec(),
            identity,
            context: Context {
                network: id(&m["network_id_hex"])?,
                config: id(&m["config_hash_hex"])?,
                profile: id(&m["profile_id_hex"])?,
            },
            genesis: id(&m["genesis_hash_hex"])?,
            descriptor: id(&m["descriptor_id_hex"])?,
            anchor_state: id(&m["anchor_state_hash_hex"])?,
            anchor_block: id(&m["anchor_block_hash_hex"])?,
            authenticated_header: id(&m["authenticated_header_hash_hex"])?,
            original_move: id(&m["original_move_tx_hex"])?,
            original_candidate: id(&m["original_move_candidate_sha256_hex"])?,
        })
    }
    pub fn identity(&self) -> Id {
        self.identity
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn context(&self) -> Context {
        self.context
    }
    pub fn genesis(&self) -> Id {
        self.genesis
    }
    pub fn descriptor(&self) -> Id {
        self.descriptor
    }
    pub fn anchor_height(&self) -> u64 {
        9
    }
    pub fn anchor_state(&self) -> Id {
        self.anchor_state
    }
    pub fn anchor_block(&self) -> Id {
        self.anchor_block
    }
    pub fn authenticated_header(&self) -> Id {
        self.authenticated_header
    }
    pub fn original_move(&self) -> Id {
        self.original_move
    }
    pub fn local_payment_limit(&self) -> usize {
        MAX_LOCAL_PAYMENTS
    }
    pub fn check_candidate(&self, raw: &[u8]) -> Result<()> {
        let candidate =
            cec_nam::operation::Candidate::decode(raw).map_err(|_| Error::InvalidAuthorization)?;
        let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind else {
            return Err(Error::InvalidAuthorization);
        };
        let statement =
            cec_nam::dpos::Statement::decode(statement).map_err(|_| Error::InvalidAuthorization)?;
        if statement.action != cec_nam::dpos::Action::RequestMove
            || candidate
                .identity()
                .map_err(|_| Error::InvalidAuthorization)?
                != self.original_move
            || <Id>::from(Sha256::digest(raw)) != self.original_candidate
        {
            return Err(Error::InvalidAuthorization);
        }
        Ok(())
    }
}

#[cfg(test)]
fn test_value(context: Context, genesis: Id) -> Value {
    serde_json::json!({
        "schema_version":SCHEMA,"run_root":crate::pndr_dpos_b04_binding::RUN_ROOT,
        "owner_decision_sha256_hex":hex::encode([9;32]),
        "network_id_hex":hex::encode(context.network),"config_hash_hex":hex::encode(context.config),
        "profile_id_hex":hex::encode(context.profile),"genesis_hash_hex":hex::encode(genesis),
        "descriptor_id_hex":hex::encode([5;32]),"anchor_height":9,
        "anchor_state_hash_hex":hex::encode([6;32]),"anchor_block_hash_hex":hex::encode([7;32]),
        "authenticated_header_height":10,"authenticated_header_hash_hex":hex::encode([8;32]),
        "original_move_tx_hex":hex::encode([10;32]),"original_move_candidate_sha256_hex":hex::encode([11;32]),
        "prior_local_payments":16,"max_local_payments":20,"max_global_payments":512,"max_handovers":8,
    })
}
#[cfg(test)]
pub(crate) fn test_extension(context: Context, genesis: Id) -> VerifiedB04LocalCapacity {
    let raw = cj::encode(&test_value(context, genesis)).unwrap();
    VerifiedB04LocalCapacity::verify(&raw, Sha256::digest(&raw).into()).unwrap()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b04_capacity_supplement_requires_exact_pin_route_and_unchanged_global_bounds() {
        let value = test_value(
            Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            [4; 32],
        );
        let raw = cj::encode(&value).unwrap();
        let expected = Sha256::digest(&raw).into();
        let selected = VerifiedB04LocalCapacity::verify(&raw, expected).unwrap();
        assert_eq!(selected.local_payment_limit(), 20);
        assert!(VerifiedB04LocalCapacity::verify(&raw, [1; 32]).is_err());
        for (key, replacement) in [
            (
                "run_root",
                serde_json::json!(crate::pndr_dpos_b06_binding::RUN_ROOT),
            ),
            (
                "run_root",
                serde_json::json!(format!("{}/.", crate::pndr_dpos_b04_binding::RUN_ROOT)),
            ),
            ("anchor_height", serde_json::json!(10)),
            ("authenticated_header_height", serde_json::json!(11)),
            ("prior_local_payments", serde_json::json!(20)),
            ("max_local_payments", serde_json::json!(21)),
            ("max_global_payments", serde_json::json!(640)),
            ("max_handovers", serde_json::json!(9)),
            (
                "owner_decision_sha256_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
        ] {
            let mut wrong = value.clone();
            wrong[key] = replacement;
            let bytes = cj::encode(&wrong).unwrap();
            assert!(
                VerifiedB04LocalCapacity::verify(&bytes, Sha256::digest(&bytes).into()).is_err(),
                "{key}"
            );
        }
        let mut extra = value;
        extra["allow_current"] = serde_json::json!(true);
        let bytes = cj::encode(&extra).unwrap();
        assert!(VerifiedB04LocalCapacity::verify(&bytes, Sha256::digest(&bytes).into()).is_err());
        assert_eq!(
            crate::handover::Capacity::DposB03Local.max_local_payments(),
            16
        );
    }
}
