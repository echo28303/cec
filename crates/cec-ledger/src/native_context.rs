//! Exact native genesis binding, kept outside descriptor/configuration hashes.
//! Runtime pins come from checked bytes; full native validity is additionally
//! authenticated by the production observer loader and signed replay.
use crate::{Id, Ledger, LedgerError, Result as LedgerResult};
use cec_core::cj;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
/// Source-bound local settlement profile. This identity grants no public admission.
pub fn swap_core_profile() -> Id {
    cec_nam::digest(
        b"CEC-SWAPS/S03/native-core/v1",
        &[b"fixed-four;H+2;prior-committed-clock;S+F;no-public-admission"],
    )
}
pub const APP_STATE_SCHEMA: &str = "cec-engine-app-state-nam-v1";
#[derive(Clone, Copy, Debug)]
pub struct GenesisLimits {
    pub app_state_bytes: usize,
    pub descriptor_bytes: usize,
    pub genesis_bytes: usize,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GenesisError {
    #[error("ENGINE_GENESIS_ENCODING")]
    Encoding,
    #[error("ENGINE_GENESIS_LIMIT")]
    Limit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineAppState {
    pub network_descriptor: Vec<u8>,
    pub nam_genesis: Vec<u8>,
    pub config_hash: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Wrapper {
    schema_version: String,
    network_descriptor_hex: String,
    nam_genesis_hex: String,
    config_hash_hex: String,
}

pub fn decode_hex(encoded: &str, maximum: usize) -> Result<Vec<u8>, GenesisError> {
    if encoded.len() / 2 > maximum {
        return Err(GenesisError::Limit);
    }
    if !encoded.len().is_multiple_of(2)
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(GenesisError::Encoding);
    }
    hex::decode(encoded).map_err(|_| GenesisError::Encoding)
}

impl EngineAppState {
    /// Decode current wrapper syntax only. Complete authentication occurs in
    /// Ledger::initialize_nam with independently supplied InitializationTrust.
    pub fn decode(raw: &[u8], limits: GenesisLimits) -> Result<Self, GenesisError> {
        if raw.len() > limits.app_state_bytes {
            return Err(GenesisError::Limit);
        }
        let wrapper: Wrapper = serde_json::from_slice(raw).map_err(|_| GenesisError::Encoding)?;
        if wrapper.schema_version != APP_STATE_SCHEMA {
            return Err(GenesisError::Encoding);
        }
        let network_descriptor =
            decode_hex(&wrapper.network_descriptor_hex, limits.descriptor_bytes)?;
        let nam_genesis = decode_hex(&wrapper.nam_genesis_hex, limits.genesis_bytes)?;
        let config_hash = decode_hex(&wrapper.config_hash_hex, 32)?
            .try_into()
            .map_err(|_| GenesisError::Encoding)?;
        cj::parse(&network_descriptor, limits.descriptor_bytes)
            .map_err(|_| GenesisError::Encoding)?;
        Ok(Self {
            network_descriptor,
            nam_genesis,
            config_hash,
        })
    }

    /// Encoding does not replace `decode` and ledger validation at every reader.
    pub fn encode(&self) -> Result<Vec<u8>, GenesisError> {
        serde_json::to_vec(&Wrapper {
            schema_version: APP_STATE_SCHEMA.to_owned(),
            network_descriptor_hex: hex::encode(&self.network_descriptor),
            nam_genesis_hex: hex::encode(&self.nam_genesis),
            config_hash_hex: hex::encode(self.config_hash),
        })
        .map_err(|_| GenesisError::Encoding)
    }

    pub fn chain_id(&self) -> String {
        format!("cec0-{}", &hex::encode(self.config_hash)[..40])
    }
}

#[derive(Clone)]
pub struct NativeGenesisBinding {
    pub(crate) engine_sha256: Id,
    context: cec_core::wire::Context,
}
impl NativeGenesisBinding {
    pub fn verify_bytes(raw: &[u8], expected: Id, ledger: &Ledger) -> LedgerResult<Self> {
        if raw.len() > 64 * 1024 * 1024
            || expected == [0; 32]
            || <Id>::from(Sha256::digest(raw)) != expected
        {
            return Err(LedgerError::Genesis);
        }
        let native: serde_json::Value =
            serde_json::from_slice(raw).map_err(|_| LedgerError::Genesis)?;
        let app = serde_json::to_vec(&native["app_state"]).map_err(|_| LedgerError::Genesis)?;
        let app = EngineAppState::decode(
            &app,
            GenesisLimits {
                app_state_bytes: 64 * 1024 * 1024,
                descriptor_bytes: crate::descriptor::MAX_DESCRIPTOR_BYTES,
                genesis_bytes: cec_nam::genesis::MAX_ARTIFACT_BYTES,
            },
        )
        .map_err(|_| LedgerError::Genesis)?;
        if app.network_descriptor != ledger.descriptor().bytes()
            || app.nam_genesis != ledger.descriptor().nam_genesis().bytes()
            || app.config_hash != ledger.context().config
            || native["chain_id"] != ledger.chain_id()
        {
            return Err(LedgerError::Genesis);
        }
        Ok(Self {
            engine_sha256: expected,
            context: ledger.context(),
        })
    }
}
impl Ledger {
    /// Install only at genesis, following actual pinned observer loading. The
    /// existing startup/replay clone path preserves this external verifier pin.
    pub fn bind_native_genesis(&mut self, binding: NativeGenesisBinding) -> LedgerResult<()> {
        if self.height() != 0
            || self.context() != binding.context
            || self
                .descriptor()
                .native_genesis_sha()
                .is_some_and(|old| old != binding.engine_sha256)
        {
            return Err(LedgerError::Genesis);
        }
        std::sync::Arc::make_mut(&mut self.descriptor).native_genesis_sha =
            Some(binding.engine_sha256);
        Ok(())
    }
}
