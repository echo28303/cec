//! Exact CEC identity bytes inside the native engine's JSON genesis wrapper.
//!
//! Decoding checks encoding and the supplied profile identity; it does not
//! establish monetary/genesis validity. The ledger must verify the decoded
//! descriptors and native bundles and match the advertised configuration hash.

use cec_core::{Id, cj};
use cec_crypto::{NativeCrypto, ProfileArtifacts, reference_profile_id};
use cec_ledger::Ledger;
use prost::Message;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ffi::OsStr, path::Path, sync::Arc};
use tendermint_proto::v0_38::{abci::RequestInitChain, crypto::public_key::Sum};

use crate::native::{NativeError, NativeProcess};

pub const APP_STATE_SCHEMA: &str = "cec-engine-app-state-v0";
pub const MAX_APPLICATION_FRAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct GenesisLimits {
    pub app_state_bytes: usize,
    pub descriptor_bytes: usize,
    pub metadata_bytes: usize,
    pub bundle_bytes: usize,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GenesisError {
    #[error("ENGINE_GENESIS_ENCODING")]
    Encoding,
    #[error("ENGINE_GENESIS_LIMIT")]
    Limit,
    #[error("ENGINE_GENESIS_PROFILE")]
    Profile,
}

#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error(transparent)]
    Wrapper(#[from] GenesisError),
    #[error(transparent)]
    Ledger(#[from] cec_ledger::LedgerError),
    #[error(transparent)]
    Crypto(#[from] cec_crypto::CryptoError),
    #[error("ENGINE_GENESIS_CONTRACT_MISMATCH")]
    Contract,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeGenesisContract {
    schema: String,
    genesis_sha256: String,
    request_init_chain_proto_hex: String,
    max_data_bytes: u64,
}

/// Independently verified CEC genesis and its exact hash-checked native contract.
/// Private construction prevents a caller from substituting unchecked parameters.
pub struct ApplicationGenesis {
    ledger: Ledger,
    crypto: Arc<NativeCrypto>,
    expected: RequestInitChain,
    app_state: EngineAppState,
    engine_sha256: Id,
    transport_frame_bytes: usize,
}

fn native_validators(request: &RequestInitChain) -> Result<BTreeMap<Id, i64>, BootstrapError> {
    let mut validators = BTreeMap::new();
    let mut equal_power = None;
    for validator in &request.validators {
        let Some(Sum::Ed25519(key)) = validator.pub_key.as_ref().and_then(|key| key.sum.as_ref())
        else {
            return Err(BootstrapError::Contract);
        };
        let key: Id = key
            .as_slice()
            .try_into()
            .map_err(|_| BootstrapError::Contract)?;
        if validator.power <= 0
            || equal_power.is_some_and(|power| power != validator.power)
            || validators.insert(key, validator.power).is_some()
        {
            return Err(BootstrapError::Contract);
        }
        equal_power = Some(validator.power);
    }
    if validators.is_empty() {
        return Err(BootstrapError::Contract);
    }
    Ok(validators)
}

impl ApplicationGenesis {
    pub fn load(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        profile: ProfileArtifacts<'_>,
    ) -> Result<Self, BootstrapError> {
        let crypto = Arc::new(NativeCrypto::checked_with_profile(
            profile,
            &reference_profile_id(),
        )?);
        let expected_profile = profile.profile.ok_or(BootstrapError::Contract)?;
        let hash = hex::encode(expected_engine_sha256);
        let mut process = NativeProcess::spawn(
            helper,
            &[
                OsStr::new("--inspect-genesis"),
                OsStr::new("--genesis"),
                engine_genesis.as_os_str(),
                OsStr::new("--genesis-sha256"),
                OsStr::new(&hash),
            ],
        )?;
        let contract: NativeGenesisContract = process.line()?;
        process.finish()?;
        if contract.schema != "cec-native-genesis-contract-v0" || contract.genesis_sha256 != hash {
            return Err(BootstrapError::Contract);
        }
        let native = decode_hex(
            &contract.request_init_chain_proto_hex,
            MAX_APPLICATION_FRAME_BYTES,
        )?;
        let expected =
            RequestInitChain::decode(native.as_slice()).map_err(|_| BootstrapError::Contract)?;
        let limits = Self::wrapper_limits();
        let app_state =
            EngineAppState::decode(&expected.app_state_bytes, expected_profile, limits)?;
        let ledger = Ledger::initialize(
            &crypto,
            &app_state.network_descriptor,
            &app_state.genesis_metadata,
            &app_state.genesis_bundles,
        )?;
        if ledger.context().config != expected_config_hash
            || app_state.config_hash != expected_config_hash
            || expected.chain_id != ledger.chain_id()
            || expected.initial_height != 1
            || expected.time.is_none()
        {
            return Err(BootstrapError::Contract);
        }
        let validators = native_validators(&expected)?;
        if validators.keys().copied().collect::<Vec<_>>()
            != ledger
                .descriptor()
                .members()
                .iter()
                .map(|member| member.comet_public_key)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        {
            return Err(BootstrapError::Contract);
        }
        let params = expected
            .consensus_params
            .as_ref()
            .ok_or(BootstrapError::Contract)?;
        if params
            .abci
            .as_ref()
            .is_none_or(|p| p.vote_extensions_enable_height != 0)
            || params.version.as_ref().is_none_or(|p| p.app != 0)
            || params
                .block
                .as_ref()
                .is_none_or(|p| p.max_bytes <= 0 || p.max_gas != -1)
            || params
                .validator
                .as_ref()
                .is_none_or(|p| p.pub_key_types != ["ed25519"])
        {
            return Err(BootstrapError::Contract);
        }
        let cec_limits = ledger.descriptor().limits();
        let needed = cec_limits
            .max_checkpoint_transactions
            .checked_mul(6)
            .and_then(|overhead| cec_limits.max_checkpoint_bytes.checked_add(overhead))
            .ok_or(BootstrapError::Contract)?;
        if needed as u64 > contract.max_data_bytes {
            return Err(BootstrapError::Contract);
        }
        let transport_frame_bytes = native
            .len()
            .max(cec_limits.max_checkpoint_bytes)
            .checked_add(1024 * 1024)
            .ok_or(BootstrapError::Contract)?;
        if transport_frame_bytes > MAX_APPLICATION_FRAME_BYTES {
            return Err(BootstrapError::Contract);
        }
        Ok(Self {
            ledger,
            crypto,
            expected,
            app_state,
            engine_sha256: expected_engine_sha256,
            transport_frame_bytes,
        })
    }

    fn wrapper_limits() -> GenesisLimits {
        GenesisLimits {
            app_state_bytes: MAX_APPLICATION_FRAME_BYTES,
            descriptor_bytes: cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES,
            metadata_bytes: cec_ledger::MAX_BOOTSTRAP_BYTES,
            bundle_bytes: cec_ledger::MAX_BOOTSTRAP_BYTES,
        }
    }

    pub fn validate_request(&self, incoming: &RequestInitChain) -> Result<(), BootstrapError> {
        if incoming.chain_id != self.expected.chain_id
            || incoming.initial_height != 1
            || incoming.time != self.expected.time
            || incoming.consensus_params != self.expected.consensus_params
            || native_validators(incoming)? != native_validators(&self.expected)?
            || EngineAppState::decode(
                &incoming.app_state_bytes,
                &self.app_state.crypto_profile_descriptor,
                Self::wrapper_limits(),
            )? != self.app_state
        {
            return Err(BootstrapError::Contract);
        }
        Ok(())
    }
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }
    pub fn crypto(&self) -> Arc<NativeCrypto> {
        Arc::clone(&self.crypto)
    }
    pub fn engine_sha256(&self) -> Id {
        self.engine_sha256
    }
    pub fn transport_frame_bytes(&self) -> usize {
        self.transport_frame_bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineAppState {
    pub network_descriptor: Vec<u8>,
    pub crypto_profile_descriptor: Vec<u8>,
    pub genesis_metadata: Vec<u8>,
    pub genesis_bundles: Vec<u8>,
    pub config_hash: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Wrapper {
    schema_version: String,
    network_descriptor_hex: String,
    crypto_profile_descriptor_hex: String,
    genesis_metadata_hex: String,
    genesis_bundles_hex: String,
    config_hash_hex: String,
}

pub(crate) fn decode_hex(encoded: &str, maximum: usize) -> Result<Vec<u8>, GenesisError> {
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
    /// The expected profile must already have passed the native profile-lock and
    /// startup checks. Passing arbitrary bytes here cannot validate that profile.
    pub fn decode(
        raw: &[u8],
        expected_verified_profile: &[u8],
        limits: GenesisLimits,
    ) -> Result<Self, GenesisError> {
        if raw.len() > limits.app_state_bytes {
            return Err(GenesisError::Limit);
        }
        let wrapper: Wrapper = serde_json::from_slice(raw).map_err(|_| GenesisError::Encoding)?;
        if wrapper.schema_version != APP_STATE_SCHEMA {
            return Err(GenesisError::Encoding);
        }
        let network_descriptor =
            decode_hex(&wrapper.network_descriptor_hex, limits.descriptor_bytes)?;
        let crypto_profile_descriptor = decode_hex(
            &wrapper.crypto_profile_descriptor_hex,
            limits.descriptor_bytes,
        )?;
        let genesis_metadata = decode_hex(&wrapper.genesis_metadata_hex, limits.metadata_bytes)?;
        let genesis_bundles = decode_hex(&wrapper.genesis_bundles_hex, limits.bundle_bytes)?;
        let config_hash = decode_hex(&wrapper.config_hash_hex, 32)?
            .try_into()
            .map_err(|_| GenesisError::Encoding)?;
        cj::parse(&network_descriptor, limits.descriptor_bytes)
            .map_err(|_| GenesisError::Encoding)?;
        cj::parse(&crypto_profile_descriptor, limits.descriptor_bytes)
            .map_err(|_| GenesisError::Encoding)?;
        cj::parse(&genesis_metadata, limits.metadata_bytes).map_err(|_| GenesisError::Encoding)?;
        if crypto_profile_descriptor != expected_verified_profile {
            return Err(GenesisError::Profile);
        }
        Ok(Self {
            network_descriptor,
            crypto_profile_descriptor,
            genesis_metadata,
            genesis_bundles,
            config_hash,
        })
    }

    /// Encoding does not replace `decode` and ledger validation at every reader.
    pub fn encode(&self) -> Result<Vec<u8>, GenesisError> {
        serde_json::to_vec(&Wrapper {
            schema_version: APP_STATE_SCHEMA.to_owned(),
            network_descriptor_hex: hex::encode(&self.network_descriptor),
            crypto_profile_descriptor_hex: hex::encode(&self.crypto_profile_descriptor),
            genesis_metadata_hex: hex::encode(&self.genesis_metadata),
            genesis_bundles_hex: hex::encode(&self.genesis_bundles),
            config_hash_hex: hex::encode(self.config_hash),
        })
        .map_err(|_| GenesisError::Encoding)
    }

    pub fn chain_id(&self) -> String {
        format!("cec0-{}", &hex::encode(self.config_hash)[..40])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &[u8] = br#"{"profile":"public-encoding-test-only"}"#;
    fn limits() -> GenesisLimits {
        GenesisLimits {
            app_state_bytes: 4096,
            descriptor_bytes: 256,
            metadata_bytes: 256,
            bundle_bytes: 128,
        }
    }
    fn state() -> EngineAppState {
        EngineAppState {
            network_descriptor: br#"{"network":"public-encoding-test-only"}"#.to_vec(),
            crypto_profile_descriptor: PROFILE.to_vec(),
            genesis_metadata: br#"{"entries":[]}"#.to_vec(),
            genesis_bundles: vec![0; 4],
            config_hash: [0xab; 32],
        }
    }

    #[test]
    fn native_wrapper_remarshalling_preserves_exact_identity_bytes() {
        let state = state();
        let encoded = state.encode().unwrap();
        let generic: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let pretty = serde_json::to_vec_pretty(&generic).unwrap();
        assert_ne!(encoded, pretty);
        assert_eq!(
            EngineAppState::decode(&encoded, PROFILE, limits()).unwrap(),
            state
        );
        assert_eq!(
            EngineAppState::decode(&pretty, PROFILE, limits()).unwrap(),
            state
        );
        assert_eq!(
            state.chain_id(),
            "cec0-abababababababababababababababababababab"
        );
    }

    #[test]
    fn rejects_ambiguous_wrapper_noncanonical_inner_bytes_and_wrong_profile() {
        let state = state();
        let encoded = state.encode().unwrap();
        let mut duplicate = encoded[..encoded.len() - 1].to_vec();
        duplicate.extend_from_slice(br#", "schema_version":"cec-engine-app-state-v0"}"#);
        assert_eq!(
            EngineAppState::decode(&duplicate, PROFILE, limits()),
            Err(GenesisError::Encoding)
        );
        let generic: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        for (key, value) in [
            ("unknown", "x".to_owned()),
            ("config_hash_hex", "AB".repeat(32)),
            ("config_hash_hex", "ab".repeat(31)),
            ("genesis_bundles_hex", "001".to_owned()),
            (
                "network_descriptor_hex",
                hex::encode(br#"{ "network":"x"}"#),
            ),
            (
                "genesis_metadata_hex",
                hex::encode(br#"{"entries":[],"entries":[]}"#),
            ),
        ] {
            let mut bad = generic.clone();
            bad[key] = value.into();
            assert!(
                EngineAppState::decode(&serde_json::to_vec(&bad).unwrap(), PROFILE, limits())
                    .is_err()
            );
        }
        assert_eq!(
            EngineAppState::decode(&encoded, b"{}", limits()),
            Err(GenesisError::Profile)
        );
    }

    #[test]
    fn size_caps_apply_before_outer_parse_and_hex_allocation() {
        let encoded = state().encode().unwrap();
        let mut bounded = limits();
        bounded.app_state_bytes = encoded.len() - 1;
        assert_eq!(
            EngineAppState::decode(&encoded, PROFILE, bounded),
            Err(GenesisError::Limit)
        );
        bounded = limits();
        bounded.bundle_bytes = 3;
        assert_eq!(
            EngineAppState::decode(&encoded, PROFILE, bounded),
            Err(GenesisError::Limit)
        );
    }
}
