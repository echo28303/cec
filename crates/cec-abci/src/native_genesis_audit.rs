//! Initial native binding for the existing closed operational-entry profile.
//! The preserved loader owns all verification and its native read semantics.
use super::{CliResult, NamProfileFiles, NodeOptions, PUBLIC_NATIVE_WAIT};
use crate::genesis::ApplicationGenesis;
use cec_ledger::staking::Power;
use serde::Serialize;
use std::{
    io::Write,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

const MAX_DOCUMENT_BYTES: usize = 65_536;

/// Closed initial facts, with no public DATA constructor or admission authority.
#[derive(Serialize)]
pub struct NativeGenesisAudit {
    schema: &'static str,
    status: &'static str,
    engine_genesis_sha256_hex: String,
    context: ContextReport,
    initial_height: &'static str,
    authority: Vec<AuthorityReport>,
}
#[derive(Serialize)]
struct ContextReport {
    chain_id: String,
    config_hash_hex: String,
    descriptor_id_hex: String,
    artifact_id_hex: String,
    bootstrap_hex: String,
    genesis_hex: String,
    proof_hex: String,
    policy_hex: String,
    local_profile_hex: String,
}
#[derive(Serialize)]
struct AuthorityReport {
    pool_id_hex: String,
    consensus_key_hex: String,
    initial_power: String,
}

impl NodeOptions {
    pub fn audit_dpos_native_genesis(
        &self,
        profile: &NamProfileFiles,
    ) -> CliResult<NativeGenesisAudit> {
        self.validate_modes()?;
        if !self.audit_dpos_native_genesis {
            return Err("native genesis audit mode required".into());
        }
        let genesis = ApplicationGenesis::audit_operational_entry(
            self.path("--native-helper")?,
            self.path("--genesis")?,
            self.id("--genesis-sha256")?,
            self.id("--config-hash")?,
            profile.artifacts(),
            profile.trust(),
            Arc::new(AtomicBool::new(false)),
            Instant::now() + PUBLIC_NATIVE_WAIT,
        )?;
        NativeGenesisAudit::from_genesis(&genesis)
    }
}

impl NativeGenesisAudit {
    fn from_genesis(genesis: &ApplicationGenesis) -> CliResult<Self> {
        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        let nam = descriptor.nam_genesis();
        let context = nam.context();
        let staking = ledger
            .staking()
            .ok_or("native genesis audit requires staking")?;
        let powers = staking.authority_at(1)?;
        Ok(Self {
            schema: "cec-dpos-native-genesis-audit-v1",
            status: "AUTHENTICATED_CLOSED_DPOS_NATIVE_GENESIS",
            engine_genesis_sha256_hex: hex::encode(genesis.engine_sha256()),
            context: ContextReport {
                chain_id: ledger.chain_id().to_owned(),
                config_hash_hex: hex::encode(ledger.context().config),
                descriptor_id_hex: hex::encode(cec_ledger::descriptor_digest(descriptor.bytes())),
                artifact_id_hex: hex::encode(nam.artifact_identity()),
                bootstrap_hex: hex::encode(context.bootstrap),
                genesis_hex: hex::encode(context.genesis),
                proof_hex: hex::encode(context.proof),
                policy_hex: hex::encode(context.policy),
                local_profile_hex: hex::encode(staking.config().local_profile),
            },
            // The preserved loader requires native initial_height == 1.
            initial_height: "1",
            authority: project_authority(&powers)?,
        })
    }

    fn document(&self) -> CliResult<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err("native genesis audit exceeds document bound".into());
        }
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub(super) fn write_to(&self, output: &mut impl Write) -> CliResult<()> {
        let bytes = self.document()?;
        output.write_all(&bytes)?;
        output.flush()?;
        Ok(())
    }
}

fn project_authority(powers: &[Power]) -> CliResult<Vec<AuthorityReport>> {
    if powers.len() != 4
        || powers.windows(2).any(|pair| pair[0].pool >= pair[1].pool)
        || powers.iter().enumerate().any(|(i, power)| {
            powers[..i]
                .iter()
                .any(|prior| prior.consensus == power.consensus)
        })
    {
        return Err("native genesis audit authority count or order violation".into());
    }
    Ok(powers
        .iter()
        .map(|power| AuthorityReport {
            pool_id_hex: hex::encode(power.pool),
            consensus_key_hex: hex::encode(power.consensus),
            initial_power: power.power.to_string(),
        })
        .collect())
}

#[cfg(test)]
#[path = "native_genesis_audit_tests.rs"]
mod tests;
