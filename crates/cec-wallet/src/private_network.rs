//! Explicit private native HTTP selection. Original route authority is supplied
//! by enrollment, checked against the actual native genesis, and durably pinned
//! by the wallet before any network-capable admission or operation creation.
use cec_abci::genesis::ApplicationGenesis;
use cec_api::private_transport::{
    AllowedOperation, AuthenticatedRoute, PrivateEndpoint, PrivateTorConfig,
};
use cec_api::{Code, Request, Response};
use cec_core::pndr_private_routes::{self as routes, RouteRole};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrolledBinding {
    network_id_hex: String,
    context_id_hex: String,
    enrollment_id_hex: String,
    directory_key_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrolledService {
    service_key_hex: String,
    alias: String,
}

/// This record is original owner-authenticated configuration, never a fetched
/// latest answer. Missing selection is the historical explicit development mode.
#[derive(Deserialize)]
#[serde(tag = "policy", deny_unknown_fields)]
pub(crate) enum Selection {
    PrivateTorV1 {
        binding: EnrolledBinding,
        original_manifest_b64: String,
        original_manifest_digest_hex: String,
        submission: EnrolledService,
        public_history: EnrolledService,
        socks_socket: PathBuf,
        connect_timeout_ms: u64,
    },
}

#[derive(Clone)]
pub(crate) struct CheckedSelection {
    binding: routes::Binding,
    original: Vec<u8>,
    submission_key: [u8; 32],
    submission_alias: String,
    history_key: [u8; 32],
    history_alias: String,
    socks: PrivateTorConfig,
    pin: Vec<u8>,
}

/// Freeze this domain-separated identity in the original enrollment. It comes
/// from the locally authenticated genesis, not configuration's claimed network.
pub(crate) fn context_identity(genesis: &ApplicationGenesis) -> [u8; 32] {
    let context = genesis.ledger().context();
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S23-NATIVE-HTTP-CONTEXT-v1\0");
    for id in [
        context.network,
        context.config,
        context.profile,
        genesis.ledger().genesis_hash(),
        genesis.engine_sha256(),
    ] {
        hash.update(id);
    }
    hash.finalize().into()
}

fn now() -> cec_api::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(|_| Code::Unavailable)
}

impl Selection {
    pub(crate) fn check(&self, genesis: &ApplicationGenesis) -> cec_api::Result<CheckedSelection> {
        let Self::PrivateTorV1 {
            binding,
            original_manifest_b64,
            original_manifest_digest_hex,
            submission,
            public_history,
            socks_socket,
            connect_timeout_ms,
        } = self;
        let binding = routes::Binding::new(
            cec_api::id(&binding.network_id_hex)?,
            cec_api::id(&binding.context_id_hex)?,
            cec_api::id(&binding.enrollment_id_hex)?,
            cec_api::id(&binding.directory_key_hex)?,
        )
        .map_err(|_| Code::Malformed)?;
        if binding.network != genesis.ledger().context().network
            || binding.context != context_identity(genesis)
            || !(1..=120_000).contains(connect_timeout_ms)
        {
            return Err(Code::Malformed);
        }
        let original = cec_api::decode(original_manifest_b64, routes::MAX_MANIFEST_BYTES)?;
        let digest = routes::signed_digest(&original).map_err(|_| Code::Malformed)?;
        if digest != cec_api::id(original_manifest_digest_hex)? {
            return Err(Code::Malformed);
        }
        let mut trust = routes::Trust::new(binding.clone()).map_err(|_| Code::Malformed)?;
        let verified = trust
            .verify(&original, now()?)
            .map_err(|_| Code::Malformed)?;
        // Only the original enrolled manifest is accepted by this configuration
        // seam. Authenticated updates need their own retained-chain operation.
        if verified.manifest().sequence != 1 {
            return Err(Code::Malformed);
        }
        let submission_key = cec_api::id(&submission.service_key_hex)?;
        let history_key = cec_api::id(&public_history.service_key_hex)?;
        for (role, key, alias) in [
            (
                RouteRole::Submission,
                &submission_key,
                submission.alias.as_str(),
            ),
            (
                RouteRole::PublicHistory,
                &history_key,
                public_history.alias.as_str(),
            ),
        ] {
            if !verified.manifest().routes.iter().any(|route| {
                route.role == role && &route.service_key == key && route.alias == alias
            }) {
                return Err(Code::Malformed);
            }
        }
        let socks = PrivateTorConfig::new(socks_socket, Duration::from_millis(*connect_timeout_ms))
            .map_err(|_| Code::Malformed)?;
        let mut pin = b"CEC-WALLET-PRIVATE-TOR-PIN-v1\0".to_vec();
        for id in [
            binding.network,
            binding.context,
            binding.enrollment,
            binding.directory_key,
            digest,
        ] {
            pin.extend(id);
        }
        pin.extend((original.len() as u32).to_be_bytes());
        pin.extend(&original);
        for (key, alias) in [
            (&submission_key, submission.alias.as_str()),
            (&history_key, public_history.alias.as_str()),
        ] {
            pin.extend(key);
            pin.push(u8::try_from(alias.len()).map_err(|_| Code::Malformed)?);
            pin.extend(alias.as_bytes());
        }
        Ok(CheckedSelection {
            binding,
            original,
            submission_key,
            submission_alias: submission.alias.clone(),
            history_key,
            history_alias: public_history.alias.clone(),
            socks,
            pin,
        })
    }
}

/// Stable, nonzero native operation IDs. Values follow the original Request
/// variant order and must not be renumbered when new operations are added.
pub(crate) fn operation(request: &Request) -> (RouteRole, u16) {
    use RouteRole::{PublicHistory as H, Submission as S};
    match request {
        Request::GetSwapCapabilities => (H, 1),
        Request::SubmitSwapSeal { .. } => (S, 2),
        Request::FundSwap { .. } => (S, 3),
        Request::ClaimSwap { .. } => (S, 4),
        Request::RefundSwap { .. } => (S, 5),
        Request::GetSwap { .. } => (S, 6),
        Request::GetSwapReport { .. } => (S, 7),
        Request::GetNetwork => (H, 8),
        Request::SubmitPayment { .. } => (S, 9),
        Request::SubmitRecovery { .. } => (S, 10),
        Request::ResolveRecovery { .. } => (S, 11),
        Request::GetRecoveryWork { .. } => (H, 12),
        Request::GetRecoveryReport { .. } => (S, 13),
        Request::DryRun { .. } => (S, 14),
        Request::GetPaymentStatus { .. } => (S, 15),
        Request::GetArtifact { .. } => (S, 16),
        Request::GetCheckpoint { .. } => (H, 17),
        Request::StreamCheckpoints { .. } => (H, 18),
        Request::GetHealth => (H, 19),
        Request::GetMetrics => (H, 20),
    }
}

impl CheckedSelection {
    pub(crate) fn durable_pin(&self) -> &[u8] {
        &self.pin
    }
    pub(crate) fn matches_genesis(&self, genesis: &ApplicationGenesis) -> bool {
        self.binding.network == genesis.ledger().context().network
            && self.binding.context == context_identity(genesis)
    }
    fn endpoint(&self, request: &Request) -> cec_api::Result<PrivateEndpoint> {
        let (role, id) = operation(request);
        let (key, alias) = match role {
            RouteRole::Submission => (&self.submission_key, self.submission_alias.as_str()),
            RouteRole::PublicHistory => (&self.history_key, self.history_alias.as_str()),
            _ => return Err(Code::Malformed),
        };
        let mut trust = routes::Trust::from_retained(self.binding.clone(), &self.original)
            .map_err(|_| Code::Malformed)?;
        let verified = trust
            .verify(&self.original, now()?)
            .map_err(|_| Code::Unavailable)?;
        let route = verified
            .route(role, key, alias, id, now()?)
            .map_err(|_| Code::Unavailable)?;
        let route = AuthenticatedRoute::new(
            self.binding.context,
            *key,
            "native-api",
            &route.onion,
            route.port,
            vec![
                AllowedOperation::new(request.operation_name(), "/v0")
                    .map_err(|_| Code::Malformed)?,
            ],
        )
        .map_err(|_| Code::Malformed)?;
        PrivateEndpoint::checked(
            route,
            &self.binding.context,
            key,
            "native-api",
            request.operation_name(),
            "/v0",
        )
        .map_err(|_| Code::Malformed)
    }
    pub(crate) fn post(
        &self,
        request: &Request,
        max_response: usize,
        timeout: Duration,
    ) -> cec_api::Result<Response> {
        if let Some(deadline) = cec_abci::pndr_transport::current_request_deadline() {
            return self.post_until(request, max_response, timeout, deadline);
        }
        cec_api::http::post_blocking_private(
            &self.socks,
            &self.endpoint(request)?,
            request,
            max_response,
            timeout,
        )
    }
    pub(crate) fn post_guarded<F: FnMut() -> cec_api::Result<()>>(
        &self,
        request: &Request,
        max_response: usize,
        timeout: Duration,
        guard: F,
    ) -> cec_api::Result<Response> {
        if let Some(deadline) = cec_abci::pndr_transport::current_request_deadline() {
            // Refuse before dispatch unless the complete allowed HTTP exchange
            // fits. The guard and transport also recheck this same deadline.
            let required = self
                .socks
                .handshake_timeout()
                .checked_add(timeout)
                .ok_or(Code::Unavailable)?;
            if deadline
                .checked_duration_since(Instant::now())
                .is_none_or(|left| left < required)
            {
                return Err(Code::Unavailable);
            }
            return cec_api::http::post_blocking_guarded_private_until(
                &self.socks,
                &self.endpoint(request)?,
                request,
                max_response,
                timeout,
                deadline,
                guard,
            );
        }
        cec_api::http::post_blocking_guarded_private(
            &self.socks,
            &self.endpoint(request)?,
            request,
            max_response,
            timeout,
            guard,
        )
    }

    /// Share the caller's aggregate deadline across SOCKS and the HTTP body.
    pub(crate) fn post_until(
        &self,
        request: &Request,
        max_response: usize,
        timeout: Duration,
        deadline: Instant,
    ) -> cec_api::Result<Response> {
        let deadline = cec_abci::pndr_transport::current_request_deadline()
            .map_or(deadline, |parent| parent.min(deadline));
        let required = self
            .socks
            .handshake_timeout()
            .checked_add(timeout)
            .ok_or(Code::Unavailable)?;
        if deadline
            .checked_duration_since(Instant::now())
            .is_none_or(|left| left < required)
        {
            return Err(Code::Unavailable);
        }
        cec_api::http::post_blocking_private_until(
            &self.socks,
            &self.endpoint(request)?,
            request,
            max_response,
            timeout,
            deadline,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_operation_ids_and_roles_are_exact() {
        assert_eq!(
            operation(&Request::SubmitPayment {
                payment_b64: "AA==".into()
            }),
            (RouteRole::Submission, 9)
        );
        assert_eq!(
            operation(&Request::GetPaymentStatus {
                tx_id_hex: "00".repeat(32)
            }),
            (RouteRole::Submission, 15)
        );
        assert_eq!(
            operation(&Request::GetArtifact {
                tx_id_hex: "00".repeat(32),
                kind: cec_api::ArtifactKind::Receipt
            }),
            (RouteRole::Submission, 16)
        );
        assert_eq!(
            operation(&Request::StreamCheckpoints {
                from_height: 1,
                limit: 1
            }),
            (RouteRole::PublicHistory, 18)
        );
    }

    #[test]
    fn configuration_never_infers_private_selection_or_accepts_another_policy() {
        assert!(serde_json::from_str::<Selection>(r#"{"policy":"LoopbackDevelopment"}"#).is_err());
        assert!(
            serde_json::from_str::<Selection>(
                r#"{"policy":"PrivateTorV1","proxy":"http://127.0.0.1:1"}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<Selection>(r#"{"socks_socket":"/fixture/socks"}"#).is_err());
    }
}
