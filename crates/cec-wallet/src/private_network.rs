//! Explicit private native HTTP selection. Original route authority is supplied
//! by enrollment, checked against the actual native genesis, and durably pinned
//! by the wallet before any network-capable admission or operation creation.
use cec_abci::genesis::ApplicationGenesis;
use cec_api::private_transport::{
    AllowedOperation, AuthenticatedRoute, PrivateEndpoint, PrivateTorConfig,
};
use cec_api::{Code, Request, Response};
use cec_core::pndr_authority_renewal as renewal;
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
        #[serde(default)]
        renewal: Option<RenewalSelection>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalSelection {
    original_directory_b64: String,
    retained_floor: PathBuf,
}

#[derive(Clone)]
pub(crate) struct CheckedSelection {
    binding: routes::Binding,
    current: Vec<u8>,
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
        // Legacy constructor remains strict, including a fresh sequence1 original.
        self.check_inner(genesis, false)
    }
    pub(crate) fn check_retained(
        &self,
        genesis: &ApplicationGenesis,
    ) -> cec_api::Result<CheckedSelection> {
        self.check_inner(genesis, true)
    }
    fn check_inner(
        &self,
        genesis: &ApplicationGenesis,
        allow_update: bool,
    ) -> cec_api::Result<CheckedSelection> {
        let Self::PrivateTorV1 {
            binding,
            original_manifest_b64,
            original_manifest_digest_hex,
            submission,
            public_history,
            socks_socket,
            connect_timeout_ms,
            renewal,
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
        let current = if allow_update {
            if let Some(update) = renewal {
                let directory = cec_api::decode(
                    &update.original_directory_b64,
                    cec_core::pndr_directory::MAX_ROSTER_BYTES,
                )?;
                resolve_authority(
                    &binding,
                    &original,
                    &directory,
                    socks_socket,
                    Duration::from_millis(*connect_timeout_ms),
                    &update.retained_floor,
                )?
                .terminal()
                .map_err(|_| Code::Malformed)?
                .to_vec()
            } else {
                original.clone()
            }
        } else {
            original.clone()
        };
        // Original bytes authenticate independently, while freshness belongs to
        // the distinct checked update path. The immutable pin below is unchanged.
        let original_trust = routes::Trust::from_retained(binding.clone(), &original)
            .map_err(|_| Code::Malformed)?;
        let original_data = routes::Manifest::parse(
            &original_trust.retained_bytes().ok_or(Code::Malformed)?[..original.len() - 64],
        )
        .map_err(|_| Code::Malformed)?;
        let verified = if allow_update && renewal.is_some() {
            trust = routes::Trust::from_retained(binding.clone(), &current)
                .map_err(|_| Code::Malformed)?;
            trust
                .verify(&current, now()?)
                .map_err(|_| Code::Unavailable)?
        } else {
            trust
                .verify(&original, now()?)
                .map_err(|_| Code::Malformed)?
        };
        // Only the original enrolled manifest is accepted by this configuration
        // seam. Authenticated updates need their own retained-chain operation.
        if original_data.sequence != 1 {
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
            current,
            submission_key,
            submission_alias: submission.alias.clone(),
            history_key,
            history_alias: public_history.alias.clone(),
            socks,
            pin,
        })
    }
}

/// Expired enrollment contributes only the exact signed directory address.
/// This GET has no wallet/payment data, bearer credentials, redirects or fallback.
pub(crate) fn fetch_authority(
    binding: &routes::Binding,
    original: &[u8],
    socks: &PathBuf,
    timeout: Duration,
) -> cec_api::Result<Vec<u8>> {
    let retained =
        routes::Trust::from_retained(binding.clone(), original).map_err(|_| Code::Malformed)?;
    let m = routes::Manifest::parse(
        &retained.retained_bytes().ok_or(Code::Malformed)?[..original.len() - 64],
    )
    .map_err(|_| Code::Malformed)?;
    if m.sequence != 1 {
        return Err(Code::Malformed);
    }
    let address = m
        .routes
        .iter()
        .find(|r| {
            r.role == RouteRole::Directory
                && r.service_key == binding.directory_key
                && r.alias == "service-directory"
        })
        .ok_or(Code::Malformed)?;
    let endpoint = PrivateEndpoint::checked(
        AuthenticatedRoute::new(
            binding.context,
            binding.directory_key,
            "signed-metadata-only",
            &address.onion,
            address.port,
            vec![
                AllowedOperation::new("authority-renewal", "/pndr/authority-renewal")
                    .map_err(|_| Code::Malformed)?,
            ],
        )
        .map_err(|_| Code::Malformed)?,
        &binding.context,
        &binding.directory_key,
        "signed-metadata-only",
        "authority-renewal",
        "/pndr/authority-renewal",
    )
    .map_err(|_| Code::Malformed)?;
    cec_api::http::blocking_get_private_bytes(
        &PrivateTorConfig::new(socks, timeout).map_err(|_| Code::Malformed)?,
        &endpoint,
        renewal::MAX_BYTES,
        Duration::from_secs(30),
    )
}

pub(crate) fn resolve_authority(
    binding: &routes::Binding,
    original: &[u8],
    directory: &[u8],
    socks: &PathBuf,
    timeout: Duration,
    floor: &std::path::Path,
) -> cec_api::Result<renewal::Bundle> {
    let retained = crate::private_authority_store::read(floor, renewal::MAX_BYTES)
        .map_err(|_| Code::Unavailable)?;
    let staged = crate::private_authority_store::read(
        &floor.with_extension("authority-stage"),
        renewal::MAX_BYTES,
    )
    .map_err(|_| Code::Unavailable)?;
    if let Some(raw) = staged {
        return accept_authority(binding, original, directory, floor, &raw);
    }
    if let Some(raw) = &retained {
        let candidate = renewal::Bundle::decode(raw).map_err(|_| Code::Malformed)?;
        if renewal::check(binding, original, directory, None, &candidate, now()?).is_ok() {
            return Ok(candidate);
        }
    }
    let initial = renewal::Bundle {
        chain: vec![original.to_vec()],
        directory: directory.to_vec(),
    };
    let candidate = if retained.is_none()
        && renewal::check(binding, original, directory, None, &initial, now()?).is_ok()
    {
        initial
    } else {
        renewal::Bundle::decode(&fetch_authority(binding, original, socks, timeout)?)
            .map_err(|_| Code::Malformed)?
    };
    let raw = candidate.encode().map_err(|_| Code::Malformed)?;
    accept_authority(binding, original, directory, floor, &raw)
}
pub(crate) fn accept_authority(
    binding: &routes::Binding,
    original: &[u8],
    directory: &[u8],
    floor: &std::path::Path,
    raw: &[u8],
) -> cec_api::Result<renewal::Bundle> {
    let candidate = renewal::Bundle::decode(raw).map_err(|_| Code::Malformed)?;
    let timestamp = now()?;
    crate::private_authority_store::accept(floor, raw, renewal::MAX_BYTES, |old| {
        let old = old
            .map(renewal::Bundle::decode)
            .transpose()
            .map_err(|_| std::io::Error::other("AUTHORITY_FLOOR"))?;
        renewal::check(
            binding,
            original,
            directory,
            old.as_ref(),
            &candidate,
            timestamp,
        )
        .map_err(|_| std::io::Error::other("AUTHORITY_UPDATE"))
    })
    .map_err(|_| Code::Unavailable)?;
    Ok(candidate)
}

/// Stable, nonzero native operation IDs. Values follow the original Request
/// variant order and must not be renumbered when new operations are added.
pub(crate) fn operation(request: &Request) -> cec_api::Result<(RouteRole, u16)> {
    use RouteRole::{PublicHistory as H, Submission as S};
    Ok(match request {
        // Owner-private native control is never a wallet network operation.
        Request::NamS10Control { .. }
        | Request::NamS10FeeWindow { .. }
        | Request::DposP5Control { .. }
        | Request::DposP6Control { .. }
        | Request::DposP7Control { .. }
        | Request::DposP9Control { .. }
        | Request::DposP10Control { .. }
        | Request::DposP11Control { .. } => {
            return Err(Code::LocalAuthRequired);
        }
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
        Request::GetNativeValidators { .. } => (H, 21),
        Request::ReservePayment { .. } => (S, 22),
        Request::SubmitFeeContribution { .. } => (S, 23),
        Request::CertifyFeeContribution { .. } => (S, 24),
        Request::SubmitFeeGroup { .. } => (S, 25),
        Request::GetFeeContribution { .. } => (S, 26),
        Request::GetFeeGroup { .. } => (S, 27),
    })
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
        // The isolated I5 public-DATA carrier grants no private history route.
        if matches!(request, Request::GetNativeValidators { .. }) {
            return Err(Code::LocalAuthRequired);
        }
        let (role, id) = operation(request)?;
        let (key, alias) = match role {
            RouteRole::Submission => (&self.submission_key, self.submission_alias.as_str()),
            RouteRole::PublicHistory => (&self.history_key, self.history_alias.as_str()),
            _ => return Err(Code::Malformed),
        };
        let mut trust = routes::Trust::from_retained(self.binding.clone(), &self.current)
            .map_err(|_| Code::Malformed)?;
        let verified = trust
            .verify(&self.current, now()?)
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
        let deadline = self.request_deadline(timeout, deadline)?;
        cec_api::http::post_blocking_private_until(
            &self.socks,
            &self.endpoint(request)?,
            request,
            max_response,
            timeout,
            deadline,
        )
    }
    fn request_deadline(&self, timeout: Duration, deadline: Instant) -> cec_api::Result<Instant> {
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
        Ok(deadline)
    }
    pub(crate) fn checkpoints_until(
        &self,
        request: &Request,
        max_response: usize,
        timeout: Duration,
        deadline: Instant,
    ) -> cec_api::Result<cec_api::checkpoints::Decoded> {
        let deadline = self.request_deadline(timeout, deadline)?;
        cec_api::http::post_checkpoints_blocking_private_until(
            &self.socks,
            &self.endpoint(request)?,
            request,
            max_response,
            timeout,
            deadline,
        )
    }
}

/// Disposable joined-readiness fixture. Uses the real enrollment constructor,
/// renewal verifier, durable floor and Tor connector against a local SOCKS peer.
#[cfg(test)]
pub(crate) fn readiness_selection(
    g: &ApplicationGenesis,
    root: &std::path::Path,
) -> cec_api::Result<CheckedSelection> {
    use ed25519_dalek::{Signer, SigningKey};
    use std::{
        fs,
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };
    let (mut binding, route, dir) = tests::renewal_fixture();
    binding.network = g.ledger().context().network;
    binding.context = context_identity(g);
    let issuer = SigningKey::from_bytes(&[1; 32]);
    let mut m = routes::Manifest::parse(&route[..route.len() - 64]).map_err(|_| Code::Malformed)?;
    m.binding = binding.clone();
    let mut original = m.encode().map_err(|_| Code::Malformed)?;
    let sig = issuer.sign(&routes::signature_message(&original).map_err(|_| Code::Malformed)?);
    original.extend(sig.to_bytes());
    let mut d = cec_core::pndr_directory::Roster::parse(&dir[..dir.len() - 64])
        .map_err(|_| Code::Malformed)?;
    d.network = binding.network;
    let mut directory = d.encode().map_err(|_| Code::Malformed)?;
    let sig = issuer.sign(
        &cec_core::pndr_directory::signature_message(&directory).map_err(|_| Code::Malformed)?,
    );
    directory.extend(sig.to_bytes());
    let bundle = renewal::issue(&binding, &original, &directory, None, &issuer, now()?, 3600)
        .map_err(|_| Code::Malformed)?;
    let body = bundle.encode().map_err(|_| Code::Malformed)?;
    let socket_root = std::env::temp_dir().join(format!("cec-renewal-{}", std::process::id()));
    fs::create_dir(&socket_root).map_err(|_| Code::Unavailable)?;
    fs::set_permissions(&socket_root, fs::Permissions::from_mode(0o700))
        .map_err(|_| Code::Unavailable)?;
    let socket = socket_root.join("socks");
    let listener = UnixListener::bind(&socket).map_err(|_| Code::Unavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Code::Unavailable)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
        .map_err(|_| Code::Unavailable)?;
    let worker = std::thread::spawn(move || -> std::io::Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting)?;
        if greeting != [5, 1, 2] {
            return Err(std::io::Error::other("SOCKS_GREETING"));
        }
        stream.write_all(&[5, 2])?;
        stream.read_exact(&mut [0; 67])?;
        stream.write_all(&[1, 0])?;
        let mut connect = [0; 5];
        stream.read_exact(&mut connect)?;
        let mut target = vec![0; connect[4] as usize + 2];
        stream.read_exact(&mut target)?;
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            header.push(byte[0]);
            if header.len() > 4096 {
                return Err(std::io::Error::other("HTTP_BOUND"));
            }
        }
        if !header.starts_with(b"GET /pndr/authority-renewal HTTP/1.1\r\n") {
            return Err(std::io::Error::other("METADATA_ONLY"));
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )?;
        stream.write_all(&body)
    });
    let config = serde_json::json!({"policy":"PrivateTorV1","binding":{"network_id_hex":hex::encode(binding.network),"context_id_hex":hex::encode(binding.context),"enrollment_id_hex":hex::encode(binding.enrollment),"directory_key_hex":hex::encode(binding.directory_key)},"original_manifest_b64":cec_api::encode(&original),"original_manifest_digest_hex":hex::encode(routes::signed_digest(&original).map_err(|_|Code::Malformed)?),"submission":{"service_key_hex":hex::encode(SigningKey::from_bytes(&[6;32]).verifying_key().to_bytes()),"alias":"native-submit"},"public_history":{"service_key_hex":hex::encode(SigningKey::from_bytes(&[6;32]).verifying_key().to_bytes()),"alias":"native-history"},"socks_socket":socket,"connect_timeout_ms":3000,"renewal":{"original_directory_b64":cec_api::encode(&directory),"retained_floor":root.join("authority-floor")}});
    let selection: Selection = serde_json::from_value(config).map_err(|_| Code::Malformed)?;
    assert!(
        selection.check(g).is_err(),
        "legacy constructor must reject expired enrollment"
    );
    let checked = selection.check_retained(g);
    worker
        .join()
        .map_err(|_| Code::Unavailable)?
        .map_err(|_| Code::Unavailable)?;
    fs::remove_file(socket).map_err(|_| Code::Unavailable)?;
    fs::remove_dir(socket_root).map_err(|_| Code::Unavailable)?;
    let checked = checked?;
    let reopened = selection.check_retained(g)?;
    assert_eq!(checked.durable_pin(), reopened.durable_pin());
    assert!(reopened.endpoint(&Request::GetHealth).is_ok());
    Ok(reopened)
}

#[cfg(test)]
mod tests {
    use super::*;

    use cec_core::pndr_directory as directory;
    use ed25519_dalek::{Signer, SigningKey};
    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    pub(super) fn renewal_fixture() -> (routes::Binding, Vec<u8>, Vec<u8>) {
        let binding =
            routes::Binding::new([7; 32], [8; 32], [9; 32], key(1).verifying_key().to_bytes())
                .unwrap();
        let onion = format!("{}d.onion", "a".repeat(55));
        let route = routes::Route::new(
            routes::RouteRole::Directory,
            binding.directory_key,
            "service-directory".into(),
            onion,
            86,
            vec![3],
        )
        .unwrap();
        let m = routes::Manifest::new(
            binding.clone(),
            1,
            [0; 32],
            100,
            200,
            vec![
                route,
                routes::Route::new(
                    RouteRole::Submission,
                    key(6).verifying_key().to_bytes(),
                    "native-submit".into(),
                    format!("{}d.onion", "a".repeat(55)),
                    85,
                    vec![9],
                )
                .unwrap(),
                routes::Route::new(
                    RouteRole::PublicHistory,
                    key(6).verifying_key().to_bytes(),
                    "native-history".into(),
                    format!("{}d.onion", "a".repeat(55)),
                    85,
                    vec![19],
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let mut signed = m.encode().unwrap();
        let sig = key(1).sign(&routes::signature_message(&signed).unwrap());
        signed.extend(sig.to_bytes());
        let d = directory::Roster {
            network: binding.network,
            directory_key: binding.directory_key,
            generation: 1,
            not_before: 100,
            expires_at: 200,
            services: std::array::from_fn(|slot| {
                let public_key = key(slot as u8 + 2).verifying_key().to_bytes();
                directory::Descriptor {
                    slot: slot as u8,
                    service: directory::service_id(&public_key),
                    public_key,
                    protocol: directory::MAILBOX_PROTOCOL,
                    suite: directory::ED25519_SHA256_SUITE,
                    operator: "laboratory".into(),
                    failure_domain: format!("domain-{slot}"),
                    endpoint: format!("provider-{slot}"),
                    limits: directory::Limits {
                        objects: 64,
                        bytes: 262144,
                        object_bytes: 65536,
                        catalog_records: 128,
                        control_records: 64,
                        migration_records: 32,
                        completion_objects: 16,
                        completion_bytes: 65536,
                        retention_seconds: 3600,
                    },
                }
            }),
        };
        let mut dir = d.encode().unwrap();
        let sig = key(1).sign(&directory::signature_message(&dir).unwrap());
        dir.extend(sig.to_bytes());
        (binding, signed, dir)
    }
    #[test]
    fn native_operation_ids_and_roles_are_exact() {
        assert_eq!(
            operation(&Request::DposP5Control {
                action: cec_api::dpos_p5::Action::Status {},
            }),
            Err(Code::LocalAuthRequired)
        );
        assert_eq!(
            operation(&Request::SubmitPayment {
                payment_b64: "AA==".into()
            })
            .unwrap(),
            (RouteRole::Submission, 9)
        );
        assert_eq!(
            operation(&Request::GetPaymentStatus {
                tx_id_hex: "00".repeat(32)
            })
            .unwrap(),
            (RouteRole::Submission, 15)
        );
        assert_eq!(
            operation(&Request::GetArtifact {
                tx_id_hex: "00".repeat(32),
                kind: cec_api::ArtifactKind::Receipt
            })
            .unwrap(),
            (RouteRole::Submission, 16)
        );
        assert_eq!(
            operation(&Request::GetCheckpoint { height: 1 }).unwrap(),
            (RouteRole::PublicHistory, 17)
        );
        assert_eq!(
            operation(&Request::StreamCheckpoints {
                from_height: 1,
                limit: 1
            })
            .unwrap(),
            (RouteRole::PublicHistory, 18)
        );
    }

    #[test]
    fn checkpoint_selection_keeps_signed_route_and_parent_budget() {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};
        let (binding, original, _) = renewal_fixture();
        let mut manifest = routes::Manifest::parse(&original[..original.len() - 64]).unwrap();
        let timestamp = now().unwrap();
        manifest.not_before = timestamp - 1;
        manifest.expires_at = timestamp + 3600;
        manifest
            .routes
            .iter_mut()
            .find(|r| r.role == RouteRole::PublicHistory)
            .unwrap()
            .operations = vec![17, 18];
        let mut signed = manifest.encode().unwrap();
        signed.extend(
            key(1)
                .sign(&routes::signature_message(&signed).unwrap())
                .to_bytes(),
        );
        let root = std::env::temp_dir().join(format!(
            "cec-p3-selection-{}-{}",
            std::process::id(),
            timestamp
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("socks");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let selection = CheckedSelection {
            binding,
            current: signed.clone(),
            submission_key: key(6).verifying_key().to_bytes(),
            submission_alias: "native-submit".into(),
            history_key: key(6).verifying_key().to_bytes(),
            history_alias: "native-history".into(),
            socks: PrivateTorConfig::new(&socket, Duration::from_secs(2)).unwrap(),
            pin: signed,
        };
        assert!(matches!(
            selection.endpoint(&Request::GetNativeValidators { height: 1 }),
            Err(Code::LocalAuthRequired)
        ));
        for request in [
            Request::GetCheckpoint { height: 1 },
            Request::StreamCheckpoints {
                from_height: 1,
                limit: 1,
            },
        ] {
            let endpoint = selection.endpoint(&request).unwrap();
            assert_eq!(endpoint.path(), "/v0");
            assert_eq!(endpoint.operation(), request.operation_name());
            assert_eq!(endpoint.role(), "native-api");
            // Parent scope wins over the later local deadline; insufficient
            // SOCKS+HTTP allowance must refuse before any connection.
            let _scope = cec_abci::pndr_transport::request_deadline_scope(
                Instant::now() + Duration::from_secs(1),
            );
            assert!(matches!(
                selection.checkpoints_until(
                    &request,
                    1024,
                    Duration::from_secs(2),
                    Instant::now() + Duration::from_secs(20)
                ),
                Err(Code::Unavailable)
            ));
            assert!(listener.accept().is_err());
        }
        assert!(selection.endpoint(&Request::GetHealth).is_err());
        drop(listener);
        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(root).unwrap();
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
    #[test]
    fn normal_and_original_only_cold_renewal_bootstrap_reopen_and_rejections() {
        use std::{
            fs,
            io::{Read, Write},
            os::unix::{fs::PermissionsExt, net::UnixListener},
        };
        let (binding, original, directory) = renewal_fixture();
        let timestamp = now().unwrap();
        let renewed = renewal::issue(
            &binding,
            &original,
            &directory,
            None,
            &key(1),
            timestamp,
            3600,
        )
        .unwrap();
        let raw = renewed.encode().unwrap();
        let root = std::env::temp_dir().join(format!("cec-authority-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["normal", "cold"] {
            fs::create_dir(root.join(name)).unwrap();
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let socket = root.join("socks");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let served = raw.clone();
        let worker = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                stream.write_all(&[5, 2]).unwrap();
                stream.read_exact(&mut [0; 67]).unwrap();
                stream.write_all(&[1, 0]).unwrap();
                let mut connect = [0; 5];
                stream.read_exact(&mut connect).unwrap();
                assert_eq!(&connect[..4], &[5, 1, 0, 3]);
                let mut host = vec![0; connect[4] as usize + 2];
                stream.read_exact(&mut host).unwrap();
                assert!(host[..host.len() - 2].ends_with(b".onion"));
                assert_eq!(&host[host.len() - 2..], &86u16.to_be_bytes());
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 4096);
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("GET /pndr/authority-renewal HTTP/1.1\r\n"));
                assert!(!request.to_ascii_lowercase().contains("authorization"));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    served.len()
                )
                .unwrap();
                stream.write_all(&served).unwrap();
            }
        });
        for name in ["normal", "cold"] {
            let floor = root.join(name).join("authority-floor");
            let accepted = resolve_authority(
                &binding,
                &original,
                &directory,
                &socket,
                Duration::from_secs(3),
                &floor,
            )
            .unwrap();
            assert_eq!(accepted, renewed);
            assert_eq!(
                resolve_authority(
                    &binding,
                    &original,
                    &directory,
                    &socket,
                    Duration::from_secs(3),
                    &floor
                )
                .unwrap(),
                renewed
            );
            let selection = CheckedSelection {
                binding: binding.clone(),
                current: accepted.terminal().unwrap().to_vec(),
                submission_key: key(6).verifying_key().to_bytes(),
                submission_alias: "native-submit".into(),
                history_key: key(6).verifying_key().to_bytes(),
                history_alias: "native-history".into(),
                socks: PrivateTorConfig::new(&socket, Duration::from_secs(3)).unwrap(),
                pin: original.clone(),
            };
            assert!(selection.endpoint(&Request::GetHealth).is_ok());
            let original_bundle = renewal::Bundle {
                chain: vec![original.clone()],
                directory: directory.clone(),
            }
            .encode()
            .unwrap();
            assert!(
                accept_authority(&binding, &original, &directory, &floor, &original_bundle)
                    .is_err()
            );
            let conflict = renewal::issue(
                &binding,
                &original,
                &directory,
                None,
                &key(1),
                timestamp + 1,
                3600,
            )
            .unwrap()
            .encode()
            .unwrap();
            assert!(accept_authority(&binding, &original, &directory, &floor, &conflict).is_err());
            let mut foreign = binding.clone();
            foreign.context = [33; 32];
            assert!(accept_authority(&foreign, &original, &directory, &floor, &raw).is_err());
            let mut bad = raw.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(accept_authority(&binding, &original, &directory, &floor, &bad).is_err());
            assert_eq!(
                crate::private_authority_store::read(&floor, renewal::MAX_BYTES)
                    .unwrap()
                    .unwrap(),
                raw
            );
        }
        worker.join().unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
