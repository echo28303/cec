//! Fresh S25 service provisioning only. No native result, receipt, financial
//! history, or payment-state token is constructed here. Financial namespaces use
//! the unchanged S18LabV1 profile; requests have independent bounded admission.
use crate::{
    Error, Metrics, Result, admission as a, catalog as c, laboratory as l, private_gateway as g,
    protocol as p,
    publication::wire::Capacity,
    s25_requests,
    store::{Limits, Store},
};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const ALIASES: [&str; 6] = ["s25-sa", "s25-ra", "s25-sb", "s25-rb", "s25-qa", "s25-qb"];

/// Provider logical ticks, distinct from the signed route's wall-clock validity.
#[derive(Clone, Copy)]
pub struct RequestHorizons {
    pub new_admission_until: u64,
    pub max_funded_until: u64,
    pub stage_lifetime: u64,
}
type RequestOriginal = (
    c::Enrollment,
    a::Permission,
    Zeroizing<Vec<u8>>,
    RequestHorizons,
);
pub struct Provisioned {
    /// Sender A, recipient A, sender B, recipient B, all original S18LabV1.
    pub financial: [l::Original; 4],
    pub pending: PendingRoutes,
}
pub struct PendingRoutes {
    root: PathBuf,
    network: p::Id,
    context: Vec<u8>,
    financial: [c::Enrollment; 4],
    requests: [RequestOriginal; 2],
}
pub struct Prepared {
    pub request_horizons: [RequestHorizons; 2],
    /// Each route config authenticates an explicit private Tor provider route.
    pub routes: Vec<g::Config>,
}
fn new_dir(path: &Path) -> Result<()> {
    l::need(l::is_s25_path(path))?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| Error::StorageUnavailable)?;
    crate::private_root(path).map(|_| ())
}

fn request_namespace(
    root: &Path,
    network: p::Id,
    clock: &Path,
) -> Result<(
    c::Enrollment,
    a::Permission,
    Zeroizing<Vec<u8>>,
    RequestHorizons,
)> {
    l::need(l::is_s25_path(root) && l::is_s25_path(clock))?;
    let metrics = Arc::new(Metrics::default());
    let namespace = l::random()?;
    let stage = l::random()?;
    let mut policy = a::Policy::laboratory(l::random()?, l::random()?);
    // Separate request policy only; no monetary service credits are reassigned.
    policy.stage_objects = s25_requests::MAX_REQUESTS as u64;
    policy.stage_bytes = (s25_requests::MAX_REQUESTS * s25_requests::ENVELOPE_BYTES) as u64;
    policy.lifetime_reservations = 16;
    let horizons = RequestHorizons {
        new_admission_until: policy.new_admission_until,
        max_funded_until: policy.max_funded_until,
        stage_lifetime: policy.stage_lifetime,
    };
    let grants = [1, 2]
        .map(|right| {
            Ok(p::Grant {
                capacity: Capacity::Legacy,
                namespace,
                id: if right == 1 { stage } else { l::random()? },
                right,
                max_object: s25_requests::ENVELOPE_BYTES as u32,
                max_objects: s25_requests::MAX_REQUESTS as u32,
                max_bytes: (s25_requests::MAX_REQUESTS * s25_requests::ENVELOPE_BYTES) as u64,
                generation: 1,
            })
        })
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    // FundedConfig requires the complete stage/sponsor/renewal permission
    // registry even though this request lane uses only its stage credential.
    let permissions = (1..=3)
        .map(|right| {
            Ok(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { l::random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: if right == 3 { l::random()? } else { [0; 32] },
                generation: 1,
                right,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let discover = c::DiscoverFields::new(namespace, l::random()?, l::random()?, 1, 2)?;
    let limits = Limits {
        objects: (policy.stage_objects + policy.protected_members + policy.completion_objects)
            as u32,
        bytes: policy.stage_bytes + policy.protected_bytes + policy.completion_bytes,
    };
    let (funded, enrollment) = Store::provision_catalog(
        root,
        network,
        namespace,
        limits,
        grants,
        policy.clone(),
        permissions,
        discover,
        c::reserved_metadata(&policy)?,
        metrics.clone(),
    )
    .map_err(|error| {
        eprintln!("S25_REQUEST_SETUP_PROVISION_CATALOG class={}", error as u8);
        error
    })?;
    let store = Store::open_with_clock(root, metrics, Arc::new(l::LogicalClock(clock.to_owned())))?;
    store.authorize_catalog_access(enrollment.discover().bytes(), c::Access::Discover)?;
    let permission = funded
        .permissions
        .into_iter()
        .find(|permission| permission.fields().right == 1)
        .ok_or(Error::IntegrityFailure)?;
    let config = l::read(&root.join("config"), crate::journal::MAX_CONFIG12)?;
    l::original_funding_policy_bytes(&config, &enrollment)?;
    Ok((enrollment, permission, config, horizons))
}

/// Call once with a fresh empty offline/p and the original independent owner
/// context160 records. No prior wallet/provider/authority database is opened.
pub fn provision(root: &Path, clock: &Path, originals: &[Vec<u8>; 2]) -> Result<Provisioned> {
    let base = Path::new(l::PRIVATE_S25);
    l::need(
        root == base.join("p")
            && clock == base.join("clock")
            && root.canonicalize().is_ok_and(|p| p == root)
            && originals.iter().all(|v| v.len() == 160)
            && originals[0][..128] == originals[1][..128]
            && originals[0] != originals[1],
    )?;
    crate::private_root(root)?;
    l::need(
        fs::read_dir(root)
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none(),
    )?;
    let logical_now = u64::from_be_bytes(
        l::read(clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    l::need(
        logical_now > 0
            && logical_now < a::Policy::s18_laboratory([0; 32], [0; 32]).new_admission_until,
    )?;
    let network = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    let sessions = [l::random()?, l::random()?];
    let mut seeds = [Zeroizing::new(l::random()?), Zeroizing::new(l::random()?)];
    if SigningKey::from_bytes(&seeds[0]).verifying_key().to_bytes()
        > SigningKey::from_bytes(&seeds[1]).verifying_key().to_bytes()
    {
        seeds.swap(0, 1);
    }
    let provision = |slot: usize| {
        l::provision_s18_capacity_domain(
            &root.join(["sa", "ra", "sb", "rb"][slot]),
            network,
            sessions[slot % 2],
            clock,
            &seeds[slot / 2],
            slot % 2 == 1,
            Capacity::S18LabV1,
        )
    };
    let financial = [provision(0)?, provision(1)?, provision(2)?, provision(3)?];
    drop(seeds);
    let request_roots = [root.join("qa"), root.join("qb")];
    let requests = [
        request_namespace(&request_roots[0], network, clock)?,
        request_namespace(&request_roots[1], network, clock)?,
    ];
    let catalogs = std::array::from_fn(|slot| financial[slot].catalog.clone());
    Ok(Provisioned {
        financial,
        pending: PendingRoutes {
            root: root.to_owned(),
            network,
            context: originals[0][..128].to_vec(),
            financial: catalogs,
            requests,
        },
    })
}

/// One explicitly selected same-state repair of the observed failed first
/// request provisioning. Financial configuration/signers are reopened exactly;
/// no financial namespace, journal, wallet or authority is reset or replaced.
pub fn continue_request_setup(
    root: &Path,
    clock: &Path,
    originals: &[Vec<u8>; 2],
) -> Result<Provisioned> {
    let base = Path::new(l::PRIVATE_S25);
    l::need(
        root == base.join("p")
            && clock == base.join("clock")
            && originals.iter().all(|o| o.len() == 160)
            && originals[0][..128] == originals[1][..128]
            && originals[0] != originals[1],
    )?;
    crate::private_root(root)?;
    let mut names = fs::read_dir(root)
        .map_err(|_| Error::StorageUnavailable)?
        .map(|entry| {
            entry
                .map(|e| e.file_name())
                .map_err(|_| Error::StorageUnavailable)
        })
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    l::need(names == ["qa", "ra", "rb", "sa", "sb"].map(std::ffi::OsString::from))?;
    let failed = root.join("qa");
    crate::private_root(&failed)?;
    l::need(
        failed.canonicalize().is_ok_and(|p| p == failed)
            && fs::read_dir(&failed)
                .map_err(|_| Error::StorageUnavailable)?
                .next()
                .is_none(),
    )?;
    let metrics = Arc::new(Metrics::default());
    let network: p::Id = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    let reopen = |name: &str| -> Result<l::Original> {
        eprintln!("S25_REQUEST_SETUP_CONTINUATION_CHECK_FINANCIAL");
        let path = root.join(name);
        let before = l::read(&path.join("config"), crate::journal::MAX_CONFIG12)?;
        let original = l::reopen_s25_domain(&path, clock)?;
        l::need(
            *original.catalog.pin().network() == network
                && l::original_capacity(&original) == Capacity::S18LabV1,
        )?;
        let store = Store::open_with_clock(
            &path,
            metrics.clone(),
            Arc::new(l::LogicalClock(clock.to_owned())),
        )?;
        let counts = store.audit()?;
        let status = store.service_status()?;
        l::need(
            counts.objects == 0
                && counts.bytes == 0
                && status.funded
                && !status.draining
                && !status.retained_obligations,
        )?;
        let query = l::random()?;
        let head = store.handle11(
            &c::Header11 {
                op: 1,
                capability: original.catalog.discover().clone(),
                query,
                length: 0,
            },
            &[],
        )?;
        let head = c::Head::verify(&head, &original.catalog, &query, &metrics)?;
        l::need(head.count() == 0 && head.tail() == original.catalog.anchor(&metrics))?;
        let query = l::random()?;
        let observed = store.handle12(
            &crate::journal::Header12 {
                op: crate::journal::OBSERVE,
                capability: original.credentials.read.clone(),
                query,
                length: 0,
            },
            &[],
        )?;
        let observed = crate::journal::Observation::verify(
            &observed,
            &original.enrollment,
            &query,
            None,
            &metrics,
        )?;
        l::need(
            observed.records().is_empty()
                && observed.prepares() == 0
                && observed.selections() == 0
                && observed.fences() == 0
                && observed.expected().revision == 0
                && observed.expected().selected == [0; 32],
        )?;
        l::need(
            l::read(&path.join("config"), crate::journal::MAX_CONFIG12)?.as_slice()
                == before.as_slice(),
        )?;
        Ok(original)
    };
    let financial = [reopen("sa")?, reopen("ra")?, reopen("sb")?, reopen("rb")?];
    // This create-once record bounds this exact repair and records the actual
    // unchanged financial config identities plus both original native contexts.
    let mut marker = Zeroizing::new(b"PNDRS25-CONTINUE-REQUEST-SETUP\x01".to_vec());
    for original in originals {
        marker.extend(original);
    }
    for original in &financial {
        marker.extend(original.catalog.config_digest());
    }
    l::write(&root.join("request-setup-continuation-01"), &marker)?;
    fs::rename(&failed, root.join("qa-failed-provision-01"))
        .map_err(|_| Error::StorageUnavailable)?;
    eprintln!("S25_REQUEST_SETUP_CONTINUATION FINANCIAL_PRESERVED_EMPTY_QA_RETAINED");
    let requests = [
        request_namespace(&root.join("qa"), network, clock)?,
        request_namespace(&root.join("qb"), network, clock)?,
    ];
    let catalogs = std::array::from_fn(|slot| financial[slot].catalog.clone());
    Ok(Provisioned {
        financial,
        pending: PendingRoutes {
            root: root.to_owned(),
            network,
            context: originals[0][..128].to_vec(),
            financial: catalogs,
            requests,
        },
    })
}

/// Reopen the original, already bootstrapped S25 services before the first
/// financial operation. This never provisions, rewrites routes, or resets a
/// request catalog: requests admitted by the original service remain retained.
pub fn reopen_services(
    root: &Path,
    clock: &Path,
    originals: &[Vec<u8>; 2],
) -> Result<[l::Original; 4]> {
    reopen_services_checked(root, clock, originals, false)
}
/// Retained financial DATA reopening only. The role7 controller must separately
/// authenticate every native publication and admitted-delivery scope before it
/// reports readiness; nonempty catalogs are never projected as an empty state.
pub fn reopen_financial_services(
    root: &Path,
    clock: &Path,
    originals: &[Vec<u8>; 2],
) -> Result<[l::Original; 4]> {
    check_transport_renewal()?;
    reopen_services_checked(root, clock, originals, true)
}
/// Exact second transport-renewal selection for the same financial DATA.
/// The caller still authenticates every retained publication/delivery scope.
pub fn reopen_financial_services_02(
    root: &Path,
    clock: &Path,
    originals: &[Vec<u8>; 2],
) -> Result<[l::Original; 4]> {
    check_transport_renewal_02()?;
    reopen_services_checked(root, clock, originals, true)
}
/// Explicit amended isolated-local fixture carrier. Signed historical transport
/// material authenticates the same provider roster; it grants no live Tor route.
pub fn reopen_financial_services_local(
    root: &Path,
    clock: &Path,
    originals: &[Vec<u8>; 2],
) -> Result<[l::Original; 4]> {
    check_isolated_local_transport()?;
    reopen_services_checked(root, clock, originals, true)
}
fn reopen_services_checked(
    root: &Path,
    clock: &Path,
    originals: &[Vec<u8>; 2],
    financial_state: bool,
) -> Result<[l::Original; 4]> {
    let base = Path::new(l::PRIVATE_S25);
    l::need(
        root == base.join("p")
            && clock == base.join("clock")
            && originals.iter().all(|o| o.len() == 160)
            && originals[0][..128] == originals[1][..128]
            && originals[0] != originals[1],
    )?;
    crate::private_root(root)?;
    l::need(
        l::read(&root.join("service-enrollment-ready"), 64)?.as_slice()
            == b"S25_FRESH_SERVICE_ENROLLMENT_READY\n"
            && l::read(&root.join("bootstrap-ready"), 64)?.as_slice()
                == b"S25_FRESH_PRIVATE_ROUTES_READY\n",
    )?;
    let metrics = Arc::new(Metrics::default());
    let network: p::Id = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    let reopen = |name: &str| -> Result<l::Original> {
        let path = root.join(name);
        let config = l::read(&path.join("config"), crate::journal::MAX_CONFIG12)?;
        let original = l::reopen_s25_domain(&path, clock)?;
        l::need(
            *original.catalog.pin().network() == network
                && l::original_capacity(&original) == Capacity::S18LabV1,
        )?;
        let store = Store::open_with_clock(
            &path,
            metrics.clone(),
            Arc::new(l::LogicalClock(clock.to_owned())),
        )?;
        let counts = store.audit()?;
        if !financial_state {
            l::need(counts.objects == 0 && counts.bytes == 0)?;
        }
        let query = l::random()?;
        let observed = store.handle12(
            &crate::journal::Header12 {
                op: crate::journal::OBSERVE,
                capability: original.credentials.read.clone(),
                query,
                length: 0,
            },
            &[],
        )?;
        let observed = crate::journal::Observation::verify(
            &observed,
            &original.enrollment,
            &query,
            None,
            &metrics,
        )?;
        if !financial_state {
            l::need(
                observed.records().is_empty()
                    && observed.prepares() == 0
                    && observed.selections() == 0
                    && observed.fences() == 0
                    && observed.expected().revision == 0
                    && observed.expected().selected == [0; 32],
            )?;
        }
        l::need(
            l::read(&path.join("config"), crate::journal::MAX_CONFIG12)?.as_slice()
                == config.as_slice(),
        )?;
        Ok(original)
    };
    let financial = [reopen("sa")?, reopen("ra")?, reopen("sb")?, reopen("rb")?];
    let mut configs = Vec::new();
    for slot in 0..6 {
        let raw = l::read(
            &root.join(format!("gateway-{slot}.config")),
            g::MAX_CONFIG_BYTES,
        )?;
        let config = g::Config::decode(&raw).map_err(|_| Error::IntegrityFailure)?;
        l::need(
            config
                .encode()
                .map_err(|_| Error::IntegrityFailure)?
                .as_slice()
                == raw.as_slice()
                && config.binding.network == network
                && config.alias == ALIASES[slot]
                && config.listen_socket == root.join(format!("g{slot}/m.sock"))
                && config.socks_socket == base.join("t/client/socks")
                && config.capacity
                    == if slot < 4 {
                        Capacity::S18LabV1
                    } else {
                        Capacity::Legacy
                    }
                && config.service_timeout == Duration::from_secs(1800),
        )?;
        if slot < 4 {
            l::need(config.service_key == *financial[slot].catalog.pin().public_key())?;
        }
        if let Some(first) = configs.first() {
            let first: &g::Config = first;
            l::need(
                config.binding == first.binding
                    && config.expected_manifest_digest == first.expected_manifest_digest
                    && config.manifest == first.manifest,
            )?;
        }
        configs.push(config);
    }
    let mut catalogs = financial
        .iter()
        .map(|o| o.catalog.clone())
        .collect::<Vec<_>>();
    for owner in 0..2 {
        let kit =
            s25_requests::Kit::read(&root.join(["alice-request-kit", "bob-request-kit"][owner]))?;
        let path = root.join(["qa", "qb"][owner]);
        crate::private_root(&path)?;
        let store = Store::open_with_clock(
            &path,
            metrics.clone(),
            Arc::new(l::LogicalClock(clock.to_owned())),
        )?;
        store.audit()?;
        store.authorize_catalog_access(kit.enrollment.discover().bytes(), c::Access::Discover)?;
        l::need(
            kit.service_config.as_slice()
                == l::read(&path.join("config"), crate::journal::MAX_CONFIG12)?.as_slice()
                && kit.route.encode().map_err(|_| Error::IntegrityFailure)?
                    == configs[4 + owner]
                        .encode()
                        .map_err(|_| Error::IntegrityFailure)?
                && kit.financial.config_digest() == financial[owner].catalog.config_digest()
                && kit.financial.namespace() == financial[owner].catalog.namespace()
                && *store.pin().public_key() == *kit.enrollment.pin().public_key(),
        )?;
        // Constructor verifies the signed enrollment/config/route association;
        // it does not connect, reserve, or write any object.
        kit.mailbox(metrics.clone())?;
        catalogs.push(kit.enrollment);
    }
    let context = p::hash(
        &[
            b"CEC-PNDR-S25-SERVICE-CONTEXT-v1\0".as_slice(),
            &originals[0][..128],
        ]
        .concat(),
        &metrics,
    );
    let mut enrolled = b"CEC-PNDR-S25-SERVICE-ENROLLMENT-v1\0".to_vec();
    for enrollment in &catalogs {
        enrolled.extend(enrollment.namespace());
        enrolled.extend(enrollment.config_digest());
        enrolled.extend(enrollment.pin().public_key());
    }
    l::need(
        configs[0].binding.context == context
            && configs[0].binding.enrollment == p::hash(&enrolled, &metrics),
    )?;
    Ok(financial)
}

#[cfg(test)]
mod request_setup_tests {
    use super::*;
    #[test]
    #[ignore = "requires an explicit fresh private S25 request-rights test root"]
    fn request_namespace_provisions_complete_funded_registry() {
        let root =
            PathBuf::from(std::env::var_os("PNDR_S25_REQUEST_TEST_ROOT").expect("S25_TEST_ROOT"));
        assert!(l::is_s25_path(&root));
        crate::private_root(&root).unwrap();
        assert!(fs::read_dir(&root).unwrap().next().is_none());
        let clock = root.join("clock");
        l::write(&clock, &100u64.to_be_bytes()).unwrap();
        let (enrollment, stage, raw, horizon) =
            request_namespace(&root.join("request"), l::random().unwrap(), &clock).unwrap();
        // The actual shared FundedConfig parser requires all three distinct
        // permission rights. The original one-right provision fails this call.
        let policy = l::original_funding_policy_bytes(&raw, &enrollment).unwrap();
        assert_eq!(stage.fields().right, 1);
        assert_eq!(policy.stage_objects, s25_requests::MAX_REQUESTS as u64);
        assert_eq!(
            policy.stage_bytes,
            (s25_requests::MAX_REQUESTS * s25_requests::ENVELOPE_BYTES) as u64
        );
        assert_eq!(policy.lifetime_reservations, 16);
        assert_eq!(horizon.stage_lifetime, policy.stage_lifetime);
    }
}
impl PendingRoutes {
    /// Freeze the selected signed routes after the one fresh Tor service publishes
    /// its hostname. Existing enrollment/configuration is preserved unchanged.
    pub fn finish(self, socks: &Path, onion: &str) -> Result<Prepared> {
        let Self {
            root,
            network,
            context,
            financial,
            requests,
        } = self;
        l::need(socks == Path::new(l::PRIVATE_S25).join("t/client/socks"))?;
        g::routes::validate_onion(onion).map_err(|_| Error::Denied)?;
        let service_keys: Vec<_> = financial
            .iter()
            .map(|o| *o.pin().public_key())
            .chain(requests.iter().map(|r| *r.0.pin().public_key()))
            .collect();
        let metrics = Metrics::default();
        let context = p::hash(
            &[
                b"CEC-PNDR-S25-SERVICE-CONTEXT-v1\0".as_slice(),
                context.as_slice(),
            ]
            .concat(),
            &metrics,
        );
        let mut enrollment = b"CEC-PNDR-S25-SERVICE-ENROLLMENT-v1\0".to_vec();
        for e in financial.iter().chain(requests.iter().map(|r| &r.0)) {
            enrollment.extend(e.namespace());
            enrollment.extend(e.config_digest());
            enrollment.extend(e.pin().public_key());
        }
        let issuer_seed = Zeroizing::new(l::random()?);
        let issuer = SigningKey::from_bytes(&issuer_seed);
        let binding = g::routes::Binding::new(
            network,
            context,
            p::hash(&enrollment, &metrics),
            issuer.verifying_key().to_bytes(),
        )
        .map_err(|_| Error::Denied)?;
        let operations = [
            g::FAMILY_OBJECT,
            g::FAMILY_ADMISSION,
            g::FAMILY_CATALOG,
            g::FAMILY_JOURNAL,
            g::FAMILY_PUBLICATION,
        ]
        .into_iter()
        .flat_map(|family| (1..=16).filter_map(move |op| g::operation_id(family, op)))
        .collect::<Vec<_>>();
        let request_operations = [g::FAMILY_OBJECT, g::FAMILY_ADMISSION, g::FAMILY_CATALOG]
            .into_iter()
            .flat_map(|family| (1..=6).filter_map(move |op| g::operation_id(family, op)))
            .collect::<Vec<_>>();
        let routes = (0..6)
            .map(|slot| {
                g::routes::Route::new(
                    g::routes::RouteRole::Provider,
                    service_keys[slot],
                    ALIASES[slot].to_owned(),
                    onion.to_owned(),
                    81 + slot as u16,
                    if slot < 4 {
                        operations.clone()
                    } else {
                        request_operations.clone()
                    },
                )
                .map_err(|_| Error::Denied)
            })
            .collect::<Result<Vec<_>>>()?;
        let start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Invalid)?
            .as_secs();
        let manifest = g::routes::Manifest::new(
            binding.clone(),
            1,
            [0; 32],
            start,
            start.checked_add(3600).ok_or(Error::Invalid)?,
            routes,
        )
        .map_err(|_| Error::Denied)?;
        let mut manifest = manifest.encode().map_err(|_| Error::Invalid)?;
        manifest.extend(
            issuer
                .sign(&g::routes::signature_message(&manifest).map_err(|_| Error::Invalid)?)
                .to_bytes(),
        );
        let digest = g::routes::signed_digest(&manifest).map_err(|_| Error::Invalid)?;
        let mut configs = Vec::new();
        for slot in 0..6 {
            let directory = root.join(format!("g{slot}"));
            new_dir(&directory)?;
            let config = g::Config {
                policy: g::routes::Policy::PrivateTorV1,
                binding: binding.clone(),
                expected_manifest_digest: digest,
                manifest: manifest.clone(),
                service_key: service_keys[slot],
                alias: ALIASES[slot].to_owned(),
                socks_socket: socks.to_owned(),
                listen_socket: directory.join("m.sock"),
                capacity: if slot < 4 {
                    Capacity::S18LabV1
                } else {
                    Capacity::Legacy
                },
                handshake_timeout: Duration::from_secs(90),
                request_timeout: Duration::from_secs(90),
                service_timeout: Duration::from_secs(1800),
                max_connections: 1000,
            };
            l::write(
                &root.join(format!("gateway-{slot}.config")),
                &config.encode().map_err(|_| Error::Invalid)?,
            )?;
            configs.push(config);
        }
        let request_horizons = [requests[0].3, requests[1].3];
        for (owner, (enrollment, stage, service_config, _)) in requests.into_iter().enumerate() {
            // Independently retained original discovery coordinates only. This
            // zero-count anchor is not a provider response or financial token.
            let mut floor = Vec::new();
            for id in [
                enrollment.pin().network(),
                enrollment.pin().service(),
                enrollment.namespace(),
                enrollment.catalog(),
                enrollment.config_digest(),
            ] {
                floor.extend(id);
            }
            floor.extend(0u64.to_be_bytes());
            floor.extend(enrollment.anchor(&metrics));
            l::write(&root.join(format!("request-{owner}-floor")), &floor)?;
            let kit = s25_requests::Kit {
                enrollment,
                stage,
                service_config,
                financial: financial[owner].clone(),
                route: g::Config::decode(&configs[4 + owner].encode().map_err(|_| Error::Invalid)?)
                    .map_err(|_| Error::Invalid)?,
            };
            l::write(
                &root.join(["alice-request-kit", "bob-request-kit"][owner]),
                &kit.encode()?,
            )?;
        }
        Ok(Prepared {
            request_horizons,
            routes: configs,
        })
    }
}

// Exact owner-approved transport re-enrollment. This replaces no provider,
// wallet, signing history, financial enrollment, request capability or limit.
const TRANSPORT_STAGE: &str = "transport-reenrollment-01";
const TRANSPORT_READY: &[u8] = b"CEC-PNDR-S25-TRANSPORT-REENROLLMENT-v1\n";
fn transport_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Invalid)
}
fn transport_stopped(base: &Path) -> Result<()> {
    let root = base.join("p");
    let mut sockets = vec![
        base.join("a.sock"),
        base.join("b.sock"),
        root.join("c.sock"),
    ];
    sockets.extend(["sa", "ra", "sb", "rb", "qa", "qb"].map(|name| root.join(name).join("m.sock")));
    sockets.extend((0..6).map(|slot| root.join(format!("g{slot}/m.sock"))));
    for socket in sockets {
        l::need(
            matches!(fs::symlink_metadata(socket), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        )?;
    }
    Ok(())
}
fn transport_manifest(config: &g::Config) -> Result<g::routes::Manifest> {
    config
        .route_validity()
        .map_err(|_| Error::IntegrityFailure)?;
    g::routes::Manifest::parse(
        config
            .manifest
            .get(
                ..config
                    .manifest
                    .len()
                    .checked_sub(64)
                    .ok_or(Error::Invalid)?,
            )
            .ok_or(Error::Invalid)?,
    )
    .map_err(|_| Error::IntegrityFailure)
}
fn transport_originals(
    root: &Path,
    now: u64,
) -> Result<(Vec<g::Config>, Vec<Zeroizing<Vec<u8>>>, Vec<u8>)> {
    use sha2::{Digest, Sha256};
    let mut configs = Vec::new();
    let mut kits = Vec::new();
    let mut digests = b"PNDRS25-TRANSPORT-ORIGINALS\x01".to_vec();
    for slot in 0..6 {
        let raw = l::read(
            &root.join(format!("gateway-{slot}.config")),
            g::MAX_CONFIG_BYTES,
        )?;
        let config = g::Config::decode(&raw).map_err(|_| Error::IntegrityFailure)?;
        let manifest = transport_manifest(&config)?;
        l::need(
            config
                .encode()
                .map_err(|_| Error::IntegrityFailure)?
                .as_slice()
                == raw.as_slice()
                && config.alias == ALIASES[slot]
                && config.listen_socket == root.join(format!("g{slot}/m.sock"))
                && config.socks_socket
                    == root.parent().ok_or(Error::Invalid)?.join("t/client/socks")
                && config.capacity
                    == if slot < 4 {
                        Capacity::S18LabV1
                    } else {
                        Capacity::Legacy
                    }
                && config.service_timeout == Duration::from_secs(1800)
                && manifest.sequence == 1
                && manifest.predecessor == [0; 32]
                && manifest.routes.len() == 6
                && manifest.expires_at.checked_sub(manifest.not_before) == Some(3600)
                && now >= manifest.expires_at,
        )?;
        if let Some(first) = configs.first() {
            let first: &g::Config = first;
            l::need(
                config.binding == first.binding
                    && config.manifest == first.manifest
                    && config.expected_manifest_digest == first.expected_manifest_digest,
            )?;
        }
        let matching = manifest
            .routes
            .iter()
            .filter(|route| {
                route.role == g::routes::RouteRole::Provider
                    && route.alias == ALIASES[slot]
                    && route.service_key == config.service_key
                    && route.port == 81 + slot as u16
            })
            .count();
        l::need(matching == 1)?;
        digests.extend(Sha256::digest(raw.as_slice()));
        configs.push(config);
    }
    for (owner, name) in ["alice-request-kit", "bob-request-kit"].iter().enumerate() {
        let raw = l::read(&root.join(name), s25_requests::KIT_BYTES)?;
        let kit = s25_requests::Kit::decode(&raw)?;
        l::need(
            kit.route.encode().map_err(|_| Error::IntegrityFailure)?
                == configs[4 + owner]
                    .encode()
                    .map_err(|_| Error::IntegrityFailure)?,
        )?;
        digests.extend(Sha256::digest(raw.as_slice()));
        kits.push(raw);
    }
    Ok((configs, kits, digests))
}
/// Compare independently authenticated old/new configurations after restoring
/// only the explicitly approved root and signed manifest fields.
fn transport_check_pair(old: &g::Config, new: &g::Config, now: u64) -> Result<()> {
    transport_check_pair_historical(old, new)?;
    let replacement = transport_manifest(new)?;
    l::need(
        replacement.not_before <= now
            && replacement
                .expires_at
                .checked_sub(now)
                .is_some_and(|remaining| remaining > 1800),
    )
}
/// Authentication of retained ancestry DATA only; this never grants a usable
/// route or bypasses the separate adoption freshness checks.
fn transport_check_pair_historical(old: &g::Config, new: &g::Config) -> Result<()> {
    let original = transport_manifest(old)?;
    let replacement = transport_manifest(new)?;
    l::need(
        replacement.binding.network == original.binding.network
            && replacement.binding.context == original.binding.context
            && replacement.binding.enrollment == original.binding.enrollment
            && replacement.binding.directory_key != original.binding.directory_key
            && replacement.policy == original.policy
            && replacement.routes == original.routes
            && replacement.sequence == 1
            && replacement.predecessor == [0; 32]
            && replacement.expires_at.checked_sub(replacement.not_before) == Some(3600)
            && replacement.not_before >= original.expires_at,
    )?;
    let mut restored = g::Config::decode(&new.encode().map_err(|_| Error::IntegrityFailure)?)
        .map_err(|_| Error::IntegrityFailure)?;
    restored.binding = old.binding.clone();
    restored.expected_manifest_digest = old.expected_manifest_digest;
    restored.manifest = old.manifest.clone();
    l::need(
        restored.encode().map_err(|_| Error::IntegrityFailure)?
            == old.encode().map_err(|_| Error::IntegrityFailure)?,
    )
}
/// Prepare one immutable candidate under the exact S25 root, only while owner,
/// provider, coordinator and gateway sockets are absent. No original is written.
pub fn prepare_transport_reenrollment() -> Result<()> {
    let base = Path::new(l::PRIVATE_S25);
    let root = base.join("p");
    crate::private_root(base)?;
    crate::private_root(&root)?;
    l::need(
        base.canonicalize().is_ok_and(|p| p == base)
            && root.canonicalize().is_ok_and(|p| p == root),
    )?;
    transport_stopped(base)?;
    let now = transport_now()?;
    let (originals, kits, digests) = transport_originals(&root, now)?;
    transport_stopped(base)?;
    let stage = root.join(TRANSPORT_STAGE);
    match fs::symlink_metadata(&stage) {
        Ok(_) => return check_transport_reenrollment(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(Error::StorageUnavailable),
    }
    new_dir(&stage)?;
    // Retain the new independent issuer before its first signature. Failed
    // partial preparation remains intact and never causes automatic reroll.
    let seed = Zeroizing::new(l::random()?);
    l::write(&stage.join("issuer"), seed.as_slice())?;
    l::write(&stage.join("original-digests"), &digests)?;
    let issuer = SigningKey::from_bytes(&seed);
    let old = transport_manifest(&originals[0])?;
    let binding = g::routes::Binding::new(
        old.binding.network,
        old.binding.context,
        old.binding.enrollment,
        issuer.verifying_key().to_bytes(),
    )
    .map_err(|_| Error::Denied)?;
    l::need(binding.directory_key != old.binding.directory_key)?;
    let manifest = g::routes::Manifest::new(
        binding.clone(),
        1,
        [0; 32],
        now,
        now.checked_add(3600).ok_or(Error::Invalid)?,
        old.routes,
    )
    .map_err(|_| Error::Denied)?;
    let mut signed = manifest.encode().map_err(|_| Error::Invalid)?;
    signed.extend(
        issuer
            .sign(&g::routes::signature_message(&signed).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    l::write(&stage.join("manifest"), &signed)?;
    let digest = g::routes::signed_digest(&signed).map_err(|_| Error::Invalid)?;
    for (slot, old) in originals.iter().enumerate() {
        let mut replacement = g::Config::decode(&old.encode().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        replacement.binding = binding.clone();
        replacement.manifest = signed.clone();
        replacement.expected_manifest_digest = digest;
        transport_check_pair(old, &replacement, now)?;
        l::write(
            &stage.join(format!("gateway-{slot}.config")),
            &replacement.encode().map_err(|_| Error::Invalid)?,
        )?;
    }
    for (owner, name) in ["alice-request-kit", "bob-request-kit"].iter().enumerate() {
        let mut kit = s25_requests::Kit::decode(&kits[owner])?;
        kit.route = g::Config::load(&stage.join(format!("gateway-{}.config", 4 + owner)))
            .map_err(|_| Error::IntegrityFailure)?;
        l::write(&stage.join(name), &kit.encode()?)?;
    }
    transport_check_candidate(false)?;
    l::write(&stage.join("ready"), TRANSPORT_READY)?;
    check_transport_reenrollment()
}
/// Independent fixed-path readback, safe while services run. Authenticates all
/// originals/candidates and the retained issuer, exact nonroute kit bytes and
/// current 3600-second window with more than one full 1800-second service
/// session remaining. This is an adoption/readback gate, not a monitor to
/// rerun throughout an already admitted service session. Opens no wallet/provider
/// store or listener and never extends the signed deadline.
pub fn check_transport_reenrollment() -> Result<()> {
    transport_check_candidate(true)
}
fn transport_check_candidate(require_ready: bool) -> Result<()> {
    transport_authenticate_candidate(require_ready, true)
}
fn transport_authenticate_candidate(require_ready: bool, adoption: bool) -> Result<()> {
    let base = Path::new(l::PRIVATE_S25);
    let root = base.join("p");
    let stage = root.join(TRANSPORT_STAGE);
    crate::private_root(base)?;
    crate::private_root(&root)?;
    crate::private_root(&stage)?;
    l::need(
        base.canonicalize().is_ok_and(|p| p == base)
            && stage.canonicalize().is_ok_and(|p| p == stage),
    )?;
    let now = transport_now()?;
    let (originals, old_kits, digests) = transport_originals(&root, now)?;
    l::need(l::read(&stage.join("original-digests"), 512)?.as_slice() == digests)?;
    let seed = l::read(&stage.join("issuer"), 32)?;
    let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| Error::Invalid)?;
    let issuer = SigningKey::from_bytes(seed);
    let manifest = l::read(&stage.join("manifest"), g::routes::MAX_MANIFEST_BYTES)?;
    for (slot, old) in originals.iter().enumerate() {
        let replacement = g::Config::load(&stage.join(format!("gateway-{slot}.config")))
            .map_err(|_| Error::IntegrityFailure)?;
        if adoption {
            transport_check_pair(old, &replacement, now)?;
        } else {
            transport_check_pair_historical(old, &replacement)?;
        }
        l::need(
            replacement.manifest == manifest.as_slice()
                && replacement.binding.directory_key == issuer.verifying_key().to_bytes(),
        )?;
    }
    for (owner, name) in ["alice-request-kit", "bob-request-kit"].iter().enumerate() {
        let candidate_raw = l::read(&stage.join(name), s25_requests::KIT_BYTES)?;
        let mut kit = s25_requests::Kit::decode(&candidate_raw)?;
        l::need(
            kit.route.encode().map_err(|_| Error::IntegrityFailure)?
                == g::Config::load(&stage.join(format!("gateway-{}.config", 4 + owner)))
                    .map_err(|_| Error::IntegrityFailure)?
                    .encode()
                    .map_err(|_| Error::IntegrityFailure)?,
        )?;
        // Restoring the old route must restore every byte of the original kit.
        kit.route = g::Config::decode(
            &originals[4 + owner]
                .encode()
                .map_err(|_| Error::IntegrityFailure)?,
        )
        .map_err(|_| Error::IntegrityFailure)?;
        l::need(kit.encode()?.as_slice() == old_kits[owner].as_slice())?;
    }
    let mut expected = vec![
        "issuer".to_string(),
        "manifest".into(),
        "original-digests".into(),
        "alice-request-kit".into(),
        "bob-request-kit".into(),
    ];
    expected.extend((0..6).map(|slot| format!("gateway-{slot}.config")));
    if require_ready {
        l::need(l::read(&stage.join("ready"), 64)?.as_slice() == TRANSPORT_READY)?;
        expected.push("ready".into());
    }
    let actual = fs::read_dir(&stage)
        .map_err(|_| Error::StorageUnavailable)?
        .map(|entry| {
            entry
                .map_err(|_| Error::StorageUnavailable)?
                .file_name()
                .into_string()
                .map_err(|_| Error::Invalid)
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    l::need(actual == expected.into_iter().collect())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransportRenewal {
    First,
    Second,
}
impl TransportRenewal {
    fn stage(self) -> &'static str {
        match self {
            Self::First => "transport-renewal-01",
            Self::Second => "transport-renewal-02",
        }
    }
    fn predecessor(self) -> &'static str {
        match self {
            Self::First => TRANSPORT_STAGE,
            Self::Second => "transport-renewal-01",
        }
    }
    fn sequence(self) -> u64 {
        match self {
            Self::First => 2,
            Self::Second => 3,
        }
    }
}
const TRANSPORT_RENEWAL_READY: &[u8] = b"CEC-PNDR-S25-TRANSPORT-RENEWAL-v1\n";
fn transport_renewal_scope(base: &Path, stage: &Path, renewal: TransportRenewal) -> Result<()> {
    l::need(base == Path::new(l::PRIVATE_S25) && stage == base.join("p").join(renewal.stage()))
}
fn transport_renewal_stopped(base: &Path, renewal: TransportRenewal) -> Result<()> {
    transport_stopped(base)?;
    for name in [
        "service-control-01",
        "service-control-02",
        "service-control-03",
        "service-control-04",
        "service-control-05",
    ] {
        let control = base.join("t").join(name);
        crate::private_root(&control)?;
        l::need(
            l::read(&control.join("closed"), 64)?.as_slice() == b"TOR_SERVICE_CLOSED\n"
                && matches!(fs::symlink_metadata(control.join("ready")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        )?;
    }
    if renewal == TransportRenewal::Second {
        for name in ["service-control-06", "service-control-07"] {
            let control = base.join("t").join(name);
            crate::private_root(&control)?;
            l::need(
                l::read(&control.join("closed"), 64)?.as_slice() == b"TOR_SERVICE_CLOSED\n"
                    && matches!(fs::symlink_metadata(control.join("ready")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            )?;
        }
    }
    Ok(())
}
/// Authenticate exact immutable predecessor bytes, including expired ancestry.
/// The original issuer is read only at its retained owner-private location; a
/// failed renewal cannot create, copy, replace or reroll issuer material.
fn transport_renewal_inputs(
    renewal: TransportRenewal,
) -> Result<(Vec<g::Config>, Vec<Zeroizing<Vec<u8>>>, Vec<u8>, SigningKey)> {
    use sha2::{Digest, Sha256};
    transport_authenticate_candidate(true, false)?;
    if renewal == TransportRenewal::Second {
        // Full retained seq1→seq2 ancestry is authenticated as historical DATA;
        // an expired first renewal never becomes a usable route here.
        transport_check_renewal_candidate(TransportRenewal::First, true, false)?;
    }
    let root = Path::new(l::PRIVATE_S25).join("p");
    let predecessor = root.join(renewal.predecessor());
    let seed = l::read(&root.join(TRANSPORT_STAGE).join("issuer"), 32)?;
    let issuer = SigningKey::from_bytes(seed.as_slice().try_into().map_err(|_| Error::Invalid)?);
    let mut digests = b"PNDRS25-TRANSPORT-PREDECESSOR\x01".to_vec();
    let signed = l::read(&predecessor.join("manifest"), g::routes::MAX_MANIFEST_BYTES)?;
    digests.extend(g::routes::signed_digest(&signed).map_err(|_| Error::IntegrityFailure)?);
    let mut configs = Vec::new();
    for slot in 0..6 {
        let raw = l::read(
            &predecessor.join(format!("gateway-{slot}.config")),
            g::MAX_CONFIG_BYTES,
        )?;
        let config = g::Config::decode(&raw).map_err(|_| Error::IntegrityFailure)?;
        l::need(
            config.binding.directory_key == issuer.verifying_key().to_bytes()
                && config.manifest == signed.as_slice(),
        )?;
        digests.extend(Sha256::digest(raw.as_slice()));
        configs.push(config);
    }
    let mut kits = Vec::new();
    for name in ["alice-request-kit", "bob-request-kit"] {
        let raw = l::read(&predecessor.join(name), s25_requests::KIT_BYTES)?;
        digests.extend(Sha256::digest(raw.as_slice()));
        kits.push(raw);
    }
    Ok((configs, kits, digests, issuer))
}
#[cfg(test)]
fn transport_check_renewal_pair(old: &g::Config, new: &g::Config, now: u64) -> Result<()> {
    transport_check_renewal_step(old, new, TransportRenewal::First, Some(now))
}
fn transport_check_renewal_step(
    old: &g::Config,
    new: &g::Config,
    renewal: TransportRenewal,
    adoption: Option<u64>,
) -> Result<()> {
    let original = transport_manifest(old)?;
    let replacement = transport_manifest(new)?;
    l::need(
        original.sequence == renewal.sequence() - 1
            && (renewal != TransportRenewal::First || original.predecessor == [0; 32])
            && replacement.binding == original.binding
            && replacement.policy == original.policy
            && replacement.routes == original.routes
            && replacement.sequence == renewal.sequence()
            && replacement.predecessor
                == g::routes::signed_digest(&old.manifest).map_err(|_| Error::IntegrityFailure)?
            && replacement.expires_at.checked_sub(replacement.not_before) == Some(3600)
            && replacement.not_before > original.not_before
            && replacement.expires_at > original.expires_at,
    )?;
    // transport_manifest authenticated both signatures, and the exact sequence/
    // signed predecessor above establishes continuity even for expired DATA.
    // Usable adoption additionally requires the unchanged finite fresh window.
    if let Some(now) = adoption {
        l::need(
            replacement.not_before <= now
                && replacement
                    .expires_at
                    .checked_sub(now)
                    .is_some_and(|remaining| remaining > 1800),
        )?;
        let mut trust = g::routes::Trust::from_retained(old.binding.clone(), &old.manifest)
            .map_err(|_| Error::IntegrityFailure)?;
        trust
            .verify(&new.manifest, now)
            .map_err(|_| Error::IntegrityFailure)?;
    }
    let mut restored = g::Config::decode(&new.encode().map_err(|_| Error::IntegrityFailure)?)
        .map_err(|_| Error::IntegrityFailure)?;
    restored.manifest = old.manifest.clone();
    restored.expected_manifest_digest = old.expected_manifest_digest;
    l::need(
        restored.encode().map_err(|_| Error::IntegrityFailure)?
            == old.encode().map_err(|_| Error::IntegrityFailure)?,
    )
}
/// One exact prospective same-issuer renewal, prepared with every owner/provider/
/// gateway stopped and control05 closed. Original enrollment and issuer remain
/// immutable; existing partial output is preserved and can only be checked.
pub fn prepare_transport_renewal() -> Result<()> {
    prepare_transport_renewal_step(TransportRenewal::First)
}
/// One exact sequence3 successor after controls01..07 closed; no further
/// renewal stage is admitted and no earlier stage is rewritten.
pub fn prepare_transport_renewal_02() -> Result<()> {
    prepare_transport_renewal_step(TransportRenewal::Second)
}
fn prepare_transport_renewal_step(renewal: TransportRenewal) -> Result<()> {
    let base = Path::new(l::PRIVATE_S25);
    let root = base.join("p");
    let stage = root.join(renewal.stage());
    transport_renewal_scope(base, &stage, renewal)?;
    crate::private_root(base)?;
    crate::private_root(&root)?;
    l::need(
        base.canonicalize().is_ok_and(|p| p == base)
            && root.canonicalize().is_ok_and(|p| p == root),
    )?;
    transport_renewal_stopped(base, renewal)?;
    match fs::symlink_metadata(&stage) {
        Ok(_) => return transport_check_renewal_candidate(renewal, true, true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(Error::StorageUnavailable),
    }
    let (originals, kits, digests, issuer) = transport_renewal_inputs(renewal)?;
    transport_renewal_stopped(base, renewal)?;
    // Reserve this sole immutable attempt durably before its first signature.
    // Any subsequent failure leaves a checked-only partial stage, never a new
    // timestamp or conflicting second successor manifest on implicit retry.
    new_dir(&stage)?;
    l::write(&stage.join("predecessor-digests"), &digests)?;
    let now = transport_now()?;
    let old = transport_manifest(&originals[0])?;
    let manifest = g::routes::Manifest::new(
        old.binding,
        renewal.sequence(),
        g::routes::signed_digest(&originals[0].manifest).map_err(|_| Error::IntegrityFailure)?,
        now,
        now.checked_add(3600).ok_or(Error::Invalid)?,
        old.routes,
    )
    .map_err(|_| Error::Invalid)?;
    let mut signed = manifest.encode().map_err(|_| Error::Invalid)?;
    signed.extend(
        issuer
            .sign(&g::routes::signature_message(&signed).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    let digest = g::routes::signed_digest(&signed).map_err(|_| Error::Invalid)?;
    l::write(&stage.join("manifest"), &signed)?;
    for (slot, old) in originals.iter().enumerate() {
        let mut new = g::Config::decode(&old.encode().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        new.manifest = signed.clone();
        new.expected_manifest_digest = digest;
        transport_check_renewal_step(old, &new, renewal, Some(now))?;
        l::write(
            &stage.join(format!("gateway-{slot}.config")),
            &new.encode().map_err(|_| Error::Invalid)?,
        )?;
    }
    for (owner, name) in ["alice-request-kit", "bob-request-kit"]
        .into_iter()
        .enumerate()
    {
        let mut kit = s25_requests::Kit::decode(&kits[owner])?;
        kit.route = g::Config::load(&stage.join(format!("gateway-{}.config", 4 + owner)))
            .map_err(|_| Error::IntegrityFailure)?;
        l::write(&stage.join(name), &kit.encode()?)?;
    }
    transport_check_renewal_candidate(renewal, false, true)?;
    transport_renewal_stopped(base, renewal)?;
    l::write(&stage.join("ready"), TRANSPORT_RENEWAL_READY)?;
    transport_check_renewal_candidate(renewal, true, true)
}
/// Exact pinned successor adoption/readback. Authenticating its expired
/// predecessor does not authorize that predecessor or extend either deadline.
/// Safe while admitted services run; preparation owns the stopped-state gate.
pub fn check_transport_renewal() -> Result<()> {
    transport_check_renewal_candidate(TransportRenewal::First, true, true)
}
pub fn check_transport_renewal_02() -> Result<()> {
    transport_check_renewal_candidate(TransportRenewal::Second, true, true)
}
fn transport_check_renewal_candidate(
    renewal: TransportRenewal,
    require_ready: bool,
    adoption: bool,
) -> Result<()> {
    let base = Path::new(l::PRIVATE_S25);
    let stage = base.join("p").join(renewal.stage());
    transport_renewal_scope(base, &stage, renewal)?;
    crate::private_root(&stage)?;
    l::need(
        base.canonicalize().is_ok_and(|p| p == base)
            && stage.canonicalize().is_ok_and(|p| p == stage),
    )?;
    let now = transport_now()?;
    let (originals, kits, digests, issuer) = transport_renewal_inputs(renewal)?;
    l::need(l::read(&stage.join("predecessor-digests"), 512)?.as_slice() == digests)?;
    let manifest = l::read(&stage.join("manifest"), g::routes::MAX_MANIFEST_BYTES)?;
    for (slot, old) in originals.iter().enumerate() {
        let new = g::Config::load(&stage.join(format!("gateway-{slot}.config")))
            .map_err(|_| Error::IntegrityFailure)?;
        transport_check_renewal_step(old, &new, renewal, adoption.then_some(now))?;
        l::need(
            new.manifest == manifest.as_slice()
                && new.binding.directory_key == issuer.verifying_key().to_bytes(),
        )?;
    }
    for (owner, name) in ["alice-request-kit", "bob-request-kit"]
        .into_iter()
        .enumerate()
    {
        let raw = l::read(&stage.join(name), s25_requests::KIT_BYTES)?;
        let mut kit = s25_requests::Kit::decode(&raw)?;
        let route = g::Config::load(&stage.join(format!("gateway-{}.config", 4 + owner)))
            .map_err(|_| Error::IntegrityFailure)?;
        l::need(
            kit.route.encode().map_err(|_| Error::IntegrityFailure)?
                == route.encode().map_err(|_| Error::IntegrityFailure)?,
        )?;
        kit.route = g::Config::decode(
            &originals[4 + owner]
                .encode()
                .map_err(|_| Error::IntegrityFailure)?,
        )
        .map_err(|_| Error::IntegrityFailure)?;
        l::need(kit.encode()?.as_slice() == kits[owner].as_slice())?;
    }
    let mut expected = vec![
        "manifest".to_owned(),
        "predecessor-digests".into(),
        "alice-request-kit".into(),
        "bob-request-kit".into(),
    ];
    expected.extend((0..6).map(|slot| format!("gateway-{slot}.config")));
    if require_ready {
        l::need(l::read(&stage.join("ready"), 64)?.as_slice() == TRANSPORT_RENEWAL_READY)?;
        expected.push("ready".into());
    }
    let actual = fs::read_dir(&stage)
        .map_err(|_| Error::StorageUnavailable)?
        .map(|entry| {
            entry
                .map_err(|_| Error::StorageUnavailable)?
                .file_name()
                .into_string()
                .map_err(|_| Error::Invalid)
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    l::need(actual == expected.into_iter().collect())
}

#[path = "s25_local_carrier.rs"]
mod local_carrier;

/// Retained issuer/roster authentication only; expired ancestry is DATA, never
/// permission to connect through a Tor gateway. No signing/window is renewed.
pub fn check_isolated_local_transport() -> Result<()> {
    transport_check_renewal_candidate(TransportRenewal::First, true, false)?;
    let base = Path::new(l::PRIVATE_S25);
    for name in [
        "service-control-01",
        "service-control-02",
        "service-control-03",
        "service-control-04",
        "service-control-05",
        "service-control-06",
        "service-control-07",
    ] {
        let control = base.join("t").join(name);
        crate::private_root(&control)?;
        l::need(
            l::read(&control.join("closed"), 64)?.as_slice() == b"TOR_SERVICE_CLOSED\n"
                && matches!(fs::symlink_metadata(control.join("ready")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        )?;
    }
    Ok(())
}
/// One finite fixed-root local process; no generic relay or production fallback.
pub fn serve_isolated_local_transport(stop: &std::sync::atomic::AtomicBool) -> Result<()> {
    local_carrier::serve(stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_replacement_roundtrip_rejects_policy_and_window_changes() -> Result<()> {
        let old_issuer = SigningKey::from_bytes(&[11; 32]);
        let new_issuer = SigningKey::from_bytes(&[12; 32]);
        let service = SigningKey::from_bytes(&[13; 32]).verifying_key().to_bytes();
        let binding = g::routes::Binding::new(
            [1; 32],
            [2; 32],
            [3; 32],
            old_issuer.verifying_key().to_bytes(),
        )
        .map_err(|_| Error::Invalid)?;
        let route = g::routes::Route::new(
            g::routes::RouteRole::Provider,
            service,
            "s25-sa".into(),
            format!("{}d.onion", "a".repeat(55)),
            81,
            vec![g::operation_id(g::FAMILY_OBJECT, 1).ok_or(Error::Invalid)?],
        )
        .map_err(|_| Error::Invalid)?;
        let sign = |manifest: g::routes::Manifest, key: &SigningKey| -> Result<Vec<u8>> {
            let mut raw = manifest.encode().map_err(|_| Error::Invalid)?;
            raw.extend(
                key.sign(&g::routes::signature_message(&raw).map_err(|_| Error::Invalid)?)
                    .to_bytes(),
            );
            Ok(raw)
        };
        let manifest = sign(
            g::routes::Manifest::new(binding.clone(), 1, [0; 32], 100, 3700, vec![route.clone()])
                .map_err(|_| Error::Invalid)?,
            &old_issuer,
        )?;
        let old = g::Config {
            policy: g::routes::Policy::PrivateTorV1,
            binding,
            expected_manifest_digest: g::routes::signed_digest(&manifest)
                .map_err(|_| Error::Invalid)?,
            manifest,
            service_key: service,
            alias: "s25-sa".into(),
            socks_socket: PathBuf::from("/private/client/socks"),
            listen_socket: PathBuf::from("/private/g0/m.sock"),
            capacity: Capacity::S18LabV1,
            handshake_timeout: Duration::from_secs(90),
            request_timeout: Duration::from_secs(90),
            service_timeout: Duration::from_secs(1800),
            max_connections: 1000,
        };
        let mut new = g::Config::decode(&old.encode().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        new.binding.directory_key = new_issuer.verifying_key().to_bytes();
        new.manifest = sign(
            g::routes::Manifest::new(
                new.binding.clone(),
                1,
                [0; 32],
                3700,
                7300,
                vec![route.clone()],
            )
            .map_err(|_| Error::Invalid)?,
            &new_issuer,
        )?;
        new.expected_manifest_digest =
            g::routes::signed_digest(&new.manifest).map_err(|_| Error::Invalid)?;
        let new = g::Config::decode(&new.encode().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        transport_check_pair(&old, &new, 3700)?;
        l::need(transport_check_pair(&old, &new, 5500).is_err())?;
        let mut changed = g::Config::decode(&new.encode().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        changed.max_connections += 1;
        l::need(transport_check_pair(&old, &changed, 3700).is_err())?;
        changed.max_connections = new.max_connections;
        changed.capacity = Capacity::Legacy;
        l::need(transport_check_pair(&old, &changed, 3700).is_err())?;
        changed.capacity = new.capacity;
        let mut changed_route = route;
        changed_route.port = 82;
        changed.manifest = sign(
            g::routes::Manifest::new(
                new.binding.clone(),
                1,
                [0; 32],
                3700,
                7300,
                vec![changed_route],
            )
            .map_err(|_| Error::Invalid)?,
            &new_issuer,
        )?;
        changed.expected_manifest_digest =
            g::routes::signed_digest(&changed.manifest).map_err(|_| Error::Invalid)?;
        l::need(transport_check_pair(&old, &changed, 3700).is_err())
    }
    #[test]
    fn transport_renewal_keeps_issuer_chain_routes_and_bounded_window() -> Result<()> {
        fn install(
            config: &mut g::Config,
            manifest: g::routes::Manifest,
            key: &SigningKey,
        ) -> Result<()> {
            let mut raw = manifest.encode().map_err(|_| Error::Invalid)?;
            raw.extend(
                key.sign(&g::routes::signature_message(&raw).map_err(|_| Error::Invalid)?)
                    .to_bytes(),
            );
            config.expected_manifest_digest =
                g::routes::signed_digest(&raw).map_err(|_| Error::Invalid)?;
            config.manifest = raw;
            Ok(())
        }
        let issuer = SigningKey::from_bytes(&[41; 32]);
        let service = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
        let binding =
            g::routes::Binding::new([1; 32], [2; 32], [3; 32], issuer.verifying_key().to_bytes())
                .map_err(|_| Error::Invalid)?;
        let route = g::routes::Route::new(
            g::routes::RouteRole::Provider,
            service,
            "s25-sa".into(),
            format!("{}d.onion", "a".repeat(55)),
            81,
            vec![g::operation_id(g::FAMILY_OBJECT, 1).ok_or(Error::Invalid)?],
        )
        .map_err(|_| Error::Invalid)?;
        let mut old = g::Config {
            policy: g::routes::Policy::PrivateTorV1,
            binding: binding.clone(),
            expected_manifest_digest: [0; 32],
            manifest: Vec::new(),
            service_key: service,
            alias: "s25-sa".into(),
            socks_socket: PathBuf::from("/private/client/socks"),
            listen_socket: PathBuf::from("/private/g0/m.sock"),
            capacity: Capacity::S18LabV1,
            handshake_timeout: Duration::from_secs(90),
            request_timeout: Duration::from_secs(90),
            service_timeout: Duration::from_secs(1800),
            max_connections: 1000,
        };
        install(
            &mut old,
            g::routes::Manifest::new(binding, 1, [0; 32], 100, 3700, vec![route])
                .map_err(|_| Error::Invalid)?,
            &issuer,
        )?;
        let mut new = g::Config::decode(&old.encode().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        let mut manifest = transport_manifest(&old)?;
        manifest.sequence = 2;
        manifest.predecessor =
            g::routes::signed_digest(&old.manifest).map_err(|_| Error::Invalid)?;
        manifest.not_before = 3700;
        manifest.expires_at = 7300;
        install(&mut new, manifest.clone(), &issuer)?;
        transport_check_renewal_pair(&old, &new, 3700)?;
        // Exact seq3 renewal retains expired seq2 only as authenticated ancestry.
        let mut second = g::Config::decode(&new.encode().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        let mut third_manifest = manifest.clone();
        third_manifest.sequence = 3;
        third_manifest.predecessor =
            g::routes::signed_digest(&new.manifest).map_err(|_| Error::Invalid)?;
        third_manifest.not_before = 7400;
        third_manifest.expires_at = 11000;
        install(&mut second, third_manifest.clone(), &issuer)?;
        transport_check_renewal_step(&old, &new, TransportRenewal::First, None)?;
        l::need(
            transport_check_renewal_step(&old, &new, TransportRenewal::First, Some(7400)).is_err(),
        )?;
        transport_check_renewal_step(&new, &second, TransportRenewal::Second, Some(7400))?;
        l::need(
            transport_check_renewal_step(&old, &second, TransportRenewal::Second, Some(7400))
                .is_err()
                && transport_check_renewal_step(&new, &second, TransportRenewal::First, Some(7400))
                    .is_err()
                && transport_check_renewal_step(
                    &new,
                    &second,
                    TransportRenewal::Second,
                    Some(9200),
                )
                .is_err(),
        )?;
        third_manifest.predecessor =
            g::routes::signed_digest(&old.manifest).map_err(|_| Error::Invalid)?;
        install(&mut second, third_manifest, &issuer)?;
        l::need(
            transport_check_renewal_step(&new, &second, TransportRenewal::Second, Some(7400))
                .is_err(),
        )?;
        let base = Path::new(l::PRIVATE_S25);
        transport_renewal_scope(
            base,
            &base.join("p/transport-renewal-02"),
            TransportRenewal::Second,
        )?;
        l::need(
            transport_renewal_scope(
                base,
                &base.join("p/transport-renewal-03"),
                TransportRenewal::Second,
            )
            .is_err()
                && transport_renewal_scope(
                    base,
                    &base.join("p/transport-renewal-01"),
                    TransportRenewal::Second,
                )
                .is_err(),
        )?;
        l::need(
            transport_check_renewal_pair(&old, &new, 3699).is_err()
                && transport_check_renewal_pair(&old, &new, 5500).is_err(),
        )?;
        // Same issuer alone cannot skip ancestry or change policy/routes.
        for field in 0..5 {
            let mut altered = manifest.clone();
            match field {
                0 => altered.sequence = 3,
                1 => altered.predecessor = [9; 32],
                2 => altered.routes[0].port = 82,
                3 => altered.expires_at += 1,
                _ => altered.binding.enrollment = [9; 32],
            }
            install(&mut new, altered, &issuer)?;
            l::need(transport_check_renewal_pair(&old, &new, 3700).is_err())?;
        }
        install(
            &mut new,
            manifest.clone(),
            &SigningKey::from_bytes(&[43; 32]),
        )?;
        l::need(transport_check_renewal_pair(&old, &new, 3700).is_err())?;
        install(&mut new, manifest, &issuer)?;
        new.max_connections += 1;
        l::need(transport_check_renewal_pair(&old, &new, 3700).is_err())?;
        new.max_connections -= 1;
        let last = new.manifest.len() - 1;
        new.manifest[last] ^= 1;
        l::need(transport_check_renewal_pair(&old, &new, 3700).is_err())?;
        let base = Path::new(l::PRIVATE_S25);
        transport_renewal_scope(
            base,
            &base.join("p/transport-renewal-01"),
            TransportRenewal::First,
        )?;
        l::need(
            transport_renewal_scope(
                Path::new(l::PRIVATE_S23),
                &base.join("p/transport-renewal-01"),
                TransportRenewal::First,
            )
            .is_err()
                && transport_renewal_scope(
                    base,
                    &base.join("p/transport-renewal-02"),
                    TransportRenewal::First,
                )
                .is_err()
                && transport_renewal_scope(
                    base,
                    &base.join("p/../transport-renewal-01"),
                    TransportRenewal::First,
                )
                .is_err(),
        )
    }
    #[test]
    fn s25_scope_does_not_select_s23_or_other_attempts() {
        assert!(l::is_s25_path(&Path::new(l::PRIVATE_S25).join("p/qa")));
        for path in [
            Path::new(l::PRIVATE_S23).join("rescue-01/p"),
            Path::new(l::PRIVATE_S25).join("../other"),
            PathBuf::from(format!("{}-other/p", l::PRIVATE_S25)),
        ] {
            assert!(!l::is_s25_path(&path));
        }
        let profile = a::Policy::laboratory([1; 32], [2; 32]);
        assert_eq!(
            (
                profile.new_admission_until,
                profile.max_funded_until,
                profile.stage_lifetime
            ),
            (200, 1000, 40)
        );
    }
}
