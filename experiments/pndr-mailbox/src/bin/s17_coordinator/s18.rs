//! Bounded S18 provider join, using unchanged S17 RPC and admission machinery.
//! Plan PNDRS18D\x01 role1: root, Alice/Bob/Carol native160 paths, clock,
//! Alice/Bob backend paths, immutable owner-worker path, worker SHA256.
//! Two hop sockets are exposed only after every original enrollment is saved.
//! Bob has one native identity and wallet; its receiving mailbox namespace and
//! sender publication namespace carry independent original capabilities.
//! Resume plan: PNDRS18D\x01 role4, original role1 plan path only. No identity,
//! clock, worker, or enrollment replacement fields are accepted on resume.
use super::*;

pub(super) const TAG: &[u8] = b"PNDRS18D\x01";
pub(super) const CAPACITY_TAG: &[u8] = b"PNDRS18D\x02";
pub(super) const S25_TAG: &[u8] = b"PNDRS25D\x01";
// Exact role7 plan suffix: fixture-local carrier only, never a private-Tor
// fallback. The original plan/enrollments/provider signatures remain mandatory.
pub(super) const S25_LOCAL_MODE: &[u8] = b"CEC-S25-ISOLATED-LOCAL\x01";
pub(super) const S25_FINAL_OBSERVE_MODE: &[u8] = b"CEC-S25-FINAL-OBSERVE-J6\x01";
pub(super) const S25_AFTER_HISTORY_MODE: &[u8] = b"CEC-S25-AFTER-HISTORY-J5\x01";
pub(super) const S25_COMMITTED_J4_MODE: &[u8] = b"CEC-S25-COMMITTED-NATIVE2-J4\x01";

/// One fresh two-owner S25 coordinator. Role1: exact offline/p, Alice native160,
/// Bob native160, offline/clock, owner backend, immutable owner worker blob+hash.
/// Role2: the existing two-owner provider helper (sa/ra or sb/rb, clock).
/// Role3: one separate request provider (qa or qb, clock). All paths are private.
/// Role5: two finite pre-payment same-state service continuations, exact role1 plan.
/// Role6: owner-authorized provider transport re-enrollment, same financial state.
/// Role7: exact retained native1 + authenticated admitted-delivery reconstruction.
/// No original S23 controller, authority, wallet or provider state is opened.
fn s25_modes(
    r: &mut l::Cursor<'_>,
    role: u8,
) -> Result<(
    bool,
    Option<publication::S25J4Selection>,
    bool,
    Option<publication::S25J5Selection>,
    Option<w::NativeBinding>,
    Option<publication::S25J6Selection>,
    Option<w::NativeBinding>,
)> {
    if r.end().is_ok() {
        return Ok((false, None, false, None, None, None, None));
    }
    consistent(role == 7)?;
    r.tag(S25_LOCAL_MODE)?;
    if r.end().is_ok() {
        return Ok((true, None, false, None, None, None, None));
    }
    let discriminator = r.take(9)?;
    if discriminator == &S25_FINAL_OBSERVE_MODE[..9] {
        r.tag(&S25_FINAL_OBSERVE_MODE[9..])?;
        let target = checked(w::NativeBinding::parse(r.take(201)?))?;
        r.end()?;
        Ok((true, None, true, None, None, None, Some(target)))
    } else if discriminator == &publication::S25_J6_MODE[..9] {
        r.tag(&publication::S25_J6_MODE[9..])?;
        let selection = publication::S25J6Selection::parse_fields(r)?;
        let target = selection.parent.clone();
        Ok((true, None, true, None, Some(target), Some(selection), None))
    } else if discriminator == &S25_AFTER_HISTORY_MODE[..9] {
        r.tag(&S25_AFTER_HISTORY_MODE[9..])?;
        let target = checked(w::NativeBinding::parse(r.take(201)?))?;
        r.end()?;
        Ok((true, None, true, None, Some(target), None, None))
    } else if discriminator == &publication::S25_J5_MODE[..9] {
        r.tag(&publication::S25_J5_MODE[9..])?;
        Ok((
            true,
            None,
            true,
            Some(publication::S25J5Selection::parse_fields(r)?),
            None,
            None,
            None,
        ))
    } else if discriminator == &S25_COMMITTED_J4_MODE[..9] {
        r.tag(&S25_COMMITTED_J4_MODE[9..])?;
        r.end()?;
        Ok((true, None, true, None, None, None, None))
    } else {
        consistent(discriminator == &publication::S25_J4_MODE[..9])?;
        r.tag(&publication::S25_J4_MODE[9..])?;
        Ok((
            true,
            Some(publication::S25J4Selection::parse_fields(r)?),
            false,
            None,
            None,
            None,
            None,
        ))
    }
}
pub(super) fn run_s25(raw: &[u8]) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(S25_TAG)?;
    let role = r.byte()?;
    // Roles4/5 contain only the exact retained role1 plan path. Role4 repairs
    // empty-qa provisioning; role5 reopens bootstrapped pre-payment services.
    if matches!(role, 4 | 5 | 6 | 7) {
        let original_plan = r.path()?;
        let (local_fixture, mut j4, committed_j4, mut j5, mut history_target, mut j6, final_target) =
            s25_modes(&mut r, role)?;
        consistent(original_plan == Path::new(l::PRIVATE_S25).join("coordinator.plan"))?;
        let original = l::read(&original_plan, 16384)?;
        consistent(original.starts_with(S25_TAG) && original.get(S25_TAG.len()) == Some(&1))?;
        let selected = if final_target.is_some() {
            j4 = Some(publication::S25J4Selection::retained()?);
            j5 = Some(publication::S25J5Selection::retained()?);
            let saved = publication::S25J6Selection::retained()?;
            history_target = Some(saved.parent.clone());
            j6 = Some(saved);
            14
        } else if j6.is_some() {
            j4 = Some(publication::S25J4Selection::retained()?);
            j5 = Some(publication::S25J5Selection::retained()?);
            13
        } else if history_target.is_some() {
            j4 = Some(publication::S25J4Selection::retained()?);
            j5 = Some(publication::S25J5Selection::retained()?);
            12
        } else if j5.is_some() {
            j4 = Some(publication::S25J4Selection::retained()?);
            11
        } else if committed_j4 {
            j4 = Some(publication::S25J4Selection::retained()?);
            10
        } else if j4.is_some() {
            9
        } else if local_fixture {
            8
        } else {
            role
        };
        return run_s25_selected(
            &original,
            selected,
            j4,
            j5,
            history_target,
            j6,
            final_target,
        );
    }
    run_s25_selected(raw, 0, None, None, None, None, None)
}
fn run_s25_selected(
    raw: &[u8],
    continuation: u8,
    j4: Option<publication::S25J4Selection>,
    j5: Option<publication::S25J5Selection>,
    history_target: Option<w::NativeBinding>,
    j6: Option<publication::S25J6Selection>,
    final_target: Option<w::NativeBinding>,
) -> Result<()> {
    use pndr_mailbox::s25_fixture;
    let base = Path::new(l::PRIVATE_S25);
    let root = base.join("p");
    let clock = base.join("clock");
    let retained_services = matches!(continuation, 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14);
    let financial_reopen = matches!(continuation, 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14);
    let local_fixture = matches!(continuation, 8 | 9 | 10 | 11 | 12 | 13 | 14);
    let pending_j4 = continuation == 9;
    let committed_j4 = matches!(continuation, 10 | 11 | 12 | 13 | 14);
    let history_j5 = continuation == 11;
    let after_history = matches!(continuation, 12 | 13 | 14);
    let private_j6 = continuation == 13;
    let final_observe = continuation == 14;
    consistent(final_target.is_some() == final_observe)?;
    consistent(j6.is_some() == (private_j6 || final_observe))?;
    consistent(history_target.is_some() == after_history)?;
    consistent(j5.is_some() == (history_j5 || after_history))?;
    let has_native2 = pending_j4 || committed_j4;
    consistent(j4.is_some() == has_native2)?;
    let mut r = l::Cursor::new(raw);
    r.tag(S25_TAG)?;
    let role = r.byte()?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    if role == 2 {
        let roots = [r.path()?, r.path()?];
        consistent(r.path()? == clock)?;
        r.end()?;
        consistent(
            roots == [root.join("sa"), root.join("ra")]
                || roots == [root.join("sb"), root.join("rb")],
        )?;
        return provider(&mut l::Cursor::new(&raw[S25_TAG.len() + 1..]));
    }
    if role == 3 {
        let request_root = r.path()?;
        consistent(request_root == root.join("qa") || request_root == root.join("qb"))?;
        consistent(r.path()? == clock)?;
        r.end()?;
        let node = Node::open_with_clock(
            &request_root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock)),
        )?;
        let flag = Arc::new(AtomicBool::new(false));
        let serving = flag.clone();
        let thread = std::thread::spawn(move || node.serve(serving));
        while !STOP.load(Ordering::SeqCst) && !thread.is_finished() {
            std::thread::sleep(Duration::from_millis(25));
        }
        flag.store(true, Ordering::SeqCst);
        return thread.join().map_err(|_| Error::StorageUnavailable)?;
    }
    consistent(role == 1 && r.path()? == root)?;
    let owners = [r.path()?, r.path()?];
    consistent(r.path()? == clock)?;
    let owner_backend = r.path()?;
    let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
    let worker_hash = r.array()?;
    r.end()?;
    consistent(
        owners[0] != owners[1]
            && owners.iter().all(|p| l::is_s25_path(p))
            && l::is_s25_path(&owner_backend)
            && immutable_executable_hash(&worker)? == worker_hash,
    )?;
    let originals = [
        l::read(&owners[0], 160)?.to_vec(),
        l::read(&owners[1], 160)?.to_vec(),
    ];
    // Select the exact capture read-only before transport adoption, so the
    // third retained start checks the new seq3 window rather than reusing a
    // predecessor's expired admission gate. Creation remains below all checks.
    let financial_capture = if financial_reopen {
        Some(if final_observe {
            s25_final_capture(&root)?
        } else {
            s25_financial_capture(&root)?
        })
    } else {
        None
    };
    if financial_reopen && !has_native2 {
        consistent(!financial_capture.as_ref().is_some_and(|path| {
            matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some(
                    "financial-services-04"
                        | "financial-services-05"
                        | "financial-services-06"
                        | "financial-services-07"
                        | "financial-services-08"
                        | "financial-services-09"
                )
            )
        }))?;
    }
    if local_fixture {
        if final_observe {
            consistent(
                publication::final_observation_carrier(
                    financial_capture.as_ref().ok_or(Error::Invalid)?,
                )
                .is_some(),
            )?;
        } else if private_j6 {
            consistent(financial_capture.as_ref() == Some(&root.join("financial-services-09")))?;
        } else if after_history {
            consistent(financial_capture.as_ref() == Some(&root.join("financial-services-08")))?;
        } else if history_j5 {
            consistent(financial_capture.as_ref() == Some(&root.join("financial-services-07")))?;
        } else if committed_j4 {
            s25_committed_carrier(financial_capture.as_ref().ok_or(Error::Invalid)?)?;
        } else {
            let name = if pending_j4 {
                "financial-services-04"
            } else {
                "financial-services-03"
            };
            consistent(financial_capture.as_ref() == Some(&root.join(name)))?;
        }
    }
    if let Some(selection) = &j4 {
        consistent(selection.worker != worker && selection.worker_hash != worker_hash)?;
    }
    let financial_renewal_02 = financial_capture
        .as_ref()
        .is_some_and(|path| path == &root.join("financial-services-03"));
    if continuation == 6 {
        s25_fixture::check_transport_reenrollment()?;
    } else if financial_reopen && !local_fixture {
        if financial_renewal_02 {
            s25_fixture::check_transport_renewal_02()?;
        } else {
            s25_fixture::check_transport_renewal()?;
        }
    }
    let (financial, pending) = if financial_reopen {
        let financial = if local_fixture {
            s25_fixture::reopen_financial_services_local(&root, &clock, &originals)?
        } else if financial_renewal_02 {
            s25_fixture::reopen_financial_services_02(&root, &clock, &originals)?
        } else {
            s25_fixture::reopen_financial_services(&root, &clock, &originals)?
        };
        (financial, None)
    } else if retained_services {
        (
            s25_fixture::reopen_services(&root, &clock, &originals)?,
            None,
        )
    } else {
        let provisioned = if continuation == 4 {
            s25_fixture::continue_request_setup(&root, &clock, &originals)?
        } else {
            s25_fixture::provision(&root, &clock, &originals)?
        };
        (provisioned.financial, Some(provisioned.pending))
    };
    let [a, ar, b, br] = financial;
    let endpoints = std::array::from_fn(|slot| root.join(format!("g{slot}/m.sock")));
    let mut driver = if retained_services {
        reopen_s25_driver(
            &root,
            owners[0].clone(),
            clock.clone(),
            owner_backend,
            worker,
            worker_hash,
            originals,
            a,
            ar,
            b,
            br,
            endpoints,
            financial_reopen,
            has_native2,
            after_history,
            final_observe,
        )?
    } else {
        assemble_driver_with_endpoints(
            &root,
            owners[0].clone(),
            clock.clone(),
            owner_backend,
            worker,
            worker_hash,
            originals,
            a,
            ar,
            b,
            br,
            [l::random()?, l::random()?],
            Some(endpoints),
        )?
    };
    if let Some(selection) = &j4 {
        if committed_j4 {
            selection.validate_committed(&driver)?;
        } else {
            // This one new capture is only the first retry of the exact retained
            // failed seal; partial/successful retry evidence is never overwritten.
            selection.validate_pending(&driver)?;
            consistent(
                matches!(std::fs::symlink_metadata(root.join("send/native-2/owner-2-s25-j4-01")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            )?;
        }
    }
    if let Some(selection) = &j5 {
        selection.validate_parent(&driver)?;
    }
    if let Some(target) = &history_target {
        consistent(
            retained(&root.join("send/native-4/native-binding"), 201)?.as_slice()
                == target.encode(),
        )?;
    }
    if let Some(selection) = &j6 {
        selection.validate_parent(&driver)?;
    }
    if let Some(target) = &final_target {
        consistent(
            retained(&root.join("send/native-6/native-binding"), 201)?.as_slice()
                == target.encode(),
        )?;
    }
    let capture_root = if retained_services {
        // Two exact, exclusive retained-state capture locations. The existing
        // pre-payment/socket guards ran before this choice; no enrollment,
        // funding, request kit, prior capture or failed marker is replaced.
        let first = root.join("service-continuation-01");
        let captures = if financial_reopen {
            pndr_mailbox::private_root(&root.join("transport-reenrollment-services-01"))?;
            financial_capture.clone().ok_or(Error::IntegrityFailure)?
        } else if continuation == 6 {
            pndr_mailbox::private_root(&root.join("service-continuation-02"))?;
            root.join("transport-reenrollment-services-01")
        } else {
            match std::fs::symlink_metadata(&first) {
                Ok(_) => {
                    pndr_mailbox::private_root(&first)?;
                    root.join("service-continuation-02")
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    consistent(matches!(
                        std::fs::symlink_metadata(root.join("service-continuation-02")),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound
                    ))?;
                    first
                }
                Err(_) => return Err(Error::StorageUnavailable),
            }
        };
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&captures)
            .map_err(|_| Error::StorageUnavailable)?;
        pndr_mailbox::private_root(&captures)?;
        pndr_mailbox::private_root(&root)?
            .sync_all()
            .map_err(|_| Error::PersistenceUncertain)?;
        driver.child_receipt_root = captures.clone();
        captures
    } else {
        root.clone()
    };
    let executable = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
    for (index, names) in [
        &["sa", "ra"][..],
        &["sb", "rb"][..],
        &["qa"][..],
        &["qb"][..],
    ]
    .into_iter()
    .enumerate()
    {
        let mut plan = S25_TAG.to_vec();
        plan.push(if index < 2 { 2 } else { 3 });
        for name in names {
            path_blob(&mut plan, &root.join(name))?;
        }
        path_blob(&mut plan, &clock)?;
        let plan_path = root.join(format!("provider-{index}.plan"));
        if retained_services {
            consistent(retained(&plan_path, 8192)?.as_slice() == plan.as_slice())?;
        } else {
            l::write(&plan_path, &plan)?;
        }
        let capture = |suffix: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(capture_root.join(format!("provider-{index}.{suffix}")))
                .map_err(|_| Error::StorageUnavailable)
        };
        let child = Command::new(&executable)
            .arg(&plan_path)
            .stdin(Stdio::null())
            .stdout(capture("stdout")?)
            .stderr(capture("stderr")?)
            .spawn()
            .map_err(|_| Error::StorageUnavailable)?;
        driver.children.push(child);
    }
    let backend_deadline = Instant::now() + Duration::from_secs(30);
    while !["sa", "ra", "sb", "rb", "qa", "qb"]
        .iter()
        .all(|name| root.join(name).join("m.sock").exists())
    {
        consistent(
            !STOP.load(Ordering::SeqCst)
                && Instant::now() < backend_deadline
                && driver
                    .children
                    .iter_mut()
                    .all(|child| matches!(child.try_wait(), Ok(None))),
        )?;
        std::thread::sleep(Duration::from_millis(20));
    }
    // This handoff lets the parent start the exact fresh Tor mapping. It claims
    // only real provisioned service readiness, never protection or payment.
    if !retained_services {
        l::write(
            &root.join("service-enrollment-ready"),
            b"S25_FRESH_SERVICE_ENROLLMENT_READY\n",
        )?;
    }
    let hostname_deadline = Instant::now() + Duration::from_secs(720);
    let hostname_path = base.join("t/onion");
    while !hostname_path.exists() {
        consistent(
            !STOP.load(Ordering::SeqCst)
                && Instant::now() < hostname_deadline
                && driver
                    .children
                    .iter_mut()
                    .all(|child| matches!(child.try_wait(), Ok(None))),
        )?;
        std::thread::sleep(Duration::from_millis(20));
    }
    let hostname = l::read(&hostname_path, 64)?;
    let onion = std::str::from_utf8(&hostname)
        .map_err(|_| Error::Invalid)?
        .trim();
    if let Some(pending) = pending {
        let prepared = pending.finish(&base.join("t/client/socks"), onion)?;
        for (owner, horizon) in prepared.request_horizons.iter().enumerate() {
            let mut limits = b"PNDRS25V\x01".to_vec();
            limits.extend(horizon.new_admission_until.to_be_bytes());
            limits.extend(horizon.max_funded_until.to_be_bytes());
            limits.extend(horizon.stage_lifetime.to_be_bytes());
            l::write(&root.join(format!("request-{owner}-horizons")), &limits)?;
        }
        l::write(
            &root.join("bootstrap-ready"),
            b"S25_FRESH_PRIVATE_ROUTES_READY\n",
        )?;
    } else {
        // Validate the original hostname without reminting a route manifest or
        // replacing any gateway config, request kit, floor or horizon record.
        pndr_mailbox::private_gateway::routes::validate_onion(onion)
            .map_err(|_| Error::IntegrityFailure)?;
    }
    if financial_reopen {
        // The parent starts the retained Tor/gateway processes after raw socket
        // readiness. No financial listener is exposed until authenticated state
        // has been reconstructed through those exact existing gateway paths.
        // Share the existing startup deadline; this adds no lifetime or retry.
        let ready_deadline = hostname_deadline;
        let local_ready = if final_observe {
            Some(
                root.join(
                    publication::final_observation_carrier(&capture_root).ok_or(Error::Denied)?,
                )
                .join("ready"),
            )
        } else if private_j6 {
            Some(root.join("isolated-local-carrier-07/ready"))
        } else if after_history {
            Some(root.join("isolated-local-carrier-06/ready"))
        } else if history_j5 {
            Some(root.join("isolated-local-carrier-05/ready"))
        } else if committed_j4 {
            Some(
                root.join(s25_committed_carrier(&capture_root)?)
                    .join("ready"),
            )
        } else if pending_j4 {
            Some(root.join("isolated-local-carrier-02/ready"))
        } else {
            None
        };
        let ready = if local_fixture {
            None
        } else {
            Some(
                base.join("t")
                    .join(s25_financial_control(&capture_root)?)
                    .join("ready"),
            )
        };
        while !driver.sender.services.iter().all(|s| s.endpoint.exists())
            || !driver
                .recipient
                .services
                .iter()
                .all(|s| s.endpoint.exists())
            || ready.as_ref().is_some_and(|path| !path.exists())
            || local_fixture && !(0..6).all(|slot| root.join(format!("g{slot}/m.sock")).exists())
            || local_ready.as_ref().is_some_and(|path| !path.exists())
        {
            consistent(
                !STOP.load(Ordering::SeqCst)
                    && Instant::now() < ready_deadline
                    && driver
                        .children
                        .iter_mut()
                        .all(|child| matches!(child.try_wait(), Ok(None))),
            )?;
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Some(ready) = ready {
            consistent(retained(&ready, 64)?.as_slice() == b"TOR_READY\n")?;
        }
        // In the explicit local fixture all six retained alias sockets must be
        // supplied by the bounded local carrier. This claims no Tor readiness;
        // the exact same provider signatures/native1/catalog checks follow.
        // The existing scoped transport enforces this absolute startup bound
        // during every hydration exchange, including admission before dispatch.
        let _startup_scope = l::s23_request_scope(ready_deadline);
        if let Some(ready) = local_ready {
            consistent(retained(&ready, 64)?.as_slice() == b"S25_ISOLATED_LOCAL_CARRIER_READY\n")?;
        }
        hydrate_s25_financial(
            &mut driver,
            has_native2,
            j4.as_ref().filter(|_| committed_j4),
            j5.as_ref().zip(history_target.as_ref()),
            j6.as_ref().zip(final_target.as_ref()),
        )?;
        if pending_j4 {
            driver.install_s25_j4_worker(j4.as_ref().ok_or(Error::Invalid)?)?;
        }
        if history_j5 {
            driver.install_s25_j5_worker(j5.as_ref().ok_or(Error::Invalid)?)?;
        }
        if private_j6 {
            let selection = j6.as_ref().ok_or(Error::Invalid)?;
            // All four historical publications/current/catalogs have passed
            // before the new private-only codec can be selected or admitted.
            driver.install_s25_j6_worker(selection)?;
            preflight::s25_j6_completion(&driver)?;
        }
        consistent(Instant::now() < ready_deadline && !STOP.load(Ordering::SeqCst))?;
    }
    let socket = root.join("c.sock");
    consistent(socket.as_os_str().len() <= 100)?;
    let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    let deadline = Instant::now() + Duration::from_secs(1800);
    while !STOP.load(Ordering::SeqCst) && Instant::now() < deadline {
        consistent(
            driver
                .children
                .iter_mut()
                .all(|child| matches!(child.try_wait(), Ok(None))),
        )?;
        // Existing listener denies S17 mutation/fault controls25..29. Driver
        // supports normal1..4/17..24 and the new read-only35 preflight.
        serve_request(&listener, &mut driver, true, false)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(listener);
    std::fs::remove_file(socket).map_err(|_| Error::StorageUnavailable)?;
    Ok(())
}

/// Role5 reuses the exact original Driver enrollment. No publication enrollment,
/// writer session, domain identity, original kit or work directory is created.
fn reopen_s25_driver(
    root: &Path,
    alice: PathBuf,
    clock: PathBuf,
    owner_backend: PathBuf,
    worker: PathBuf,
    worker_hash: p::Id,
    originals: [Vec<u8>; 2],
    a: l::Original,
    ar: l::Original,
    b: l::Original,
    br: l::Original,
    endpoints: [PathBuf; 4],
    financial_reopen: bool,
    pending_j4: bool,
    after_history: bool,
    final_observe: bool,
) -> Result<Driver> {
    consistent(root == Path::new(l::PRIVATE_S25).join("p"))?;
    // Continuation follows a clean original stop. Never unlink or replace a
    // socket or take a listener away from an original live process.
    for path in std::iter::once(root.join("c.sock"))
        .chain(["sa", "ra", "sb", "rb", "qa", "qb"].map(|n| root.join(n).join("m.sock")))
    {
        consistent(matches!(
            std::fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ))?;
    }
    if financial_reopen {
        check_s25_financial_work(root, pending_j4, after_history, final_observe)?;
        let base = Path::new(l::PRIVATE_S25);
        for path in [base.join("a.sock"), base.join("b.sock")]
            .into_iter()
            .chain((0..6).map(|slot| root.join(format!("g{slot}/m.sock"))))
        {
            consistent(
                matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            )?;
        }
    } else {
        // This role deliberately does not attempt to reconstruct ephemeral
        // financial drafts or upload state. Any such retained work blocks it.
        for name in ["send", "recv"] {
            let work = root.join(name);
            pndr_mailbox::private_root(&work)?;
            consistent(
                std::fs::read_dir(&work)
                    .map_err(|_| Error::StorageUnavailable)?
                    .next()
                    .is_none(),
            )?;
        }
    }
    let enrolled = retained(&root.join("enrollment"), 8192)?;
    let mut r = l::Cursor::new(&enrolled);
    r.tag(b"PNDRS17EN\x01")?;
    let sender_pair = checked(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    consistent(
        sender_pair.original.as_slice() == originals[0]
            && recipient_pair.original.as_slice() == originals[1],
    )?;
    let mut domains = [[0; 32]; 2];
    for domain in &mut domains {
        r.take(96)?;
        *domain = r.array()?;
        r.take(32 * 5 + 8)?;
        r.take(96)?;
        consistent(r.array::<32>()? == *domain)?;
        r.take(32 * 5 + 8)?;
    }
    r.end()?;
    consistent(domains[0] != domains[1])?;
    let m = Metrics::default();
    consistent(
        checked(pair(sender_pair.original, &a, &b, &m).encode())? == checked(sender_pair.encode())?
            && checked(pair(recipient_pair.original, &ar, &br, &m).encode())?
                == checked(recipient_pair.encode())?,
    )?;
    let mut sender = coordinator(
        sender_pair,
        [service(a), service(b)],
        root.join("send"),
        alice,
        clock.clone(),
    );
    let mut recipient =
        RecipientDelivery::reopen(recipient_pair, [ar, br], root.join("recv"), clock)?;
    for slot in 0..2 {
        sender.services[slot].endpoint = endpoints[slot * 2].clone();
        recipient.services[slot].endpoint = endpoints[slot * 2 + 1].clone();
    }
    consistent(immutable_executable_hash(&worker)? == worker_hash)?;
    let owner_worker = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&worker)
        .map_err(|_| Error::StorageUnavailable)?;
    let driver = Driver {
        replacement: None,
        sender,
        recipient,
        own_receive: None,
        routes: Default::default(),
        route_sender_uploads: Default::default(),
        route_sender_key: None,
        aggregate_routes: Default::default(),
        active_route: None,
        delivery_command: None,
        domains,
        children: vec![],
        child_receipt_root: root.to_owned(),
        upload: None,
        draft: None,
        owner_backend,
        owner_worker,
        publication_serial: 0,
        native_upload: std::array::from_fn(|_| empty_upload()),
        native_copies: vec![],
        startup_pending: None,
        evidence_fault: controls::EvidenceFault::None,
        same_failure_domain: false,
        lose_escape_ack: false,
        omit_reply: false,
        upload_domains: 3,
        skip_upload: None,
    };
    consistent(driver.original_enrollment()?.as_slice() == enrolled.as_slice())?;
    verify_kit(
        &root.join("sender-original"),
        std::array::from_fn(|slot| {
            (
                driver.sender.services[slot].endpoint.as_path(),
                &driver.sender.services[slot].catalog,
            )
        }),
    )?;
    verify_kit(
        &root.join("recipient-original"),
        std::array::from_fn(|slot| {
            (
                driver.recipient.services[slot].endpoint.as_path(),
                &driver.recipient.services[slot].catalog,
            )
        }),
    )?;
    let writer = driver.sender.services[0]
        .writer
        .as_ref()
        .ok_or(Error::IntegrityFailure)?
        .fields();
    let mut context = writer.generation.to_be_bytes().to_vec();
    context.extend(writer.session);
    consistent(retained(&root.join("writer-context"), 40)?.as_slice() == context)?;
    Ok(driver)
}

fn s25_provider_exit_success(raw: &[u8]) -> bool {
    // Driver::drop persists the actual provider wait status as four BE bytes;
    // this is deliberately not the separate typed archive-worker exit record.
    raw == 0i32.to_be_bytes()
}
fn s25_financial_control(capture: &Path) -> Result<&'static str> {
    consistent(capture.parent() == Some(Path::new(l::PRIVATE_S25).join("p").as_path()))?;
    match capture.file_name().and_then(|name| name.to_str()) {
        Some("financial-services-01") => Ok("service-control-06"),
        Some("financial-services-02") => Ok("service-control-07"),
        Some("financial-services-03") => Ok("service-control-08"),
        _ => Err(Error::Denied),
    }
}
fn s25_committed_carrier(capture: &Path) -> Result<&'static str> {
    consistent(capture.parent() == Some(Path::new(l::PRIVATE_S25).join("p").as_path()))?;
    match capture.file_name().and_then(|name| name.to_str()) {
        Some("financial-services-05") => Ok("isolated-local-carrier-03"),
        Some("financial-services-06") => Ok("isolated-local-carrier-04"),
        _ => Err(Error::Denied),
    }
}
fn s25_final_capture(root: &Path) -> Result<PathBuf> {
    // The unchanged predecessor selector authenticates every older capture and
    // all owner/provider/gateway socket absence before the final closed09 gate.
    consistent(s25_financial_capture(root)? == root.join("financial-services-09"))?;
    let previous = root.join("financial-services-09");
    pndr_mailbox::private_root(&previous)?;
    for provider in 0..4 {
        consistent(s25_provider_exit_success(&retained(
            &previous.join(format!("provider-{provider}.exit")),
            4,
        )?))?;
    }
    let carrier = root.join("isolated-local-carrier-07");
    pndr_mailbox::private_root(&carrier)?;
    consistent(
        retained(&carrier.join("closed"), 64)?.as_slice() == b"S25_ISOLATED_LOCAL_CARRIER_CLOSED\n"
            && matches!(std::fs::symlink_metadata(carrier.join("ready")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
    )?;
    let first = root.join("financial-services-10");
    let next = root.join("financial-services-11");
    let last = root.join("financial-services-12");
    let successor = root.join("financial-services-13");
    let final_successor = root.join("financial-services-14");
    consistent(
        matches!(std::fs::symlink_metadata(&final_successor), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
    )?;
    match std::fs::symlink_metadata(&first) {
        Ok(_) => {
            pndr_mailbox::private_root(&first)?;
            for provider in 0..4 {
                consistent(s25_provider_exit_success(&retained(
                    &first.join(format!("provider-{provider}.exit")),
                    4,
                )?))?;
            }
            let carrier = root.join("isolated-local-carrier-08");
            pndr_mailbox::private_root(&carrier)?;
            consistent(
                retained(&carrier.join("closed"), 64)?.as_slice()
                    == b"S25_ISOLATED_LOCAL_CARRIER_CLOSED\n"
                    && matches!(std::fs::symlink_metadata(carrier.join("ready")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            )?;
            match std::fs::symlink_metadata(&next) {
                Ok(_) => {
                    pndr_mailbox::private_root(&next)?;
                    for provider in 0..4 {
                        consistent(s25_provider_exit_success(&retained(
                            &next.join(format!("provider-{provider}.exit")),
                            4,
                        )?))?;
                    }
                    let carrier = root.join("isolated-local-carrier-09");
                    pndr_mailbox::private_root(&carrier)?;
                    consistent(
                        retained(&carrier.join("closed"), 64)?.as_slice()
                            == b"S25_ISOLATED_LOCAL_CARRIER_CLOSED\n"
                            && matches!(std::fs::symlink_metadata(carrier.join("ready")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    )?;
                    match std::fs::symlink_metadata(&last) {
                        Ok(_) => {
                            pndr_mailbox::private_root(&last)?;
                            for provider in 0..4 {
                                consistent(s25_provider_exit_success(&retained(
                                    &last.join(format!("provider-{provider}.exit")),
                                    4,
                                )?))?;
                            }
                            let carrier = root.join("isolated-local-carrier-10");
                            pndr_mailbox::private_root(&carrier)?;
                            consistent(
                                retained(&carrier.join("closed"), 64)?.as_slice()
                                    == b"S25_ISOLATED_LOCAL_CARRIER_CLOSED\n"
                                    && matches!(std::fs::symlink_metadata(carrier.join("ready")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                            )?;
                            match std::fs::symlink_metadata(&successor) {
                                Ok(_) => {
                                    pndr_mailbox::private_root(&successor)?;
                                    for provider in 0..4 {
                                        consistent(s25_provider_exit_success(&retained(
                                            &successor.join(format!("provider-{provider}.exit")),
                                            4,
                                        )?))?;
                                    }
                                    let carrier = root.join("isolated-local-carrier-11");
                                    pndr_mailbox::private_root(&carrier)?;
                                    consistent(
                                        retained(&carrier.join("closed"), 64)?.as_slice()
                                            == b"S25_ISOLATED_LOCAL_CARRIER_CLOSED\n"
                                            && matches!(std::fs::symlink_metadata(carrier.join("ready")), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                                    )?;
                                    Ok(final_successor)
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                    Ok(successor)
                                }
                                Err(_) => Err(Error::StorageUnavailable),
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            consistent(
                                matches!(std::fs::symlink_metadata(&successor), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                            )?;
                            Ok(last)
                        }
                        Err(_) => Err(Error::StorageUnavailable),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    consistent(
                        matches!(std::fs::symlink_metadata(&last), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    )?;
                    consistent(
                        matches!(std::fs::symlink_metadata(&successor), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                    )?;
                    Ok(next)
                }
                Err(_) => Err(Error::StorageUnavailable),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            consistent(
                matches!(std::fs::symlink_metadata(&next), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            )?;
            consistent(
                matches!(std::fs::symlink_metadata(&last), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            )?;
            consistent(
                matches!(std::fs::symlink_metadata(&successor), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            )?;
            Ok(first)
        }
        Err(_) => Err(Error::StorageUnavailable),
    }
}
fn s25_financial_capture(root: &Path) -> Result<PathBuf> {
    consistent(root == Path::new(l::PRIVATE_S25).join("p"))?;
    let first = root.join("financial-services-01");
    match std::fs::symlink_metadata(&first) {
        Ok(_) => {
            pndr_mailbox::private_root(&first)?;
            for provider in 0..4 {
                consistent(s25_provider_exit_success(&retained(
                    &first.join(format!("provider-{provider}.exit")),
                    4,
                )?))?;
            }
            // A failed Tor startup must not be reclassified as a second
            // financial hydration attempt. Existing crypto validation captures
            // prove that hydration had already begun and therefore block this
            // one narrowly scoped startup successor.
            for entry in std::fs::read_dir(&first).map_err(|_| Error::StorageUnavailable)? {
                let entry = entry.map_err(|_| Error::StorageUnavailable)?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::IntegrityFailure)?;
                consistent(!name.starts_with("publication-validation-"))?;
            }
            let base = Path::new(l::PRIVATE_S25);
            for path in [
                base.join("a.sock"),
                base.join("b.sock"),
                root.join("c.sock"),
            ]
            .into_iter()
            .chain(["sa", "ra", "sb", "rb", "qa", "qb"].map(|name| root.join(name).join("m.sock")))
            .chain((0..6).map(|slot| root.join(format!("g{slot}/m.sock"))))
            {
                consistent(
                    matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                )?;
            }
            let second = root.join("financial-services-02");
            match std::fs::symlink_metadata(&second) {
                Ok(_) => {
                    pndr_mailbox::private_root(&second)?;
                    for provider in 0..4 {
                        consistent(s25_provider_exit_success(&retained(
                            &second.join(format!("provider-{provider}.exit")),
                            4,
                        )?))?;
                    }
                    // Unlike the first Tor-startup failure,02 authenticated
                    // native1 before its owner session stopped without a new
                    // candidate. Preserve all its hydration validation captures;
                    // the same complete native1 auth must pass again in03.
                    let third = root.join("financial-services-03");
                    match std::fs::symlink_metadata(&third) {
                        Ok(_) => {
                            pndr_mailbox::private_root(&third)?;
                            for provider in 0..4 {
                                consistent(s25_provider_exit_success(&retained(
                                    &third.join(format!("provider-{provider}.exit")),
                                    4,
                                )?))?;
                            }
                            let fourth = root.join("financial-services-04");
                            match std::fs::symlink_metadata(&fourth) {
                                Ok(_) => {
                                    pndr_mailbox::private_root(&fourth)?;
                                    for provider in 0..4 {
                                        consistent(s25_provider_exit_success(&retained(
                                            &fourth.join(format!("provider-{provider}.exit")),
                                            4,
                                        )?))?;
                                    }
                                    let fifth = root.join("financial-services-05");
                                    match std::fs::symlink_metadata(&fifth) {
                                        Ok(_) => {
                                            pndr_mailbox::private_root(&fifth)?;
                                            for provider in 0..4 {
                                                consistent(s25_provider_exit_success(&retained(
                                                    &fifth
                                                        .join(format!("provider-{provider}.exit")),
                                                    4,
                                                )?))?;
                                            }
                                            let sixth = root.join("financial-services-06");
                                            match std::fs::symlink_metadata(&sixth) {
                                                Ok(_) => {
                                                    pndr_mailbox::private_root(&sixth)?;
                                                    for provider in 0..4 {
                                                        consistent(s25_provider_exit_success(
                                                            &retained(
                                                                &sixth.join(format!(
                                                                    "provider-{provider}.exit"
                                                                )),
                                                                4,
                                                            )?,
                                                        ))?;
                                                    }
                                                    let seventh =
                                                        root.join("financial-services-07");
                                                    match std::fs::symlink_metadata(&seventh) {
                                                        Ok(_) => {
                                                            pndr_mailbox::private_root(&seventh)?;
                                                            for provider in 0..4 {
                                                                consistent(s25_provider_exit_success(&retained(&seventh.join(format!("provider-{provider}.exit")), 4)?))?;
                                                            }
                                                            let eighth =
                                                                root.join("financial-services-08");
                                                            match std::fs::symlink_metadata(&eighth) {
                                                                Ok(_) => {
                                                                    pndr_mailbox::private_root(&eighth)?;
                                                                    for provider in 0..4 {
                                                                        consistent(s25_provider_exit_success(&retained(&eighth.join(format!("provider-{provider}.exit")), 4)?))?;
                                                                    }
                                                                    Ok(root.join("financial-services-09"))
                                                                }
                                                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                                                    consistent(matches!(std::fs::symlink_metadata(root.join("financial-services-09")), Err(error) if error.kind() == std::io::ErrorKind::NotFound))?;
                                                                    Ok(eighth)
                                                                }
                                                                Err(_) => Err(Error::StorageUnavailable),
                                                            }
                                                        }
                                                        Err(error)
                                                            if error.kind()
                                                                == std::io::ErrorKind::NotFound =>
                                                        {
                                                            for name in [
                                                                "financial-services-08",
                                                                "financial-services-09",
                                                            ] {
                                                                consistent(
                                                                    matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                                                                )?;
                                                            }
                                                            Ok(seventh)
                                                        }
                                                        Err(_) => Err(Error::StorageUnavailable),
                                                    }
                                                }
                                                Err(error)
                                                    if error.kind()
                                                        == std::io::ErrorKind::NotFound =>
                                                {
                                                    for name in [
                                                        "financial-services-07",
                                                        "financial-services-08",
                                                        "financial-services-09",
                                                    ] {
                                                        consistent(
                                                            matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                                                        )?;
                                                    }
                                                    Ok(sixth)
                                                }
                                                Err(_) => Err(Error::StorageUnavailable),
                                            }
                                        }
                                        Err(error)
                                            if error.kind() == std::io::ErrorKind::NotFound =>
                                        {
                                            for name in [
                                                "financial-services-06",
                                                "financial-services-07",
                                                "financial-services-08",
                                                "financial-services-09",
                                            ] {
                                                consistent(
                                                    matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                                                )?;
                                            }
                                            Ok(fifth)
                                        }
                                        Err(_) => Err(Error::StorageUnavailable),
                                    }
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                    for name in [
                                        "financial-services-05",
                                        "financial-services-06",
                                        "financial-services-07",
                                        "financial-services-08",
                                        "financial-services-09",
                                    ] {
                                        consistent(
                                            matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                                        )?;
                                    }
                                    Ok(fourth)
                                }
                                Err(_) => Err(Error::StorageUnavailable),
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            for name in [
                                "financial-services-04",
                                "financial-services-05",
                                "financial-services-06",
                                "financial-services-07",
                                "financial-services-08",
                                "financial-services-09",
                            ] {
                                consistent(
                                    matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                                )?;
                            }
                            Ok(third)
                        }
                        Err(_) => Err(Error::StorageUnavailable),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    for name in [
                        "financial-services-03",
                        "financial-services-04",
                        "financial-services-05",
                        "financial-services-06",
                        "financial-services-07",
                        "financial-services-08",
                        "financial-services-09",
                    ] {
                        consistent(
                            matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                        )?;
                    }
                    Ok(second)
                }
                Err(_) => Err(Error::StorageUnavailable),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for name in [
                "financial-services-02",
                "financial-services-03",
                "financial-services-04",
                "financial-services-05",
                "financial-services-06",
                "financial-services-07",
                "financial-services-08",
                "financial-services-09",
            ] {
                consistent(
                    matches!(std::fs::symlink_metadata(root.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                )?;
            }
            Ok(first)
        }
        Err(_) => Err(Error::StorageUnavailable),
    }
}

fn s25_final_j6_shape(serial: u64) -> Result<(usize, usize)> {
    match serial {
        5 => Ok((1_426_248, 1_540_471)),
        6 => Ok((1_487_093, 1_607_391)),
        _ => Err(Error::Denied),
    }
}
fn s25_post_history_shape(serial: u64) -> Result<(u8, usize, usize)> {
    match serial {
        3 => Ok((2, 1_322_622, 1_520_680)),
        4 => Ok((1, 1_355_401, 1_558_319)),
        _ => Err(Error::Denied),
    }
}
fn s25_final_entry_allowed(
    scope: &str,
    name: &str,
    pending_j4: bool,
    after_history: bool,
    final_observe: bool,
) -> bool {
    s25_history_entry_allowed(scope, name, pending_j4, after_history)
        || final_observe && scope == "send" && matches!(name, "native-5" | "native-6")
}
fn s25_history_entry_allowed(
    scope: &str,
    name: &str,
    pending_j4: bool,
    after_history: bool,
) -> bool {
    s25_pending_entry_allowed(scope, name, pending_j4)
        || after_history && scope == "send" && matches!(name, "native-3" | "native-4")
}
fn s25_pending_entry_allowed(scope: &str, name: &str, pending_j4: bool) -> bool {
    s25_financial_entry_allowed(scope, name) || pending_j4 && scope == "send" && name == "native-2"
}
fn s25_financial_entry_allowed(scope: &str, name: &str) -> bool {
    matches!(
        (scope, name),
        ("send", "native-1" | "admitted-delivery") | ("recv", "admitted-delivery")
    )
}
fn check_s25_financial_work(
    root: &Path,
    pending_j4: bool,
    after_history: bool,
    final_observe: bool,
) -> Result<()> {
    consistent(root == Path::new(l::PRIVATE_S25).join("p"))?;
    for scope in ["send", "recv"] {
        let work = root.join(scope);
        pndr_mailbox::private_root(&work)?;
        for entry in std::fs::read_dir(&work).map_err(|_| Error::StorageUnavailable)? {
            let entry = entry.map_err(|_| Error::StorageUnavailable)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::IntegrityFailure)?;
            consistent(s25_final_entry_allowed(
                scope,
                &name,
                pending_j4,
                after_history,
                final_observe,
            ))?;
            pndr_mailbox::private_root(&entry.path())?;
        }
    }
    pndr_mailbox::private_root(&root.join("send/native-1"))?;
    pndr_mailbox::private_root(&root.join("recv/admitted-delivery"))?;
    Ok(())
}
/// One S25-only reconstruction of the committed first native publication and
/// each actually present delivery scope. Every missing signed association is a
/// blocker; an absent scope is empty only after its live catalog agrees. This
/// does not provision, reserve, upload, protect, fence or publish new data.
fn hydrate_s25_financial(
    driver: &mut Driver,
    pending_j4: bool,
    committed_j4: Option<&publication::S25J4Selection>,
    after_history: Option<(&publication::S25J5Selection, &w::NativeBinding)>,
    final_j6: Option<(&publication::S25J6Selection, &w::NativeBinding)>,
) -> Result<()> {
    consistent(
        driver.sender.work == Path::new(l::PRIVATE_S25).join("p/send")
            && driver.recipient.work == Path::new(l::PRIVATE_S25).join("p/recv")
            && driver.sender.pair.capacity == w::Capacity::S18LabV1
            && driver.recipient.pair.capacity == w::Capacity::S18LabV1,
    )?;
    check_s25_financial_work(
        driver.sender.work.parent().ok_or(Error::Denied)?,
        pending_j4,
        after_history.is_some(),
        final_j6.is_some(),
    )?;
    let dir = driver.sender.work.join("native-1");
    let binding = checked(w::NativeBinding::parse(&retained(
        &dir.join("native-binding"),
        201,
    )?))?;
    consistent(binding.parent == [0; 32] && binding.command_kind == 3)?;
    let raw = retained(
        &dir.join("committed"),
        driver.sender.pair.capacity.max_body(),
    )?;
    let transaction = v::Transaction::parse(&raw, &driver.sender.pair)?;
    let mut committed = certificate(&driver.sender.pair, &transaction)?;
    consistent(
        transaction.statement.kind == w::PUBLISH && transaction.statement.native == binding,
    )?;
    driver.retain_native_writer(&dir)?;
    consistent(driver.native_parent(&dir, &binding)?.is_none())?;
    // Generic prospective publication recovery authenticates the original
    // owner-opened archive/control and every original funded receipt/set.
    driver.hydrate_native_publication(&dir, &transaction.statement)?;
    driver.publication_serial = 1;
    if let Some(selection) = committed_j4 {
        driver.install_s25_j4_committed_worker(selection)?;
        let second = driver.sender.work.join("native-2");
        let raw = retained(
            &second.join("committed"),
            driver.sender.pair.capacity.max_body(),
        )?;
        let transaction = v::Transaction::parse(&raw, &driver.sender.pair)?;
        committed = certificate(&driver.sender.pair, &transaction)?;
        consistent(
            transaction.statement.kind == w::PUBLISH
                && transaction.statement.native == selection.binding,
        )?;
        driver.retain_native_writer(&second)?;
        driver.hydrate_native_publication(&second, &transaction.statement)?;
        driver.publication_serial = 2;
    }
    if let Some((selection, target)) = after_history {
        // Only the already retained J5 pin is opened; no successor pin, archive,
        // ciphertext, signing intent or publication is created on this path.
        driver.install_s25_j5_retained_worker(selection)?;
        for serial in 3..=4 {
            let dir = driver.sender.work.join(format!("native-{serial}"));
            let raw = retained(
                &dir.join("committed"),
                driver.sender.pair.capacity.max_body(),
            )?;
            let transaction = v::Transaction::parse(&raw, &driver.sender.pair)?;
            let next = certificate(&driver.sender.pair, &transaction)?;
            let binding = checked(w::NativeBinding::parse(&retained(
                &dir.join("native-binding"),
                201,
            )?))?;
            let (expected_kind, archive_length, stream_length) = s25_post_history_shape(serial)?;
            let public_binding_matches = if expected_kind == 1 {
                binding.public_record == committed.statement().native.public_record
            } else {
                binding.public_record != committed.statement().native.public_record
            };
            consistent(
                transaction.statement.kind == w::PUBLISH
                    && transaction.statement.native == binding
                    && binding.parent == committed.statement().native.head
                    && binding.command_kind == expected_kind
                    && public_binding_matches
                    && retained(
                        &dir.join("parent-committed"),
                        driver.sender.pair.capacity.max_body(),
                    )?
                    .as_slice()
                        == retained(
                            &driver
                                .sender
                                .work
                                .join(format!("native-{}/committed", serial - 1)),
                            driver.sender.pair.capacity.max_body(),
                        )?
                        .as_slice(),
            )?;
            consistent(retained(&dir.join("archive"), 1_367_352)?.len() == archive_length)?;
            let capsule = retained(&dir.join("capsule"), 5623)?;
            let stream = retained(&dir.join("stream"), 1_572_864)?;
            consistent(
                capsule.starts_with(b"PNDRS12R\x05")
                    && stream.starts_with(b"PNDRS12J\x05")
                    && stream.len() == stream_length,
            )?;
            if serial == 4 {
                consistent(binding == *target)?;
            }
            driver.retain_native_writer(&dir)?;
            // Generic committed hydration first requires existing capsule,
            // stream, control and every retained request/receipt/protection;
            // only fresh authenticated readback outputs are written.
            driver.hydrate_native_publication(&dir, &transaction.statement)?;
            driver.publication_serial = serial;
            committed = next;
        }
    }
    if let Some((selection, target)) = final_j6 {
        driver.install_s25_j6_retained_worker(selection)?;
        for serial in 5..=6 {
            let dir = driver.sender.work.join(format!("native-{serial}"));
            let raw = retained(
                &dir.join("committed"),
                driver.sender.pair.capacity.max_body(),
            )?;
            let transaction = v::Transaction::parse(&raw, &driver.sender.pair)?;
            let next = certificate(&driver.sender.pair, &transaction)?;
            let binding = checked(w::NativeBinding::parse(&retained(
                &dir.join("native-binding"),
                201,
            )?))?;
            consistent(
                transaction.statement.kind == w::PUBLISH
                    && transaction.statement.native == binding
                    && publication::j6_private_publication_allowed(
                        &selection.parent,
                        &binding,
                        serial,
                    )
                    && binding.parent == committed.statement().native.head
                    && retained(
                        &dir.join("parent-committed"),
                        driver.sender.pair.capacity.max_body(),
                    )?
                    .as_slice()
                        == retained(
                            &driver
                                .sender
                                .work
                                .join(format!("native-{}/committed", serial - 1)),
                            driver.sender.pair.capacity.max_body(),
                        )?
                        .as_slice(),
            )?;
            let (archive_length, stream_length) = s25_final_j6_shape(serial)?;
            consistent(retained(&dir.join("archive"), 1_516_887)?.len() == archive_length)?;
            let capsule = retained(&dir.join("capsule"), 5623)?;
            let stream = retained(&dir.join("stream"), 1_638_400)?;
            consistent(
                capsule.starts_with(b"PNDRS12R\x06")
                    && stream.starts_with(b"PNDRS12J\x06")
                    && stream.len() == stream_length,
            )?;
            if serial == 6 {
                consistent(binding == *target)?;
            }
            driver.retain_native_writer(&dir)?;
            // Existing ciphertext/control/receipts are required; the historical
            // generic verifier opens and authenticates them without resealing.
            driver.hydrate_native_publication(&dir, &transaction.statement)?;
            driver.publication_serial = serial;
            committed = next;
        }
    }
    consistent(driver.native_copies.len() <= driver.sender.pair.capacity.max_members())?;
    let send_prefix = [driver.sender.catalog(0)?, driver.sender.catalog(1)?];
    let recv_prefix = [driver.recipient.catalog(0)?, driver.recipient.catalog(1)?];
    let mut accounted: [Upload; 4] = std::array::from_fn(|_| empty_upload());
    accounted[1] = driver.native_upload[0].clone();
    accounted[3] = driver.native_upload[1].clone();
    let mut uploads: [Upload; 4] = std::array::from_fn(|_| empty_upload());
    for domain in 0..2 {
        for scope in 0..2 {
            let (work, endpoint, enrollment, prefix) = if scope == 0 {
                let service = &driver.recipient.services[domain];
                (
                    &driver.recipient.work,
                    &service.endpoint,
                    &service.catalog,
                    &recv_prefix[domain],
                )
            } else {
                let service = &driver.sender.services[domain];
                (
                    &driver.sender.work,
                    &service.endpoint,
                    &service.catalog,
                    &send_prefix[domain],
                )
            };
            let delivery = work.join("admitted-delivery");
            match std::fs::symlink_metadata(&delivery) {
                Ok(_) => {
                    let restored = hydrate_upload(
                        &delivery,
                        domain,
                        endpoint,
                        enrollment,
                        prefix,
                        &driver.sender.m,
                    )
                    .inspect_err(|_| {
                        eprintln!("S25_FINANCIAL_HYDRATION_SCOPE={scope} DOMAIN={domain}")
                    })?;
                    merge_upload(&mut accounted[domain * 2 + scope], &restored.upload)?;
                    uploads[domain * 2 + scope] = restored.upload;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(Error::StorageUnavailable),
            }
        }
    }
    consistent(uploads.iter().any(|upload| !upload.members.is_empty()))?;
    for domain in 0..2 {
        let service = &driver.sender.services[domain];
        let query = l::random()?;
        let response = driver.sender.call(
            domain,
            v::OBSERVE,
            &service.read,
            query,
            &v::observe_body(0, checked(driver.sender.pair.identity())?),
        )?;
        let observation = v::Observation::parse(&response, &driver.sender.pair)?;
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &driver.sender.pair,
            query,
            domain as u8,
        ))?;
        observed_history_matches_snapshot(
            &driver.sender.pair,
            &observation.records,
            snapshot.fields(),
            domain,
        )?;
        let writer = service
            .writer
            .as_ref()
            .ok_or(Error::IntegrityFailure)?
            .fields();
        consistent(
            snapshot.fields().pending == [0; 32]
                && snapshot.fields().generation == writer.generation
                && snapshot.fields().session == writer.session,
        )?;
        let current = driver
            .sender
            .call(domain, v::CURRENT, &service.read, l::random()?, &[])?;
        let current = v::Transaction::parse(&current, &driver.sender.pair)?;
        current_matches_retained(&current, &committed, snapshot.fields(), domain)?;
        for scope in 0..2 {
            let prefix = if scope == 0 {
                &recv_prefix[domain]
            } else {
                &send_prefix[domain]
            };
            let known = &accounted[domain * 2 + scope];
            consistent(
                prefix.renewal_count() == 0
                    && prefix.objects().len() == known.members.len()
                    && prefix.objects().iter().all(|receipt| {
                        known
                            .members
                            .contains(&a::Association::from_receipt(receipt))
                    })
                    && prefix.retained_sets().len() == known.receipts.len()
                    && prefix.retained_sets().iter().all(|receipt| {
                        known.receipts.iter().any(|(_, raw)| receipt.bytes() == raw)
                    }),
            )?;
        }
    }
    driver.upload = Some(uploads);
    Ok(())
}

fn plan_capacity(raw: &[u8]) -> Result<w::Capacity> {
    if raw.starts_with(TAG) {
        Ok(w::Capacity::Legacy)
    } else if raw.starts_with(CAPACITY_TAG) {
        Ok(w::Capacity::S18LabV1)
    } else {
        Err(Error::Denied)
    }
}
fn plan_tag(capacity: w::Capacity) -> &'static [u8] {
    if capacity == w::Capacity::S18LabV1 {
        CAPACITY_TAG
    } else {
        TAG
    }
}

fn capacity_fixture_root(root: &Path) -> bool {
    ["offline-05", "offline-06", "offline-07", "reentry-01"]
        .iter()
        .any(|name| root == Path::new(l::PRIVATE_S18_NEXT).join(name))
}
fn plan_root_matches(root: &Path, capacity: w::Capacity) -> bool {
    coordinator_root(root)
        && if capacity == w::Capacity::S18LabV1 {
            root == Path::new(l::PRIVATE_S18_NEXT) || capacity_fixture_root(root)
        } else {
            root != Path::new(l::PRIVATE_S18_NEXT) && !capacity_fixture_root(root)
        }
}
fn coordinator_root(root: &Path) -> bool {
    root == Path::new(l::PRIVATE_S18_NEXT)
        || capacity_fixture_root(root)
        || root == Path::new(l::PRIVATE_S18)
        || ["x3", "x4"]
            .iter()
            .any(|attempt| root == Path::new(l::PRIVATE_S18).join(attempt))
}

fn provision_domain_for_capacity(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock: &Path,
    seed: &[u8; 32],
    delivery_only: bool,
    capacity: w::Capacity,
) -> Result<l::Original> {
    if capacity == w::Capacity::S18LabV1 {
        l::provision_s18_capacity_domain(
            root,
            network,
            session,
            clock,
            seed,
            delivery_only,
            capacity,
        )
    } else {
        l::provision_s18_domain(root, network, session, clock, seed, delivery_only)
    }
}

fn original_network(originals: &[Vec<u8>; 3]) -> Result<p::Id> {
    l::need(
        originals.iter().all(|o| o.len() == 160)
            && originals[0] != originals[1]
            && originals[1] != originals[2]
            && originals[0] != originals[2],
    )?;
    let network: p::Id = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    l::need(originals.iter().all(|o| o[..32] == network))?;
    Ok(network)
}

fn private_dir(path: &Path) -> Result<()> {
    l::need(l::is_s18_path(path))?;
    std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)?;
    pndr_mailbox::private_root(path)?;
    Ok(())
}

// Each retained restart gets a fresh, exclusive capture directory. Existing
// captures and child exits are evidence and are never reused or removed.
fn resume_receipt_root(root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    l::need(l::is_s18_path(root))?;
    let parent = pndr_mailbox::private_root(root)?;
    let captures = root.join("coordinator-resume");
    match std::fs::DirBuilder::new().mode(0o700).create(&captures) {
        Ok(()) => parent.sync_all().map_err(|_| Error::PersistenceUncertain)?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(Error::StorageUnavailable),
    }
    let captures_dir = pndr_mailbox::private_root(&captures)?;
    for slot in 1..=32 {
        let attempt = captures.join(format!("attempt-{slot:02}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&attempt) {
            Ok(()) => {
                pndr_mailbox::private_root(&attempt)?;
                captures_dir
                    .sync_all()
                    .map_err(|_| Error::PersistenceUncertain)?;
                return Ok(attempt);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // Refuse conflicting files, symlinks, owners or permissions.
                pndr_mailbox::private_root(&attempt)?;
            }
            Err(_) => return Err(Error::StorageUnavailable),
        }
    }
    Err(Error::Busy)
}

fn consistent(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::IntegrityFailure)
    }
}

fn retained(path: &Path, max: usize) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::MissingObject);
        }
        Err(_) => return Err(Error::StorageUnavailable),
        Ok(_) => (),
    }
    l::read(path, max)
}

fn verify_kit(path: &Path, scopes: [(&Path, &c::Enrollment); 2]) -> Result<()> {
    let mut expected = zeroize::Zeroizing::new(b"PNDRS17RK\x01".to_vec());
    for (endpoint, e) in scopes {
        path_blob(&mut expected, endpoint)?;
        for id in [
            e.pin().network(),
            e.pin().public_key(),
            e.namespace(),
            e.catalog(),
            e.config_digest(),
            e.account(),
            e.policy(),
        ] {
            expected.extend(id);
        }
        expected.extend(e.max_events().to_be_bytes());
        expected.extend(e.generation().to_be_bytes());
        expected.extend(e.discover().bytes());
        expected.extend(e.read().bytes());
    }
    consistent(retained(path, 4096)?.as_slice() == expected.as_slice())
}

fn reopen_drivers(
    root: &Path,
    owners: &[PathBuf; 3],
    clock: &Path,
    backends: &[PathBuf; 2],
    worker: &Path,
    worker_hash: p::Id,
    originals: &[Vec<u8>; 3],
    capacity: w::Capacity,
) -> Result<([Vec<PathBuf>; 2], Vec<Driver>, bool)> {
    let mut groups: [Vec<PathBuf>; 2] = std::array::from_fn(|_| Vec::new());
    for (i, group) in groups.iter_mut().enumerate() {
        let raw = retained(&root.join(format!("provider-{i}.plan")), 8192)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(plan_tag(capacity))?;
        consistent(r.byte()? == 2)?;
        for _ in 0..4 {
            group.push(r.path()?);
        }
        consistent(r.path()? == clock)?;
        r.end()?;
    }
    let mut unique = std::collections::BTreeSet::new();
    consistent(
        groups
            .iter()
            .flatten()
            .all(|p| p.starts_with(root) && unique.insert(p.clone())),
    )?;
    let mut drivers = Vec::new();
    let mut original_enrollment = b"PNDRS18EN\x01".to_vec();
    for hop in 0..2 {
        let hop_root = root.join(format!("hop-{hop}"));
        pndr_mailbox::private_root(&hop_root)?;
        let enrolled = retained(&hop_root.join("enrollment"), 8192)?;
        l::blob(&mut original_enrollment, &enrolled)?;
        let mut r = l::Cursor::new(&enrolled);
        r.tag(b"PNDRS17EN\x01")?;
        let sender_pair = checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
        let recipient_pair = checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
        consistent(
            sender_pair.original.as_slice() == originals[hop]
                && recipient_pair.original.as_slice() == originals[hop + 1],
        )?;
        let mut domains = [[0; 32]; 2];
        for domain in &mut domains {
            r.take(96)?;
            *domain = r.array()?;
            r.take(32 * 5 + 8)?;
            r.take(96)?;
            consistent(r.array::<32>()? == *domain)?;
            r.take(32 * 5 + 8)?;
        }
        r.end()?;
        consistent(domains[0] != domains[1])?;
        let a = l::reopen_s18_domain(&groups[0][hop * 2], clock)?;
        let ar = l::reopen_s18_domain(&groups[0][hop * 2 + 1], clock)?;
        let b = l::reopen_s18_domain(&groups[1][hop * 2], clock)?;
        let br = l::reopen_s18_domain(&groups[1][hop * 2 + 1], clock)?;
        let m = Metrics::default();
        consistent(
            checked(pair(sender_pair.original, &a, &b, &m).encode())?
                == checked(sender_pair.encode())?
                && checked(pair(recipient_pair.original, &ar, &br, &m).encode())?
                    == checked(recipient_pair.encode())?,
        )?;
        pndr_mailbox::private_root(&hop_root.join("send"))?;
        let sender = coordinator(
            sender_pair,
            [service(a), service(b)],
            hop_root.join("send"),
            owners[hop].clone(),
            clock.to_owned(),
        );
        let recipient = RecipientDelivery::reopen(
            recipient_pair,
            [ar, br],
            hop_root.join("recv"),
            clock.to_owned(),
        )?;
        consistent(immutable_executable_hash(worker)? == worker_hash)?;
        let owner_worker = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(worker)
            .map_err(|_| Error::StorageUnavailable)?;
        let driver = Driver {
            replacement: None,
            sender,
            recipient,
            own_receive: None,
            routes: Default::default(),
            route_sender_uploads: Default::default(),
            route_sender_key: None,
            aggregate_routes: Default::default(),
            active_route: None,
            delivery_command: None,
            domains,
            children: vec![],
            child_receipt_root: root.to_owned(),
            upload: None,
            draft: None,
            owner_backend: backends[hop].clone(),
            owner_worker,
            publication_serial: 0,
            native_upload: std::array::from_fn(|_| empty_upload()),
            native_copies: vec![],
            startup_pending: None,
            evidence_fault: controls::EvidenceFault::None,
            same_failure_domain: false,
            lose_escape_ack: false,
            omit_reply: false,
            upload_domains: 3,
            skip_upload: None,
        };
        consistent(driver.original_enrollment()?.as_slice() == enrolled.as_slice())?;
        verify_kit(
            &hop_root.join("sender-original"),
            [
                (
                    &driver.sender.services[0].endpoint,
                    &driver.sender.services[0].catalog,
                ),
                (
                    &driver.sender.services[1].endpoint,
                    &driver.sender.services[1].catalog,
                ),
            ],
        )?;
        verify_kit(
            &hop_root.join("recipient-original"),
            [
                (
                    &driver.recipient.services[0].endpoint,
                    &driver.recipient.services[0].catalog,
                ),
                (
                    &driver.recipient.services[1].endpoint,
                    &driver.recipient.services[1].catalog,
                ),
            ],
        )?;
        let writer = driver.sender.services[0]
            .writer
            .as_ref()
            .ok_or(Error::IntegrityFailure)?
            .fields();
        let mut context = writer.generation.to_be_bytes().to_vec();
        context.extend(writer.session);
        consistent(retained(&hop_root.join("writer-context"), 40)?.as_slice() == context)?;
        drivers.push(driver);
    }
    consistent(retained(&root.join("enrollment"), 16384)?.as_slice() == original_enrollment)?;
    let retirement = root.join("hop-0/retired");
    let retired = if retirement.exists() {
        consistent(
            retained(&retirement, 128)?.as_slice() == b"S18_ALICE_OWNER_AUTHORITY_RETIRED\n",
        )?;
        true
    } else {
        false
    };
    Ok((groups, drivers, retired))
}

fn empty_upload() -> Upload {
    Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    }
}

fn native_serial_count(serials: &[usize]) -> Result<u64> {
    if serials.iter().any(|n| *n == 0) {
        return Err(Error::IntegrityFailure);
    }
    if serials != (1..=serials.len()).collect::<Vec<_>>() {
        return Err(Error::MissingObject);
    }
    Ok(serials.len() as u64)
}

// Offline projection only. It never opens a Store or invokes transport/owners.
fn diagnostic_counts(original: &[u8]) -> Result<()> {
    let capacity = plan_capacity(original)?;
    let mut r = l::Cursor::new(original);
    r.tag(plan_tag(capacity))?;
    consistent(r.byte()? == 1)?;
    let root = r.path()?;
    consistent(plan_root_matches(&root, capacity))?;
    let alice = r.path()?;
    for _ in 0..5 {
        r.path()?;
    } // Bob, Carol, clock, Alice/Bob backends.
    r.blob(1000)?;
    r.array::<32>()?;
    r.end()?;
    let hop = root.join("hop-0");
    let enrolled = retained(&hop.join("enrollment"), 8192)?;
    let mut r = l::Cursor::new(&enrolled);
    r.tag(b"PNDRS17EN\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
    checked(w::Pair::parse_for_capacity(r.blob(4096)?, capacity))?;
    r.take(4 * (32 * 9 + 8))?;
    r.end()?;
    consistent(retained(&alice, 160)?.as_slice() == pair.original.as_slice())?;
    let send = hop.join("send");
    let serials = indices(&send, "native-", false)?;
    let count = native_serial_count(&serials)?;
    consistent(count >= 2)?;
    for serial in 1..count {
        retained(
            &send.join(format!("native-{serial}/committed")),
            capacity.max_body(),
        )?;
    }
    let failed = send.join(format!("native-{count}"));
    consistent(!failed.join("committed").exists())?;
    let latest = retained(
        &send.join(format!("native-{}/committed", count - 1)),
        capacity.max_body(),
    )?;
    let tx = v::Transaction::parse(&latest, &pair)?;
    certificate(&pair, &tx)?;
    let capsule = retained(&failed.join("capsule"), 65536)?;
    let stream = retained(&failed.join("stream"), 4 * 1024 * 1024)?;
    consistent(!capsule.is_empty() && !stream.is_empty())?;
    let chunks = stream.len().div_ceil(65536);
    let new_members = chunks + 2; // Capsule, stream chunks, control.
    let new_sets = (chunks + 1).div_ceil(8) + 1;
    let members = [
        tx.statement.closure[0].members.len(),
        tx.statement.closure[1].members.len(),
    ];
    let sets = [
        tx.statement.closure[0].sets.len(),
        tx.statement.closure[1].sets.len(),
    ];
    let mut deposits = [0; 2];
    let mut protections = [0; 2];
    for domain in 0..2 {
        deposits[domain] = indices(&failed, &format!("receipt-{domain}-"), true)?.len();
        protections[domain] = indices(&failed, &format!("protected-{domain}-"), false)?.len();
    }
    let before_intent = ["intent", "control", "control-restored", "statement"]
        .iter()
        .all(|name| !failed.join(name).exists());
    println!(
        concat!(
            "{{\"schema\":\"cec-pndr-s18-readonly-counts-v1\",",
            "\"complete_native\":{},\"incomplete_native\":1,",
            "\"closure_members\":[{},{}],\"closure_sets\":[{},{}],",
            "\"failed_stream_bytes\":{},\"failed_capsule_bytes\":{},\"failed_stream_chunks\":{},",
            "\"new_members\":{},\"new_sets\":{},\"members_fit\":{},\"sets_fit\":{},",
            "\"failed_deposits\":[{},{}],\"failed_protections\":[{},{}],\"before_intent\":{}}}"
        ),
        count - 1,
        members[0],
        members[1],
        sets[0],
        sets[1],
        stream.len(),
        capsule.len(),
        chunks,
        new_members,
        new_sets,
        members
            .iter()
            .all(|n| n + new_members <= capacity.max_members()),
        sets.iter().all(|n| n + new_sets <= capacity.max_sets()),
        deposits[0],
        deposits[1],
        protections[0],
        protections[1],
        before_intent
    );
    Ok(())
}

fn indices(dir: &Path, prefix: &str, padded: bool) -> Result<Vec<usize>> {
    pndr_mailbox::private_root(dir)?;
    let mut values = std::collections::BTreeSet::new();
    let mut count = 0;
    for entry in std::fs::read_dir(dir).map_err(|_| Error::StorageUnavailable)? {
        count += 1;
        consistent(count <= 4096)?;
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(Error::IntegrityFailure)?;
        if let Some(suffix) = name.strip_prefix(prefix) {
            let n: usize = suffix.parse().map_err(|_| Error::IntegrityFailure)?;
            let canonical = if padded {
                format!("{n:02}")
            } else {
                n.to_string()
            };
            consistent(n <= 127 && suffix == canonical && values.insert(n))?;
        }
    }
    Ok(values.into_iter().collect())
}

// Diagnostics carry fixed source stages only. Actual failures and all original
// authentication, equality, completeness and byte bounds propagate unchanged.
fn hydration_stage<T>(stage: &'static str, result: Result<T>) -> Result<T> {
    result.inspect_err(|_| eprintln!("S18_HYDRATION_STAGE={stage}"))
}

fn exact_fixture_prebootstrap(
    root: &Path,
    capacity: w::Capacity,
    resume: bool,
    serials: &[usize],
) -> bool {
    resume
        && capacity == w::Capacity::S18LabV1
        && serials.is_empty()
        && root == Path::new(l::PRIVATE_S18_NEXT).join("reentry-01")
}

// Called only AFTER reopen_drivers authenticates the original enrollment,
// capabilities, recovery kits, worker pin and writer context. Empty local
// filenames alone never establish this route: all actual service stores and
// their conservative funded obligations are independently audited as well.
fn verify_fixture_prebootstrap_zero_state(
    root: &Path,
    drivers: &[Driver],
    clock: &Path,
) -> Result<()> {
    consistent(root == Path::new(l::PRIVATE_S18_NEXT).join("reentry-01") && drivers.len() == 2)?;
    for (hop, driver) in drivers.iter().enumerate() {
        consistent(
            driver.sender.pair.capacity == w::Capacity::S18LabV1
                && driver.recipient.pair.capacity == w::Capacity::S18LabV1
                && driver.publication_serial == 0
                && driver.native_copies.is_empty()
                && driver.upload.is_none()
                && driver.draft.is_none()
                && driver.startup_pending.is_none()
                && driver.native_upload.iter().all(|upload| {
                    upload.members.is_empty()
                        && upload.sets.is_empty()
                        && upload.receipts.is_empty()
                }),
        )?;
        for work in [&driver.sender.work, &driver.recipient.work] {
            pndr_mailbox::private_root(work)?;
            let mut entries = std::fs::read_dir(work).map_err(|_| Error::StorageUnavailable)?;
            consistent(
                entries
                    .next()
                    .transpose()
                    .map_err(|_| Error::StorageUnavailable)?
                    .is_none(),
            )?;
        }
        for scope in ["sa", "ra", "sb", "rb"] {
            let store = Store::open_with_clock(
                &root.join(format!("hop-{hop}/{scope}")),
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.to_owned())),
            )?;
            let counts = store.audit()?;
            let status = store.service_status()?;
            consistent(
                store.publication_capacity()? == w::Capacity::S18LabV1
                    && counts.objects == 0
                    && counts.bytes == 0
                    && status.funded
                    && !status.draining
                    && !status.retained_obligations,
            )?;
        }
    }
    Ok(())
}

struct HydratedUpload {
    upload: Upload,
    bytes: std::collections::BTreeMap<usize, Vec<u8>>,
}

fn hydrate_upload(
    dir: &Path,
    domain: usize,
    endpoint: &Path,
    e: &c::Enrollment,
    prefix: &c::VerifiedCatalogPrefix,
    m: &Metrics,
) -> Result<HydratedUpload> {
    let mut upload = empty_upload();
    let mut bytes = std::collections::BTreeMap::new();
    let ordinals = hydration_stage(
        "UPLOAD_RECEIPT_INDEX",
        indices(dir, &format!("receipt-{domain}-"), true),
    )?;
    if ordinals
        != hydration_stage(
            "UPLOAD_REQUEST_INDEX",
            indices(dir, &format!("request-{domain}-"), true),
        )?
    {
        return hydration_stage(
            "UPLOAD_REQUEST_RECEIPT_COMPLETENESS",
            Err(Error::MissingObject),
        );
    }
    for ordinal in ordinals {
        let q: p::Id = hydration_stage(
            "UPLOAD_REQUEST_READ",
            retained(&dir.join(format!("request-{domain}-{ordinal:02}")), 32),
        )?
        .as_slice()
        .try_into()
        .map_err(|_| Error::IntegrityFailure)?;
        let raw = hydration_stage(
            "UPLOAD_RECEIPT_READ",
            retained(
                &dir.join(format!("receipt-{domain}-{ordinal:02}")),
                p::RECEIPT_LEN,
            ),
        )?;
        let receipt = hydration_stage(
            "UPLOAD_RECEIPT_AUTH",
            p::Receipt::verify(&raw, e.pin(), e.namespace(), &q, m),
        )?;
        hydration_stage(
            "UPLOAD_RECEIPT_CATALOG",
            consistent(
                receipt.fields().put_request == q
                    && prefix.objects().iter().any(|r| r.bytes() == raw.as_slice()),
            ),
        )?;
        let query = l::random()?;
        let request =
            hydration_stage("UPLOAD_GET_REQUEST", p::request(2, e.read(), query, q, &[]))?;
        let response = hydration_stage(
            "UPLOAD_GET_EXCHANGE",
            l::exchange(endpoint, &request, p::MAX_RESPONSE + 4),
        )?;
        let (actual, object) = hydration_stage(
            "UPLOAD_GET_AUTH",
            p::verify_get(&response, &query, e.namespace(), &q, e.pin(), m),
        )?;
        hydration_stage(
            "UPLOAD_GET_RECEIPT_MATCH",
            consistent(actual.bytes() == receipt.bytes()),
        )?;
        upload.members.push(a::Association::from_receipt(&receipt));
        bytes.insert(ordinal, object.to_vec());
    }
    let batches = hydration_stage(
        "UPLOAD_PROTECTED_INDEX",
        indices(dir, &format!("protected-{domain}-"), false),
    )?;
    if batches
        != hydration_stage(
            "UPLOAD_EXPECTED_INDEX",
            indices(dir, &format!("expected-{domain}-"), false),
        )?
    {
        return hydration_stage("UPLOAD_PROTECTION_COMPLETENESS", Err(Error::MissingObject));
    }
    let mut covered = std::collections::BTreeMap::new();
    for batch in batches {
        let expected = hydration_stage(
            "UPLOAD_EXPECTED_READ",
            retained(
                &dir.join(format!("expected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            ),
        )?;
        let raw = hydration_stage(
            "UPLOAD_PROTECTED_READ",
            retained(
                &dir.join(format!("protected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            ),
        )?;
        let protected = hydration_stage(
            "UPLOAD_PROTECTION_AUTH",
            a::Protected::verify_saved_body(&raw, e.pin(), &expected, m),
        )?;
        let fields = protected.fields();
        hydration_stage(
            "UPLOAD_PROTECTION_CONTEXT_CATALOG",
            consistent(
                fields.namespace == *e.namespace()
                    && fields.account == *e.account()
                    && fields.policy == *e.policy()
                    && fields.step == 0
                    && prefix
                        .retained_sets()
                        .iter()
                        .any(|p| p.bytes() == raw.as_slice()),
            ),
        )?;
        for member in &fields.members {
            hydration_stage(
                "UPLOAD_PROTECTED_MEMBER",
                consistent(
                    upload.members.contains(member)
                        && covered.insert(member.object, member.clone()).is_none(),
                ),
            )?;
        }
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&fields.original_grant);
        reference[32..].copy_from_slice(&fields.original_request);
        upload.sets.push(reference);
        upload.receipts.push((expected.to_vec(), raw.to_vec()));
    }
    hydration_stage(
        "UPLOAD_ALL_MEMBERS_COVERED",
        consistent(covered.len() == upload.members.len()),
    )?;
    Ok(HydratedUpload { upload, bytes })
}

fn merge_upload(target: &mut Upload, source: &Upload) -> Result<()> {
    for member in &source.members {
        consistent(!target.members.iter().any(|m| m.object == member.object))?;
        target.members.push(member.clone());
    }
    for reference in &source.sets {
        consistent(!target.sets.contains(reference))?;
        target.sets.push(*reference);
    }
    target.receipts.extend(source.receipts.clone());
    Ok(())
}

// A retains the complete settled certificate. B normally retains Aprepare,
// Bprepare, Acommit and Bresolve; an authentically replicated Asettled is optional.
// The retained full certificate remains mandatory authority for BOTH readbacks.
fn current_matches_retained(
    current: &v::Transaction,
    committed: &w::Committed,
    snapshot: &w::SnapshotFields,
    domain: usize,
) -> Result<()> {
    consistent(domain < 2 && current.statement == *committed.statement())?;
    let minimum = if domain == 0 { 5 } else { 4 };
    consistent(current.records.len() >= minimum && current.records.len() <= 5)?;
    for (actual, retained) in current.records.iter().zip(committed.records()) {
        consistent(actual.bytes() == retained.bytes())?;
    }
    let terminal = &committed.records()[if domain == 0 { 4 } else { 3 }];
    consistent(
        snapshot.publication == checked(committed.statement().identity())?
            && snapshot.head == committed.statement().native.head
            && snapshot.revision == terminal.fields().revision
            && snapshot.cut == terminal.identity(),
    )
}

// OBSERVE was requested from the original genesis cursor. Authenticate its
// complete bounded local chain against the challenge-verified snapshot.
fn observed_history_matches_snapshot(
    pair: &w::Pair,
    records: &[w::Record],
    snapshot: &w::SnapshotFields,
    domain: usize,
) -> Result<()> {
    consistent(domain < 2 && records.len() <= w::MAX_TRANSACTIONS * 5)?;
    let mut revision = 0u64;
    let mut cut = checked(pair.identity())?;
    for record in records {
        let fields = record.fields();
        consistent(
            fields.domain as usize == domain
                && fields.previous == cut
                && revision.checked_add(1) == Some(fields.revision),
        )?;
        revision = fields.revision;
        cut = record.identity();
    }
    consistent(snapshot.revision == revision && snapshot.cut == cut)
}

fn exact_fixture_staged_delivery(
    sender: &Path,
    recipient: &Path,
    capacities: [w::Capacity; 2],
    serials: &[usize],
    canonical_native_prefix: bool,
    complete_delivery: bool,
    standalone_publication: bool,
) -> bool {
    let root = Path::new(l::PRIVATE_S18_NEXT).join("reentry-01/hop-0");
    sender == root.join("send")
        && recipient == root.join("recv")
        && capacities == [w::Capacity::S18LabV1; 2]
        && !serials.is_empty()
        && serials.len() <= w::Capacity::S18LabV1.max_transactions()
        && serials
            .iter()
            .enumerate()
            .all(|(index, serial)| *serial == index + 1)
        && canonical_native_prefix
        && complete_delivery
        && !standalone_publication
}

fn fixture_committed_native_step(kind: u8, binding: &w::NativeBinding, first: bool) -> bool {
    if kind != w::PUBLISH {
        return false;
    }
    if first {
        return binding.command_kind == 3 && binding.parent == [0; 32];
    }
    if !matches!(binding.command_kind, 1 | 2) || binding.parent == [0; 32] {
        return false;
    }
    use sha2::Digest;
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend(binding.parent);
    command.extend(binding.private_manifest);
    command.extend(binding.public_record);
    command.push(binding.command_kind);
    binding.command == <p::Id>::from(sha2::Sha256::digest(command))
}

fn hydrate(driver: &mut Driver, require_native: bool) -> Result<()> {
    let m = &driver.sender.m;
    let send_prefix = [
        hydration_stage("SENDER_CATALOG_A", driver.sender.catalog(0))?,
        hydration_stage("SENDER_CATALOG_B", driver.sender.catalog(1))?,
    ];
    let recv_prefix = [
        hydration_stage("RECIPIENT_CATALOG_A", driver.recipient.catalog(0))?,
        hydration_stage("RECIPIENT_CATALOG_B", driver.recipient.catalog(1))?,
    ];
    let capacity = driver.sender.pair.capacity;
    let mut accounted: [Upload; 4] = std::array::from_fn(|_| empty_upload());
    let serials = hydration_stage(
        "NATIVE_SERIAL_INDEX",
        indices(&driver.sender.work, "native-", false),
    )?;
    let publication_serial =
        hydration_stage("NATIVE_SERIAL_CONTIGUITY", native_serial_count(&serials))?;
    if require_native {
        hydration_stage("NATIVE_REQUIRED_NONEMPTY", consistent(!serials.is_empty()))?;
    } else {
        hydration_stage("NATIVE_EXPECTED_EMPTY", consistent(serials.is_empty()))?;
    }
    let mut last_native = None;
    let mut latest_certificate = None;
    let fixture_root = Path::new(l::PRIVATE_S18_NEXT).join("reentry-01/hop-0");
    let mut fixture_prefix_canonical = driver.sender.work == fixture_root.join("send")
        && driver.recipient.work == fixture_root.join("recv")
        && driver.sender.pair.capacity == w::Capacity::S18LabV1
        && driver.recipient.pair.capacity == w::Capacity::S18LabV1;
    for serial in &serials {
        let result = (|| -> Result<()> {
            let dir = driver.sender.work.join(format!("native-{serial}"));
            let committed = hydration_stage(
                "NATIVE_COMMITTED_READ",
                retained(&dir.join("committed"), capacity.max_body()),
            )?;
            let transaction = hydration_stage(
                "NATIVE_TRANSACTION_PARSE",
                v::Transaction::parse(&committed, &driver.sender.pair),
            )?;
            let committed = hydration_stage(
                "NATIVE_CERTIFICATE",
                certificate(&driver.sender.pair, &transaction),
            )?;
            hydration_stage(
                "NATIVE_PARENT_LINK",
                consistent(transaction.statement.native.parent == last_native.unwrap_or([0; 32])),
            )?;
            fixture_prefix_canonical = fixture_prefix_canonical
                && fixture_committed_native_step(
                    transaction.statement.kind,
                    &transaction.statement.native,
                    last_native.is_none(),
                );
            let statement = hydration_stage(
                "NATIVE_STATEMENT_READ",
                retained(&dir.join("statement"), capacity.max_body()),
            )?;
            hydration_stage(
                "NATIVE_STATEMENT_MATCH",
                consistent(checked(transaction.statement.encode())? == statement.as_slice()),
            )?;
            let archive = hydration_stage(
                "NATIVE_ARCHIVE_READ",
                retained(&dir.join("archive"), 4 * 1024 * 1024),
            )?;
            let descriptor = hydration_stage(
                "NATIVE_DESCRIPTOR_READ",
                retained(&dir.join("descriptor"), 24576),
            )?;
            hydration_stage(
                "NATIVE_ARCHIVE_DESCRIPTOR_BINDING",
                consistent(
                    transaction.statement.native.archive_length == archive.len() as u64
                        && transaction.statement.native.archive_digest == p::hash(&archive, m)
                        && hydration_stage(
                            "NATIVE_RESTORED_ARCHIVE_READ",
                            retained(&dir.join("restored-archive"), 4 * 1024 * 1024),
                        )?
                        .as_slice()
                            == archive.as_slice()
                        && hydration_stage(
                            "NATIVE_RESTORED_DESCRIPTOR_READ",
                            retained(&dir.join("restored-descriptor"), 24576),
                        )?
                        .as_slice()
                            == descriptor.as_slice(),
                ),
            )?;
            let capsule =
                hydration_stage("NATIVE_CAPSULE_READ", retained(&dir.join("capsule"), 65536))?;
            let stream = hydration_stage(
                "NATIVE_STREAM_READ",
                retained(&dir.join("stream"), 4 * 1024 * 1024),
            )?;
            let control =
                hydration_stage("NATIVE_CONTROL_READ", retained(&dir.join("control"), 65536))?;
            let intent = hydration_stage(
                "NATIVE_INTENT_READ",
                retained(&dir.join("intent"), control_plain_bytes(capacity)),
            )?;
            hydration_stage(
                "NATIVE_CONTROL_ROUNDTRIP",
                consistent(
                    hydration_stage(
                        "NATIVE_RESTORED_CONTROL_READ",
                        retained(&dir.join("control-restored"), control_plain_bytes(capacity)),
                    )?
                    .as_slice()
                        == intent.as_slice(),
                ),
            )?;
            let template = hydration_stage(
                "NATIVE_INTENT_PARSE",
                checked(w::Intent::parse_for_capacity(&intent, capacity)),
            )?;
            hydration_stage(
                "NATIVE_INTENT_STATEMENT_BINDING",
                consistent(
                    checked(checked(template.finish(transaction.statement.intents))?.encode())?
                        == statement.as_slice(),
                ),
            )?;
            for role in [2, 3, 4, 5] {
                let owner = (|| -> Result<()> {
                    let exit = hydration_stage(
                        "NATIVE_OWNER_EXIT_READ",
                        retained(&dir.join(format!("owner-{role}.exit")), 64),
                    )?;
                    hydration_stage("NATIVE_OWNER_EXIT", child_exit_success(&exit))?;
                    let stderr = hydration_stage(
                        "NATIVE_OWNER_STDERR_READ",
                        retained(&dir.join(format!("owner-{role}.stderr")), 4096),
                    )?;
                    hydration_stage(
                        "NATIVE_OWNER_COMPLETION",
                        consistent(
                            stderr.is_empty()
                                && hydration_stage(
                                    "NATIVE_OWNER_STDOUT_READ",
                                    retained(&dir.join(format!("owner-{role}.stdout")), 4096),
                                )?
                                .as_slice()
                                    == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes(),
                        ),
                    )
                })();
                owner.inspect_err(|_| eprintln!("S18_HYDRATION_NATIVE_OWNER_ROLE={role}"))?;
            }
            let mut blobs = vec![capsule.to_vec()];
            blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
            hydration_stage(
                "NATIVE_STREAM_BLOB_SHAPE",
                consistent(blobs.len() < capacity.max_members() && !stream.is_empty()),
            )?;
            for domain in 0..2 {
                let service = &driver.sender.services[domain];
                let restored = hydrate_upload(
                    &dir,
                    domain,
                    &service.endpoint,
                    &service.catalog,
                    &send_prefix[domain],
                    m,
                )
                .inspect_err(|_| eprintln!("S18_HYDRATION_NATIVE_UPLOAD_DOMAIN={domain}"))?;
                hydration_stage(
                    "NATIVE_UPLOAD_BYTE_COUNT",
                    consistent(restored.bytes.len() == blobs.len() + 1),
                )?;
                for (ordinal, blob) in blobs.iter().enumerate() {
                    hydration_stage(
                        "NATIVE_UPLOAD_BLOB_BYTES",
                        consistent(restored.bytes.get(&ordinal) == Some(blob)),
                    )?;
                }
                hydration_stage(
                    "NATIVE_CONTROL_AND_CLOSURE",
                    consistent(
                        restored.bytes.get(&127).map(Vec::as_slice) == Some(control.as_slice())
                            && restored.upload.members.iter().all(|member| {
                                transaction.statement.closure[domain]
                                    .members
                                    .contains(&encode_association(member))
                            }),
                    ),
                )?;
                hydration_stage(
                    "NATIVE_UPLOAD_MERGE",
                    merge_upload(&mut driver.native_upload[domain], &restored.upload),
                )?;
                hydration_stage(
                    "SENDER_ACCOUNTING_MERGE",
                    merge_upload(&mut accounted[domain * 2 + 1], &restored.upload),
                )?;
            }
            driver.native_copies.push((0, capsule.to_vec()));
            driver
                .native_copies
                .extend(stream.chunks(65536).map(|bytes| (1, bytes.to_vec())));
            driver.native_copies.push((2, control.to_vec()));
            last_native = Some(transaction.statement.native.head);
            latest_certificate = Some(committed);
            Ok(())
        })();
        result.inspect_err(|_| eprintln!("S18_HYDRATION_NATIVE_SERIAL={serial}"))?;
    }
    driver.publication_serial = publication_serial;
    hydration_stage(
        "NATIVE_INVENTORY_BOUND",
        consistent(driver.native_copies.len() <= capacity.max_members()),
    )?;
    // A protected upload need not yet be selected by a committed publication.
    // Keep those two accounting domains distinct while retaining ALL physical
    // delivery receipts/sets in total catalog accounting and driver.upload.
    let mut committed_accounted = accounted.clone();
    let mut uploads = std::array::from_fn(|_| empty_upload());
    let mut complete_delivery = [false; 4];
    let mut any_delivery = false;
    for domain in 0..2 {
        for scope in 0..2 {
            let (work, endpoint, e, prefix) = if scope == 0 {
                let s = &driver.recipient.services[domain];
                (
                    &driver.recipient.work,
                    &s.endpoint,
                    &s.catalog,
                    &recv_prefix[domain],
                )
            } else {
                let s = &driver.sender.services[domain];
                (
                    &driver.sender.work,
                    &s.endpoint,
                    &s.catalog,
                    &send_prefix[domain],
                )
            };
            let dir = work.join("admitted-delivery");
            if dir.exists() {
                any_delivery = true;
                let restored =
                    hydrate_upload(&dir, domain, endpoint, e, prefix, m).inspect_err(|_| {
                        eprintln!("S18_HYDRATION_DELIVERY_DOMAIN={domain} SCOPE={scope}")
                    })?;
                hydration_stage(
                    "DELIVERY_UPLOAD_NONEMPTY",
                    consistent(!restored.upload.members.is_empty()),
                )?;
                complete_delivery[domain * 2 + scope] = restored.upload.members.len() == 3
                    && restored.bytes.keys().copied().eq([0, 1, 2]);
                hydration_stage(
                    "DELIVERY_ACCOUNTING_MERGE",
                    merge_upload(&mut accounted[domain * 2 + scope], &restored.upload),
                )?;
                uploads[domain * 2 + scope] = restored.upload;
            }
        }
    }
    if any_delivery {
        hydration_stage(
            "DELIVERY_ALL_SCOPES_COMPLETE",
            consistent(uploads.iter().all(|u| !u.members.is_empty())),
        )?;
        driver.upload = Some(uploads);
    }
    let publication = driver.sender.work.join("publication");
    if publication.exists() {
        let raw = hydration_stage(
            "PUBLICATION_COMMITTED_READ",
            retained(&publication.join("committed"), capacity.max_body()),
        )?;
        let tx = hydration_stage(
            "PUBLICATION_TRANSACTION_PARSE",
            v::Transaction::parse(&raw, &driver.sender.pair),
        )?;
        hydration_stage(
            "PUBLICATION_CERTIFICATE",
            certificate(&driver.sender.pair, &tx),
        )?;
        hydration_stage(
            "PUBLICATION_STATEMENT_BINDING",
            consistent(
                checked(tx.statement.encode())?
                    == hydration_stage(
                        "PUBLICATION_STATEMENT_READ",
                        retained(&publication.join("statement"), capacity.max_body()),
                    )?
                    .as_slice(),
            ),
        )?;
        for domain in 0..2 {
            let s = &driver.sender.services[domain];
            let restored = hydrate_upload(
                &publication,
                domain,
                &s.endpoint,
                &s.catalog,
                &send_prefix[domain],
                m,
            )
            .inspect_err(|_| eprintln!("S18_HYDRATION_PUBLICATION_UPLOAD_DOMAIN={domain}"))?;
            hydration_stage(
                "PUBLICATION_INTENT_BINDING",
                consistent(
                    restored.upload.members.len() == 1
                        && encode_association(&restored.upload.members[0])
                            == tx.statement.intents[domain],
                ),
            )?;
            hydration_stage(
                "SENDER_ACCOUNTING_MERGE",
                merge_upload(&mut accounted[domain * 2 + 1], &restored.upload),
            )?;
            hydration_stage(
                "COMMITTED_PUBLICATION_ACCOUNTING_MERGE",
                merge_upload(&mut committed_accounted[domain * 2 + 1], &restored.upload),
            )?;
        }
    }
    let staged_fixture_delivery = exact_fixture_staged_delivery(
        &driver.sender.work,
        &driver.recipient.work,
        [driver.sender.pair.capacity, driver.recipient.pair.capacity],
        &serials,
        fixture_prefix_canonical,
        driver.upload.is_some() && complete_delivery.iter().all(|complete| *complete),
        publication.exists(),
    );
    hydration_stage(
        "FENCE_ABSENT",
        consistent(!driver.sender.work.join("fence").exists()),
    )?;
    for domain in 0..2 {
        let s = &driver.sender.services[domain];
        let query = l::random()?;
        let raw = hydration_stage(
            "CURRENT_OBSERVE_RPC",
            driver.sender.call(
                domain,
                v::OBSERVE,
                &s.read,
                query,
                &v::observe_body(0, checked(driver.sender.pair.identity())?),
            ),
        )
        .inspect_err(|_| eprintln!("S18_HYDRATION_CURRENT_DOMAIN={domain}"))?;
        let observation = hydration_stage(
            "CURRENT_OBSERVATION_PARSE",
            v::Observation::parse(&raw, &driver.sender.pair),
        )?;
        let snapshot = hydration_stage(
            "CURRENT_SNAPSHOT_AUTH",
            checked(w::Snapshot::verify(
                &observation.snapshot,
                &driver.sender.pair,
                query,
                domain as u8,
            )),
        )?;
        let fields = snapshot.fields();
        hydration_stage(
            "CURRENT_OBSERVED_HISTORY",
            observed_history_matches_snapshot(
                &driver.sender.pair,
                &observation.records,
                fields,
                domain,
            ),
        )?;
        let writer = s.writer.as_ref().ok_or(Error::IntegrityFailure)?.fields();
        hydration_stage(
            "CURRENT_WRITER_STATE",
            consistent(
                fields.pending == [0; 32]
                    && fields.generation == writer.generation
                    && fields.session == writer.session,
            ),
        )?;
        if let Some(head) = last_native {
            let current = v::Transaction::parse(
                &driver
                    .sender
                    .call(domain, v::CURRENT, &s.read, l::random()?, &[])
                    .inspect_err(|_| {
                        eprintln!("S18_HYDRATION_STAGE=CURRENT_RPC DOMAIN={domain}")
                    })?,
                &driver.sender.pair,
            )?;
            hydration_stage(
                "CURRENT_RETAINED_CERTIFICATE",
                current_matches_retained(
                    &current,
                    latest_certificate.as_ref().ok_or(Error::IntegrityFailure)?,
                    fields,
                    domain,
                ),
            )
            .inspect_err(|_| eprintln!("S18_HYDRATION_CURRENT_DOMAIN={domain}"))?;
            hydration_stage(
                "CURRENT_NATIVE_HEAD",
                consistent(current.statement.native.head == head && fields.head == head),
            )?;
            // Only this exact fully authenticated bootstrap-led fixture prefix can
            // retain its complete delivery triplets outside the current native
            // closure. Every committed native/publication upload is still
            // covered here; every physical object/set remains required below.
            let closure_accounted = if staged_fixture_delivery {
                &committed_accounted[domain * 2 + 1]
            } else {
                &accounted[domain * 2 + 1]
            };
            hydration_stage(
                "CURRENT_CLOSURE_COVERS_ACCOUNTED",
                consistent(
                    closure_accounted.members.iter().all(|member| {
                        current.statement.closure[domain]
                            .members
                            .contains(&encode_association(member))
                    }) && closure_accounted.sets.iter().all(|reference| {
                        current.statement.closure[domain].sets.contains(reference)
                    }),
                ),
            )?;
        } else {
            hydration_stage(
                "CURRENT_EXPECTED_EMPTY",
                consistent(
                    fields.head == [0; 32]
                        && fields.publication == [0; 32]
                        && fields.revision == 0
                        && observation.records.is_empty(),
                ),
            )?;
        }
        for scope in 0..2 {
            let prefix = if scope == 0 {
                &recv_prefix[domain]
            } else {
                &send_prefix[domain]
            };
            let known = &accounted[domain * 2 + scope];
            hydration_stage(
                "CATALOG_ACCOUNTING_COMPLETE",
                consistent(
                    prefix.renewal_count() == 0
                        && prefix.objects().len() == known.members.len()
                        && prefix
                            .objects()
                            .iter()
                            .all(|r| known.members.contains(&a::Association::from_receipt(r)))
                        && prefix.retained_sets().len() == known.receipts.len()
                        && prefix
                            .retained_sets()
                            .iter()
                            .all(|p| known.receipts.iter().any(|(_, raw)| p.bytes() == raw)),
                ),
            )?;
        }
    }
    if staged_fixture_delivery {
        eprintln!("S18_HYDRATION_STAGE=EXACT_FIXTURE_STAGED_DELIVERY_VERIFIED");
    }
    Ok(())
}

fn provider18(r: &mut l::Cursor<'_>, capacity: w::Capacity) -> Result<()> {
    let roots = [r.path()?, r.path()?, r.path()?, r.path()?];
    let clock = r.path()?;
    r.end()?;
    l::need(
        l::is_s18_path(&clock)
            && roots.iter().all(|p| l::is_s18_path(p))
            && (capacity != w::Capacity::S18LabV1
                || (clock.starts_with(l::PRIVATE_S18_NEXT)
                    && roots.iter().all(|p| p.starts_with(l::PRIVATE_S18_NEXT)))),
    )?;
    let mut unique = std::collections::BTreeSet::new();
    l::need(roots.iter().all(|p| unique.insert(p.clone())))?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    // Open all stores before starting threads: a partial startup cannot leave
    // detached serving threads alive after an open failure.
    let mut nodes = Vec::new();
    let mut service = None;
    for root in roots {
        // Each child is one actual provider identity across all owner scopes.
        let store = Store::open_with_clock(
            &root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?;
        l::need(store.publication_capacity()? == capacity)?;
        let id = *store.pin().service();
        l::need(service.is_none_or(|original| original == id))?;
        service = Some(id);
        drop(store);
        let node = Node::open_with_clock(
            &root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?;
        nodes.push(node);
    }
    let flag = Arc::new(AtomicBool::new(false));
    let threads: Vec<_> = nodes
        .into_iter()
        .map(|node| {
            let flag = flag.clone();
            std::thread::spawn(move || node.serve(flag))
        })
        .collect();
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(25));
    }
    flag.store(true, Ordering::SeqCst);
    for thread in threads {
        thread.join().map_err(|_| Error::StorageUnavailable)??;
    }
    Ok(())
}

// The handler has already run exactly once. A dead requester loses only its
// response connection; it neither proves non-exposure nor asks us to repeat
// work. Keep the ordinary listener available for explicit exact reconciliation.
pub(super) fn write_response(stream: &mut impl Write, response: &[u8]) -> Result<()> {
    match stream.write_all(response) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Err(_) => Err(Error::PersistenceUncertain),
    }
}

// A retirement request returns its stream without replying. The caller first
// drops the owner authority and listener, then acknowledges completion.
pub(super) fn serve_request(
    listener: &UnixListener,
    driver: &mut Driver,
    enabled: bool,
    can_retire: bool,
) -> Result<Option<UnixStream>> {
    let (mut stream, _) = match listener.accept() {
        Ok(stream) => stream,
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
        _ => return Err(Error::StorageUnavailable),
    };
    if (l::is_s26_path(&driver.sender.work) || l::is_s28_path(&driver.sender.work))
        && !s26::peer_allowed(&stream)
    {
        return Err(Error::Denied);
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(120)))
        .map_err(|_| Error::StorageUnavailable)?;
    let mut magic = [0; QUERY.len()];
    let mut op = [0];
    let mut length = [0; 8];
    stream
        .read_exact(&mut magic)
        .and_then(|_| stream.read_exact(&mut op))
        .and_then(|_| stream.read_exact(&mut length))
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(magic.as_slice() == QUERY)?;
    let n = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Error::Invalid)?;
    l::need(coordinator_request_length_allowed(
        driver.sender.pair.capacity,
        n,
    ))?;
    let mut body = zeroize::Zeroizing::new(vec![0; n]);
    stream
        .read_exact(&mut body)
        .map_err(|_| Error::StorageUnavailable)?;
    if enabled && can_retire && op == [29] && body.is_empty() {
        let current = driver.sender.current()?;
        certificate(&driver.sender.pair, &current)?;
        return Ok(Some(stream));
    }
    // Bob's sender authority remains unavailable until Alice's is dropped.
    // S17-only mutation/fault controls are not an S18 interface.
    let result = if !enabled || matches!(op[0], 25..=29) {
        Err(Error::Denied)
    } else {
        driver.handle(op[0], &body)
    };
    write_response(
        &mut stream,
        &bounded_native_response(driver.sender.pair.capacity, result),
    )?;
    Ok(None)
}

pub(super) fn run(raw: &[u8]) -> Result<()> {
    let capacity = plan_capacity(raw)?;
    let mut r = l::Cursor::new(raw);
    r.tag(plan_tag(capacity))?;
    let role = r.byte()?;
    if matches!(role, 4 | 5) {
        let original_plan = r.path()?;
        r.end()?;
        let original = retained(&original_plan, 8192)?;
        consistent(plan_capacity(&original)? == capacity)?;
        if role == 5 {
            diagnostic_counts(&original)?;
            std::io::stdout()
                .flush()
                .map_err(|_| Error::StorageUnavailable)?;
            // A single JSON projection is the complete diagnostic output. No
            // owner/provider resources were opened and no state was written.
            std::process::exit(0);
        }
        return run_plan(&original, true);
    }
    run_plan(raw, false)
}

fn run_plan(raw: &[u8], resume: bool) -> Result<()> {
    let capacity = plan_capacity(raw)?;
    let mut r = l::Cursor::new(raw);
    r.tag(plan_tag(capacity))?;
    let role = r.byte()?;
    if resume {
        consistent(role == 1)?;
    }
    match role {
        2 => return provider18(&mut r, capacity),
        3 => return delivery::retrieve_original(&mut r),
        1 => (),
        _ => return Err(Error::Denied),
    }
    let root = r.path()?;
    let owners = [r.path()?, r.path()?, r.path()?];
    let clock = r.path()?;
    let backends = [r.path()?, r.path()?];
    let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
    let worker_hash = r.array()?;
    r.end()?;
    l::need(
        plan_root_matches(&root, capacity)
            && l::is_s18_path(&clock)
            && (capacity != w::Capacity::S18LabV1 || clock.starts_with(&root))
            && owners.iter().chain(backends.iter()).all(|p| {
                l::is_s18_path(p) && (capacity != w::Capacity::S18LabV1 || p.starts_with(&root))
            })
            && owners[0] != owners[1]
            && owners[1] != owners[2]
            && owners[0] != owners[2]
            && backends[0] != backends[1],
    )?;
    pndr_mailbox::private_root(&root)?;
    l::need(immutable_executable_hash(&worker)? == worker_hash)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let originals = [
        l::read(&owners[0], 160)?.to_vec(),
        l::read(&owners[1], 160)?.to_vec(),
        l::read(&owners[2], 160)?.to_vec(),
    ];
    let network = original_network(&originals)?;
    let (groups, mut drivers, retired) = if resume {
        reopen_drivers(
            &root,
            &owners,
            &clock,
            &backends,
            &worker,
            worker_hash,
            &originals,
            capacity,
        )
        .inspect_err(|_| eprintln!("S18_RESUME_STAGE=ORIGINAL_SCOPES"))?
    } else {
        let seeds = [
            zeroize::Zeroizing::new(l::random()?),
            zeroize::Zeroizing::new(l::random()?),
        ];
        let domains = [l::random()?, l::random()?];
        l::need(domains[0] != domains[1])?;
        let mut groups: [Vec<PathBuf>; 2] = std::array::from_fn(|_| Vec::new());
        let mut drivers = Vec::new();
        for hop in 0..2 {
            let hop_root = root.join(format!("hop-{hop}"));
            private_dir(&hop_root)?;
            let sessions = [l::random()?, l::random()?];
            let mut a = provision_domain_for_capacity(
                &hop_root.join("sa"),
                network,
                sessions[0],
                &clock,
                &seeds[0],
                false,
                capacity,
            )?;
            let mut ar = provision_domain_for_capacity(
                &hop_root.join("ra"),
                network,
                sessions[1],
                &clock,
                &seeds[0],
                true,
                capacity,
            )?;
            let mut b = provision_domain_for_capacity(
                &hop_root.join("sb"),
                network,
                sessions[0],
                &clock,
                &seeds[1],
                false,
                capacity,
            )?;
            let mut br = provision_domain_for_capacity(
                &hop_root.join("rb"),
                network,
                sessions[1],
                &clock,
                &seeds[1],
                true,
                capacity,
            )?;
            l::need(a.enrollment.pin.public_key() != b.enrollment.pin.public_key())?;
            if a.enrollment.pin.public_key() > b.enrollment.pin.public_key() {
                std::mem::swap(&mut a, &mut b);
                std::mem::swap(&mut ar, &mut br);
            }
            groups[0].extend([a.root.clone(), ar.root.clone()]);
            groups[1].extend([b.root.clone(), br.root.clone()]);
            drivers.push(assemble_driver(
                &hop_root,
                owners[hop].clone(),
                clock.clone(),
                backends[hop].clone(),
                worker.clone(),
                worker_hash,
                [originals[hop].clone(), originals[hop + 1].clone()],
                a,
                ar,
                b,
                br,
                domains,
            )?);
        }
        drop(seeds);
        // All recipient material is frozen before provider/listener exposure. This
        // file contains original enrollment only, never post-payment locator hints.
        let mut enrolled = b"PNDRS18EN\x01".to_vec();
        for hop in 0..2 {
            l::blob(
                &mut enrolled,
                &l::read(&root.join(format!("hop-{hop}/enrollment")), 8192)?,
            )?;
        }
        l::write(&root.join("enrollment"), &enrolled)?;
        (groups, drivers, false)
    };
    let prebootstrap_fixture = if resume
        && root == Path::new(l::PRIVATE_S18_NEXT).join("reentry-01")
        && capacity == w::Capacity::S18LabV1
    {
        let serials = hydration_stage(
            "PREBOOTSTRAP_NATIVE_SERIAL_INDEX",
            indices(&drivers[0].sender.work, "native-", false),
        )?;
        let selected = exact_fixture_prebootstrap(&root, capacity, resume, &serials);
        if selected {
            hydration_stage(
                "PREBOOTSTRAP_ZERO_STATE",
                verify_fixture_prebootstrap_zero_state(&root, &drivers, &clock),
            )?;
        }
        selected
    } else {
        false
    };
    let receipt_root = if resume {
        resume_receipt_root(&root)
            .inspect_err(|_| eprintln!("S18_RESUME_STAGE=CAPTURE_ALLOCATION"))?
    } else {
        root.clone()
    };
    for driver in &mut drivers {
        driver.child_receipt_root = receipt_root.clone();
    }
    let exe = std::env::current_exe().map_err(|_| Error::StorageUnavailable)?;
    for (i, group) in groups.iter().enumerate() {
        let plan = root.join(format!("provider-{i}.plan"));
        let mut bytes = plan_tag(capacity).to_vec();
        bytes.push(2);
        for path in group.iter().chain(std::iter::once(&clock)) {
            path_blob(&mut bytes, path)?;
        }
        if resume {
            consistent(retained(&plan, 8192)?.as_slice() == bytes.as_slice())?;
        } else {
            l::write(&plan, &bytes)?;
        }
        let log = |suffix: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(receipt_root.join(if resume {
                    format!("provider-{i}.resume.{suffix}")
                } else {
                    format!("provider-{i}.{suffix}")
                }))
                .map_err(|_| Error::StorageUnavailable)
        };
        let child = Command::new(&exe)
            .arg(&plan)
            .stdin(Stdio::null())
            .stdout(log("stdout")?)
            .stderr(log("stderr")?)
            .spawn()
            .map_err(|_| Error::StorageUnavailable)?;
        // Driver drop reaps both children on every error path.
        drivers[usize::from(retired)].children.push(child);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while !drivers.iter().all(|d| {
        d.sender.services.iter().all(|s| s.endpoint.exists())
            && d.recipient.services.iter().all(|s| s.endpoint.exists())
    }) {
        l::need(
            drivers[usize::from(retired)]
                .children
                .iter_mut()
                .all(|child| matches!(child.try_wait(), Ok(None))),
        )?;
        if Instant::now() >= deadline {
            return Err(Error::StorageUnavailable);
        }
        if STOP.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if resume {
        for (hop, driver) in drivers.iter_mut().enumerate() {
            // This exact zero-state fixture still performs ALL ordinary
            // hydration: authenticated catalogs/observations, original writer,
            // genesis publication state and complete object/set accounting.
            hydrate(driver, hop == 0 && !prebootstrap_fixture)
                .inspect_err(|_| eprintln!("S18_RESUME_STAGE=HYDRATION_HOP_{hop}"))?;
        }
        if prebootstrap_fixture {
            eprintln!("S18_RESUME_STAGE=EXACT_FIXTURE_PREBOOTSTRAP_HYDRATION_VERIFIED");
        }
    }
    let mut listeners = Vec::new();
    for hop in 0..2 {
        if retired && hop == 0 {
            listeners.push(None);
            continue;
        }
        let socket = root.join(format!("hop-{hop}/c.sock"));
        l::need(socket.as_os_str().len() <= 100)?;
        let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        listeners.push(Some(listener));
    }
    let mut drivers: Vec<Option<Driver>> = drivers.into_iter().map(Some).collect();
    if retired {
        drop(drivers[0].take());
    }
    while !STOP.load(Ordering::SeqCst) {
        for hop in 0..2 {
            let enabled = hop == 0 || drivers[0].is_none();
            let (Some(listener), Some(driver)) = (&listeners[hop], &mut drivers[hop]) else {
                continue;
            };
            if let Some(mut stream) = serve_request(listener, driver, enabled, hop == 0)? {
                let mut alice = drivers[0].take().ok_or(Error::Denied)?;
                let bob = drivers[1].as_mut().ok_or(Error::Denied)?;
                bob.children = std::mem::take(&mut alice.children);
                drop(alice);
                drop(listeners[0].take());
                std::fs::remove_file(root.join("hop-0/c.sock"))
                    .map_err(|_| Error::StorageUnavailable)?;
                l::write(
                    &root.join("hop-0/retired"),
                    b"S18_ALICE_OWNER_AUTHORITY_RETIRED\n",
                )?;
                stream
                    .write_all(&native_response(Ok(Vec::new())))
                    .map_err(|_| Error::PersistenceUncertain)?;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for (hop, listener) in listeners.into_iter().enumerate() {
        if listener.is_some() {
            drop(listener);
            std::fs::remove_file(root.join(format!("hop-{hop}/c.sock")))
                .map_err(|_| Error::StorageUnavailable)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_fixture_staged_delivery_refuses_foreign_partial_or_invalid_prefix() {
        let root = Path::new(l::PRIVATE_S18_NEXT).join("reentry-01/hop-0");
        let sender = root.join("send");
        let recipient = root.join("recv");
        let caps = [w::Capacity::S18LabV1; 2];
        assert!(exact_fixture_staged_delivery(
            &sender,
            &recipient,
            caps,
            &[1],
            true,
            true,
            false
        ));
        assert!(!exact_fixture_staged_delivery(
            &sender.join("foreign"),
            &recipient,
            caps,
            &[1],
            true,
            true,
            false
        ));
        assert!(!exact_fixture_staged_delivery(
            &sender,
            &recipient.join("foreign"),
            caps,
            &[1],
            true,
            true,
            false
        ));
        for capacities in [
            [w::Capacity::Legacy, w::Capacity::S18LabV1],
            [w::Capacity::S18LabV1, w::Capacity::S28LocalV1],
        ] {
            assert!(!exact_fixture_staged_delivery(
                &sender,
                &recipient,
                capacities,
                &[1],
                true,
                true,
                false
            ));
        }
        for serials in [
            vec![],
            vec![0],
            vec![2],
            vec![1, 3],
            (1..=w::Capacity::S18LabV1.max_transactions() + 1).collect(),
        ] {
            assert!(!exact_fixture_staged_delivery(
                &sender, &recipient, caps, &serials, true, true, false
            ));
        }
        for serials in [
            vec![1, 2],
            (1..=w::Capacity::S18LabV1.max_transactions()).collect(),
        ] {
            assert!(exact_fixture_staged_delivery(
                &sender, &recipient, caps, &serials, true, true, false
            ));
        }
        let mut binding = w::NativeBinding {
            parent: [0; 32],
            head: [1; 32],
            private_manifest: [2; 32],
            public_record: [3; 32],
            command: [0; 32],
            command_kind: 3,
            archive_digest: [4; 32],
            archive_length: 1,
        };
        assert!(fixture_committed_native_step(w::PUBLISH, &binding, true));
        binding.parent = [5; 32];
        assert!(!fixture_committed_native_step(w::PUBLISH, &binding, true));
        for kind in [1, 2] {
            binding.command_kind = kind;
            let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
            command.extend(binding.parent);
            command.extend(binding.private_manifest);
            command.extend(binding.public_record);
            command.push(kind);
            use sha2::Digest;
            binding.command = sha2::Sha256::digest(command).into();
            assert!(fixture_committed_native_step(w::PUBLISH, &binding, false));
            assert!(!fixture_committed_native_step(
                w::PUBLISH.wrapping_add(1),
                &binding,
                false
            ));
            assert!(!fixture_committed_native_step(w::PUBLISH, &binding, true));
            let mut changed = binding.clone();
            changed.command[0] ^= 1;
            assert!(!fixture_committed_native_step(w::PUBLISH, &changed, false));
            changed = binding.clone();
            changed.parent = [0; 32];
            assert!(!fixture_committed_native_step(w::PUBLISH, &changed, false));
        }
        binding.command_kind = 3;
        assert!(!fixture_committed_native_step(w::PUBLISH, &binding, false));
        assert!(!exact_fixture_staged_delivery(
            &sender,
            &recipient,
            caps,
            &[1],
            false,
            true,
            false
        ));
        assert!(!exact_fixture_staged_delivery(
            &sender,
            &recipient,
            caps,
            &[1],
            true,
            false,
            false
        ));
        assert!(!exact_fixture_staged_delivery(
            &sender,
            &recipient,
            caps,
            &[1],
            true,
            true,
            true
        ));
    }
    #[test]
    fn exact_fixture_prebootstrap_refuses_nonempty_foreign_or_wrong_profile() {
        let root = Path::new(l::PRIVATE_S18_NEXT).join("reentry-01");
        assert!(exact_fixture_prebootstrap(
            &root,
            w::Capacity::S18LabV1,
            true,
            &[]
        ));
        assert!(!exact_fixture_prebootstrap(
            &root,
            w::Capacity::S18LabV1,
            true,
            &[1]
        ));
        assert!(!exact_fixture_prebootstrap(
            &root,
            w::Capacity::S18LabV1,
            false,
            &[]
        ));
        assert!(!exact_fixture_prebootstrap(
            &root.join("foreign"),
            w::Capacity::S18LabV1,
            true,
            &[]
        ));
        for capacity in [w::Capacity::Legacy, w::Capacity::S28LocalV1] {
            assert!(!exact_fixture_prebootstrap(&root, capacity, true, &[]));
        }
    }
    #[test]
    fn s25_local_mode_is_an_exact_suffix_not_a_tor_fallback() -> Result<()> {
        let (local, j4, committed, j5, target, j6, final_target) =
            s25_modes(&mut l::Cursor::new(&[]), 7)?;
        assert!(
            !local
                && j4.is_none()
                && !committed
                && j5.is_none()
                && target.is_none()
                && j6.is_none()
        );
        let (local, j4, committed, j5, target, j6, final_target) =
            s25_modes(&mut l::Cursor::new(S25_LOCAL_MODE), 7)?;
        assert!(
            local && j4.is_none() && !committed && j5.is_none() && target.is_none() && j6.is_none()
        );
        assert!(s25_modes(&mut l::Cursor::new(S25_LOCAL_MODE), 6).is_err());
        assert!(s25_modes(&mut l::Cursor::new(publication::S25_J4_MODE), 7).is_err());
        let mut truncated = S25_LOCAL_MODE.to_vec();
        truncated.extend(publication::S25_J4_MODE);
        assert!(s25_modes(&mut l::Cursor::new(&truncated), 7).is_err());
        let mut wrong = S25_LOCAL_MODE.to_vec();
        *wrong.last_mut().ok_or(Error::Invalid)? = 2;
        assert!(s25_modes(&mut l::Cursor::new(&wrong), 7).is_err());
        let mut extra = S25_LOCAL_MODE.to_vec();
        extra.push(0);
        assert!(s25_modes(&mut l::Cursor::new(&extra), 7).is_err());
        Ok(())
    }
    #[test]
    fn committed_j4_requires_its_separate_exact_local_suffix() -> Result<()> {
        let mut plan = S25_LOCAL_MODE.to_vec();
        plan.extend(S25_COMMITTED_J4_MODE);
        let (local, selection, committed, j5, target, j6, final_target) =
            s25_modes(&mut l::Cursor::new(&plan), 7)?;
        assert!(
            local
                && selection.is_none()
                && committed
                && j5.is_none()
                && target.is_none()
                && j6.is_none()
        );
        assert!(s25_modes(&mut l::Cursor::new(&plan), 6).is_err());
        assert!(s25_modes(&mut l::Cursor::new(S25_COMMITTED_J4_MODE), 7).is_err());
        let mut extra = plan.clone();
        extra.push(0);
        assert!(s25_modes(&mut l::Cursor::new(&extra), 7).is_err());
        *plan.last_mut().ok_or(Error::Invalid)? = 2;
        assert!(s25_modes(&mut l::Cursor::new(&plan), 7).is_err());
        Ok(())
    }
    #[test]
    fn retained_j6_cannot_be_selected_without_explicit_new_pin_and_native4() {
        let mut plan = S25_LOCAL_MODE.to_vec();
        plan.extend(publication::S25_J6_MODE);
        assert!(s25_modes(&mut l::Cursor::new(&plan), 7).is_err());
        assert!(s25_modes(&mut l::Cursor::new(&plan), 6).is_err());
        assert!(s25_modes(&mut l::Cursor::new(publication::S25_J6_MODE), 7).is_err());
    }
    #[test]
    fn history_j5_has_no_unpinned_or_legacy_suffix_fallback() {
        let mut plan = S25_LOCAL_MODE.to_vec();
        plan.extend(publication::S25_J5_MODE);
        // The new codec cannot be selected by a bare suffix: the exact new
        // worker hash and retained native2 parent binding are mandatory.
        assert!(s25_modes(&mut l::Cursor::new(&plan), 7).is_err());
        assert!(s25_modes(&mut l::Cursor::new(&plan), 6).is_err());
        assert!(s25_modes(&mut l::Cursor::new(publication::S25_J5_MODE), 7).is_err());
        *plan.last_mut().expect("fixed nonempty suffix") = 2;
        assert!(s25_modes(&mut l::Cursor::new(&plan), 7).is_err());
    }
    #[test]
    fn post_history_mode_binds_native4_and_never_admits_native5() -> Result<()> {
        let target = w::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 1,
            archive_digest: [6; 32],
            archive_length: 1_355_401,
        };
        let mut plan = S25_LOCAL_MODE.to_vec();
        plan.extend(S25_AFTER_HISTORY_MODE);
        plan.extend(target.encode());
        let (local, old, committed, new, parsed, j6, final_target) =
            s25_modes(&mut l::Cursor::new(&plan), 7)?;
        assert!(
            local
                && old.is_none()
                && committed
                && new.is_none()
                && j6.is_none()
                && final_target.is_none()
        );
        assert!(parsed.is_some_and(|binding| binding == target));
        assert!(s25_modes(&mut l::Cursor::new(&plan), 6).is_err());
        plan.push(0);
        assert!(s25_modes(&mut l::Cursor::new(&plan), 7).is_err());
        for name in ["native-3", "native-4"] {
            assert!(s25_history_entry_allowed("send", name, true, true));
            assert!(!s25_history_entry_allowed("send", name, true, false));
            assert!(!s25_history_entry_allowed("recv", name, true, true));
        }
        assert!(!s25_history_entry_allowed("send", "native-5", true, true));
        assert_eq!(s25_post_history_shape(3)?, (2, 1_322_622, 1_520_680));
        assert_eq!(s25_post_history_shape(4)?, (1, 1_355_401, 1_558_319));
        assert!(s25_post_history_shape(5).is_err());
        Ok(())
    }
    #[test]
    fn final_observe_binds_native6_and_never_admits_native7() -> Result<()> {
        let target = w::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 1,
            archive_digest: [6; 32],
            archive_length: 1_487_093,
        };
        let mut plan = S25_LOCAL_MODE.to_vec();
        plan.extend(S25_FINAL_OBSERVE_MODE);
        plan.extend(target.encode());
        let (local, old, committed, j5, history, j6, final_target) =
            s25_modes(&mut l::Cursor::new(&plan), 7)?;
        assert!(
            local
                && old.is_none()
                && committed
                && j5.is_none()
                && history.is_none()
                && j6.is_none()
        );
        assert!(final_target.is_some_and(|binding| binding == target));
        assert!(s25_modes(&mut l::Cursor::new(&plan), 6).is_err());
        plan.push(0);
        assert!(s25_modes(&mut l::Cursor::new(&plan), 7).is_err());
        for name in ["native-5", "native-6"] {
            assert!(s25_final_entry_allowed("send", name, true, true, true));
            assert!(!s25_final_entry_allowed("send", name, true, true, false));
            assert!(!s25_final_entry_allowed("recv", name, true, true, true));
        }
        assert!(!s25_final_entry_allowed(
            "send", "native-7", true, true, true
        ));
        assert_eq!(s25_final_j6_shape(5)?, (1_426_248, 1_540_471));
        assert_eq!(s25_final_j6_shape(6)?, (1_487_093, 1_607_391));
        assert!(s25_final_j6_shape(7).is_err());
        Ok(())
    }
    #[test]
    fn s25_financial_startup_successor_uses_only_its_exact_control_and_clean_exits() -> Result<()> {
        let root = Path::new(l::PRIVATE_S25).join("p");
        assert_eq!(
            s25_financial_control(&root.join("financial-services-01"))?,
            "service-control-06"
        );
        assert_eq!(
            s25_financial_control(&root.join("financial-services-02"))?,
            "service-control-07"
        );
        assert_eq!(
            s25_financial_control(&root.join("financial-services-03"))?,
            "service-control-08"
        );
        for path in [
            root.join("financial-services-04"),
            root.join("financial-services-05"),
            root.join("financial-services-06"),
            root.join("financial-services-07"),
            root.join("financial-services-08"),
            root.join("financial-services-2"),
            Path::new(l::PRIVATE_S23).join("financial-services-02"),
        ] {
            assert!(s25_financial_control(&path).is_err());
        }
        assert!(s25_provider_exit_success(&0i32.to_be_bytes()));
        assert!(!s25_provider_exit_success(&1i32.to_be_bytes()));
        assert!(!s25_provider_exit_success(&15i32.to_be_bytes()));
        assert!(!s25_provider_exit_success(&[]));
        assert!(!s25_provider_exit_success(b"0"));
        Ok(())
    }
    #[test]
    fn committed_native2_has_only_two_exact_finite_carrier_captures() -> Result<()> {
        let root = Path::new(l::PRIVATE_S25).join("p");
        assert_eq!(
            s25_committed_carrier(&root.join("financial-services-05"))?,
            "isolated-local-carrier-03"
        );
        assert_eq!(
            s25_committed_carrier(&root.join("financial-services-06"))?,
            "isolated-local-carrier-04"
        );
        for path in [
            root.join("financial-services-04"),
            root.join("financial-services-07"),
            root.join("financial-services-6"),
            Path::new(l::PRIVATE_S23).join("p/financial-services-06"),
        ] {
            assert!(s25_committed_carrier(&path).is_err());
        }
        Ok(())
    }
    #[test]
    fn s25_financial_reopen_layout_is_exact_and_does_not_admit_other_native_work() {
        assert!(s25_financial_entry_allowed("send", "native-1"));
        assert!(s25_financial_entry_allowed("send", "admitted-delivery"));
        assert!(s25_financial_entry_allowed("recv", "admitted-delivery"));
        for (scope, name) in [
            ("recv", "native-1"),
            ("send", "native-2"),
            ("send", "native-01"),
            ("send", "fence"),
            ("send", "publication"),
            ("send", "../native-1"),
        ] {
            assert!(!s25_financial_entry_allowed(scope, name));
        }
    }
    #[test]
    fn pending_j4_only_adds_the_exact_sender_native2_scope() {
        assert!(s25_pending_entry_allowed("send", "native-2", true));
        assert!(!s25_pending_entry_allowed("send", "native-2", false));
        for (scope, name) in [
            ("recv", "native-2"),
            ("send", "native-3"),
            ("send", "native-02"),
            ("send", "../native-2"),
        ] {
            assert!(!s25_pending_entry_allowed(scope, name, true));
        }
    }
    #[test]
    fn dropped_response_peer_keeps_next_connection_usable() -> Result<()> {
        let (mut server, client) = UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        drop(client);
        write_response(&mut server, b"completed-handler-response")?;
        drop(server);
        let (mut server, mut client) = UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        let response = b"next-explicit-request-response";
        write_response(&mut server, response)?;
        let mut received = vec![0; response.len()];
        client
            .read_exact(&mut received)
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(received == response)
    }

    #[test]
    fn response_connection_reset_is_local_but_other_errors_remain_uncertain() {
        struct FailedWrite(std::io::ErrorKind);
        impl Write for FailedWrite {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(self.0))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionReset,
        ] {
            assert_eq!(write_response(&mut FailedWrite(kind), b"response"), Ok(()));
        }
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::WriteZero,
        ] {
            assert_eq!(
                write_response(&mut FailedWrite(kind), b"response"),
                Err(Error::PersistenceUncertain)
            );
        }
    }

    use super::*;

    #[test]
    fn resume_serials_require_complete_original_sequence() {
        assert_eq!(native_serial_count(&[]), Ok(0));
        assert_eq!(native_serial_count(&[1, 2, 3]), Ok(3));
        assert_eq!(native_serial_count(&[1, 3]), Err(Error::MissingObject));
        assert_eq!(native_serial_count(&[0, 1]), Err(Error::IntegrityFailure));
    }

    #[test]
    fn resume_cannot_reinterpret_provider_or_discovery_plans() {
        for role in [2, 3, 4] {
            let mut raw = TAG.to_vec();
            raw.push(role);
            assert_eq!(run_plan(&raw, true), Err(Error::IntegrityFailure));
        }
        let mut raw = TAG.to_vec();
        raw.push(4);
        assert_eq!(run(&raw), Err(Error::Invalid));
    }

    #[test]
    fn only_the_original_and_two_authorized_fresh_roots_are_coordinators() {
        let original = Path::new(l::PRIVATE_S18);
        assert!(coordinator_root(original));
        for attempt in ["x3", "x4"] {
            let root = original.join(attempt);
            assert!(coordinator_root(&root));
            for hop in 0..2 {
                assert!(root.join(format!("hop-{hop}/c.sock")).as_os_str().len() <= 100);
                for scope in ["sa", "ra", "sb", "rb"] {
                    assert!(
                        root.join(format!("hop-{hop}/{scope}/m.sock"))
                            .as_os_str()
                            .len()
                            <= 100
                    );
                }
            }
        }
        for refused in ["x2", "x5", "x30", "x3/nested", "arbitrary"] {
            assert!(!coordinator_root(&original.join(refused)));
        }
        assert!(!coordinator_root(Path::new(l::PRIVATE_S17)));
    }

    #[test]
    fn capacity_plan_is_prospective_and_cannot_downgrade() -> Result<()> {
        let legacy = Path::new(l::PRIVATE_S18);
        let fresh = Path::new(l::PRIVATE_S18_NEXT);
        l::need(
            plan_capacity(TAG)? == w::Capacity::Legacy
                && plan_capacity(CAPACITY_TAG)? == w::Capacity::S18LabV1
                && plan_root_matches(legacy, w::Capacity::Legacy)
                && !plan_root_matches(legacy, w::Capacity::S18LabV1)
                && plan_root_matches(fresh, w::Capacity::S18LabV1)
                && !plan_root_matches(fresh, w::Capacity::Legacy)
                && !plan_root_matches(&fresh.join("x3"), w::Capacity::S18LabV1)
                && plan_root_matches(&fresh.join("reentry-01"), w::Capacity::S18LabV1)
                && !plan_root_matches(&fresh.join("reentry-01"), w::Capacity::Legacy)
                && !plan_root_matches(&fresh.join("s28-signed-reentry-01"), w::Capacity::S18LabV1),
        )?;
        // The fixture must cross the actual provider and coordinator socket
        // constructors without widening their finite path bound.
        let root = fresh.join("reentry-01");
        for hop in 0..2 {
            l::need(root.join(format!("hop-{hop}/c.sock")).as_os_str().len() <= 100)?;
            for scope in ["sa", "ra", "sb", "rb"] {
                l::need(
                    root.join(format!("hop-{hop}/{scope}/m.sock"))
                        .as_os_str()
                        .len()
                        <= 100,
                )?;
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "explicit fresh S18 private test directory required"]
    fn resume_capture_retries_preserve_evidence_and_refuse_conflicting_paths() -> Result<()> {
        let parent =
            PathBuf::from(std::env::var_os("CEC_PNDR_S18_PRIVATE_DIR").ok_or(Error::Invalid)?);
        l::need(l::is_s18_path(&parent))?;
        pndr_mailbox::private_root(&parent)?;
        let token = l::random()?;
        let suffix = token[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let root = parent.join(format!("resume-capture-{suffix}"));
        private_dir(&root)?;
        let first = resume_receipt_root(&root)?;
        l::write(
            &first.join("provider-0.resume.stdout"),
            b"retained-first-failure\n",
        )?;
        let second = resume_receipt_root(&root)?;
        consistent(
            first != second && first.ends_with("attempt-01") && second.ends_with("attempt-02"),
        )?;
        for _ in 3..=32 {
            resume_receipt_root(&root)?;
        }
        consistent(matches!(resume_receipt_root(&root), Err(Error::Busy)))?;
        consistent(
            l::read(&first.join("provider-0.resume.stdout"), 128)?.as_slice()
                == b"retained-first-failure\n",
        )?;
        let conflicting = root.join("conflicting");
        private_dir(&conflicting)?;
        l::write(
            &conflicting.join("coordinator-resume"),
            b"retained-conflict\n",
        )?;
        consistent(matches!(
            resume_receipt_root(&conflicting),
            Err(Error::Denied)
        ))?;
        consistent(
            l::read(&conflicting.join("coordinator-resume"), 128)?.as_slice()
                == b"retained-conflict\n",
        )?;
        let linked = root.join("linked");
        private_dir(&linked)?;
        std::os::unix::fs::symlink(&first, linked.join("coordinator-resume"))
            .map_err(|_| Error::StorageUnavailable)?;
        consistent(matches!(resume_receipt_root(&linked), Err(Error::Denied)))
    }

    #[test]
    fn current_readback_requires_full_retained_proof_and_exact_domain_coverage() -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};
        let keys = [
            SigningKey::from_bytes(&[11; 32]),
            SigningKey::from_bytes(&[12; 32]),
        ];
        let pair = w::Pair {
            capacity: w::Capacity::S18LabV1,
            original: [19; 160],
            domains: std::array::from_fn(|i| w::Domain {
                service: [21 + i as u8; 32],
                key: keys[i].verifying_key().to_bytes(),
                enrollment: [31 + i as u8; 32],
            }),
        };
        let intents = [[41; 140], [42; 140]];
        let statement = w::Statement {
            capacity: pair.capacity,
            pair: checked(pair.identity())?,
            request: [2; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [3; 32],
            native: w::NativeBinding {
                parent: [0; 32],
                head: [4; 32],
                private_manifest: [5; 32],
                public_record: [6; 32],
                command: [7; 32],
                command_kind: 3,
                archive_digest: [8; 32],
                archive_length: 1,
            },
            intents,
            closure: std::array::from_fn(|i| w::Closure {
                root: [51 + i as u8; 140],
                members: vec![[51 + i as u8; 140], intents[i]],
                sets: vec![[61 + i as u8; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let phases = [
            w::PREPARED_A,
            w::PREPARED_B,
            w::COMMIT,
            w::RESOLVED_COMMIT,
            w::SETTLED_COMMIT,
        ];
        let mut records: Vec<w::Record> = Vec::new();
        let mut local = [(0u64, checked(pair.identity())?); 2];
        for (i, phase) in phases.into_iter().enumerate() {
            let domain = usize::from(matches!(phase, w::PREPARED_B | w::RESOLVED_COMMIT));
            let fields = w::RecordFields {
                pair: checked(pair.identity())?,
                request: statement.request,
                statement: checked(statement.identity())?,
                revision: local[domain].0 + 1,
                previous: local[domain].1,
                peer_record: records.last().map_or([0; 32], w::Record::identity),
                phase,
                domain: domain as u8,
            };
            let mut raw = checked(fields.body())?;
            raw.extend(keys[domain].sign(&w::signature_message(&raw)).to_bytes());
            let record = checked(w::Record::parse(&raw, &pair))?;
            local[domain] = (record.fields().revision, record.identity());
            records.push(record);
            consistent(records.len() == i + 1)?;
        }
        let committed = checked(w::Committed::verify(
            &pair,
            statement.clone(),
            records
                .iter()
                .map(w::Record::bytes)
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        ))?;
        for domain in 0..2 {
            // Snapshot fields are supplied only after signature/challenge verification
            // in hydrate; this unit exercises the subsequent exact anchoring checks.
            let snapshot = w::SnapshotFields {
                pair: checked(pair.identity())?,
                challenge: [71; 32],
                generation: 1,
                session: statement.session,
                head: statement.native.head,
                publication: checked(statement.identity())?,
                revision: local[domain].0,
                cut: local[domain].1,
                pending: [0; 32],
                ready: true,
                domain: domain as u8,
            };
            let local_records = records
                .iter()
                .filter(|r| r.fields().domain as usize == domain)
                .cloned()
                .collect::<Vec<_>>();
            observed_history_matches_snapshot(&pair, &local_records, &snapshot, domain)?;
            consistent(
                observed_history_matches_snapshot(&pair, &local_records[1..], &snapshot, domain)
                    .is_err(),
            )?;
            let mut current = v::Transaction {
                statement: statement.clone(),
                records: records.clone(),
            };
            current_matches_retained(&current, &committed, &snapshot, domain)?;
            current.records.pop();
            consistent(
                current_matches_retained(&current, &committed, &snapshot, domain).is_ok()
                    == (domain == 1),
            )?;
            current.records.remove(0);
            consistent(current_matches_retained(&current, &committed, &snapshot, domain).is_err())?;
            current.records = records.clone();
            current.records[2] = records[1].clone();
            consistent(current_matches_retained(&current, &committed, &snapshot, domain).is_err())?;
            current.records = records.clone();
            current.statement.native.head[0] ^= 1;
            consistent(current_matches_retained(&current, &committed, &snapshot, domain).is_err())?;
            current.statement = statement.clone();
            let mut wrong_cut = snapshot.clone();
            wrong_cut.cut[0] ^= 1;
            consistent(
                current_matches_retained(&current, &committed, &wrong_cut, domain).is_err(),
            )?;
        }
        Ok(())
    }

    #[test]
    fn three_distinct_complete_native_owners_share_one_network() -> Result<()> {
        let mut originals: [Vec<u8>; 3] = std::array::from_fn(|i| {
            let mut value = vec![1; 160];
            value[32] = i as u8;
            value
        });
        l::need(original_network(&originals)? == [1; 32])?;
        originals[2] = originals[1].clone();
        l::need(original_network(&originals).is_err())?;
        originals[2][32] = 2;
        originals[2][0] = 9;
        l::need(original_network(&originals).is_err())?;
        originals[2].clear();
        l::need(original_network(&originals).is_err())
    }
}
