//! Fresh synchronous adapter over the maintained Driver. Only transport and
//! component path routing differ; publication, protection and ESCAPE do not.
use super::*;
use pndr_mailbox::in_process::{Component, Provider};
use std::os::unix::fs::DirBuilderExt;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub struct Inputs {
    pub root: PathBuf,
    pub owner_original: PathBuf,
    pub owner_backend: PathBuf,
    pub owner_worker: PathBuf,
    pub owner_worker_hash: p::Id,
    pub originals: [[u8; 160]; 2],
    pub session: p::Id,
    pub origin: u64,
    pub now: u64,
}

/// Synchronous, with serialized calls. All providers close with this value, with no
/// daemon, listener or registry surviving it. Files are retained for diagnosis.
pub struct InProcessCoordinator {
    driver: Driver,
    component: Arc<Component>,
    poisoned: bool,
    now: u64,
}
impl InProcessCoordinator {
    pub fn create(inputs: Inputs) -> Result<Self> {
        l::need(
            inputs.originals[0] == inputs.originals[1]
                && inputs.originals[0][..32] != [0; 32]
                && inputs.owner_original.starts_with(&inputs.root)
                && inputs.owner_backend.starts_with(&inputs.root),
        )?;
        let component = Component::initialized(&inputs.root, inputs.session, &inputs.originals[0])?;
        let driver = component.scope(|| {
            let capacity = w::Capacity::DposI5LocalV1;
            let network: p::Id = inputs.originals[0][..32]
                .try_into()
                .map_err(|_| Error::Invalid)?;
            let clock = inputs.root.join("clock");
            let funding = inputs.root.join("funding-origin");
            stable_private_file(&clock, &inputs.now.to_be_bytes())?;
            stable_private_file(&funding, &inputs.origin.to_be_bytes())?;
            let endpoint = inputs.root.join("p");
            // The initialized component marker is accepted only while this
            // coordinator subtree is absent. No stopped signing state is reset.
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&endpoint)
                .map_err(|_| Error::StorageUnavailable)?;
            pndr_mailbox::private_root(&inputs.root)?
                .sync_all()
                .map_err(|_| Error::PersistenceUncertain)?;
            let m = Arc::new(Metrics::default());
            let time: Arc<dyn a::Clock> =
                Arc::new(pndr_mailbox::in_process::FixedClock(inputs.now));
            let seeds = [Zeroizing::new(l::random()?), Zeroizing::new(l::random()?)];
            let make = |name: &str, domain: usize, delivery: bool| {
                let root = endpoint.join(name);
                if delivery {
                    l::provision_delivery_domain(
                        &root,
                        network,
                        inputs.session,
                        inputs.origin,
                        capacity,
                        m.clone(),
                        time.clone(),
                        Some(&seeds[domain]),
                    )
                } else {
                    l::provision_archive_domain(
                        &root,
                        network,
                        inputs.session,
                        inputs.origin,
                        capacity,
                        m.clone(),
                        time.clone(),
                        Some(&seeds[domain]),
                    )
                }
            };
            let a = make("sa", 0, false)?;
            let b = make("sb", 1, false)?;
            let ar = make("ra", 0, true)?;
            let br = make("rb", 1, true)?;
            let domains = [l::random()?, l::random()?];
            l::need(domains[0] != domains[1])?;
            let mut driver = assemble_driver(
                &endpoint,
                inputs.owner_original.clone(),
                clock.clone(),
                inputs.owner_backend.clone(),
                inputs.owner_worker.clone(),
                inputs.owner_worker_hash,
                inputs.originals.map(|original| original.to_vec()),
                a,
                ar,
                b,
                br,
                domains,
            )?;
            let kit = s19::encode_original(&driver)?;
            stable_private_file(&endpoint.join("original-recovery-kit"), &kit)?;
            stable_private_file(
                &endpoint.join("original-kit-binding"),
                &p::hash(&kit, &driver.sender.m),
            )?;
            // The maintained parser authenticates both pairs, scoped signed
            // catalog permissions and recovery credentials before use.
            let checked = s19::load_original_bytes(
                &kit,
                &endpoint,
                inputs.owner_backend.clone(),
                clock.clone(),
                &inputs.owner_worker,
                inputs.owner_worker_hash,
                true,
            )?;
            l::need(
                checked.sender.pair == driver.sender.pair
                    && checked.recipient.pair == driver.recipient.pair,
            )?;
            drop(checked);
            for name in ["sa", "sb", "ra", "rb"] {
                let root = endpoint.join(name);
                component.register(
                    root.join("m.sock"),
                    Arc::new(Provider::open(&root, m.clone(), time.clone())?),
                )?;
            }
            let receive = l::read(&inputs.root.join("original-receive-key-cipher"), 65536)?;
            let change = l::read(&inputs.root.join("original-change-key-cipher"), 65536)?;
            // Bootstrap the genuine two-copy key protection using the same
            // upload, funded protection and fresh readback as maintained S17.
            s26::protect_keys(&mut driver, Some(&receive), Some(&change))?;
            Ok(driver)
        })?;
        Ok(Self {
            driver,
            component,
            poisoned: false,
            now: inputs.now,
        })
    }
    /// Returns the maintained enrollment bytes; the wallet independently checks
    /// the signed provider context and original identity carried inside them.
    pub fn enrollment(&self) -> Result<Vec<u8>> {
        self.component.scope(|| self.driver.original_enrollment())
    }
    /// Executes one bounded ordinary operation through the real Driver. Errors
    /// do not release wallet reservations or authorize an operation retry.
    pub fn handle(&mut self, op: u8, body: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>> {
        if self.poisoned {
            return Err(Error::PersistenceUncertain);
        }
        l::need(coordinator_request_length_allowed(
            self.driver.sender.pair.capacity,
            body.len(),
        ))?;
        let component = self.component.clone();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            component.scope(|| {
                l::need(
                    l::read(&self.driver.sender.clock, 8)?.as_slice() == self.now.to_be_bytes(),
                )?;
                l::need(current_local::original_operation_allowed(
                    &self.driver.sender.work,
                    op,
                ))?;
                let response = self.driver.handle(op, body)?;
                if !coordinator_response_length_allowed(
                    self.driver.sender.pair.capacity,
                    response.len(),
                ) || response.len() > max
                {
                    return Err(Error::PersistenceUncertain);
                }
                Ok(Zeroizing::new(response))
            })
        }));
        match outcome {
            Ok(result) => {
                if matches!(result, Err(Error::PersistenceUncertain)) {
                    self.poisoned = true;
                }
                result
            }
            Err(_) => {
                self.poisoned = true;
                Err(Error::PersistenceUncertain)
            }
        }
    }
}
