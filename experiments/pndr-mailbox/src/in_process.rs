//! Owner-local byte transport over the genuine provider handlers. No listener,
//! daemon, authority registry or cached audit is installed by this module.
use crate::{
    Error, Metrics, Result, admission, catalog, catalog_authority, journal, protocol, publication,
    store::Store,
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;

/// Immutable offline time. Provisioning checks it against the signed finite
/// policy; individual Store handlers still enforce their original time rules.
pub struct FixedClock(pub u64);
impl admission::Clock for FixedClock {
    fn seconds(&self) -> Result<u64> {
        Ok(self.0)
    }
}

/// Already parsed requests. Node keeps its streaming ingress authorization and
/// allocation limits; the local byte transport applies those same checks below.
/// Both transports execute these exact handlers and construct identical replies.
pub(crate) enum Operation<'a> {
    Admission(&'a admission::Header10, &'a [u8]),
    Catalog(&'a catalog::Header11, &'a [u8]),
    CatalogPages(
        publication::wire::Capacity,
        &'a [(catalog::Header11, [u8; catalog::PAGE_REQUEST])],
    ),
    Journal(&'a journal::Header12, &'a [u8]),
    Publication(&'a publication::Header, &'a [u8]),
    CatalogAuthority(&'a catalog_authority::Header, &'a [u8]),
    Object(&'a protocol::Header, &'a [u8]),
    Objects(&'a [protocol::Header]),
}

pub(crate) fn execute(store: &Store, operation: Operation<'_>) -> Result<Vec<u8>> {
    Ok(match operation {
        Operation::CatalogAuthority(h, body) => {
            catalog_authority::response(Ok(store.handle_catalog_authority(h, body)?))
        }
        Operation::Admission(h, body) => {
            admission::response(h.op, &h.request, Ok(store.handle10(h, body)?)).to_vec()
        }
        Operation::Catalog(h, body) => {
            catalog::response(h.op, &h.query, Ok(store.handle11(h, body)?)).to_vec()
        }
        Operation::CatalogPages(capacity, requests) => {
            let pages = store.handle11_pages(capacity, requests)?;
            let queries = requests.iter().map(|(h, _)| h.query).collect::<Vec<_>>();
            catalog::page_batch_response(&queries, Ok(pages))?.to_vec()
        }
        Operation::Journal(h, body) => {
            journal::response(h.op, &h.query, Ok(store.handle12(h, body)?)).to_vec()
        }
        Operation::Publication(h, body) => {
            publication::response(h.op, &h.query, Ok(store.handle_publication(h, body)?)).to_vec()
        }
        Operation::Object(h, body) => {
            let value = match h.op {
                1 => store
                    .put(&h.capability, h.request, h.object, body)
                    .map(|receipt| (receipt, Vec::new())),
                2 if body.is_empty() => store.get(&h.capability, h.object),
                _ => Err(Error::Invalid),
            }?;
            protocol::response(h.op, &h.request, Ok(value)).to_vec()
        }
        Operation::Objects(requests) => {
            let values = store.get_batch(requests)?;
            let mut response = protocol::get_batch_response(requests, Ok(values))?;
            std::mem::take(&mut *response)
        }
    })
}

/// Owns one real store, including its normal WAL, fresh locked audits and poison
/// state. One call dispatches once and returns one owned response, so a caller
/// never repeats a mutation to discover its response length. Drop closes the DB.
pub struct Provider {
    store: Mutex<Store>,
    metrics: Arc<Metrics>,
    poisoned: AtomicBool,
}
impl Provider {
    pub fn open(
        root: &std::path::Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
    ) -> Result<Self> {
        Ok(Self {
            store: Mutex::new(Store::open_with_clock(root, metrics.clone(), clock)?),
            metrics,
            poisoned: AtomicBool::new(false),
        })
    }
    /// Complete original length-prefixed request and response bytes. Transport
    /// errors after dispatch never assert that an operation did not take effect.
    pub fn exchange(&self, request: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::PersistenceUncertain);
        }
        let store = self.store.lock().map_err(|_| Error::PersistenceUncertain)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::PersistenceUncertain);
        }
        match catch_unwind(AssertUnwindSafe(|| {
            exchange(&store, &self.metrics, request)
        })) {
            Ok((response, uncertain)) => {
                if uncertain {
                    self.poisoned.store(true, Ordering::SeqCst);
                }
                Ok(Zeroizing::new(response))
            }
            Err(_) => {
                self.poisoned.store(true, Ordering::SeqCst);
                Err(Error::PersistenceUncertain)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Family {
    Object,
    Admission,
    Catalog,
    CatalogPages,
    Journal,
    Publication,
    CatalogAuthority,
    Objects,
}

fn frame<const N: usize>(payload: &[u8]) -> Result<(&[u8; N], &[u8])> {
    let fixed = payload
        .get(..N)
        .ok_or(Error::Invalid)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    Ok((fixed, &payload[N..]))
}

fn exchange(store: &Store, metrics: &Metrics, request: &[u8]) -> (Vec<u8>, bool) {
    let mut family = Family::Object;
    let mut authorized = false;
    let mut op = 0;
    let mut query = [0; 32];
    let result: Result<Vec<u8>> = (|| {
        // Match Node's outer ingress bound before examining inner fields.
        let prefix: [u8; 4] = request
            .get(..4)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let declared = u32::from_be_bytes(prefix) as usize;
        if !(crate::migration::HEADER.min(catalog::HEADER)
            ..=crate::migration::MAX_FRAME
                .max(admission::MAX_FRAME)
                .max(catalog_authority::MAX_FRAME))
            .contains(&declared)
            || declared.checked_add(4) != Some(request.len())
        {
            return Err(Error::Invalid);
        }
        let payload = &request[4..];
        let tag = payload.get(..9).ok_or(Error::Invalid)?;
        let pin = store.pin();
        match tag {
            b"PNDRCATQ\x01" => {
                family = Family::CatalogAuthority;
                let (fixed, body) = frame::<{ catalog_authority::HEADER }>(payload)?;
                let h = catalog_authority::Header::parse(declared, fixed)?;
                store.authorize_catalog_authority_header(&h)?;
                authorized = true;
                execute(store, Operation::CatalogAuthority(&h, body))
            }

            b"PNDRS28Q\x02" => {
                family = Family::CatalogPages;
                let (fixed, rest) = frame::<{ catalog::PAGE_BATCH_FIXED }>(payload)?;
                let (capacity, count) = catalog::parse_page_batch_header(declared, fixed)?;
                let mut requests = Vec::with_capacity(count);
                let mut remaining = rest;
                for _ in 0..count {
                    let (length, inner) = frame::<4>(remaining)?;
                    let length = u32::from_be_bytes(*length) as usize;
                    let (header, _) = frame::<{ catalog::HEADER }>(inner)?;
                    let h = catalog::Header11::parse(length, header, &pin, metrics)?;
                    if h.op != 2 || h.length != catalog::PAGE_REQUEST {
                        return Err(Error::Invalid);
                    }
                    store.authorize11(&h.capability)?;
                    let body: [u8; catalog::PAGE_REQUEST] = inner
                        .get(catalog::HEADER..length)
                        .ok_or(Error::Invalid)?
                        .try_into()
                        .map_err(|_| Error::Invalid)?;
                    requests.push((h, body));
                    remaining = inner.get(length..).ok_or(Error::Invalid)?;
                }
                if !remaining.is_empty() {
                    return Err(Error::Invalid);
                }
                authorized = true;
                execute(store, Operation::CatalogPages(capacity, &requests))
            }
            b"PNDRS28Q\x01" => {
                family = Family::Objects;
                let (fixed, rest) = frame::<{ protocol::GET_BATCH_FIXED }>(payload)?;
                let (capacity, count) = protocol::parse_get_batch_header(declared, fixed)?;
                let mut requests = Vec::with_capacity(count);
                for inner in rest.chunks_exact(protocol::REQUEST_FIXED) {
                    let fixed = inner.try_into().map_err(|_| Error::Invalid)?;
                    let h = protocol::Header::parse(protocol::REQUEST_FIXED, fixed, &pin, metrics)?;
                    if h.op != 2 || h.length != 0 || h.capability.grant().capacity != capacity {
                        return Err(Error::Denied);
                    }
                    store.authorize_catalog_access(h.capability.bytes(), catalog::Access::Read)?;
                    requests.push(h);
                }
                if requests.len() != count {
                    return Err(Error::Invalid);
                }
                authorized = true;
                execute(store, Operation::Objects(&requests))
            }
            b"PNDRPUBQ\x01" => {
                family = Family::Publication;
                if declared < publication::HEADER
                    || declared
                        .checked_add(4)
                        .is_none_or(|n| n > publication::MAX_WIRE)
                {
                    return Err(Error::Invalid);
                }
                let (fixed, body) = frame::<{ publication::HEADER }>(payload)?;
                op = fixed[9];
                query.copy_from_slice(&fixed[380..412]);
                let h = publication::Header::parse_for_capacity(
                    declared,
                    fixed,
                    &pin,
                    metrics,
                    store.publication_capacity()?,
                )?;
                if h.op == publication::CURRENT_WRITER_AUTHORITY {
                    store.publication_writer_authority(&h.capability)?;
                    return execute(store, Operation::Publication(&h, body));
                }
                store.authorize_publication_header(&h.capability)?;
                authorized = true;
                execute(store, Operation::Publication(&h, body))
            }
            b"PNDRJ12Q\x01" => {
                family = Family::Journal;
                if declared < journal::HEADER
                    || declared
                        .checked_add(4)
                        .is_none_or(|n| n > journal::MAX_WIRE)
                {
                    return Err(Error::Invalid);
                }
                let (fixed, body) = frame::<{ journal::HEADER }>(payload)?;
                op = fixed[9];
                query.copy_from_slice(&fixed[380..412]);
                let h = journal::Header12::parse(declared, fixed, &pin, metrics)?;
                store.authorize12(&h.capability)?;
                authorized = true;
                execute(store, Operation::Journal(&h, body))
            }
            b"PNDRS11Q\x01" => {
                family = Family::Catalog;
                if declared > catalog::MAX_REQUEST11 {
                    return Err(Error::Invalid);
                }
                let (fixed, body) = frame::<{ catalog::HEADER }>(payload)?;
                op = fixed[9];
                query.copy_from_slice(&fixed[253..285]);
                let h = catalog::Header11::parse(declared, fixed, &pin, metrics)?;
                store.authorize11(&h.capability)?;
                authorized = true;
                execute(store, Operation::Catalog(&h, body))
            }
            b"PNDRS10Q\x01" => {
                family = Family::Admission;
                let (fixed, body) = frame::<{ admission::HEADER }>(payload)?;
                op = fixed[9];
                query.copy_from_slice(&fixed[348..380]);
                let h = admission::Header10::parse(declared, fixed, &pin, metrics)?;
                store.authorize10(&h.permission)?;
                if h.length > store.admission_materialize_limit() {
                    return Err(Error::Denied);
                }
                authorized = true;
                execute(store, Operation::Admission(&h, body))
            }
            b"PNDRS09Q\x01" => {
                if !(protocol::REQUEST_FIXED..=protocol::MAX_REQUEST).contains(&declared) {
                    return Err(Error::Invalid);
                }
                let (fixed, body) = frame::<{ protocol::REQUEST_FIXED }>(payload)?;
                op = fixed[9];
                query.copy_from_slice(&fixed[236..268]);
                let h = protocol::Header::parse(declared, fixed, &pin, metrics)?;
                store.authorize_object_header(&h)?;
                authorized = true;
                execute(store, Operation::Object(&h, body))
            }
            _ => Err(Error::Invalid),
        }
    })();
    let uncertain = matches!(result, Err(Error::PersistenceUncertain));
    let raw = match result {
        Ok(raw) => raw,
        Err(_) if !authorized => protocol::response(0, &[0; 32], Err(Error::Denied)).to_vec(),
        Err(error) => match family {
            Family::Object => protocol::response(op, &query, Err(error)).to_vec(),
            Family::Admission => admission::response(op, &query, Err(error)).to_vec(),
            Family::Catalog => catalog::response(op, &query, Err(error)).to_vec(),
            Family::Journal => journal::response(op, &query, Err(error)).to_vec(),
            Family::Publication => publication::response(op, &query, Err(error)).to_vec(),
            Family::CatalogAuthority => catalog_authority::response(Err(error)),
            Family::CatalogPages => catalog::page_batch_response(&[], Err(error))
                .unwrap_or_else(|_| protocol::response(0, &[0; 32], Err(Error::Denied)))
                .to_vec(),
            Family::Objects => protocol::get_batch_response(&[], Err(error))
                .unwrap_or_else(|_| protocol::response(0, &[0; 32], Err(Error::Denied)))
                .to_vec(),
        },
    };
    (raw, uncertain)
}

/// An owned, fresh component namespace. The lexical scope supplies local path
/// classification and exact byte transport only; signed Store credentials and
/// every normal handler remain the financial authority.
#[doc(hidden)]
pub struct Component {
    scope: crate::pndr_in_process::ComponentScope,
    providers: Mutex<std::collections::BTreeMap<std::path::PathBuf, Arc<Provider>>>,
}
thread_local! {
    static COMPONENT: std::cell::RefCell<Option<Arc<Component>>> = const { std::cell::RefCell::new(None) };
}
impl Component {
    pub fn initialized(
        root: &std::path::Path,
        session: protocol::Id,
        original: &[u8; 160],
    ) -> Result<Arc<Self>> {
        let scope = crate::pndr_in_process::ComponentScope::open(root, session)
            .map_err(|_| Error::Denied)?;
        if scope.original() != *original || std::fs::symlink_metadata(root.join("p")).is_ok() {
            return Err(Error::Denied);
        }
        Ok(Arc::new(Self {
            scope,
            providers: Default::default(),
        }))
    }
    pub fn register(&self, endpoint: std::path::PathBuf, provider: Arc<Provider>) -> Result<()> {
        if !self.scope.contains(&endpoint) {
            return Err(Error::Denied);
        }
        let mut providers = self
            .providers
            .lock()
            .map_err(|_| Error::PersistenceUncertain)?;
        if providers.contains_key(&endpoint) {
            return Err(Error::ImmutableConflict);
        }
        providers.insert(endpoint, provider);
        Ok(())
    }
    pub fn scope<T>(self: &Arc<Self>, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.scope.check_current().map_err(|_| Error::Denied)?;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                COMPONENT.with(|slot| *slot.borrow_mut() = None);
            }
        }
        COMPONENT.with(|slot| {
            let mut slot = slot.try_borrow_mut().map_err(|_| Error::Busy)?;
            if slot.is_some() {
                return Err(Error::Denied);
            }
            *slot = Some(self.clone());
            Ok(())
        })?;
        let _reset = Reset;
        let result = operation();
        self.scope
            .check_current()
            .map_err(|_| Error::PersistenceUncertain)?;
        result
    }
}
fn normalized(path: &std::path::Path) -> bool {
    path.is_absolute()
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
/// This immutable binding describes the current lexical component; it grants
/// neither a provider credential nor wallet/signing authority.
pub fn component_binding() -> Option<(std::path::PathBuf, protocol::Id)> {
    COMPONENT.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|scope| (scope.scope.root().to_path_buf(), scope.scope.session()))
    })
}
pub(crate) fn component_root(path: &std::path::Path) -> Option<std::path::PathBuf> {
    component_binding()
        .and_then(|(root, _)| (normalized(path) && path.starts_with(&root)).then_some(root))
}
pub(crate) fn component_active() -> bool {
    component_binding().is_some()
}
pub(crate) fn component_exchange(
    endpoint: &std::path::Path,
    request: &[u8],
    max: usize,
) -> Option<Result<Zeroizing<Vec<u8>>>> {
    COMPONENT.with(|slot| {
        let scope = slot.borrow().clone()?;
        Some((|| {
            let provider = scope
                .providers
                .lock()
                .map_err(|_| Error::PersistenceUncertain)?
                .get(endpoint)
                .cloned()
                .ok_or(Error::Denied)?;
            let response = provider.exchange(request)?;
            // Same bound as the original length-prefixed transport; the four
            // prefix bytes are not part of its declared response allowance.
            if response.len().checked_sub(4).is_none_or(|n| n > max) {
                return Err(Error::PersistenceUncertain);
            }
            Ok(response)
        })())
    })
}
