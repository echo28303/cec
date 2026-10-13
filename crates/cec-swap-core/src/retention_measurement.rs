//! Local qualification instrumentation, never quota or financial authority.
//!
//! All covered publishers serialize their filesystem mutation with one event
//! lock. This records simultaneous role retention rather than summing separate
//! domain maxima. Counts include every named regular-file alias and its length.
//! The final filesystem census detects net unobserved growth. It cannot detect
//! an uncovered temporary created and removed between censuses. A full-peak
//! claim additionally requires a source-bound audit of all publishers, initial
//! registration before the first file, and absence of external writers.
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Component, Path, PathBuf},
    sync::{Mutex, MutexGuard, OnceLock},
};

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Metrics {
    pub current_files: u64,
    pub current_bytes: u64,
    pub peak_files: u64,
    pub peak_bytes: u64,
    pub events: u64,
    /// No known event/readback error; this is NOT a publisher-coverage proof.
    pub complete: bool,
    pub empty_baseline: bool,
    pub verified_current: bool,
}

#[derive(Default)]
struct Registry {
    next_id: u64,
    roots: BTreeMap<PathBuf, u64>,
    measurements: BTreeMap<u64, Metrics>,
}

static ORDER: Mutex<()> = Mutex::new(());
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn ordered() -> MutexGuard<'static, ()> {
    // A deliberate qualification fault may unwind while holding this lock.
    // Actual file readback still determines subsequent measurements.
    ORDER.lock().unwrap_or_else(|e| e.into_inner())
}

fn valid_root(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(io::Error::other("RETENTION_ROOT"));
    }
    let mut ancestor = path;
    while !ancestor.exists() {
        ancestor = ancestor
            .parent()
            .ok_or_else(|| io::Error::other("RETENTION_ROOT"))?;
    }
    if ancestor.canonicalize()? != ancestor {
        return Err(io::Error::other("RETENTION_ROOT_ALIAS"));
    }
    Ok(path.to_owned())
}

fn file_usage(path: &Path) -> io::Result<(u64, u64)> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok((1, m.len())),
        Ok(m) if m.is_dir() => Ok((0, 0)),
        Ok(_) => Err(io::Error::other("RETENTION_NON_REGULAR")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((0, 0)),
        Err(e) => Err(e),
    }
}

fn tree_usage(root: &Path) -> io::Result<(u64, u64)> {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let metadata = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound && path == root => continue,
            Err(e) => return Err(e),
        };
        if metadata.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            files = files
                .checked_add(1)
                .ok_or_else(|| io::Error::other("RETENTION_OVERFLOW"))?;
            bytes = bytes
                .checked_add(metadata.len())
                .ok_or_else(|| io::Error::other("RETENTION_OVERFLOW"))?;
        } else {
            return Err(io::Error::other("RETENTION_NON_REGULAR"));
        }
    }
    Ok((files, bytes))
}

fn matching_id(state: &Registry, path: &Path) -> Option<u64> {
    state
        .roots
        .iter()
        .find_map(|(root, id)| path.starts_with(root).then_some(*id))
}

/// One original role's live retention. Additional disjoint export/import roots
/// can join the same accumulator before their first file is created.
#[derive(Debug)]
pub struct RetentionMeasurement {
    id: u64,
}

pub fn register(root: &Path) -> io::Result<RetentionMeasurement> {
    let root = valid_root(root)?;
    let _order = ordered();
    let (files, bytes) = tree_usage(&root)?;
    let mut state = registry();
    if state
        .roots
        .keys()
        .any(|r| r.starts_with(&root) || root.starts_with(r))
    {
        return Err(io::Error::other("RETENTION_ROOT_OVERLAP"));
    }
    state.next_id = state
        .next_id
        .checked_add(1)
        .ok_or_else(|| io::Error::other("RETENTION_OVERFLOW"))?;
    let id = state.next_id;
    state.roots.insert(root, id);
    state.measurements.insert(
        id,
        Metrics {
            current_files: files,
            current_bytes: bytes,
            peak_files: files,
            peak_bytes: bytes,
            complete: true,
            empty_baseline: files == 0,
            ..Metrics::default()
        },
    );
    Ok(RetentionMeasurement { id })
}

/// Join a future disjoint archive/staging/restored root to an already observed
/// original role. This is instrumentation only and grants no quota authority.
/// Call before the first file in the new scope. Unobserved component runs are
/// unchanged; an already covered root of the same role is an idempotent no-op.
pub fn join_registered_role(reference_path: &Path, new_root: &Path) -> io::Result<()> {
    let reference_path = valid_root(reference_path)?;
    let _order = ordered();
    let id = match matching_id(&registry(), &reference_path) {
        Some(id) => id,
        None => return Ok(()),
    };
    let root = valid_root(new_root)?;
    {
        let state = registry();
        if let Some(existing) = matching_id(&state, &root) {
            return if existing == id {
                Ok(())
            } else {
                Err(io::Error::other("RETENTION_ROOT_OVERLAP"))
            };
        }
        if state.roots.keys().any(|r| r.starts_with(&root)) {
            return Err(io::Error::other("RETENTION_ROOT_OVERLAP"));
        }
    }
    let (files, bytes) = tree_usage(&root)?;
    let mut state = registry();
    let m = state.measurements.get_mut(&id).expect("registered role");
    m.empty_baseline &= files == 0;
    apply(m, files.into(), bytes.into());
    state.roots.insert(root, id);
    Ok(())
}

impl RetentionMeasurement {
    pub fn add_root(&self, root: &Path) -> io::Result<()> {
        let root = valid_root(root)?;
        let _order = ordered();
        let (files, bytes) = tree_usage(&root)?;
        let mut state = registry();
        if state
            .roots
            .keys()
            .any(|r| r.starts_with(&root) || root.starts_with(r))
        {
            return Err(io::Error::other("RETENTION_ROOT_OVERLAP"));
        }
        let m = state
            .measurements
            .get_mut(&self.id)
            .ok_or_else(|| io::Error::other("RETENTION_MISSING"))?;
        m.empty_baseline &= files == 0;
        apply(m, files.into(), bytes.into());
        state.roots.insert(root, self.id);
        Ok(())
    }

    pub fn snapshot(&self) -> Metrics {
        let _order = ordered();
        *registry()
            .measurements
            .get(&self.id)
            .expect("live retention measurement")
    }

    pub fn verify_current(&self) -> io::Result<Metrics> {
        let _order = ordered();
        let roots: Vec<_> = registry()
            .roots
            .iter()
            .filter_map(|(p, id)| (*id == self.id).then_some(p.clone()))
            .collect();
        let mut usage = (0u64, 0u64);
        for root in roots {
            let measured = match tree_usage(&root) {
                Ok(value) => value,
                Err(error) => {
                    registry()
                        .measurements
                        .get_mut(&self.id)
                        .expect("live retention measurement")
                        .complete = false;
                    return Err(error);
                }
            };
            usage.0 = usage
                .0
                .checked_add(measured.0)
                .ok_or_else(|| io::Error::other("RETENTION_OVERFLOW"))?;
            usage.1 = usage
                .1
                .checked_add(measured.1)
                .ok_or_else(|| io::Error::other("RETENTION_OVERFLOW"))?;
        }
        let mut state = registry();
        let m = state
            .measurements
            .get_mut(&self.id)
            .expect("live retention measurement");
        m.verified_current = usage == (m.current_files, m.current_bytes);
        m.complete &= m.verified_current;
        if !m.verified_current {
            return Err(io::Error::other("RETENTION_UNOBSERVED_MUTATION"));
        }
        Ok(*m)
    }
}

impl Drop for RetentionMeasurement {
    fn drop(&mut self) {
        let _order = ordered();
        let mut state = registry();
        state.roots.retain(|_, id| *id != self.id);
        state.measurements.remove(&self.id);
    }
}

fn apply(m: &mut Metrics, files: i128, bytes: i128) {
    let next_files = i128::from(m.current_files)
        .checked_add(files)
        .and_then(|n| u64::try_from(n).ok());
    let next_bytes = i128::from(m.current_bytes)
        .checked_add(bytes)
        .and_then(|n| u64::try_from(n).ok());
    let Some((files, bytes)) = next_files.zip(next_bytes) else {
        m.complete = false;
        return;
    };
    m.current_files = files;
    m.current_bytes = bytes;
    m.peak_files = m.peak_files.max(files);
    m.peak_bytes = m.peak_bytes.max(bytes);
    m.events = m.events.saturating_add(1);
    m.verified_current = false;
}

/// Hold only around actual filesystem publication, after quota admission. Never
/// call another instrumented publisher or a quota journal while this is held.
/// The non-Send guard intentionally cannot escape to another worker.
pub struct PublicationOrder {
    _order: MutexGuard<'static, ()>,
}
impl PublicationOrder {
    pub fn begin(path: &Path) -> Option<Self> {
        if matching_id(&registry(), path).is_none() {
            return None;
        }
        Some(Self { _order: ordered() })
    }
    pub fn delta(&self, path: &Path, files: i128, bytes: i128) {
        let mut state = registry();
        if let Some(id) = matching_id(&state, path) {
            apply(
                state.measurements.get_mut(&id).expect("registered root"),
                files,
                bytes,
            );
        }
    }
    pub fn incomplete(&self, path: &Path) {
        let mut state = registry();
        if let Some(id) = matching_id(&state, path) {
            state
                .measurements
                .get_mut(&id)
                .expect("registered root")
                .complete = false;
        }
    }
}

/// Exact metadata readback for a small set of regular-file paths. Intermediate
/// `checkpoint` calls retain temporary/alias peaks before rename or removal.
pub struct PathMutation {
    order: Option<PublicationOrder>,
    paths: Vec<(PathBuf, (u64, u64))>,
}
impl PathMutation {
    pub fn begin(paths: &[&Path]) -> io::Result<Self> {
        let first = {
            let state = registry();
            paths
                .iter()
                .find(|p| matching_id(&state, p).is_some())
                .copied()
        };
        let order = first.and_then(PublicationOrder::begin);
        let mut watched: Vec<(PathBuf, (u64, u64))> = Vec::new();
        if order.is_some() {
            for path in paths {
                if watched.iter().any(|(p, _)| p.as_path() == *path) {
                    continue;
                }
                let usage = match file_usage(path) {
                    Ok(value) => value,
                    Err(error) => {
                        order.as_ref().expect("active observer").incomplete(path);
                        return Err(error);
                    }
                };
                watched.push((path.to_path_buf(), usage));
            }
        }
        Ok(Self {
            order,
            paths: watched,
        })
    }
    pub fn checkpoint(&mut self) -> io::Result<()> {
        let Some(order) = &self.order else {
            return Ok(());
        };
        // Multi-path rename is one atomic event: aggregate each role before
        // recording, so rename-over-old never invents an intermediate maximum.
        let mut deltas: BTreeMap<u64, (PathBuf, i128, i128)> = BTreeMap::new();
        for (path, before) in &mut self.paths {
            let after = match file_usage(path) {
                Ok(v) => v,
                Err(e) => {
                    order.incomplete(path);
                    return Err(e);
                }
            };
            if let Some(id) = matching_id(&registry(), path) {
                let d = deltas.entry(id).or_insert((path.clone(), 0, 0));
                d.1 += i128::from(after.0) - i128::from(before.0);
                d.2 += i128::from(after.1) - i128::from(before.1);
            }
            *before = after;
        }
        for (_, (path, files, bytes)) in deltas {
            if files != 0 || bytes != 0 {
                order.delta(&path, files, bytes);
            }
        }
        Ok(())
    }
}
impl Drop for PathMutation {
    fn drop(&mut self) {
        let _ = self.checkpoint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn root() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "cec-retention-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn retention_counts_temporary_and_hardlink_alias_peaks() {
        let root = root();
        let measure = register(&root).unwrap();
        let a = root.join("head");
        let t = root.join("temp");
        let alias = root.join("alias");
        {
            let _m = PathMutation::begin(&[&a]).unwrap();
            fs::write(&a, [1; 4]).unwrap();
        }
        {
            let _m = PathMutation::begin(&[&t]).unwrap();
            fs::write(&t, [2; 7]).unwrap();
        }
        {
            let _m = PathMutation::begin(&[&alias]).unwrap();
            fs::hard_link(&t, &alias).unwrap();
        }
        {
            let _m = PathMutation::begin(&[&t, &a]).unwrap();
            fs::rename(&t, &a).unwrap();
        }
        let m = measure.verify_current().unwrap();
        assert_eq!((m.current_files, m.current_bytes), (2, 14));
        assert_eq!((m.peak_files, m.peak_bytes), (3, 18));
        assert!(m.complete && m.empty_baseline && m.verified_current);
        drop(measure);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retention_refuses_unobserved_growth_and_root_overlap() {
        let root = root();
        let m = register(&root).unwrap();
        assert!(register(&root.join("nested")).is_err());
        fs::write(root.join("uncovered"), [3; 9]).unwrap();
        assert!(m.verify_current().is_err());
        assert!(!m.snapshot().complete);
        drop(m);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retention_shared_role_domains_do_not_sum_separate_peaks() {
        let a = root();
        let b = root();
        let m = register(&a).unwrap();
        join_registered_role(&a.join("original-member"), &b).unwrap();
        join_registered_role(&a, &b).unwrap();
        let x = a.join("x");
        let y = b.join("y");
        {
            let _g = PathMutation::begin(&[&x]).unwrap();
            fs::write(&x, [1; 40]).unwrap();
        }
        {
            let _g = PathMutation::begin(&[&x]).unwrap();
            fs::remove_file(&x).unwrap();
        }
        {
            let _g = PathMutation::begin(&[&y]).unwrap();
            fs::write(&y, [1; 70]).unwrap();
        }
        let result = m.verify_current().unwrap();
        assert_eq!(result.peak_bytes, 70);
        assert_eq!(result.peak_files, 1);
        drop(m);
        fs::remove_dir_all(a).unwrap();
        fs::remove_dir_all(b).unwrap();
    }

    #[test]
    fn retention_join_rejects_aliased_reference_and_cross_role() {
        let a = root();
        let b = root();
        let c = root();
        let ma = register(&a).unwrap();
        let mb = register(&b).unwrap();
        let misleading_reference = a.join("..").join(b.file_name().unwrap());
        assert!(join_registered_role(&misleading_reference, &c).is_err());
        assert!(join_registered_role(&a, &b).is_err());
        // A refused join must not silently assign the new root to either role.
        let mc = register(&c).unwrap();
        assert!(ma.verify_current().unwrap().complete);
        assert!(mb.verify_current().unwrap().complete);
        assert!(mc.verify_current().unwrap().complete);
        drop((ma, mb, mc));
        fs::remove_dir_all(a).unwrap();
        fs::remove_dir_all(b).unwrap();
        fs::remove_dir_all(c).unwrap();
    }

    #[test]
    fn retention_exact_external_members_are_joined_before_creation_once() {
        let role = root();
        let other_role = root();
        let shared_host = root();
        let lock = shared_host.join("account-a.lock");
        let anchor = shared_host.join("account-a.budget");
        let unrelated = shared_host.join("account-b.budget");
        fs::write(&unrelated, [8; 901]).unwrap();
        let measure = register(&role).unwrap();
        let other = register(&other_role).unwrap();
        join_registered_role(&role, &lock).unwrap();
        join_registered_role(&role, &anchor).unwrap();
        assert!(join_registered_role(&other_role, &lock).is_err());
        {
            let _mutation = PathMutation::begin(&[&lock]).unwrap();
            fs::write(&lock, []).unwrap();
        }
        {
            let _mutation = PathMutation::begin(&[&anchor]).unwrap();
            fs::write(&anchor, [1; 126]).unwrap();
        }
        // A same-role restart sees the existing global names without a second
        // debit or a late nonempty baseline. Sibling accounts are outside scope.
        join_registered_role(&role, &lock).unwrap();
        join_registered_role(&role, &anchor).unwrap();
        let result = measure.verify_current().unwrap();
        assert_eq!((result.current_files, result.current_bytes), (2, 126));
        assert_eq!((result.peak_files, result.peak_bytes), (2, 126));
        assert!(result.complete && result.empty_baseline && result.verified_current);
        assert_eq!(other.verify_current().unwrap().current_files, 0);
        drop((measure, other));
        fs::remove_dir_all(role).unwrap();
        fs::remove_dir_all(other_role).unwrap();
        fs::remove_dir_all(shared_host).unwrap();
    }

    #[test]
    fn retention_final_census_does_not_prove_transient_publisher_coverage() {
        let root = root();
        let measure = register(&root).unwrap();
        let uncovered = root.join("uncovered-temporary");
        fs::write(&uncovered, [4; 19]).unwrap();
        fs::remove_file(&uncovered).unwrap();
        let result = measure.verify_current().unwrap();
        assert!(result.complete && result.verified_current);
        assert_eq!(result.peak_bytes, 0);
        // This is the observed event peak only. The independently known 19-byte
        // transient demonstrates why a publisher audit is a separate gate.
        drop(measure);
        fs::remove_dir_all(root).unwrap();
    }
}
