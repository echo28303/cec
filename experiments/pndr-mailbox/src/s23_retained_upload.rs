//! One exact rescue continuation: twelve cached delivery receipts, three
//! complete batch-zero protections, and sender B's original set/time only.
//! This is not a general partial-upload retry or a source of replacement IDs.
use super::*;
struct Object {
    scope: u8,
    slot: u8,
    role: u8,
    length: u32,
    sha256: p::Id,
}
struct Manifest {
    pin_sha256: p::Id,
    projection_sha256: p::Id,
    delivery: Vec<Object>,
    native: Vec<(u8, u32, p::Id)>,
}
fn selected_root(root: &Path) -> Result<()> {
    l::need(root == Path::new(l::PRIVATE_S23).join("rescue-01/p"))
}
pub(super) fn evidence_path(path: &Path, serving: bool) -> Result<()> {
    let control = Path::new(l::PRIVATE_S23).join("rescue-01/control");
    l::need(if serving {
        path == control.join("rescue-provider-reopen-01")
    } else {
        path == control.join("rescue-provider-retained-01")
            || path == control.join("rescue-provider-retained-check-01")
    })
}
pub(super) fn complete_evidence_path(path: &Path, serving: bool) -> Result<()> {
    let control = Path::new(l::PRIVATE_S23).join("rescue-01/control");
    l::need(if serving {
        path == control.join("rescue-provider-reopen-02")
            || completion_evidence_path(path, &control)
            || storage_recovery_evidence_path(path, &control)
    } else {
        path == control.join("rescue-provider-retained-02")
            || path == control.join("rescue-provider-retained-check-02")
    })
}
// Each prospective completion gets fresh capture output. This changes only the
// output leaf: the original root, inventory, signed bytes and reopen gate stay
// mandatory, and a nonempty destination is still rejected by retained().
fn completion_evidence_path(path: &Path, control: &Path) -> bool {
    if path.parent() != Some(control) {
        return false;
    }
    let Some(suffix) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("rescue-provider-completion-"))
    else {
        return false;
    };
    let Ok(index) = suffix.parse::<u32>() else {
        return false;
    };
    index >= 3 && suffix == format!("{index:02}")
}
// A recovery execution has its own evidence identity; neither its audit nor its
// financial continuation reuses the historical completion19 output directory.
fn storage_recovery_evidence_path(path: &Path, control: &Path) -> bool {
    if path.parent() != Some(control) {
        return false;
    }
    let Some(suffix) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("rescue-provider-storage-recovery-"))
    else {
        return false;
    };
    let Ok(index) = suffix.parse::<u32>() else {
        return false;
    };
    index > 0 && suffix == format!("{index:04}")
}
struct CompletePlan {
    original_inventory_hash: p::Id,
    discovery: PathBuf,
    discovery_hash: p::Id,
}
const SELECTED2_PLAN_TAG: &[u8] = b"PNDRS23SEL2\x01";
const SELECTED3_PLAN_TAG: &[u8] = b"PNDRS23SEL3\x01";
const SELECTED4_PLAN_TAG: &[u8] = b"PNDRS23SEL4\x01";
const GATED5_PLAN_TAG: &[u8] = b"PNDRS23GATE5\x01";
const GATED6_PLAN_TAG: &[u8] = b"PNDRS23GATE6\x01";
struct Selected2Plan {
    hashes: [p::Id; 4],
}
struct Gated5Plan {
    selected: [p::Id; 4],
    pending: Option<[p::Id; 3]>,
}
struct Gated6Plan {
    selected: [p::Id; 4],
    pending: [p::Id; 3],
}
struct ProbeState {
    deadline: Instant,
    gate_budget: Duration,
    refresh_budgets: [Duration; 2],
    challenges: Vec<p::Id>,
    requests: Vec<p::Id>,
    responses: Vec<p::Id>,
    denominators: Vec<(usize, usize)>,
    failed: bool,
}
pub(super) struct Plan {
    manifest: PathBuf,
    manifest_hash: p::Id,
    inspection_hash: Option<p::Id>,
    complete: Option<CompletePlan>,
    selected2: Option<Selected2Plan>,
    selected3: Option<Selected2Plan>,
    selected4: Option<Selected2Plan>,
    gated5: Option<Gated5Plan>,
    gated6: Option<Gated6Plan>,
}
impl Plan {
    pub(super) fn parse(r: &mut l::Cursor<'_>, serving: bool) -> Result<Self> {
        let manifest = r.path()?;
        l::need(
            manifest
                == Path::new(l::PRIVATE_S23)
                    .join("rescue-01/control/rescue-retained-01/upload-manifest.bin"),
        )?;
        Ok(Self {
            manifest,
            manifest_hash: r.array()?,
            inspection_hash: if serving { Some(r.array()?) } else { None },
            complete: None,
            selected2: None,
            selected3: None,
            selected4: None,
            gated5: None,
            gated6: None,
        })
    }
    pub(super) fn parse_complete(r: &mut l::Cursor<'_>, serving: bool) -> Result<Self> {
        let mut plan = Self::parse(r, serving)?;
        let original_inventory_hash = r.array()?;
        let discovery = r.path()?;
        l::need(
            discovery.parent()
                == Some(Path::new(l::PRIVATE_S23).join("rescue-01/p/send").as_path())
                && discovery_name(discovery.file_name().ok_or(Error::Denied)?),
        )?;
        plan.complete = Some(CompletePlan {
            original_inventory_hash,
            discovery,
            discovery_hash: r.array()?,
        });
        Ok(plan)
    }
    pub(super) fn parse_selected2(r: &mut l::Cursor<'_>) -> Result<Self> {
        let mut plan = Self::parse_complete(r, true)?;
        r.tag(SELECTED2_PLAN_TAG)?;
        let hashes = [r.array()?, r.array()?, r.array()?, r.array()?];
        l::need(hashes.iter().all(|digest| *digest != [0; 32]))?;
        plan.selected2 = Some(Selected2Plan { hashes });
        Ok(plan)
    }
    pub(super) fn parse_selected3(r: &mut l::Cursor<'_>) -> Result<Self> {
        let mut plan = Self::parse_complete(r, true)?;
        r.tag(SELECTED3_PLAN_TAG)?;
        let hashes = [r.array()?, r.array()?, r.array()?, r.array()?];
        l::need(hashes.iter().all(|digest| *digest != [0; 32]))?;
        plan.selected3 = Some(Selected2Plan { hashes });
        Ok(plan)
    }
    pub(super) fn parse_selected4(r: &mut l::Cursor<'_>) -> Result<Self> {
        let mut plan = Self::parse_complete(r, true)?;
        r.tag(SELECTED4_PLAN_TAG)?;
        let hashes = [r.array()?, r.array()?, r.array()?, r.array()?];
        l::need(hashes.iter().all(|digest| *digest != [0; 32]))?;
        plan.selected4 = Some(Selected2Plan { hashes });
        Ok(plan)
    }
    pub(super) fn parse_gated5(r: &mut l::Cursor<'_>) -> Result<Self> {
        // Preserve the explicitly pinned native4 ancestor and every existing
        // owner/control/closure check. The successor does not rename that pin.
        let mut plan = Self::parse_selected4(r)?;
        r.tag(GATED5_PLAN_TAG)?;
        let selected = [r.array()?, r.array()?, r.array()?, r.array()?];
        let pending = match r.byte()? {
            0 => None,
            1 => Some([r.array()?, r.array()?, r.array()?]),
            _ => return Err(Error::Denied),
        };
        l::need(
            selected
                .iter()
                .chain(pending.iter().flatten())
                .all(|h| *h != [0; 32]),
        )?;
        plan.gated5 = Some(Gated5Plan { selected, pending });
        Ok(plan)
    }
    pub(super) fn parse_gated6(r: &mut l::Cursor<'_>) -> Result<Self> {
        // Independent admission: retain native4's exact pin, then bind the
        // selected native6 and REQUIRED uncommitted native7. GATE5 is unchanged.
        let mut plan = Self::parse_selected4(r)?;
        r.tag(GATED6_PLAN_TAG)?;
        let selected = [r.array()?, r.array()?, r.array()?, r.array()?];
        l::need(r.byte()? == 1)?;
        let pending = [r.array()?, r.array()?, r.array()?];
        l::need(selected.iter().chain(pending.iter()).all(|h| *h != [0; 32]))?;
        plan.gated6 = Some(Gated6Plan { selected, pending });
        Ok(plan)
    }
}
fn empty() -> Upload {
    Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    }
}
pub(super) struct Cache {
    manifest: Manifest,
    pub(super) inventory: Vec<u8>,
    delivery: [Upload; 4],
    native: [Upload; 2],
    copies: Vec<(u8, Vec<u8>)>,
    committed: Vec<u8>,
    pending_set: [u8; 64],
    files: Vec<(PathBuf, usize, p::Id)>,
    upload_dispatched: bool,
    complete: bool,
    probe: Option<ProbeState>,
    repeat_discovery_started: bool,
    native2: Option<RetainedNative2>,
    native2_resumed: bool,
    selected2: bool,
    native3: Option<RetainedNative2>,
    native4: Option<RetainedNative2>,
    // Committed descendants of the explicitly pinned native-4, in ancestry order.
    suffix: Vec<RetainedNative2>,
    pending_suffix: Option<RetainedNative2>,
    suffix_discoveries: Vec<(PathBuf, usize, p::Id)>,
    fragment: Option<PathBuf>,
    completed_discovery: Option<PathBuf>,
    gated5: bool,
    gated6: bool,
}
impl Cache {
    pub(super) fn gated5_admitted(&self) -> bool {
        self.gated5
    }
    pub(super) fn gated6_admitted(&self) -> bool {
        self.gated6
    }
    pub(super) fn check_completed_tail7(&self, root: &Path, hashes: &[p::Id; 4]) -> Result<()> {
        l::need(self.complete && self.native4.is_some() && self.selected_serial() == 7)?;
        check_completed_tail7_selection(hashes, &self.suffix, self.pending_suffix.as_ref())?;
        self.check_frozen(root)
    }
    pub(super) fn is_validated_selected_discovery(&self, path: &Path) -> bool {
        self.native3.is_some() && self.fragment.as_deref() == Some(path)
            || self.native4.is_some() && self.completed_discovery.as_deref() == Some(path)
            || self
                .suffix_discoveries
                .iter()
                .any(|(directory, _, _)| directory == path)
    }
    fn committed_candidates(&self) -> impl Iterator<Item = &RetainedNative2> {
        self.native2
            .iter()
            .filter(|_| self.selected2 || self.native3.is_some())
            .chain(self.native3.iter())
            .chain(self.native4.iter())
            .chain(self.suffix.iter())
    }
    fn selected_serial(&self) -> usize {
        1 + self.committed_candidates().count()
    }
    fn current(&self) -> Result<&[u8]> {
        if let Some(candidate) = self.suffix.last() {
            candidate.committed.as_deref().ok_or(Error::Denied)
        } else if let Some(candidate) = &self.native4 {
            candidate.committed.as_deref().ok_or(Error::Denied)
        } else if let Some(candidate) = &self.native3 {
            candidate.committed.as_deref().ok_or(Error::Denied)
        } else if self.selected2 {
            self.native2
                .as_ref()
                .and_then(|candidate| candidate.committed.as_deref())
                .ok_or(Error::Denied)
        } else {
            Ok(&self.committed)
        }
    }
    fn native_union(&self) -> [Upload; 2] {
        let mut native = self.native.clone();
        for candidate in self
            .native2
            .iter()
            .chain(self.native3.iter())
            .chain(self.native4.iter())
            .chain(self.suffix.iter())
            .chain(self.pending_suffix.iter())
        {
            for (domain, upload) in native.iter_mut().enumerate() {
                upload
                    .members
                    .extend(candidate.upload[domain].members.clone());
                upload.sets.extend(candidate.upload[domain].sets.clone());
                upload
                    .receipts
                    .extend(candidate.upload[domain].receipts.clone());
            }
        }
        native
    }
    fn copies_union(&self) -> Vec<(u8, Vec<u8>)> {
        let mut copies = self.copies.clone();
        for candidate in self
            .native2
            .iter()
            .chain(self.native3.iter())
            .chain(self.native4.iter())
            .chain(self.suffix.iter())
            .chain(self.pending_suffix.iter())
        {
            copies.extend(candidate.copies.clone());
        }
        copies
    }
    pub(super) fn check_inspection(&self, plan: &Plan) -> Result<()> {
        let old = retained_evidence_file(
            &Path::new(l::PRIVATE_S23).join(if self.complete {
                "rescue-01/control/rescue-provider-retained-02/inventory.bin"
            } else {
                "rescue-01/control/rescue-provider-retained-01/inventory.bin"
            }),
            16384,
            None,
        )?;
        l::need(
            old.as_slice() == self.inventory.as_slice()
                && p::hash(&old, &Metrics::default())
                    == plan.inspection_hash.ok_or(Error::Denied)?,
        )
    }
    fn check_frozen(&self, root: &Path) -> Result<()> {
        for (path, maximum, digest) in &self.files {
            l::need(
                p::hash(
                    &retained_evidence_file(path, *maximum, None)?,
                    &Metrics::default(),
                ) == *digest,
            )?;
        }
        for scope in 0..2 {
            let dir = root
                .join(if scope == 0 { "recv" } else { "send" })
                .join("admitted-delivery");
            l::need(retained_directory_entries(&dir, 26)? == names_for(scope, self.complete))?;
        }
        if self.native4.is_some() {
            let (layout, serial) = selected4_work_layout(root)?;
            l::need(layout.discoveries.len() == 3 + self.suffix_discoveries.len())?;
            l::need(serial == self.selected_serial() + usize::from(self.pending_suffix.is_some()))?;
            for (directory, count, shape) in &self.suffix_discoveries {
                l::need(partial_discovery_shape(directory, *count)? == *shape)?;
            }
            fragment_layout(self.fragment.as_deref().ok_or(Error::Denied)?)?;
            completed_discovery_layout(self.completed_discovery.as_deref().ok_or(Error::Denied)?)?;
        } else if self.native3.is_some() {
            selected3_layout(root, true)?;
            fragment_layout(self.fragment.as_deref().ok_or(Error::Denied)?)?;
        } else if self.complete {
            complete_layout(root, true)?;
        }
        for candidate in self
            .native2
            .iter()
            .chain(self.native3.iter())
            .chain(self.native4.iter())
            .chain(self.suffix.iter())
            .chain(self.pending_suffix.iter())
        {
            candidate.check_frozen()?;
        }
        Ok(())
    }
}
pub(super) fn complete_layout(root: &Path, post_bootstrap: bool) -> Result<RetainedWorkLayout> {
    selected_root(root)?;
    let send = retained_directory_entries(&root.join("send"), 4)?;
    let discoveries = send
        .iter()
        .filter(|name| discovery_name(name))
        .map(|name| root.join("send").join(name))
        .collect::<Vec<_>>();
    l::need(
        post_bootstrap
            && (send.len() == 3
                || send.len() == 4 && send.contains(&std::ffi::OsString::from("native-2")))
            && discoveries.len() == 1
            && send.contains(&std::ffi::OsString::from("native-1"))
            && send.contains(&std::ffi::OsString::from("admitted-delivery"))
            && retained_directory_entries(&root.join("recv"), 1)?
                == [std::ffi::OsString::from("admitted-delivery")],
    )?;
    Ok(RetainedWorkLayout {
        discoveries,
        postupload: false,
    })
}

pub(super) fn selected3_layout(root: &Path, post_bootstrap: bool) -> Result<RetainedWorkLayout> {
    selected_root(root)?;
    let send = retained_directory_entries(&root.join("send"), 6)?;
    let discoveries = send
        .iter()
        .filter(|name| discovery_name(name))
        .map(|name| root.join("send").join(name))
        .collect::<Vec<_>>();
    l::need(
        post_bootstrap
            && send.len() == 6
            && discoveries.len() == 2
            && ["admitted-delivery", "native-1", "native-2", "native-3"]
                .iter()
                .all(|name| send.contains(&std::ffi::OsString::from(*name)))
            && retained_directory_entries(&root.join("recv"), 1)?
                == [std::ffi::OsString::from("admitted-delivery")],
    )?;
    Ok(RetainedWorkLayout {
        discoveries,
        postupload: false,
    })
}

// Directory shape admits only a contiguous retained suffix. Authentication of
// every archive, closure, certificate and discovery is performed by inspect;
// layout alone never selects or authorizes a head. The bound is local work
// directory parsing, independent of the unchanged signed capacity/grants.
const MAX_SELECTED_DISCOVERIES: usize = 64;
fn selected4_work_layout(root: &Path) -> Result<(RetainedWorkLayout, usize)> {
    selected_root(root)?;
    let send = retained_directory_entries(&root.join("send"), 8 + MAX_SELECTED_DISCOVERIES)?;
    let serial = selected4_work_names(&send)?;
    l::need(
        retained_directory_entries(&root.join("recv"), 1)?
            == [std::ffi::OsString::from("admitted-delivery")],
    )?;
    Ok((
        RetainedWorkLayout {
            discoveries: send
                .iter()
                .filter(|name| discovery_name(name))
                .map(|name| root.join("send").join(name))
                .collect(),
            postupload: false,
        },
        serial,
    ))
}
fn selected4_work_names(send: &[std::ffi::OsString]) -> Result<usize> {
    let discoveries = send.iter().filter(|name| discovery_name(name)).count();
    let serial = (4..=7)
        .rev()
        .find(|serial| send.contains(&std::ffi::OsString::from(format!("native-{serial}"))))
        .ok_or(Error::Denied)?;
    l::need(
        (3..=MAX_SELECTED_DISCOVERIES).contains(&discoveries)
            && send.len() == serial + 1 + discoveries
            && send.contains(&std::ffi::OsString::from("admitted-delivery"))
            && (1..=serial)
                .all(|serial| send.contains(&std::ffi::OsString::from(format!("native-{serial}")))),
    )?;
    Ok(serial)
}
pub(super) fn selected4_layout(root: &Path) -> Result<RetainedWorkLayout> {
    selected4_work_layout(root).map(|(layout, _)| layout)
}
pub(super) fn gated5_layout(root: &Path) -> Result<RetainedWorkLayout> {
    let (layout, serial) = selected4_work_layout(root)?;
    l::need(matches!(serial, 5 | 6))?;
    Ok(layout)
}
pub(super) fn gated6_layout(root: &Path) -> Result<RetainedWorkLayout> {
    let (layout, serial) = selected4_work_layout(root)?;
    gated6_work_serial(serial)?;
    Ok(layout)
}
fn gated6_work_serial(serial: usize) -> Result<()> {
    l::need(serial == 7)
}
fn completed_discovery_layout(directory: &Path) -> Result<()> {
    complete_discovery_layout(directory, 4)
}
fn complete_discovery_layout(directory: &Path, count: usize) -> Result<()> {
    l::need((4..=7).contains(&count))?;
    let mut expected = Vec::new();
    for ordinal in 0..count {
        for prefix in ["control", "intent", "owner"] {
            expected.push(std::ffi::OsString::from(format!("{prefix}-{ordinal}")));
        }
        let owner = directory.join(format!("owner-{ordinal}"));
        l::need(
            retained_directory_entries(&owner, 4)?
                == [
                    "owner-5.exit",
                    "owner-5.request",
                    "owner-5.stderr",
                    "owner-5.stdout",
                ]
                .map(std::ffi::OsString::from),
        )?;
    }
    expected.sort();
    l::need(retained_directory_entries(directory, count * 3)? == expected)
}
fn inspect_completed_discovery(
    root: &Path,
    pair: &w::Pair,
    directory: &Path,
    controls: [(&w::Statement, &[u8]); 4],
) -> Result<Vec<(PathBuf, usize, p::Id)>> {
    inspect_complete_discovery(root, pair, directory, &controls)
}
fn inspect_complete_discovery(
    root: &Path,
    pair: &w::Pair,
    directory: &Path,
    controls: &[(&w::Statement, &[u8])],
) -> Result<Vec<(PathBuf, usize, p::Id)>> {
    complete_discovery_layout(directory, controls.len())?;
    let mut controls = controls.to_vec();
    controls.sort_by_key(|(_, cipher)| p::hash(cipher, &Metrics::default()));
    let mut files = Vec::new();
    let mut aliases = std::collections::BTreeSet::new();
    let mut read = |name: &str, maximum: usize| -> Result<Vec<u8>> {
        let path = directory.join(name);
        let raw = retained_evidence_file(&path, maximum, Some(&mut aliases))?;
        files.push((path, maximum, p::hash(&raw, &Metrics::default())));
        Ok(raw.to_vec())
    };
    for (ordinal, (statement, control)) in controls.into_iter().enumerate() {
        l::need(
            read(
                &format!("control-{ordinal}"),
                control_bytes(pair.capacity) as usize,
            )? == control,
        )?;
        let plain = read(&format!("intent-{ordinal}"), pair.capacity.max_statement())?;
        l::need(
            checked(
                checked(w::Intent::parse_for_capacity(&plain, pair.capacity))?
                    .finish(statement.intents),
            )? == *statement,
        )?;
        let original = root
            .parent()
            .ok_or(Error::Denied)?
            .join("originals/owner-1");
        let mut request = b"PNDRS17A\x02".to_vec();
        request.push(5);
        for path in [
            original.join("original"),
            original.join("original-recovery-backend"),
            directory.join(format!("control-{ordinal}")),
            directory.join(format!("intent-{ordinal}")),
        ] {
            path_blob(&mut request, &path)?;
        }
        let owner = format!("owner-{ordinal}/owner-5");
        l::need(
            read(&format!("{owner}.request"), 8192)? == request
                && read(&format!("{owner}.stdout"), 128)? == b"S17_ARCHIVE_OWNER_COMPLETE=5\n"
                && read(&format!("{owner}.stderr"), 0)?.is_empty(),
        )?;
        child_exit_success(&read(&format!("{owner}.exit"), 32)?)?;
    }
    Ok(files)
}
// An interrupted discovery never creates a publication obligation. Preserve
// its partial capture, but authenticate every present control/intent/request
// against a retained chain before a new ordinary observation may proceed.
fn partial_discovery_layout(directory: &Path, width: usize) -> Result<usize> {
    l::need((4..=7).contains(&width))?;
    let entries = retained_directory_entries(directory, width * 3)?;
    let mut allowed = Vec::new();
    let mut present = 0;
    for ordinal in 0..width {
        let names = [
            format!("control-{ordinal}"),
            format!("intent-{ordinal}"),
            format!("owner-{ordinal}"),
        ];
        let has = names
            .each_ref()
            .map(|name| entries.contains(&std::ffi::OsString::from(name)));
        if has[0] {
            l::need(ordinal == present)?;
            present += 1;
        } else {
            l::need(!has[1] && !has[2])?;
        }
        allowed.extend(names.into_iter().map(std::ffi::OsString::from));
        if has[2] {
            let owner = retained_directory_entries(&directory.join(format!("owner-{ordinal}")), 4)?;
            l::need(owner.iter().all(|name| {
                ["exit", "request", "stderr", "stdout"]
                    .iter()
                    .any(|suffix| *name == std::ffi::OsString::from(format!("owner-5.{suffix}")))
            }))?;
        }
    }
    l::need(entries.iter().all(|entry| allowed.contains(entry)))?;
    for ordinal in 0..present.saturating_sub(1) {
        l::need(
            entries.contains(&std::ffi::OsString::from(format!("intent-{ordinal}")))
                && entries.contains(&std::ffi::OsString::from(format!("owner-{ordinal}")))
                && retained_directory_entries(&directory.join(format!("owner-{ordinal}")), 4)?
                    .len()
                    == 4,
        )?;
    }
    Ok(present)
}
fn partial_discovery_shape(directory: &Path, width: usize) -> Result<p::Id> {
    partial_discovery_layout(directory, width)?;
    let mut shape = Vec::new();
    for entry in retained_directory_entries(directory, width * 3)? {
        l::blob(&mut shape, entry.as_encoded_bytes())?;
        if entry
            .to_str()
            .is_some_and(|name| name.starts_with("owner-"))
        {
            for child in retained_directory_entries(&directory.join(&entry), 4)? {
                l::blob(&mut shape, child.as_encoded_bytes())?;
            }
        }
    }
    Ok(p::hash(&shape, &Metrics::default()))
}
fn discovery_prefix_width(directory: &Path, controls: &[(&w::Statement, &[u8])]) -> Result<usize> {
    for width in 4..=controls.len() {
        let present = match partial_discovery_layout(directory, width) {
            Ok(present) => present,
            Err(_) => continue,
        };
        let mut expected = controls[..width].to_vec();
        expected.sort_by_key(|(_, bytes)| p::hash(bytes, &Metrics::default()));
        let mut matching = true;
        for (ordinal, (_, expected)) in expected.iter().take(present).enumerate() {
            let raw = retained_evidence_file(
                &directory.join(format!("control-{ordinal}")),
                control_bytes(w::Capacity::S18LabV1) as usize,
                None,
            )?;
            matching &= raw.as_slice() == *expected;
        }
        if matching {
            return Ok(width);
        }
    }
    Err(Error::Denied)
}
fn inspect_partial_discovery(
    root: &Path,
    pair: &w::Pair,
    directory: &Path,
    controls: &[(&w::Statement, &[u8])],
) -> Result<Vec<(PathBuf, usize, p::Id)>> {
    let present = partial_discovery_layout(directory, controls.len())?;
    let mut controls = controls.to_vec();
    controls.sort_by_key(|(_, bytes)| p::hash(bytes, &Metrics::default()));
    let mut files = Vec::new();
    let mut aliases = std::collections::BTreeSet::new();
    let mut read = |name: &str, maximum: usize| -> Result<Option<Vec<u8>>> {
        let path = directory.join(name);
        if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
            return Ok(None);
        }
        let raw = retained_evidence_file(&path, maximum, Some(&mut aliases))?;
        files.push((path, maximum, p::hash(&raw, &Metrics::default())));
        Ok(Some(raw.to_vec()))
    };
    for (ordinal, (statement, control)) in controls.into_iter().take(present).enumerate() {
        l::need(
            read(
                &format!("control-{ordinal}"),
                control_bytes(pair.capacity) as usize,
            )?
            .as_deref()
                == Some(control),
        )?;
        if let Some(plain) = read(&format!("intent-{ordinal}"), pair.capacity.max_statement())? {
            l::need(
                checked(
                    checked(w::Intent::parse_for_capacity(&plain, pair.capacity))?
                        .finish(statement.intents),
                )? == *statement,
            )?;
        }
        let original = root
            .parent()
            .ok_or(Error::Denied)?
            .join("originals/owner-1");
        let mut request = b"PNDRS17A\x02".to_vec();
        request.push(5);
        for path in [
            original.join("original"),
            original.join("original-recovery-backend"),
            directory.join(format!("control-{ordinal}")),
            directory.join(format!("intent-{ordinal}")),
        ] {
            path_blob(&mut request, &path)?;
        }
        let owner = format!("owner-{ordinal}/owner-5");
        if let Some(actual) = read(&format!("{owner}.request"), 8192)? {
            l::need(actual == request)?;
        }
        let stdout = read(&format!("{owner}.stdout"), 128)?;
        let stderr = read(&format!("{owner}.stderr"), 4096)?;
        let exit = read(&format!("{owner}.exit"), 64)?;
        if ordinal + 1 < present {
            l::need(
                stdout.as_deref() == Some(b"S17_ARCHIVE_OWNER_COMPLETE=5\n".as_slice())
                    && stderr.as_deref() == Some(&[][..]),
            )?;
            child_exit_success(exit.as_deref().ok_or(Error::Denied)?)?;
        }
        // The final child may be interrupted. Its captured errors and partial
        // logs are frozen DATA; no success/authorization is inferred from them.
    }
    Ok(files)
}

fn fragment_layout(directory: &Path) -> Result<()> {
    let names = |values: &[&str]| {
        values
            .iter()
            .map(|value| std::ffi::OsString::from(*value))
            .collect::<Vec<_>>()
    };
    l::need(
        retained_directory_entries(directory, 3)? == names(&["control-0", "intent-0", "owner-0"])
            && retained_directory_entries(&directory.join("owner-0"), 4)?
                == names(&[
                    "owner-5.exit",
                    "owner-5.request",
                    "owner-5.stderr",
                    "owner-5.stdout",
                ]),
    )
}

fn inspect_fragment(
    root: &Path,
    pair: &w::Pair,
    directory: &Path,
    controls: [(&w::Statement, &[u8]); 3],
) -> Result<Vec<(PathBuf, usize, p::Id)>> {
    fragment_layout(directory)?;
    let mut files = Vec::new();
    let mut aliases = std::collections::BTreeSet::new();
    let mut read = |name: &str, maximum: usize| -> Result<Vec<u8>> {
        let path = directory.join(name);
        let raw = retained_evidence_file(&path, maximum, Some(&mut aliases))?;
        files.push((path, maximum, p::hash(&raw, &Metrics::default())));
        Ok(raw.to_vec())
    };
    let control = read("control-0", control_bytes(pair.capacity) as usize)?;
    let plain = read("intent-0", pair.capacity.max_statement())?;
    // Ordinary discovery visits unique controls in digest order. The failed
    // first-control fragment must therefore be the first of these exact three.
    let first = controls
        .iter()
        .min_by_key(|(_, cipher)| p::hash(cipher, &Metrics::default()))
        .ok_or(Error::Denied)?;
    l::need(first.1 == control.as_slice())?;
    let matching = controls
        .iter()
        .filter(|(_, cipher)| *cipher == control.as_slice())
        .collect::<Vec<_>>();
    l::need(matching.len() == 1)?;
    let statement = matching[0].0;
    l::need(
        checked(
            checked(w::Intent::parse_for_capacity(&plain, pair.capacity))?
                .finish(statement.intents),
        )? == *statement,
    )?;
    let original = root
        .parent()
        .ok_or(Error::Denied)?
        .join("originals/owner-1");
    let mut request = b"PNDRS17A\x02".to_vec();
    request.push(5);
    for path in [
        original.join("original"),
        original.join("original-recovery-backend"),
        directory.join("control-0"),
        directory.join("intent-0"),
    ] {
        path_blob(&mut request, &path)?;
    }
    l::need(
        read("owner-0/owner-5.request", 8192)? == request
            && read("owner-0/owner-5.stdout", 128)? == b"S17_ARCHIVE_OWNER_COMPLETE=5\n"
            && read("owner-0/owner-5.stderr", 0)?.is_empty(),
    )?;
    child_exit_success(&read("owner-0/owner-5.exit", 32)?)?;
    Ok(files)
}

fn selected_history_chain(pair: &w::Pair, raw: &[&[u8]]) -> Result<()> {
    l::need((3..=7).contains(&raw.len()))?;
    let transactions = raw
        .iter()
        .map(|bytes| {
            let transaction = v::Transaction::parse(bytes, pair)?;
            selected2_certificate(pair, &transaction.statement, bytes)
        })
        .collect::<Result<Vec<_>>>()?;
    l::need(
        transactions[0].statement.kind == w::PUBLISH
            && transactions[0].statement.native.command_kind == 3
            && transactions[0].statement.native.parent == [0; 32]
            && transactions[0].statement.native.head != transactions[2].statement.native.head,
    )?;
    for domain in 0..2 {
        let first = transactions[0]
            .records
            .iter()
            .find(|record| record.fields().domain as usize == domain)
            .ok_or(Error::Denied)?;
        l::need(
            first.fields().revision == 1 && first.fields().previous == checked(pair.identity())?,
        )?;
    }
    let mut heads = std::collections::BTreeSet::new();
    let mut requests = std::collections::BTreeSet::new();
    l::need(transactions.iter().all(|transaction| {
        heads.insert(transaction.statement.native.head)
            && requests.insert(transaction.statement.request)
    }))?;
    for (ordinal, consecutive) in transactions.windows(2).enumerate() {
        let previous = &consecutive[0];
        let next = &consecutive[1];
        if ordinal < 3 {
            native2_chain(pair, &previous.statement, &next.statement)?;
        } else {
            native_suffix_chain(pair, &previous.statement, &next.statement)?;
        }
        for domain in 0..2 {
            let (revision, cut) = selected2_floor(previous, domain)?;
            let first = next
                .records
                .iter()
                .find(|record| record.fields().domain as usize == domain)
                .ok_or(Error::Denied)?;
            l::need(
                first.fields().previous == cut
                    && revision.checked_add(1) == Some(first.fields().revision),
            )?;
        }
    }
    Ok(())
}

pub(super) fn layout(root: &Path, post_bootstrap: bool) -> Result<RetainedWorkLayout> {
    selected_root(root)?;
    l::need(
        post_bootstrap
            && retained_directory_entries(&root.join("send"), 2)?
                == ["admitted-delivery", "native-1"].map(std::ffi::OsString::from)
            && retained_directory_entries(&root.join("recv"), 1)?
                == [std::ffi::OsString::from("admitted-delivery")],
    )?;
    Ok(RetainedWorkLayout {
        discoveries: vec![],
        postupload: false,
    })
}

fn names(scope: usize) -> Vec<std::ffi::OsString> {
    names_for(scope, false)
}
fn names_for(scope: usize, complete: bool) -> Vec<std::ffi::OsString> {
    let mut out = retained_admission_names(0);
    if scope == 1 && !complete {
        out.retain(|name| name != "expected-1-0" && name != "protected-1-0");
    }
    out
}
fn object_matches(
    object: &Object,
    scope: usize,
    slot: usize,
    length: u32,
    digest: p::Id,
) -> Result<()> {
    l::need(
        object.scope as usize == scope
            && object.slot as usize == slot
            && object.role as usize == slot
            && object.length == length
            && object.sha256 == digest,
    )
}
fn load_manifest(plan: &Plan, committed: &[u8], archive: &[u8]) -> Result<Manifest> {
    let metrics = Metrics::default();
    let raw = retained_evidence_file(&plan.manifest, 16384, None)?;
    l::need(p::hash(&raw, &metrics) == plan.manifest_hash)?;
    let mut reader = l::Cursor::new(&raw);
    reader.tag(b"PNDRS23UP\x01")?;
    let pin_sha256 = reader.array()?;
    let projection_sha256 = reader.array()?;
    // These four identities are endorsed by the independently guarded wallet
    // snapshot. The serving wallet rebuilds the identical pinned manifest.
    for _ in 0..4 {
        reader.array::<32>()?;
    }
    l::need(
        reader.array::<32>()? == p::hash(committed, &metrics)
            && reader.array::<32>()? == p::hash(archive, &metrics)
            && reader.byte()? == 6,
    )?;
    let mut delivery = Vec::new();
    for scope in 0..2 {
        for slot in 0..3 {
            let object = Object {
                scope: reader.byte()?,
                slot: reader.byte()?,
                role: reader.byte()?,
                length: u32::from_be_bytes(reader.array()?),
                sha256: reader.array()?,
            };
            object_matches(&object, scope, slot, object.length, object.sha256)?;
            l::need(object.length > 0 && object.length <= 65536)?;
            delivery.push(object);
        }
    }
    let count = reader.byte()? as usize;
    l::need((3..=25).contains(&count))?;
    let mut native = Vec::new();
    for _ in 0..count {
        native.push((
            reader.byte()?,
            u32::from_be_bytes(reader.array()?),
            reader.array()?,
        ));
    }
    reader.end()?;
    let manifest = Manifest {
        pin_sha256,
        projection_sha256,
        delivery,
        native,
    };
    let parent = plan.manifest.parent().ok_or(Error::Invalid)?;
    let pin = retained_evidence_file(&parent.join("expected-pin.json"), 32768, None)?;
    let projection = retained_evidence_file(
        &parent.join("financial-projection.json"),
        2 * 1024 * 1024,
        None,
    )?;
    l::need(
        manifest.pin_sha256 == p::hash(&pin, &metrics)
            && manifest.projection_sha256 == p::hash(&projection, &metrics),
    )?;
    Ok(manifest)
}

/// Offline: signed original inputs and exact local DATA only. No Store, socket,
/// writer installation or public-to-private signing-history reconstruction.
pub(super) fn inspect(
    root: &Path,
    plan: &Plan,
    pair: &w::Pair,
    native_dir: &Path,
    senders: [&Service; 2],
    recipients: [&delivery::DeliveryService; 2],
) -> Result<Cache> {
    selected_root(root)?;
    let complete = plan.complete.is_some();
    let metrics = Metrics::default();
    let mut inventory = if complete {
        b"PNDRS23CACHE\x02".to_vec()
    } else {
        b"PNDRS23CACHE\x01".to_vec()
    };
    inventory.extend(plan.manifest_hash);
    let mut aliases = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    let mut read = |path: &Path, maximum: usize| -> Result<Vec<u8>> {
        let raw = retained_evidence_file(path, maximum, Some(&mut aliases))?;
        path_blob(&mut inventory, path)?;
        let digest = p::hash(&raw, &metrics);
        inventory.extend(digest);
        files.push((path.to_path_buf(), maximum, digest));
        Ok(raw.to_vec())
    };
    let committed = read(&native_dir.join("committed"), pair.capacity.max_body())?;
    let tx = v::Transaction::parse(&committed, pair)?;
    certificate(pair, &tx)?;
    let statement = read(&native_dir.join("statement"), pair.capacity.max_statement())?;
    l::need(statement == checked(tx.statement.encode())?)?;
    let context = read(&root.join("writer-context"), 40)?;
    check_bootstrap_statement(pair, &tx.statement, &context)?;
    let archive = read(&native_dir.join("archive"), 1_300_000)?;
    let capsule = read(&native_dir.join("capsule"), 5623)?;
    let stream = read(&native_dir.join("stream"), 1_500_000)?;
    let control = read(&native_dir.join("control"), 65536)?;
    let mut copies = vec![(0, capsule)];
    copies.extend(stream.chunks(65536).map(|bytes| (1, bytes.to_vec())));
    copies.push((2, control));
    check_bootstrap_content(
        &tx.statement,
        &archive,
        &copies
            .iter()
            .map(|(kind, bytes)| (*kind, bytes.as_slice()))
            .collect::<Vec<_>>(),
    )?;
    let manifest = load_manifest(plan, &committed, &archive)?;
    for (path, expected) in [
        (plan.manifest.clone(), plan.manifest_hash),
        (
            plan.manifest
                .parent()
                .ok_or(Error::Denied)?
                .join("expected-pin.json"),
            manifest.pin_sha256,
        ),
        (
            plan.manifest
                .parent()
                .ok_or(Error::Denied)?
                .join("financial-projection.json"),
            manifest.projection_sha256,
        ),
    ] {
        l::need(p::hash(&read(&path, 2 * 1024 * 1024)?, &metrics) == expected)?;
    }
    l::need(manifest.native.len() == copies.len())?;
    for ((kind, bytes), (expected_kind, length, digest)) in copies.iter().zip(&manifest.native) {
        l::need(
            kind == expected_kind
                && bytes.len() == *length as usize
                && p::hash(bytes, &metrics) == *digest,
        )?;
    }
    let mut native = [empty(), empty()];
    for domain in 0..2 {
        let closure = &tx.statement.closure[domain];
        native[domain].members = closure
            .members
            .iter()
            .map(decode_association)
            .collect::<Result<Vec<_>>>()?;
        native[domain].sets = closure.sets.clone();
        let batches = (copies.len() - 1).div_ceil(8);
        l::need(closure.sets.len() == batches + 1)?;
        let mut native_members = Vec::new();
        for batch in (0..batches).chain(std::iter::once(127)) {
            let expected = read(
                &native_dir.join(format!("expected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            )?;
            let raw = read(
                &native_dir.join(format!("protected-{domain}-{batch}")),
                a::MAX_PROTECTED,
            )?;
            let protected = a::Protected::verify_saved_body(
                &raw,
                senders[domain].catalog.pin(),
                &expected,
                &metrics,
            )?;
            protected.current_at(100)?;
            let fields = protected.fields();
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&fields.original_grant);
            reference[32..].copy_from_slice(&fields.original_request);
            l::need(
                reference == closure.sets[native[domain].receipts.len()]
                    && fields.namespace == *senders[domain].catalog.namespace()
                    && fields.account == *senders[domain].catalog.account()
                    && fields.policy == *senders[domain].catalog.policy()
                    && fields.generation == 1,
            )?;
            native_members.extend(fields.members.iter().map(encode_association));
            native[domain].receipts.push((expected, raw));
        }
        native_members.sort();
        let mut expected = closure.members.clone();
        expected.sort();
        l::need(native_members == expected && expected.windows(2).all(|w| w[0] != w[1]))?;
    }
    let mut delivery: [Upload; 4] = std::array::from_fn(|_| empty());
    let mut pending_set = [0; 64];
    let mut requests = std::collections::BTreeSet::new();
    for scope in 0..2 {
        let dir = root
            .join(if scope == 0 { "recv" } else { "send" })
            .join("admitted-delivery");
        l::need(retained_directory_entries(&dir, 26)? == names_for(scope, complete))?;
        for domain in 0..2 {
            let index = domain * 2 + scope;
            let enrollment = if scope == 0 {
                &recipients[domain].catalog
            } else {
                &senders[domain].catalog
            };
            let put = if scope == 0 {
                recipients[domain].put.grant().id
            } else {
                senders[domain].puts[0].grant().id
            };
            let sponsor = if scope == 0 {
                recipients[domain].sponsor.fields().grant
            } else {
                senders[domain]
                    .funded
                    .iter()
                    .find(|p| p.fields().right == 2 && p.fields().stage == put)
                    .ok_or(Error::Denied)?
                    .fields()
                    .grant
            };
            for slot in 0..3 {
                let request: p::Id = read(&dir.join(format!("request-{domain}-{slot:02}")), 32)?
                    .try_into()
                    .map_err(|_| Error::Invalid)?;
                l::need(requests.insert(request))?;
                l::need(
                    read(&dir.join(format!("admission-{domain}-{slot:02}")), 8)?
                        == 100u64.to_be_bytes(),
                )?;
                let raw = read(
                    &dir.join(format!("receipt-{domain}-{slot:02}")),
                    p::RECEIPT_LEN,
                )?;
                let receipt = p::Receipt::verify(
                    &raw,
                    enrollment.pin(),
                    enrollment.namespace(),
                    &request,
                    &metrics,
                )?;
                let fields = receipt.fields();
                l::need(
                    fields.put_grant == put
                        && fields.put_request == request
                        && fields.generation == 1,
                )?;
                object_matches(
                    &manifest.delivery[scope * 3 + slot],
                    scope,
                    slot,
                    fields.length,
                    fields.digest,
                )?;
                delivery[index]
                    .members
                    .push(a::Association::from_receipt(&receipt));
            }
            let set: p::Id = read(&dir.join(format!("set-{domain}-0")), 32)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
            l::need(requests.insert(set))?;
            l::need(read(&dir.join(format!("set-time-{domain}-0")), 8)? == 100u64.to_be_bytes())?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&sponsor);
            reference[32..].copy_from_slice(&set);
            if scope == 1 && domain == 1 && !complete {
                pending_set = reference;
                continue;
            }
            let mut members = delivery[index].members.clone();
            members.sort_by_key(|member| member.object);
            let units = a::set_units(&members)?;
            let fields = a::ProtectedFields {
                namespace: *enrollment.namespace(),
                account: *enrollment.account(),
                policy: *enrollment.policy(),
                original_grant: sponsor,
                original_request: set,
                operation_grant: sponsor,
                operation_request: set,
                previous: [0; 32],
                generation: 1,
                admitted_at: 100,
                recorded_at: 100,
                until: 180,
                charge: a::cost(units, 100, 180)?,
                units,
                step: 0,
                members,
            };
            let expected = read(&dir.join(format!("expected-{domain}-0")), a::MAX_PROTECTED)?;
            l::need(expected == fields.expected_body(enrollment.pin())?)?;
            let raw = read(&dir.join(format!("protected-{domain}-0")), a::MAX_PROTECTED)?;
            a::Protected::verify(&raw, enrollment.pin(), &fields, &metrics)?;
            delivery[index].sets.push(reference);
            delivery[index].receipts.push((expected, raw));
        }
    }
    let original_inventory = if let Some(binding) = &plan.complete {
        if plan.selected3.is_some() || plan.selected4.is_some() {
            l::need(
                (if plan.selected4.is_some() {
                    selected4_layout(root)?
                } else {
                    selected3_layout(root, true)?
                })
                .discoveries
                .contains(&binding.discovery),
            )?;
        } else {
            l::need(complete_layout(root, true)?.discoveries == [binding.discovery.clone()])?;
        }
        let prior = read(&original_inventory_path(), 16384)?;
        l::need(p::hash(&prior, &metrics) == binding.original_inventory_hash)?;
        let intent = read(&native_dir.join("intent"), pair.capacity.max_statement())?;
        let mut canonical = b"PNDRS23DISC\x01".to_vec();
        let expected = |names: &[&str]| {
            let mut v = names
                .iter()
                .map(|name| std::ffi::OsString::from(*name))
                .collect::<Vec<_>>();
            v.sort();
            v
        };
        l::need(
            retained_directory_entries(&binding.discovery, 3)?
                == expected(&["control-0", "intent-0", "owner-0"])
                && retained_directory_entries(&binding.discovery.join("owner-0"), 4)?
                    == expected(&[
                        "owner-5.request",
                        "owner-5.stdout",
                        "owner-5.stderr",
                        "owner-5.exit",
                    ]),
        )?;
        for (relative, maximum) in discovery_leaves(pair.capacity) {
            let raw = read(&binding.discovery.join(relative), maximum)?;
            l::blob(&mut canonical, relative.as_bytes())?;
            canonical.extend(p::hash(&raw, &metrics));
            if relative == "control-0" {
                l::need(raw == copies.last().ok_or(Error::Denied)?.1)?;
            }
            if relative == "intent-0" {
                l::need(raw == intent)?;
                let original = checked(w::Intent::parse_for_capacity(&raw, pair.capacity))?;
                l::need(
                    checked(checked(original.finish(tx.statement.intents))?.encode())? == statement,
                )?;
            }
        }
        l::need(p::hash(&canonical, &metrics) == binding.discovery_hash)?;
        Some(prior)
    } else {
        None
    };
    if let (Some(prior), Some(binding)) = (&original_inventory, &plan.complete) {
        original_files_unchanged(prior, &files, root, &binding.discovery, plan.manifest_hash)?;
    }
    l::need(inventory.len() <= 16384)?;
    // Keep the original authenticated inventory byte-for-byte. A failed
    // native-2 is additional retained DATA, independently validated below;
    // it is not added to the committed history or original manifest.
    let candidate_present = retained_directory_entries(
        &root.join("send"),
        if plan.selected4.is_some() {
            8 + MAX_SELECTED_DISCOVERIES
        } else if plan.selected3.is_some() {
            6
        } else {
            4
        },
    )?
    .contains(&std::ffi::OsString::from("native-2"));
    let native2 = if complete && candidate_present {
        Some(inspect_native(
            root,
            pair,
            &tx.statement,
            senders,
            2,
            plan.selected2.as_ref(),
            plan.selected2.is_some() || plan.selected3.is_some() || plan.selected4.is_some(),
        )?)
    } else {
        None
    };
    l::need(
        plan.selected2.is_none() && plan.selected3.is_none() && plan.selected4.is_none()
            || native2.is_some(),
    )?;
    let native3 = if plan.selected3.is_some() || plan.selected4.is_some() {
        let previous = native2.as_ref().ok_or(Error::Denied)?;
        let candidate = inspect_native(
            root,
            pair,
            &previous.statement,
            senders,
            3,
            plan.selected3.as_ref(),
            true,
        )?;
        selected_history_chain(
            pair,
            &[
                &committed,
                previous.committed.as_deref().ok_or(Error::Denied)?,
                candidate.committed.as_deref().ok_or(Error::Denied)?,
            ],
        )?;
        Some(candidate)
    } else {
        None
    };
    let native4 = if let Some(selected) = &plan.selected4 {
        let previous = native3.as_ref().ok_or(Error::Denied)?;
        let candidate = inspect_native(
            root,
            pair,
            &previous.statement,
            senders,
            4,
            Some(selected),
            true,
        )?;
        selected_history_chain(
            pair,
            &[
                &committed,
                native2
                    .as_ref()
                    .and_then(|candidate| candidate.committed.as_deref())
                    .ok_or(Error::Denied)?,
                previous.committed.as_deref().ok_or(Error::Denied)?,
                candidate.committed.as_deref().ok_or(Error::Denied)?,
            ],
        )?;
        Some(candidate)
    } else {
        None
    };
    let fragment = if let Some(candidate) = &native3 {
        let original_discovery = &plan.complete.as_ref().ok_or(Error::Denied)?.discovery;
        let layout = if native4.is_some() {
            selected4_layout(root)?
        } else {
            selected3_layout(root, true)?
        };
        let fragment = layout
            .discoveries
            .iter()
            .find(|path| *path != original_discovery && fragment_layout(path).is_ok())
            .ok_or(Error::Denied)?
            .clone();
        let previous = native2.as_ref().ok_or(Error::Denied)?;
        files.extend(inspect_fragment(
            root,
            pair,
            &fragment,
            [
                (
                    &tx.statement,
                    copies.last().ok_or(Error::Denied)?.1.as_slice(),
                ),
                (
                    &previous.statement,
                    previous.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                ),
                (
                    &candidate.statement,
                    candidate.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                ),
            ],
        )?);
        Some(fragment)
    } else {
        None
    };
    let completed_discovery = if let Some(fourth) = &native4 {
        let original_discovery = &plan.complete.as_ref().ok_or(Error::Denied)?.discovery;
        let layout = selected4_layout(root)?;
        let directory = layout
            .discoveries
            .iter()
            .find(|path| {
                *path != original_discovery
                    && Some(*path) != fragment.as_ref()
                    && completed_discovery_layout(path).is_ok()
            })
            .ok_or(Error::Denied)?
            .clone();
        let second = native2.as_ref().ok_or(Error::Denied)?;
        let third = native3.as_ref().ok_or(Error::Denied)?;
        files.extend(inspect_completed_discovery(
            root,
            pair,
            &directory,
            [
                (
                    &tx.statement,
                    copies.last().ok_or(Error::Denied)?.1.as_slice(),
                ),
                (
                    &second.statement,
                    second.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                ),
                (
                    &third.statement,
                    third.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                ),
                (
                    &fourth.statement,
                    fourth.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                ),
            ],
        )?);
        Some(directory)
    } else {
        None
    };
    let mut suffix = Vec::new();
    let mut pending_suffix = None;
    let mut suffix_discoveries = Vec::new();
    if let Some(fourth) = &native4 {
        let (layout, serial) = selected4_work_layout(root)?;
        let prefix = [
            committed.as_slice(),
            native2
                .as_ref()
                .and_then(|candidate| candidate.committed.as_deref())
                .ok_or(Error::Denied)?,
            native3
                .as_ref()
                .and_then(|candidate| candidate.committed.as_deref())
                .ok_or(Error::Denied)?,
            fourth.committed.as_deref().ok_or(Error::Denied)?,
        ];
        let committed_serial = if serial > 4
            && !root
                .join(format!("send/native-{serial}/committed"))
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?
        {
            serial - 1
        } else {
            serial
        };
        suffix = inspect_committed_suffix(root, pair, senders, &prefix, committed_serial)?;
        if committed_serial != serial {
            let previous = suffix.last().unwrap_or(fourth);
            pending_suffix = Some(inspect_native(
                root,
                pair,
                &previous.statement,
                senders,
                serial as u8,
                None,
                false,
            )?);
        }
        let candidates = native2
            .iter()
            .chain(native3.iter())
            .chain(native4.iter())
            .chain(suffix.iter())
            .chain(pending_suffix.iter())
            .collect::<Vec<_>>();
        let mut controls = vec![(
            &tx.statement,
            copies.last().ok_or(Error::Denied)?.1.as_slice(),
        )];
        for candidate in &candidates {
            controls.push((
                &candidate.statement,
                candidate.copies.last().ok_or(Error::Denied)?.1.as_slice(),
            ));
        }
        let original_discovery = &plan.complete.as_ref().ok_or(Error::Denied)?.discovery;
        for directory in layout.discoveries {
            if &directory == original_discovery
                || Some(&directory) == fragment.as_ref()
                || Some(&directory) == completed_discovery.as_ref()
            {
                continue;
            }
            // A failed ordinary observation is retained DATA, not authority.
            // Match its exact controls against an authenticated retained prefix;
            // optional partial diagnostics never become a successful child exit.
            let width = discovery_prefix_width(&directory, &controls)?;
            files.extend(inspect_partial_discovery(
                root,
                pair,
                &directory,
                &controls[..width],
            )?);
            let shape = partial_discovery_shape(&directory, width)?;
            suffix_discoveries.push((directory, width, shape));
        }
    }
    if let Some(binding) = &plan.gated5 {
        // Exactly selected5, optionally the UNCOMMITTED candidate6. A newly
        // written intent cannot excuse provider-committed/local-parent state.
        l::need(suffix.len() == 1)?;
        let fifth = suffix.first().ok_or(Error::Denied)?;
        let metrics = Metrics::default();
        let statement = checked(fifth.statement.encode())?;
        let committed = fifth.committed.as_deref().ok_or(Error::Denied)?;
        l::need(
            [
                statement.as_slice(),
                &fifth.descriptor,
                &fifth.archive,
                committed,
            ]
            .iter()
            .zip(binding.selected)
            .all(|(raw, hash)| p::hash(raw, &metrics) == hash),
        )?;
        match (&binding.pending, &pending_suffix) {
            (None, None) => {}
            (Some(hashes), Some(sixth)) => {
                l::need(sixth.committed.is_none() && sixth.statement.native.command_kind == 2)?;
                let statement = checked(sixth.statement.encode())?;
                l::need(
                    [statement.as_slice(), &sixth.descriptor, &sixth.archive]
                        .iter()
                        .zip(hashes)
                        .all(|(raw, hash)| p::hash(raw, &metrics) == *hash),
                )?;
            }
            _ => return Err(Error::Denied),
        }
    }
    if let Some(binding) = &plan.gated6 {
        check_gated6_selection(binding, &suffix, pending_suffix.as_ref())?;
    }
    Ok(Cache {
        manifest,
        inventory,
        delivery,
        native,
        copies,
        committed,
        pending_set,
        files,
        upload_dispatched: false,
        complete,
        probe: None,
        repeat_discovery_started: false,
        native2,
        native2_resumed: false,
        selected2: plan.selected2.is_some(),
        native3,
        native4,
        suffix,
        pending_suffix,
        suffix_discoveries,
        fragment,
        completed_discovery,
        gated5: plan.gated5.is_some(),
        gated6: plan.gated6.is_some(),
    })
}

// Called only after inspect_native and selected_history_chain authenticate all
// native1..6 ancestry and native7's original owner bytes, slots and receipts.
fn check_gated6_selection(
    binding: &Gated6Plan,
    suffix: &[RetainedNative2],
    pending: Option<&RetainedNative2>,
) -> Result<()> {
    l::need(suffix.len() == 2)?;
    let sixth = suffix.last().ok_or(Error::Denied)?;
    let seventh = pending.ok_or(Error::Denied)?;
    l::need(
        sixth.statement.native.command_kind == 2
            && seventh.statement.native.command_kind == 1
            && seventh.committed.is_none(),
    )?;
    let metrics = Metrics::default();
    let selected_statement = checked(sixth.statement.encode())?;
    let pending_statement = checked(seventh.statement.encode())?;
    l::need(
        [
            selected_statement.as_slice(),
            &sixth.descriptor,
            &sixth.archive,
            sixth.committed.as_deref().ok_or(Error::Denied)?,
        ]
        .iter()
        .zip(binding.selected)
        .all(|(raw, hash)| p::hash(raw, &metrics) == hash)
            && [
                pending_statement.as_slice(),
                &seventh.descriptor,
                &seventh.archive,
            ]
            .iter()
            .zip(binding.pending)
            .all(|(raw, hash)| p::hash(raw, &metrics) == hash),
    )
}

// Role36 calls this only after the selected4 inspector authenticated the full
// committed native1..7 ancestry. It admits no prospective publication or retry.
fn check_completed_tail7_selection(
    hashes: &[p::Id; 4],
    suffix: &[RetainedNative2],
    pending: Option<&RetainedNative2>,
) -> Result<()> {
    l::need(suffix.len() == 3 && pending.is_none())?;
    let seventh = suffix.last().ok_or(Error::Denied)?;
    l::need(seventh.statement.native.command_kind == 1)?;
    let statement = checked(seventh.statement.encode())?;
    let committed = seventh.committed.as_deref().ok_or(Error::Denied)?;
    let metrics = Metrics::default();
    l::need(
        [
            statement.as_slice(),
            &seventh.descriptor,
            &seventh.archive,
            committed,
        ]
        .iter()
        .zip(hashes)
        .all(|(raw, hash)| p::hash(raw, &metrics) == *hash),
    )
}

// The caller supplies the already authenticated/pinned native1..4 prefix.
// All later retained obligations must be present, committed and chained; no
// CURRENT lookup, retry, owner invocation or DATA mutation occurs here.
fn inspect_committed_suffix(
    root: &Path,
    pair: &w::Pair,
    senders: [&Service; 2],
    prefix: &[&[u8]],
    serial: usize,
) -> Result<Vec<RetainedNative2>> {
    l::need(prefix.len() == 4 && (4..=7).contains(&serial))?;
    selected_history_chain(pair, prefix)?;
    let mut previous = v::Transaction::parse(prefix[3], pair)?.statement;
    let mut suffix = Vec::new();
    for ordinal in 5..=serial {
        let candidate = inspect_native(root, pair, &previous, senders, ordinal as u8, None, true)?;
        previous = candidate.statement.clone();
        suffix.push(candidate);
    }
    let mut chain = prefix.to_vec();
    for candidate in &suffix {
        chain.push(candidate.committed.as_deref().ok_or(Error::Denied)?);
    }
    selected_history_chain(pair, &chain)?;
    Ok(suffix)
}

#[cfg(test)]
fn selected4_fixture_fence_binding(previous: &w::NativeBinding, fence: &w::NativeBinding) -> bool {
    // Driver::draft(FENCE) changes only this ancestry edge. The selected head,
    // private/public roots, command and archive binding remain exact.
    let mut expected = previous.clone();
    expected.parent = expected.head;
    *fence == expected
}

impl Driver {
    #[cfg(test)]
    pub(in super::super) fn check_pre_native_selected4_route(&self) -> Result<()> {
        l::need(
            self.sender.pair.capacity == w::Capacity::S18LabV1
                && self.sender.work == Path::new(l::PRIVATE_S23).join("rescue-01/p/send")
                && (4..=7).contains(&self.publication_serial),
        )?;
        let mut raw = Vec::new();
        let mut transactions = Vec::new();
        for serial in 1..=self.publication_serial {
            let bytes = retained_evidence_file(
                &self.sender.work.join(format!("native-{serial}/committed")),
                self.sender.pair.capacity.max_body(),
                None,
            )?
            .to_vec();
            let transaction = v::Transaction::parse(&bytes, &self.sender.pair)?;
            selected2_certificate(&self.sender.pair, &transaction.statement, &bytes)?;
            raw.push(bytes);
            transactions.push(transaction);
        }
        let prefix = raw[..4].iter().map(Vec::as_slice).collect::<Vec<_>>();
        selected_history_chain(&self.sender.pair, &prefix)?;
        for consecutive in transactions[3..].windows(2) {
            let previous = &consecutive[0].statement;
            let next = &consecutive[1].statement;
            if previous.generation == next.generation && previous.session == next.session {
                native_suffix_chain(&self.sender.pair, previous, next)?;
            } else {
                // The cold fixture uses the genuine original-only FENCE. Its
                // signed transition authorizes the next epoch; the retained
                // live completion path never admits a FENCE this way.
                let fence = v::Transaction::parse(
                    &retained_evidence_file(
                        &self.sender.work.join("fence/committed"),
                        self.sender.pair.capacity.max_body(),
                        None,
                    )?,
                    &self.sender.pair,
                )?;
                certificate(&self.sender.pair, &fence)?;
                l::need(
                    fence.statement.kind == w::FENCE
                        && selected4_fixture_fence_binding(
                            &previous.native,
                            &fence.statement.native,
                        )
                        && fence.statement.generation == previous.generation
                        && fence.statement.session == previous.session
                        && previous.generation.checked_add(1) == Some(next.generation)
                        && next.session == fence.statement.next_session,
                )?;
                let mut authorized = previous.clone();
                authorized.generation = next.generation;
                authorized.session = next.session;
                native_suffix_chain(&self.sender.pair, &authorized, next)?;
            }
        }
        let leaf = &transactions.last().ok_or(Error::Denied)?.statement;
        let current = self.sender.current()?;
        certificate(&self.sender.pair, &current)?;
        let (generation, session) = if current.statement.kind == w::FENCE {
            l::need(
                selected4_fixture_fence_binding(&leaf.native, &current.statement.native)
                    && current.statement.generation == leaf.generation
                    && current.statement.session == leaf.session,
            )?;
            (
                current
                    .statement
                    .generation
                    .checked_add(1)
                    .ok_or(Error::Denied)?,
                current.statement.next_session,
            )
        } else {
            l::need(current.statement == *leaf)?;
            (current.statement.generation, current.statement.session)
        };
        for domain in 0..2 {
            let writer = self.sender.services[domain]
                .writer
                .as_ref()
                .ok_or(Error::Denied)?
                .fields();
            l::need(writer.generation == generation && writer.session == session)?;
            let other = v::Transaction::parse(
                &self.sender.call(
                    domain,
                    v::CURRENT,
                    &self.sender.services[domain].read,
                    l::random()?,
                    &[],
                )?,
                &self.sender.pair,
            )?;
            selected2_current(&self.sender.pair, &current, &other, domain)?;
            let (revision, cut) = selected2_floor(&current, domain)?;
            let challenge = l::random()?;
            let observed = v::Observation::parse(
                &self.sender.call(
                    domain,
                    v::OBSERVE,
                    &self.sender.services[domain].read,
                    challenge,
                    &v::observe_body(revision, cut),
                )?,
                &self.sender.pair,
            )?;
            let snapshot = checked(w::Snapshot::verify(
                &observed.snapshot,
                &self.sender.pair,
                challenge,
                domain as u8,
            ))?;
            let fields = snapshot.fields();
            l::need(
                observed.records.is_empty()
                    && fields.generation == generation
                    && fields.session == session
                    && fields.head == current.statement.native.head
                    && fields.publication == checked(current.statement.identity())?
                    && fields.revision == revision
                    && fields.cut == cut
                    && fields.ready
                    && fields.pending == [0; 32],
            )?;
        }
        let fourth = self.sender.work.join("native-4");
        let metrics = Metrics::default();
        let mut pins = [[0; 32]; 4];
        for (index, (name, maximum)) in [
            ("statement", self.sender.pair.capacity.max_statement()),
            ("descriptor", 24576),
            ("archive", 1_300_000),
            ("committed", self.sender.pair.capacity.max_body()),
        ]
        .into_iter()
        .enumerate()
        {
            pins[index] = p::hash(
                &retained_evidence_file(&fourth.join(name), maximum, None)?,
                &metrics,
            );
        }
        pre_native_driver_tests::bind_native4_pins(pins)?;
        Ok(())
    }
    #[cfg(test)]
    pub(in super::super) fn check_pre_native_strict_restart_and_replay(
        &mut self,
        body: &[u8],
        response: &[u8],
    ) -> Result<()> {
        let root = self.sender.work.parent().ok_or(Error::Denied)?;
        l::need((5..=7).contains(&self.publication_serial))?;
        // Every object here is reopened from persisted ordinary publication
        // outputs. No synthetic native binding or cached RetainedNative is used.
        let first = retained_evidence_file(
            &self.sender.work.join("native-1/committed"),
            self.sender.pair.capacity.max_body(),
            None,
        )?
        .to_vec();
        let original = v::Transaction::parse(&first, &self.sender.pair)?;
        selected2_certificate(&self.sender.pair, &original.statement, &first)?;
        let services = [&self.sender.services[0], &self.sender.services[1]];
        let second = inspect_native(
            root,
            &self.sender.pair,
            &original.statement,
            services,
            2,
            None,
            true,
        )?;
        let third = inspect_native(
            root,
            &self.sender.pair,
            &second.statement,
            services,
            3,
            None,
            true,
        )?;
        let pins = Selected2Plan {
            hashes: pre_native_driver_tests::native4_pins()?,
        };
        let fourth = inspect_native(
            root,
            &self.sender.pair,
            &third.statement,
            services,
            4,
            Some(&pins),
            true,
        )?;
        let prefix = [
            first.as_slice(),
            second.committed.as_deref().ok_or(Error::Denied)?,
            third.committed.as_deref().ok_or(Error::Denied)?,
            fourth.committed.as_deref().ok_or(Error::Denied)?,
        ];
        let suffix = inspect_committed_suffix(
            root,
            &self.sender.pair,
            services,
            &prefix,
            self.publication_serial as usize,
        )?;
        l::need(suffix.last().and_then(|native| native.committed.as_deref()) == Some(response))?;
        let catalog_state = |driver: &Driver| -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            for domain in 0..2 {
                let catalog = driver.sender.catalog(domain)?;
                bytes.extend(catalog.count().to_be_bytes());
                bytes.extend(catalog.renewal_count().to_be_bytes());
                for receipt in catalog.objects() {
                    l::blob(&mut bytes, receipt.bytes())?;
                }
                for protected in catalog.retained_sets() {
                    l::blob(&mut bytes, protected.bytes())?;
                }
            }
            Ok(bytes)
        };
        let catalogs = catalog_state(self)?;
        let serial = self.publication_serial;
        let entries =
            retained_directory_entries(&self.sender.work, self.sender.pair.capacity.max_members())?;
        let uploads = self.native_upload.clone();
        let ordinary = self.upload.clone();
        let copies = self.native_copies.clone();
        // Exercise the real selected4 entry with the exact already committed
        // request. Its retained branch must reuse the decision and old funding.
        let replay = self.native_publish_selected4(body)?;
        l::need(
            replay == response
                && self.publication_serial == serial
                && catalog_state(self)? == catalogs
                && retained_directory_entries(
                    &self.sender.work,
                    self.sender.pair.capacity.max_members(),
                )? == entries
                && self.native_copies == copies,
        )?;
        let equal = |left: &Upload, right: &Upload| {
            left.members == right.members
                && left.sets == right.sets
                && left.receipts == right.receipts
        };
        l::need((0..2).all(|domain| equal(&self.native_upload[domain], &uploads[domain])))?;
        match (&self.upload, &ordinary) {
            (Some(left), Some(right)) => {
                l::need((0..4).all(|scope| equal(&left[scope], &right[scope])))?
            }
            (None, None) => (),
            _ => return Err(Error::Denied),
        }
        for retained in [&second, &third, &fourth].into_iter().chain(suffix.iter()) {
            retained.check_frozen()?;
        }
        Ok(())
    }
    pub(in super::super) fn resume_retained_selected_native(
        &mut self,
        binding: &w::NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Option<Result<Vec<u8>>> {
        if self.sender.work != Path::new(l::PRIVATE_S23).join("rescue-01/p/send")
            || self.sender.pair.capacity != w::Capacity::S18LabV1
            || !(4..=7).contains(&self.publication_serial)
        {
            return None;
        }
        for serial in self.publication_serial..=self.publication_serial.saturating_add(1).min(7) {
            if serial < 5 {
                continue;
            }
            let directory = self.sender.work.join(format!("native-{serial}"));
            let saved = match retained_evidence_file(
                &directory.join("statement"),
                self.sender.pair.capacity.max_statement(),
                None,
            ) {
                Ok(raw) => {
                    match w::Statement::parse_for_capacity(&raw, self.sender.pair.capacity) {
                        Ok(statement) => statement,
                        Err(_) => return Some(Err(Error::Denied)),
                    }
                }
                Err(_) if !directory.join("statement").exists() => continue,
                Err(error) => return Some(Err(error)),
            };
            if saved.native.head != binding.head {
                if serial > self.publication_serial {
                    return Some(Err(Error::Denied));
                }
                continue;
            }
            return Some((|| {
                let previous = v::Transaction::parse(
                    &retained_evidence_file(
                        &self
                            .sender
                            .work
                            .join(format!("native-{}/committed", serial - 1)),
                        self.sender.pair.capacity.max_body(),
                        None,
                    )?,
                    &self.sender.pair,
                )?;
                certificate(&self.sender.pair, &previous)?;
                let committed = directory
                    .join("committed")
                    .try_exists()
                    .map_err(|_| Error::StorageUnavailable)?;
                let retained = inspect_native(
                    self.sender.work.parent().ok_or(Error::Denied)?,
                    &self.sender.pair,
                    &previous.statement,
                    [&self.sender.services[0], &self.sender.services[1]],
                    serial as u8,
                    None,
                    committed,
                )?;
                // Incomplete prospective protections resume only through the
                // ordinary exact publication path, never by reconciliation of
                // a merely proposed closure here.
                l::need(retained.protection_complete)?;
                retained.matches(binding, descriptor, archive)?;
                let encoded = if let Some(encoded) = &retained.committed {
                    encoded.clone()
                } else {
                    // Exact reconciliation uses existing funded receipts and
                    // the saved statement; never rewrap, reserve or republish.
                    let transaction = self.sender.reconcile(&retained.statement, false)?;
                    selected2_certificate(
                        &self.sender.pair,
                        &retained.statement,
                        &transaction.encode()?,
                    )?;
                    let encoded = transaction.encode()?;
                    self.sender.stable(&directory.join("committed"), &encoded)?;
                    encoded
                };
                self.record_native_uploads(&retained.upload)?;
                for copy in retained.copies {
                    if !self.native_copies.contains(&copy) {
                        self.native_copies.push(copy);
                    }
                }
                self.publication_serial = serial;
                Ok(encoded)
            })());
        }
        None
    }
}

#[derive(Clone)]
struct RetainedNative2 {
    statement: w::Statement,
    descriptor: Vec<u8>,
    archive: Vec<u8>,
    copies: Vec<(u8, Vec<u8>)>,
    upload: [Upload; 2],
    files: Vec<(PathBuf, usize, p::Id)>,
    committed: Option<Vec<u8>>,
    protection_complete: bool,
}
impl RetainedNative2 {
    fn check_frozen(&self) -> Result<()> {
        let metrics = Metrics::default();
        for (path, maximum, digest) in &self.files {
            l::need(p::hash(&retained_evidence_file(path, *maximum, None)?, &metrics) == *digest)?;
        }
        let directory = self
            .files
            .first()
            .ok_or(Error::Denied)?
            .0
            .parent()
            .ok_or(Error::Denied)?;
        // Prospective native operations additionally retain each signed stage
        // ticket. This is only a bounded local evidence-file limit; signed
        // provider capacities and grants are unchanged.
        let actual = retained_directory_entries(directory, 512)?;
        let mut expected = self
            .files
            .iter()
            .map(|(path, _, _)| {
                path.file_name()
                    .map(std::ffi::OsStr::to_os_string)
                    .ok_or(Error::Denied)
            })
            .collect::<Result<Vec<_>>>()?;
        expected.sort();
        l::need(actual == expected)
    }
    fn matches_publication_body(&self, body: &[u8]) -> Result<()> {
        let mut reader = l::Cursor::new(body);
        let binding = checked(w::NativeBinding::parse(reader.take(201)?))?;
        let descriptor = reader.blob(24576)?;
        let length = u64::from_be_bytes(reader.array()?);
        l::need(length > 0 && length <= 1_300_000)?;
        let archive = reader.take(length as usize)?;
        reader.end()?;
        self.matches(&binding, descriptor, archive)
    }
    fn matches(&self, binding: &w::NativeBinding, descriptor: &[u8], archive: &[u8]) -> Result<()> {
        l::need(
            *binding == self.statement.native
                && descriptor == self.descriptor
                && archive == self.archive,
        )
    }
}
fn native_chain_identity(
    pair: &w::Pair,
    original: &w::Statement,
    candidate: &w::Statement,
) -> Result<()> {
    l::need(
        pair.capacity == w::Capacity::S18LabV1
            && candidate.capacity == pair.capacity
            && original.pair == checked(pair.identity())?
            && candidate.pair == original.pair
            && candidate.kind == w::PUBLISH
            && candidate.generation == original.generation
            && candidate.session == original.session
            && candidate.request != original.request
            && candidate.native.parent == original.native.head
            && candidate.native.head != original.native.head
            && candidate.expected == [[0; 112]; 2]
            && candidate.next_session == [0; 32]
            && candidate.next_grants == [[0; 32]; 2],
    )
}
fn native2_chain(pair: &w::Pair, original: &w::Statement, candidate: &w::Statement) -> Result<()> {
    native_chain_identity(pair, original, candidate)?;
    l::need(
        candidate.native.public_record != original.native.public_record
            && candidate.native.command_kind == 2,
    )
}
fn native_suffix_chain(
    pair: &w::Pair,
    original: &w::Statement,
    candidate: &w::Statement,
) -> Result<()> {
    native_chain_identity(pair, original, candidate)?;
    // OpenedJointHead::prepare_private preserves the selected public record;
    // prepare_joint advances it. Both publish a new rooted private manifest.
    // Publication generation/session belong to the provider writer, not the
    // wallet's independently incremented private generation.
    let same_public = candidate.native.public_record == original.native.public_record;
    l::need(
        candidate.native.private_manifest != original.native.private_manifest
            && match candidate.native.command_kind {
                1 => same_public,
                2 => !same_public,
                _ => false,
            },
    )?;
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend(candidate.native.parent);
    command.extend(candidate.native.private_manifest);
    command.extend(candidate.native.public_record);
    command.push(candidate.native.command_kind);
    l::need(p::hash(&command, &Metrics::default()) == candidate.native.command)
}
fn inspect_native2(
    root: &Path,
    pair: &w::Pair,
    original: &w::Statement,
    senders: [&Service; 2],
    selected: Option<&Selected2Plan>,
) -> Result<RetainedNative2> {
    inspect_native(
        root,
        pair,
        original,
        senders,
        2,
        selected,
        selected.is_some(),
    )
}
fn retained_owner_inputs(root: &Path, pair: &w::Pair) -> Result<(PathBuf, PathBuf)> {
    #[cfg(test)]
    if let Some(inputs) = pre_native_driver_tests::owner_inputs(root, pair)? {
        return Ok(inputs);
    }
    #[cfg(not(test))]
    let _ = pair;
    let original = root
        .parent()
        .ok_or(Error::Denied)?
        .join("originals/owner-1");
    Ok((
        original.join("original"),
        original.join("original-recovery-backend"),
    ))
}

fn inspect_native(
    root: &Path,
    pair: &w::Pair,
    original: &w::Statement,
    senders: [&Service; 2],
    serial: u8,
    selected: Option<&Selected2Plan>,
    committed_required: bool,
) -> Result<RetainedNative2> {
    // Native-4 requires explicit caller pins. Later committed candidates are
    // admitted only through the complete authenticated chain from that ancestor;
    // live CURRENT plus challenged observations independently select its leaf.
    l::need(
        (2..=7).contains(&serial)
            && (serial == 2 || serial >= 5 || committed_required)
            && (serial != 4 || selected.is_some()),
    )?;
    let directory = root.join(format!("send/native-{serial}"));
    pndr_mailbox::private_root(&directory)?;
    // The producer retains the complete proposal before its first deposit. Only
    // that prospectively bound, uncommitted descendant may contain a partial
    // upload; legacy candidates and committed selections remain complete.
    let mut prospective_pending = serial >= 5 && !committed_required;
    if prospective_pending {
        for name in [
            "native-binding",
            "parent-committed",
            "writer-0",
            "writer-1",
            "archive-slot-0",
            "archive-slot-1",
        ] {
            prospective_pending &= directory
                .join(name)
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?;
        }
    }
    let metrics = Metrics::default();
    let mut aliases = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    let mut read = |name: &str, maximum: usize| -> Result<Vec<u8>> {
        let path = directory.join(name);
        let raw = retained_evidence_file(&path, maximum, Some(&mut aliases))?;
        files.push((path, maximum, p::hash(&raw, &metrics)));
        Ok(raw.to_vec())
    };
    let statement = checked(w::Statement::parse_for_capacity(
        &read("statement", pair.capacity.max_statement())?,
        pair.capacity,
    ))?;
    if serial <= 4 {
        native2_chain(pair, original, &statement)?;
    } else {
        native_suffix_chain(pair, original, &statement)?;
    }
    l::need(read("publication-request", 32)? == statement.request)?;
    if directory
        .join("native-binding")
        .try_exists()
        .map_err(|_| Error::StorageUnavailable)?
    {
        l::need(read("native-binding", 201)? == statement.native.encode())?;
    }
    if directory.join("parent-committed").exists() {
        let parent =
            v::Transaction::parse(&read("parent-committed", pair.capacity.max_body())?, pair)?;
        certificate(pair, &parent)?;
        l::need(parent.statement == *original)?;
    }
    for domain in 0..2 {
        if directory.join(format!("writer-{domain}")).exists() {
            let service = senders[domain];
            let raw = read(&format!("writer-{domain}"), j::CAP_LEN12)?;
            let writer = j::Capability12::parse(&raw, &service.enrollment.pin, &metrics)?;
            l::need(
                *writer.fields()
                    == cap_fields(
                        &service.enrollment,
                        j::WRITER,
                        statement.generation,
                        statement.session,
                        writer.fields().grant,
                    ),
            )?;
        }
    }
    let descriptor = read("descriptor", 24576)?;
    let archive = read("archive", 1_300_000)?;
    let committed = if committed_required {
        let committed = read("committed", pair.capacity.max_body())?;
        if let Some(selected) = selected {
            let raw_statement = checked(statement.encode())?;
            l::need(
                [&raw_statement, &descriptor, &archive, &committed]
                    .iter()
                    .zip(selected.hashes)
                    .all(|(bytes, digest)| p::hash(bytes, &metrics) == digest),
            )?;
        }
        selected2_certificate(pair, &statement, &committed)?;
        Some(committed)
    } else {
        None
    };
    l::need(
        !descriptor.is_empty()
            && !archive.is_empty()
            && read("restored-descriptor", 24576)? == descriptor
            && read("restored-archive", 1_300_000)? == archive
            && archive.len() as u64 == statement.native.archive_length
            && p::hash(&archive, &metrics) == statement.native.archive_digest,
    )?;
    let capsule = read("capsule", 5623)?;
    let stream = read("stream", 1_500_000)?;
    let control = read("control", control_bytes(pair.capacity) as usize)?;
    l::need(!capsule.is_empty() && !stream.is_empty() && !control.is_empty())?;
    let mut copies = vec![(0, capsule)];
    copies.extend(stream.chunks(65536).map(|bytes| (1, bytes.to_vec())));
    copies.push((2, control));
    let intent = read("intent", pair.capacity.max_statement())?;
    l::need(
        read("control-restored", pair.capacity.max_statement())? == intent
            && checked(
                checked(w::Intent::parse_for_capacity(&intent, pair.capacity))?
                    .finish(statement.intents),
            )? == statement,
    )?;
    // Retain and validate all four existing owner outcomes and their exact
    // original-only request paths. No owner process is started on this path.
    let (original_input, backend_input) = retained_owner_inputs(root, pair)?;
    for (role, names) in [
        (2u8, vec!["descriptor", "archive", "capsule", "stream"]),
        (
            3,
            vec![
                "capsule",
                "stream",
                "restored-archive",
                "restored-descriptor",
            ],
        ),
        (4, vec!["intent", "control"]),
        (5, vec!["control", "control-restored"]),
    ] {
        let mut expected = b"PNDRS17A\x02".to_vec();
        expected.push(role);
        path_blob(&mut expected, &original_input)?;
        path_blob(&mut expected, &backend_input)?;
        for name in names {
            path_blob(&mut expected, &directory.join(name))?;
        }
        l::need(
            read(&format!("owner-{role}.request"), 8192)? == expected
                && read(&format!("owner-{role}.stdout"), 128)?
                    == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes()
                && read(&format!("owner-{role}.stderr"), 0)?.is_empty(),
        )?;
        child_exit_success(&read(&format!("owner-{role}.exit"), 32)?)?;
    }
    let mut upload = [empty(), empty()];
    let mut protection_complete = true;
    let mut ids = std::collections::BTreeSet::new();
    for domain in 0..2 {
        let service = senders[domain];
        let mut slot = None;
        let saved_slot = if prospective_pending {
            let raw = read(&format!("archive-slot-{domain}"), 1)?;
            l::need(raw.len() == 1 && raw[0] < 2)?;
            Some(usize::from(raw[0]))
        } else {
            None
        };
        let mut proposed_members = Vec::new();
        let mut retained_members = Vec::new();
        let mut missing_receipt = false;
        for (index, (_, bytes)) in copies.iter().enumerate() {
            let ordinal = if index + 1 == copies.len() {
                127
            } else {
                index
            };
            let request: p::Id = read(&format!("request-{domain}-{ordinal:02}"), 32)?
                .try_into()
                .map_err(|_| Error::Denied)?;
            l::need(
                ids.insert(request)
                    && read(&format!("admission-{domain}-{ordinal:02}"), 8)?
                        == 100u64.to_be_bytes(),
            )?;
            let receipt_name = format!("receipt-{domain}-{ordinal:02}");
            let receipt = if prospective_pending && !present(&directory.join(&receipt_name))? {
                protection_complete = false;
                None
            } else {
                let receipt = p::Receipt::verify(
                    &read(&receipt_name, p::RECEIPT_LEN)?,
                    service.catalog.pin(),
                    service.catalog.namespace(),
                    &request,
                    &metrics,
                )?;
                receipt.verify_bytes(bytes, &metrics)?;
                Some(receipt)
            };
            let selected = if ordinal == 127 {
                2
            } else if let Some(receipt) = &receipt {
                let fields = receipt.fields();
                let selected = (0..2)
                    .find(|i| fields.put_grant == service.puts[*i].grant().id)
                    .ok_or(Error::Denied)?;
                l::need(slot.is_none_or(|old| old == selected))?;
                slot = Some(selected);
                selected
            } else {
                saved_slot.ok_or(Error::Denied)?
            };
            let proposed = a::Association {
                object: request,
                length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
                digest: p::hash(bytes, &metrics),
                grant: service.puts[selected].grant().id,
                generation: 1,
                request,
            };
            if let Some(receipt) = &receipt {
                // Deposits are sequential. Do not compress a hole in retained
                // receipts into the ciphertext-prefix ordering used by discovery.
                l::need(!missing_receipt)?;
                l::need(a::Association::from_receipt(receipt) == proposed)?;
                upload[domain].members.push(proposed.clone());
            } else {
                missing_receipt = true;
            }
            retained_members.push(receipt.is_some());
            proposed_members.push(proposed.clone());
            if present(&directory.join(format!("dispatch-{domain}-{ordinal:02}")))? {
                l::need(read(&format!("dispatch-{domain}-{ordinal:02}"), 32)? == request)?;
            }
            if present(&directory.join(format!("ticket-{domain}-{ordinal:02}")))? {
                let stage = service
                    .funded
                    .iter()
                    .find(|permission| {
                        permission.fields().right == 1
                            && permission.fields().grant == service.puts[selected].grant().id
                    })
                    .ok_or(Error::Denied)?;
                let ticket_fields = a::TicketFields {
                    namespace: *service.catalog.namespace(),
                    account: *service.catalog.account(),
                    policy: *service.catalog.policy(),
                    stage: stage.fields().grant,
                    request,
                    object: request,
                    digest: proposed.digest,
                    generation: 1,
                    length: proposed.length,
                    admitted_at: 100,
                    expires: 140,
                };
                a::Ticket::verify(
                    &read(&format!("ticket-{domain}-{ordinal:02}"), a::TICKET_LEN)?,
                    service.catalog.pin(),
                    &ticket_fields,
                    &metrics,
                )?;
            }
        }
        let slot_path = directory.join(format!("archive-slot-{domain}"));
        if let Some(saved) = saved_slot {
            l::need(slot.is_none_or(|actual| actual == saved))?;
            slot = Some(saved);
        } else if present(&slot_path)? {
            l::need(
                read(&format!("archive-slot-{domain}"), 1)?
                    == vec![slot.ok_or(Error::Denied)? as u8],
            )?;
        }
        let batches = (copies.len() - 1).div_ceil(8);
        let mut proposed_sets = Vec::new();
        for batch in (0..batches).chain(std::iter::once(127)) {
            let selected = if batch == 127 {
                2
            } else {
                slot.ok_or(Error::Denied)?
            };
            let sponsor = service
                .funded
                .iter()
                .find(|p| {
                    p.fields().right == 2 && p.fields().stage == service.puts[selected].grant().id
                })
                .ok_or(Error::Denied)?;
            let request: p::Id = read(&format!("set-{domain}-{batch}"), 32)?
                .try_into()
                .map_err(|_| Error::Denied)?;
            l::need(
                ids.insert(request)
                    && read(&format!("set-time-{domain}-{batch}"), 8)? == 100u64.to_be_bytes(),
            )?;
            let mut members = if batch == 127 {
                vec![proposed_members.last().ok_or(Error::Denied)?.clone()]
            } else {
                proposed_members[batch * 8..((batch + 1) * 8).min(copies.len() - 1)].to_vec()
            };
            members.sort_by_key(|member| member.object);
            let units = a::set_units(&members)?;
            let fields = a::ProtectedFields {
                namespace: *service.catalog.namespace(),
                account: *service.catalog.account(),
                policy: *service.catalog.policy(),
                original_grant: sponsor.fields().grant,
                original_request: request,
                operation_grant: sponsor.fields().grant,
                operation_request: request,
                previous: [0; 32],
                generation: 1,
                admitted_at: 100,
                recorded_at: 100,
                until: 180,
                charge: a::cost(units, 100, 180)?,
                units,
                step: 0,
                members,
            };
            let expected_name = format!("expected-{domain}-{batch}");
            let expected_present = present(&directory.join(&expected_name))?;
            let expected = fields.expected_body(service.catalog.pin())?;
            if expected_present || !prospective_pending {
                l::need(read(&expected_name, a::MAX_PROTECTED)? == expected)?;
            }
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&fields.original_grant);
            reference[32..].copy_from_slice(&request);
            proposed_sets.push(reference);
            let protection = format!("protected-{domain}-{batch}");
            if prospective_pending && !present(&directory.join(&protection))? {
                protection_complete = false;
                continue;
            }
            // A signed protection follows all of its deposits in the producer.
            // Proposed members never stand in for missing signed receipts.
            l::need(
                expected_present
                    && if batch == 127 {
                        *retained_members.last().ok_or(Error::Denied)?
                    } else {
                        retained_members[batch * 8..((batch + 1) * 8).min(copies.len() - 1)]
                            .iter()
                            .all(|present| *present)
                    },
            )?;
            let raw = read(&protection, a::MAX_PROTECTED)?;
            a::Protected::verify(&raw, service.catalog.pin(), &fields, &metrics)?
                .current_at(100)?;
            upload[domain].sets.push(reference);
            upload[domain].receipts.push((expected, raw));
        }
        // The saved statement is an exact proposal, not a COMMIT. Authenticate
        // every planned reference without adding absent protection to the
        // retained catalog/committed-obligation inventory.
        let proposed = Upload {
            members: proposed_members,
            sets: proposed_sets,
            receipts: vec![],
        };
        native2_closure(
            &original.closure[domain],
            &statement.closure[domain],
            statement.intents[domain],
            &proposed,
            pair.capacity,
        )?;
    }
    drop(read);
    let retained = RetainedNative2 {
        statement,
        descriptor,
        archive,
        copies,
        upload,
        files,
        committed,
        protection_complete,
    };
    retained.check_frozen()?;
    Ok(retained)
}
fn native2_closure(
    old: &w::Closure,
    proposed: &w::Closure,
    intent: [u8; 140],
    upload: &Upload,
    capacity: w::Capacity,
) -> Result<()> {
    let mut members = old.members.clone();
    members.extend(upload.members.iter().map(encode_association));
    let mut sets = old.sets.clone();
    sets.extend(upload.sets.clone());
    let unique_members = members.iter().collect::<std::collections::BTreeSet<_>>();
    let unique_sets = sets.iter().collect::<std::collections::BTreeSet<_>>();
    l::need(
        capacity == w::Capacity::S18LabV1
            && !upload.members.is_empty()
            && members.len() <= capacity.max_members()
            && sets.len() <= capacity.max_sets()
            && unique_members.len() == members.len()
            && unique_sets.len() == sets.len()
            && proposed.members == members
            && proposed.sets == sets
            && proposed.root == encode_association(&upload.members[0])
            && intent == encode_association(upload.members.last().ok_or(Error::Denied)?),
    )
}

fn selected2_certificate(
    pair: &w::Pair,
    statement: &w::Statement,
    raw: &[u8],
) -> Result<v::Transaction> {
    let transaction = v::Transaction::parse(raw, pair)?;
    let verified = certificate(pair, &transaction)?;
    l::need(
        checked(transaction.statement.encode())? == checked(statement.encode())?
            && transaction.records.len() == 5
            && transaction
                .records
                .iter()
                .zip(verified.records())
                .all(|(actual, expected)| actual.bytes() == expected.bytes()),
    )?;
    Ok(transaction)
}
fn selected2_current(
    pair: &w::Pair,
    expected: &v::Transaction,
    current: &v::Transaction,
    domain: usize,
) -> Result<()> {
    // A returns its complete settlement. B legitimately retains the resolved
    // four-record prefix until ordinary discovery retains A's settlement.
    // No admission mutation is needed or allowed to manufacture a fifth row.
    l::need(
        domain < 2
            && expected.records.len() == 5
            && checked(current.statement.encode())? == checked(expected.statement.encode())?
            && (current.records.len() == 5 || domain == 1 && current.records.len() == 4),
    )?;
    for (index, record) in current.records.iter().enumerate() {
        let parsed = checked(w::Record::parse(record.bytes(), pair))?;
        l::need(parsed.bytes() == expected.records[index].bytes())?;
    }
    Ok(())
}
fn selected2_floor(expected: &v::Transaction, domain: usize) -> Result<(u64, p::Id)> {
    let record = expected
        .records
        .iter()
        .filter(|record| record.fields().domain as usize == domain)
        .max_by_key(|record| record.fields().revision)
        .ok_or(Error::Denied)?;
    Ok((record.fields().revision, record.identity()))
}
fn selected2_observation(
    pair: &w::Pair,
    expected: &v::Transaction,
    domain: usize,
    challenge: p::Id,
    observation: &v::Observation,
) -> Result<()> {
    l::need(domain < 2 && observation.records.len() <= w::MAX_TRANSACTIONS * 3)?;
    let snapshot = checked(w::Snapshot::verify(
        &observation.snapshot,
        pair,
        challenge,
        domain as u8,
    ))?;
    let fields = snapshot.fields();
    let statement = &expected.statement;
    l::need(
        fields.generation == statement.generation
            && fields.session == statement.session
            && fields.head == statement.native.head
            && fields.publication == checked(statement.identity())?
            && fields.ready
            && fields.pending == [0; 32],
    )?;
    let (mut revision, mut cut) = selected2_floor(expected, domain)?;
    for record in &observation.records {
        let record = checked(w::Record::parse(record.bytes(), pair))?;
        let fields = record.fields();
        l::need(
            fields.domain as usize == domain
                && fields.previous == cut
                && revision.checked_add(1) == Some(fields.revision),
        )?;
        revision = fields.revision;
        cut = record.identity();
    }
    l::need(fields.revision == revision && fields.cut == cut)
}

pub(super) fn resume_native2(
    driver: &mut Driver,
    binding: &w::NativeBinding,
    descriptor: &[u8],
    archive: &[u8],
) -> Result<Vec<u8>> {
    let root = driver.sender.work.parent().ok_or(Error::Denied)?;
    selected_root(root)?;
    l::need(
        driver.publication_serial == 1
            && driver.upload.is_some()
            && retained_evidence_file(&root.parent().ok_or(Error::Denied)?.join("clock"), 8, None)?
                .as_slice()
                == 100u64.to_be_bytes(),
    )?;
    let original = v::Transaction::parse(
        &retained_evidence_file(
            &driver.sender.work.join("native-1/committed"),
            driver.sender.pair.capacity.max_body(),
            None,
        )?,
        &driver.sender.pair,
    )?;
    certificate(&driver.sender.pair, &original)?;
    let retained = inspect_native2(
        root,
        &driver.sender.pair,
        &original.statement,
        [&driver.sender.services[0], &driver.sender.services[1]],
        None,
    )?;
    retained.matches(binding, descriptor, archive)?;
    for domain in 0..2 {
        l::need(
            driver.native_upload[domain]
                .members
                .iter()
                .map(encode_association)
                .collect::<Vec<_>>()
                == retained.statement.closure[domain].members
                && driver.native_upload[domain].sets == retained.statement.closure[domain].sets,
        )?;
        let current = v::Transaction::parse(
            &driver.sender.call(
                domain,
                v::CURRENT,
                &driver.sender.services[domain].read,
                l::random()?,
                &[],
            )?,
            &driver.sender.pair,
        )?;
        certificate(&driver.sender.pair, &current)?;
        l::need(checked(current.statement.encode())? == checked(original.statement.encode())?)?;
    }
    retained.check_frozen()?;
    let transaction = driver.sender.reconcile(&retained.statement, false)?;
    certificate(&driver.sender.pair, &transaction)?;
    let encoded = transaction.encode()?;
    l::write(&driver.sender.work.join("native-2/committed"), &encoded)?;
    driver.publication_serial = 2;
    Ok(encoded)
}

fn original_inventory_path() -> PathBuf {
    Path::new(l::PRIVATE_S23).join("rescue-01/control/rescue-provider-retained-01/inventory.bin")
}
fn discovery_leaves(capacity: w::Capacity) -> [(&'static str, usize); 6] {
    [
        ("control-0", 65536),
        ("intent-0", capacity.max_statement()),
        ("owner-0/owner-5.request", 4026),
        ("owner-0/owner-5.stdout", 4096),
        ("owner-0/owner-5.stderr", 0),
        ("owner-0/owner-5.exit", 32),
    ]
}
fn original_files_unchanged(
    prior: &[u8],
    files: &[(PathBuf, usize, p::Id)],
    root: &Path,
    discovery: &Path,
    manifest_hash: p::Id,
) -> Result<()> {
    let mut reader = l::Cursor::new(prior);
    reader.tag(b"PNDRS23CACHE\x01")?;
    l::need(reader.array::<32>()? == manifest_hash)?;
    let mut old = std::collections::BTreeMap::new();
    while reader.end().is_err() {
        l::need(old.len() < 128)?;
        let path = reader.path()?;
        let digest: p::Id = reader.array()?;
        l::need(old.insert(path, digest).is_none())?;
    }
    let additions = [
        root.join("send/admitted-delivery/expected-1-0"),
        root.join("send/admitted-delivery/protected-1-0"),
        root.join("send/native-1/intent"),
        original_inventory_path(),
    ];
    let expected = files
        .iter()
        .filter(|(path, _, _)| !additions.contains(path) && !path.starts_with(discovery))
        .map(|(path, _, digest)| (path.clone(), *digest))
        .collect::<std::collections::BTreeMap<_, _>>();
    l::need(old == expected)
}

fn exact_inventory(
    prefix: &c::VerifiedCatalogPrefix,
    delivery: &Upload,
    native: Option<&Upload>,
    pending: Option<[u8; 64]>,
) -> Result<()> {
    let mut members = delivery
        .members
        .iter()
        .map(encode_association)
        .collect::<Vec<_>>();
    let mut protected = delivery
        .receipts
        .iter()
        .map(|(_, raw)| raw.as_slice())
        .collect::<Vec<_>>();
    if let Some(native) = native {
        members.extend(native.members.iter().map(encode_association));
        protected.extend(native.receipts.iter().map(|(_, raw)| raw.as_slice()));
    }
    let actual = prefix
        .objects()
        .iter()
        .map(|receipt| encode_association(&a::Association::from_receipt(receipt)))
        .collect::<Vec<_>>();
    match_inventory(
        actual,
        prefix
            .retained_sets()
            .iter()
            .map(|saved| saved.bytes())
            .collect(),
        members,
        protected,
    )?;
    for saved in prefix.retained_sets() {
        if let Some(pending) = pending {
            l::need(
                saved.fields().original_grant != pending[..32]
                    || saved.fields().original_request != pending[32..],
            )?;
        }
    }
    Ok(())
}

fn match_inventory(
    mut actual: Vec<[u8; 140]>,
    actual_sets: Vec<&[u8]>,
    mut expected: Vec<[u8; 140]>,
    expected_sets: Vec<&[u8]>,
) -> Result<()> {
    actual.sort();
    expected.sort();
    l::need(
        actual == expected
            && expected.windows(2).all(|w| w[0] != w[1])
            && actual_sets.len() == expected_sets.len(),
    )?;
    for saved in actual_sets {
        l::need(expected_sets.iter().filter(|raw| **raw == saved).count() == 1)?;
    }
    Ok(())
}

struct Observation {
    objects: usize,
    bytes: usize,
    providers: [Vec<([u8; 140], Vec<u8>)>; 2],
    ordinary_uploads: Option<[Upload; 4]>,
}
impl Observation {
    // Replace cached concatenation with the exact ordinary discovery order.
    // The shared mapper consumed these already verified prefixes in the same
    // read-only gate, so no second catalog or object request is needed.
    fn hydrate_ordinary_uploads(
        &self,
        delivery: &mut Option<[Upload; 4]>,
        native: &mut [Upload; 2],
    ) -> Result<()> {
        *delivery = Some(self.ordinary_uploads.as_ref().ok_or(Error::Denied)?.clone());
        *native = std::array::from_fn(|_| empty());
        Ok(())
    }
}
fn readonly_gate(
    sender: &Coordinator,
    recipient: &RecipientDelivery,
    cache: &Cache,
    evidence: &Path,
) -> Result<(usize, usize)> {
    readonly_snapshot(sender, recipient, cache, evidence)
        .map(|observed| (observed.objects, observed.bytes))
}
fn readonly_snapshot(
    sender: &Coordinator,
    recipient: &RecipientDelivery,
    cache: &Cache,
    evidence: &Path,
) -> Result<Observation> {
    cache.check_frozen(sender.work.parent().ok_or(Error::Denied)?)?;
    let transaction = v::Transaction::parse(cache.current()?, &sender.pair)?;
    certificate(&sender.pair, &transaction)?;
    let mut objects = 0;
    let mut bytes_read = 0;
    let mut providers = [vec![], vec![]];
    let native = cache.native_union();
    let copies = cache.copies_union();
    let mut ordinary_uploads = cache
        .native4
        .as_ref()
        .map(|_| std::array::from_fn(|_| empty()));
    let ordinary_now = if ordinary_uploads.is_some() {
        Some(sender.now()?)
    } else {
        None
    };
    for domain in 0..2 {
        let raw = sender.call(
            domain,
            v::CURRENT,
            &sender.services[domain].read,
            l::random()?,
            &[],
        )?;
        l::write(&evidence.join(format!("current-{domain}.raw")), &raw)?;
        let current = v::Transaction::parse(&raw, &sender.pair)?;
        if cache.selected2 || cache.native3.is_some() || cache.native4.is_some() {
            selected2_current(&sender.pair, &transaction, &current, domain)?;
            let (revision, cut) = selected2_floor(&transaction, domain)?;
            let challenge = l::random()?;
            let raw = sender.call(
                domain,
                v::OBSERVE,
                &sender.services[domain].read,
                challenge,
                &v::observe_body(revision, cut),
            )?;
            l::write(
                &evidence.join(format!("selected2-observation-{domain}.raw")),
                &raw,
            )?;
            let observed = v::Observation::parse(&raw, &sender.pair)?;
            selected2_observation(&sender.pair, &transaction, domain, challenge, &observed)?;
        } else if cache.complete {
            certificate(&sender.pair, &current)?;
        }
        l::need(
            checked(current.statement.encode())? == checked(transaction.statement.encode())?
                && !current.records.is_empty()
                && current.records.iter().any(|r| {
                    matches!(
                        r.fields().phase,
                        w::COMMIT | w::SETTLED_COMMIT | w::RESOLVED_COMMIT
                    )
                }),
        )?;
        for record in &current.records {
            l::need(
                transaction
                    .records
                    .iter()
                    .any(|original| original.bytes() == record.bytes()),
            )?;
        }
        for scope in 0..2 {
            let prefix = if scope == 0 {
                recipient.catalog(domain)?
            } else {
                sender.catalog(domain)?
            };
            if cache.complete {
                complete_event_history(
                    prefix.count(),
                    prefix.objects().len(),
                    prefix.retained_sets().len(),
                    prefix.renewal_count(),
                )?;
            }
            let mut material = b"PNDRS23OBS\x01".to_vec();
            for receipt in prefix.objects() {
                l::blob(&mut material, receipt.bytes())?;
            }
            for protected in prefix.retained_sets() {
                l::blob(&mut material, protected.bytes())?;
            }
            l::write(
                &evidence.join(format!("catalog-material-{domain}-{scope}")),
                &material,
            )?;
            exact_inventory(
                &prefix,
                &cache.delivery[domain * 2 + scope],
                if scope == 1 {
                    Some(&native[domain])
                } else {
                    None
                },
                if scope == 1 && domain == 1 && !cache.complete {
                    Some(cache.pending_set)
                } else {
                    None
                },
            )?;
            let enrollment = if scope == 0 {
                &recipient.services[domain].catalog
            } else {
                &sender.services[domain].catalog
            };
            let endpoint = if scope == 0 {
                &recipient.services[domain].endpoint
            } else {
                &sender.services[domain].endpoint
            };
            if let Some(uploads) = &mut ordinary_uploads {
                uploads[domain * 2 + scope] = s19::discovered_upload(
                    &prefix,
                    enrollment.pin(),
                    ordinary_now.ok_or(Error::Denied)?,
                )?;
            }
            for (ordinal, receipt) in prefix.objects().iter().enumerate() {
                let query = l::random()?;
                let request =
                    p::request(2, enrollment.read(), query, receipt.fields().object, &[])?;
                let response = l::exchange(endpoint, &request, p::MAX_RESPONSE)?;
                l::write(
                    &evidence.join(format!("get-{domain}-{scope}-{ordinal:02}.raw")),
                    &response,
                )?;
                let (actual, bytes) = p::verify_get(
                    &response,
                    &query,
                    enrollment.namespace(),
                    &receipt.fields().object,
                    enrollment.pin(),
                    &sender.m,
                )?;
                l::need(actual.bytes() == receipt.bytes())?;
                if let Some(slot) = cache.delivery[domain * 2 + scope]
                    .members
                    .iter()
                    .position(|m| m.object == receipt.fields().object)
                {
                    object_matches(
                        &cache.manifest.delivery[scope * 3 + slot],
                        scope,
                        slot,
                        bytes.len() as u32,
                        p::hash(&bytes, &sender.m),
                    )?;
                } else {
                    let position = native[domain]
                        .members
                        .iter()
                        .position(|m| m.object == receipt.fields().object)
                        .ok_or(Error::Denied)?;
                    l::need(scope == 1 && bytes == copies[position].1)?;
                }
                objects += 1;
                bytes_read += bytes.len();
                if scope == 1 {
                    providers[domain].push((
                        encode_association(&a::Association::from_receipt(&actual)),
                        bytes,
                    ));
                }
            }
        }
    }
    cache.check_frozen(sender.work.parent().ok_or(Error::Denied)?)?;
    Ok(Observation {
        objects,
        bytes: bytes_read,
        providers,
        ordinary_uploads,
    })
}
fn complete_event_history(count: u64, objects: usize, sets: usize, renewals: u64) -> Result<()> {
    l::need(renewals == 0 && count == (objects + sets) as u64)
}

fn discovery_response(
    cache: &Cache,
    observed: &Observation,
    capacity: w::Capacity,
) -> Result<Vec<u8>> {
    let mut response = b"PNDRS19RD\x01".to_vec();
    l::blob(&mut response, cache.current()?)?;
    response.push(cache.selected_serial() as u8);
    l::blob(&mut response, &cache.committed)?;
    for candidate in cache.committed_candidates() {
        l::blob(
            &mut response,
            candidate.committed.as_deref().ok_or(Error::Denied)?,
        )?;
    }
    for domain in 0..2 {
        l::need(observed.providers[domain].len() <= capacity.max_members())?;
        response.push(observed.providers[domain].len() as u8);
        for (association, bytes) in &observed.providers[domain] {
            response.extend(association);
            l::blob(&mut response, bytes)?;
        }
    }
    l::need(coordinator_response_length_allowed(
        capacity,
        response.len(),
    ))?;
    Ok(response)
}

fn check_upload(body: &[u8], cache: &Cache) -> Result<()> {
    let mut reader = l::Cursor::new(body);
    let count = reader.byte()? as usize;
    l::need(count == 6 + cache.copies.len())?;
    let mut seen = std::collections::BTreeSet::new();
    let mut copies = std::collections::BTreeSet::new();
    for _ in 0..count {
        let scope = reader.byte()? as usize;
        let slot = reader.byte()? as usize;
        let bytes = reader.blob(65536)?;
        l::need(scope < 2 && seen.insert((scope, slot)))?;
        if slot < 3 {
            object_matches(
                &cache.manifest.delivery[scope * 3 + slot],
                scope,
                slot,
                bytes.len() as u32,
                p::hash(bytes, &Metrics::default()),
            )?;
        } else {
            l::need(scope == 1 && slot < 3 + cache.copies.len())?;
            let index = cache
                .copies
                .iter()
                .position(|(_, expected)| expected.as_slice() == bytes)
                .ok_or(Error::Denied)?;
            l::need(copies.insert(index))?;
        }
    }
    reader.end()?;
    l::need(
        copies.len() == cache.copies.len()
            && (0..2).all(|scope| (0..3).all(|slot| seen.contains(&(scope, slot)))),
    )
}

/// The actual flow has one initial resume discovery and exactly one following
/// Tor restoration. A failed snapshot consumes that attempt and poisons the
/// gate; neither a probe nor a partial-state role receives the repeat path.
fn complete_discovery_attempt<T>(
    state: &mut DiscoveryState,
    complete: bool,
    probe: bool,
    repeat_started: &mut bool,
    body: &[u8],
    action: impl FnOnce(bool) -> Result<T>,
) -> Result<T> {
    l::need(complete && body.is_empty())?;
    let repeated = match *state {
        DiscoveryState::Pending => false,
        DiscoveryState::Ready if !probe && !*repeat_started => {
            *repeat_started = true;
            true
        }
        _ => return Err(Error::Denied),
    };
    *state = DiscoveryState::Failed;
    let response = action(repeated)?;
    *state = DiscoveryState::Ready;
    Ok(response)
}
fn fresh_repeat_discovery_evidence(parent: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let root = parent.join("repeat-discovery");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|_| Error::StorageUnavailable)?;
    pndr_mailbox::private_root(&root)?;
    File::open(parent)
        .map_err(|_| Error::StorageUnavailable)?
        .sync_all()
        .map_err(|_| Error::PersistenceUncertain)?;
    Ok(root)
}

fn selected4_publication_gate(
    version: RetainedVersion,
    state: DiscoveryState,
    capacity: w::Capacity,
    work: &Path,
    verified_native4: bool,
    probe: bool,
    resumed: bool,
) -> bool {
    version == RetainedVersion::RescueSelected4
        && state == DiscoveryState::Ready
        && capacity == w::Capacity::S18LabV1
        && work == Path::new(l::PRIVATE_S23).join("rescue-01/p/send")
        && verified_native4
        && !probe
        && resumed
}

pub(super) fn dispatch(
    driver: &mut Driver,
    gate: &mut RetainedPostBootstrap,
    op: u8,
    body: &[u8],
) -> Result<Vec<u8>> {
    if gate
        .rescue
        .as_ref()
        .is_some_and(|cache| cache.native2_resumed)
    {
        l::need(gate.state == DiscoveryState::Ready)?;
        // The exact retained native-2 is now in the signed ancestry. Ordinary
        // discovery must return its real current certificate and both controls;
        // never replay the earlier native-1-only snapshot after this transition.
        return match op {
            32 if body.is_empty() => driver.handle(op, body),
            3 if matches!(
                gate.version,
                RetainedVersion::RescueSelected4
                    | RetainedVersion::RescueGated5
                    | RetainedVersion::RescueGated6
            ) =>
            {
                let cache = gate.rescue.as_ref().ok_or(Error::Denied)?;
                l::need(
                    selected4_publication_gate(
                        // Exact gated admissions retain the authenticated publication
                        // machinery only after its additional exact parent /
                        // pending checks. No unbounded version alias is stored.
                        if gate.version == RetainedVersion::RescueGated5 && cache.gated5_admitted()
                            || gate.version == RetainedVersion::RescueGated6
                                && cache.gated6_admitted()
                        {
                            RetainedVersion::RescueSelected4
                        } else {
                            gate.version
                        },
                        gate.state,
                        driver.sender.pair.capacity,
                        &driver.sender.work,
                        cache.native4.is_some(),
                        cache.probe.is_some(),
                        cache.native2_resumed,
                    ) && post_bootstrap_operation_allowed(gate.state, op, body),
                )?;
                if gate.version == RetainedVersion::RescueGated6 {
                    // The only prospective mutation admitted here is the exact
                    // retained native7. No selected6 replay or native8 fallback.
                    cache
                        .pending_suffix
                        .as_ref()
                        .ok_or(Error::Denied)?
                        .matches_publication_body(body)?;
                }
                driver.native_publish_selected4(body)
            }
            18 | 33 | 34 | 25..=29 => Err(Error::Denied),
            _ if post_bootstrap_operation_allowed(gate.state, op, body) => driver.handle(op, body),
            _ => Err(Error::Denied),
        };
    }
    if op == 32 && gate.rescue.as_ref().is_some_and(|cache| cache.complete) {
        let cache = gate.rescue.as_ref().ok_or(Error::Denied)?;
        let mut repeated = cache.repeat_discovery_started;
        let result = complete_discovery_attempt(
            &mut gate.state,
            cache.complete,
            cache.probe.is_some(),
            &mut repeated,
            body,
            |repeat| {
                let started = Instant::now();
                let deadline = cache
                    .probe
                    .as_ref()
                    .map(|probe| probe.deadline.min(started + probe.gate_budget));
                // The existing local_request absolute handler deadline remains
                // active for role21. Probe22 may only shorten its own parent.
                let _scope = deadline.map(l::s23_request_scope);
                let repeat_root;
                let evidence = if repeat {
                    // Exclusive creation: never overwrite the first snapshot,
                    // a prior repeat, or a previously failed repeat's evidence.
                    repeat_root = fresh_repeat_discovery_evidence(&driver.child_receipt_root)?;
                    repeat_root.as_path()
                } else {
                    driver.child_receipt_root.as_path()
                };
                let observed =
                    readonly_snapshot(&driver.sender, &driver.recipient, cache, evidence);
                if cache.probe.is_some() || repeat {
                    phase_result(evidence, "discovery", started, &observed)?;
                }
                let observed = observed?;
                let response = discovery_response(cache, &observed, driver.sender.pair.capacity)?;
                if repeat {
                    l::write(&evidence.join("response"), &response)?;
                    l::write(
                        &evidence.join("complete"),
                        b"S23_RESCUE_COMPLETE_REPEAT_DISCOVERY_PASS\n",
                    )?;
                } else {
                    if cache.native4.is_some() {
                        observed.hydrate_ordinary_uploads(
                            &mut driver.upload,
                            &mut driver.native_upload,
                        )?;
                    } else {
                        driver.native_upload = cache.native_union();
                        driver.upload = Some(cache.delivery.clone());
                    }
                    driver.native_copies = cache.copies_union();
                    driver.publication_serial = cache.selected_serial() as u64;
                }
                Ok(response)
            },
        );
        gate.rescue
            .as_mut()
            .ok_or(Error::Denied)?
            .repeat_discovery_started = repeated;
        if result.is_ok()
            && gate.rescue.as_ref().is_some_and(|cache| {
                cache.probe.is_none()
                    && (cache.selected2 || cache.native3.is_some() || cache.native4.is_some())
            })
        {
            gate.rescue.as_mut().ok_or(Error::Denied)?.native2_resumed = true;
        }
        return result;
    }
    if gate.state == DiscoveryState::Pending {
        l::need(op == 32 && body.is_empty())?;
        gate.state = DiscoveryState::Failed;
        let cache = gate.rescue.as_ref().ok_or(Error::Denied)?;
        readonly_gate(
            &driver.sender,
            &driver.recipient,
            cache,
            &driver.child_receipt_root,
        )?;
        // Existing terminal synchronization is admitted only after the full
        // read-only inventory gate. It cannot propose another publication.
        let response = s19::discover(driver)?;
        check_bootstrap_discovery(gate, driver, &response)?;
        driver.native_upload = cache.native.clone();
        driver.native_copies = cache.copies.clone();
        driver.upload = Some(std::array::from_fn(|_| empty()));
        gate.state = DiscoveryState::Ready;
        return Ok(response);
    }
    l::need(gate.state == DiscoveryState::Ready)?;
    if gate
        .rescue
        .as_ref()
        .is_some_and(|cache| cache.probe.is_some())
    {
        return match op {
            24 if gate
                .rescue
                .as_ref()
                .is_some_and(|cache| cache.native4.is_none()) =>
            {
                driver.handle(op, body)
            }
            21 => probe_refresh(driver, gate.rescue.as_mut().ok_or(Error::Denied)?, body),
            _ => Err(Error::Denied),
        };
    }
    match op {
        18 | 32 | 33 | 25..=29 => Err(Error::Denied),
        34 if !gate.rescue.as_ref().ok_or(Error::Denied)?.complete => {
            let cache = gate.rescue.as_mut().ok_or(Error::Denied)?;
            l::need(!cache.upload_dispatched)?;
            cache.check_frozen(driver.sender.work.parent().ok_or(Error::Denied)?)?;
            check_upload(body, cache)?;
            cache.upload_dispatched = true;
            gate.state = DiscoveryState::Failed;
            driver.upload_objects(body)?;
            gate.state = DiscoveryState::Ready;
            Ok(UPLOAD_ACK.to_vec())
        }
        3 if gate
            .rescue
            .as_ref()
            .is_some_and(|cache| cache.native2.is_some()) =>
        {
            let cache = gate.rescue.as_ref().ok_or(Error::Denied)?;
            cache.check_frozen(driver.sender.work.parent().ok_or(Error::Denied)?)?;
            // A failed exact reconciliation poisons this admission; it cannot
            // fall through to a fresh archive publication in this process.
            gate.state = DiscoveryState::Failed;
            let response = driver.handle(op, body)?;
            l::need(driver.publication_serial == 2)?;
            gate.rescue.as_mut().ok_or(Error::Denied)?.native2_resumed = true;
            gate.state = DiscoveryState::Ready;
            Ok(response)
        }
        _ if gate
            .rescue
            .as_ref()
            .is_some_and(|cache| cache.native2.is_some()) =>
        {
            match op {
                1 | 2 | 4 | 21 | 23 | 24 => driver.handle(op, body),
                _ => Err(Error::Denied),
            }
        }
        _ if post_bootstrap_operation_allowed(gate.state, op, body) => driver.handle(op, body),
        _ => Err(Error::Denied),
    }
}

fn phase_result<T>(root: &Path, name: &str, started: Instant, result: &Result<T>) -> Result<()> {
    let (status, class) = match result {
        Ok(_) => ("PASS", 0),
        Err(error) => ("FAIL", *error as u8),
    };
    l::write(
        &root.join(format!("{name}.result")),
        format!(
            "{status} fixed_class={class} elapsed_ms={}\n",
            started.elapsed().as_millis()
        )
        .as_bytes(),
    )
}
fn evidence_denominators(
    raw: &[u8],
    challenges: &[u8],
    driver: &Driver,
    delivery: &[Upload; 4],
    native: &[Upload; 2],
) -> Result<(usize, usize)> {
    l::need(challenges.len() == 128)?;
    let mut reader = l::Cursor::new(raw);
    reader.tag(b"PNDRS17CV\x01")?;
    l::need(reader.blob(4096)? == checked(driver.sender.pair.encode())?.as_slice())?;
    let mut objects = 0;
    let mut bytes = 0;
    for index in 0..4 {
        l::need(reader.byte()? == (index % 2) as u8)?;
        let catalog = if index % 2 == 0 {
            &driver.recipient.services[index / 2].catalog
        } else {
            &driver.sender.services[index / 2].catalog
        };
        let mut expected_enrollment = Vec::new();
        enrollment(
            &mut expected_enrollment,
            catalog,
            driver.declared_domain(index / 2),
        )?;
        l::need(reader.take(expected_enrollment.len())? == expected_enrollment.as_slice())?;
        let query: p::Id = reader.array()?;
        l::need(query.as_slice() == &challenges[index * 32..index * 32 + 32])?;
        let head = reader.blob(c::HEAD_LEN)?;
        let events = u16::from_be_bytes(reader.array()?) as usize;
        l::need(events <= 256)?;
        let mut retained = Vec::new();
        for _ in 0..events {
            retained.push(reader.blob(c::MAX_EVENT)?.to_vec());
        }
        let prefix = c::Verifier::from_retained_events(
            catalog.clone(),
            head,
            query,
            &retained,
            &driver.sender.m,
        )
        .map_err(|_| Error::Denied)?;
        complete_event_history(
            prefix.count(),
            prefix.objects().len(),
            prefix.retained_sets().len(),
            prefix.renewal_count(),
        )?;
        exact_inventory(
            &prefix,
            &delivery[index],
            if index % 2 == 1 {
                Some(&native[index / 2])
            } else {
                None
            },
            None,
        )?;
        let mut upload = delivery[index].clone();
        if index % 2 == 1 {
            upload.members.extend(native[index / 2].members.clone());
            upload.receipts.extend(native[index / 2].receipts.clone());
        }
        let sets = reader.byte()? as usize;
        l::need(sets == upload.receipts.len())?;
        for (expected, protected) in &upload.receipts {
            l::need(
                reader.blob(a::MAX_PROTECTED)? == expected.as_slice()
                    && reader.blob(a::MAX_PROTECTED)? == protected.as_slice(),
            )?;
        }
        let members = reader.byte()? as usize;
        l::need(members == upload.members.len())?;
        for member in &upload.members {
            l::need(reader.take(140)? == encode_association(member))?;
            let payload = reader.blob(65536)?;
            l::need(
                payload.len() == member.length as usize
                    && p::hash(payload, &driver.sender.m) == member.digest,
            )?;
            bytes += payload.len();
            objects += 1;
        }
    }
    reader.end()?;
    Ok((objects, bytes))
}
fn append_challenges(seen: &mut Vec<p::Id>, body: &[u8]) -> Result<()> {
    l::need(body.len() == 128)?;
    for raw in body.chunks_exact(32) {
        let challenge: p::Id = raw.try_into().map_err(|_| Error::Invalid)?;
        l::need(challenge != [0; 32] && !seen.contains(&challenge))?;
        seen.push(challenge);
    }
    Ok(())
}
fn probe_refresh(driver: &mut Driver, cache: &mut Cache, body: &[u8]) -> Result<Vec<u8>> {
    let started = Instant::now();
    let copies = cache.copies_union();
    let native = cache.native_union();
    let expected_objects = 12 + copies.len() * 2;
    let expected_bytes = cache
        .manifest
        .delivery
        .iter()
        .map(|object| object.length as usize)
        .sum::<usize>()
        * 2
        + copies.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() * 2;
    let scope_only = cache.native4.is_some();
    let probe = cache.probe.as_mut().ok_or(Error::Denied)?;
    let index = probe.requests.len();
    l::need(index < if scope_only { 1 } else { 2 } && !probe.failed)?;
    probe.failed = true;
    let name = ["first-refresh", "second-refresh"][index];
    // Retain the actual wallet-generated challenge request before validation.
    l::write(
        &driver.child_receipt_root.join(format!("{name}.request")),
        body,
    )?;
    let result = (|| {
        append_challenges(&mut probe.challenges, body)?;
        let deadline = probe.deadline.min(started + probe.refresh_budgets[index]);
        l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
        let _scope = l::s23_request_scope(deadline);
        let raw = driver.handle(21, body)?;
        l::write(
            &driver.child_receipt_root.join(format!("{name}.response")),
            &raw,
        )?;
        let observed = if scope_only {
            // Ordinary discovery stores every catalog member in upload and
            // leaves native_upload empty. Validate that exact response order;
            // exact_inventory still checks the complete authenticated union.
            evidence_denominators(
                &raw,
                body,
                driver,
                driver.upload.as_ref().ok_or(Error::Denied)?,
                &driver.native_upload,
            )?
        } else {
            evidence_denominators(&raw, body, driver, &cache.delivery, &native)?
        };
        l::need(
            observed == (expected_objects, expected_bytes)
                && !STOP.load(Ordering::SeqCst)
                && Instant::now() < deadline,
        )?;
        probe.requests.push(p::hash(body, &driver.sender.m));
        probe.responses.push(p::hash(&raw, &driver.sender.m));
        probe.denominators.push(observed);
        probe.failed = false;
        Ok(raw)
    })();
    phase_result(&driver.child_receipt_root, name, started, &result)?;
    result
}

fn complete_probe_paths_allowed(output: &Path, socket: &Path) -> bool {
    [
        (
            "rescue-01/control/rescue-provider-probe-02",
            "rescue-01/j2/c.sock",
        ),
        (
            "rescue-01/control/rescue-provider-probe-03",
            "rescue-01/j3/c.sock",
        ),
    ]
    .iter()
    .any(|(output_suffix, socket_suffix)| {
        output.as_os_str() == Path::new(l::PRIVATE_S23).join(output_suffix).as_os_str()
            && socket.as_os_str() == Path::new(l::PRIVATE_S23).join(socket_suffix).as_os_str()
            && socket.as_os_str().len() <= 100
    })
}

fn selected4_scope_probe_paths_allowed(output: &Path, socket: &Path) -> bool {
    output.as_os_str()
        == Path::new(l::PRIVATE_S23)
            .join("rescue-01/control/rescue-provider-scope-probe-01")
            .as_os_str()
        && socket.as_os_str()
            == Path::new(l::PRIVATE_S23)
                .join("rescue-01/j3/c.sock")
                .as_os_str()
}
pub(super) fn selected4_scope_probe(reader: &mut l::Cursor<'_>) -> Result<()> {
    complete_probe_mode(reader, true)
}
/// Role22 is a finite read-only server for the actual wallet verifier. Its
/// owner-worker fd is inert and no provider Store or signing history is opened.
/// The wallet must separately verify both returned challenged protections.
pub(super) fn complete_probe(reader: &mut l::Cursor<'_>) -> Result<()> {
    complete_probe_mode(reader, false)
}
fn complete_probe_mode(reader: &mut l::Cursor<'_>, scope_only: bool) -> Result<()> {
    let root = reader.path()?;
    selected_root(&root)?;
    let opened = reader.path()?;
    l::need(
        opened
            == Path::new(l::PRIVATE_S23)
                .join("rescue-01/control/rescue-provider-retained-02/original-opened"),
    )?;
    let opened_hash: p::Id = reader.array()?;
    let clock = reader.path()?;
    l::need(clock == root.parent().ok_or(Error::Denied)?.join("clock"))?;
    let plan = if scope_only {
        Plan::parse_selected4(reader)?
    } else {
        Plan::parse_complete(reader, true)?
    };
    let output = reader.path()?;
    let socket = reader.path()?;
    l::need(if scope_only {
        selected4_scope_probe_paths_allowed(&output, &socket)
    } else {
        complete_probe_paths_allowed(&output, &socket)
    })?;
    let total_ms = u32::from_be_bytes(reader.array()?);
    let budgets = [
        u32::from_be_bytes(reader.array()?),
        u32::from_be_bytes(reader.array()?),
        u32::from_be_bytes(reader.array()?),
    ];
    reader.end()?;
    l::need(if scope_only {
        total_ms == 1800000 && budgets == [900000, 600000, 0]
    } else {
        (1..=1800000).contains(&total_ms)
            && budgets.iter().all(|budget| (1..=600000).contains(budget))
            && budgets.iter().map(|budget| u64::from(*budget)).sum::<u64>() <= u64::from(total_ms)
    })?;
    let deadline = Instant::now() + Duration::from_millis(u64::from(total_ms));
    pndr_mailbox::private_root(&output)?;
    l::need(retained_directory_entries(&output, 0)?.is_empty())?;
    let raw = retained_evidence_file(&opened, b::MAX_BYTES, None)?;
    let metrics = Metrics::default();
    l::need(
        p::hash(&raw, &metrics) == opened_hash
            && retained_evidence_file(&clock, 8, None)?.as_slice() == 100u64.to_be_bytes(),
    )?;
    let bootstrap = b::Bootstrap::decode(&raw)?;
    let mut kit = l::Cursor::new(bootstrap.original_kit());
    kit.tag(b"PNDRS19SK\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let mut senders = Vec::new();
    let mut recipients = Vec::new();
    let mut domains = [[0; 32]; 2];
    let mut namespace_hashes = Vec::new();
    for domain in 0..2 {
        domains[domain] = kit.array()?;
        let sender = s19::load_sender(&mut kit, &pair, domain, &metrics)?;
        let recipient = s19::load_recipient(&mut kit, &recipient_pair, domain, &metrics)?;
        l::need(
            sender.writer.is_none()
                && sender.endpoint == root.join(format!("g{}/m.sock", domain * 2))
                && recipient.endpoint == root.join(format!("g{}/m.sock", domain * 2 + 1)),
        )?;
        namespace_hashes.extend([
            *sender.catalog.config_digest(),
            *recipient.catalog.config_digest(),
        ]);
        senders.push(sender);
        recipients.push(recipient);
    }
    kit.end()?;
    l::need(domains[0] != domains[1])?;
    let mut gateway_hashes = Vec::new();
    for (slot, config) in bootstrap.configs.iter().enumerate() {
        let raw = retained_evidence_file(
            &root.join(format!("gateway-{slot}.config")),
            b::MAX_CONFIG,
            None,
        )?;
        l::need(
            raw.as_slice() == config.encode().map_err(|_| Error::Denied)?.as_slice()
                && config.listen_socket == root.join(format!("g{slot}/m.sock")),
        )?;
        let (start, end) = config.route_validity().map_err(|_| Error::Denied)?;
        remaining_authority(start, end, time()?, u64::from(total_ms).div_ceil(1000) + 60)?;
        gateway_hashes.push(p::hash(&raw, &metrics));
    }
    inspect_original_funding(&root, &bootstrap)?;
    if scope_only {
        selected4_layout(&root)?;
    } else {
        complete_layout(&root, true)?;
    }
    let mut cache = inspect(
        &root,
        &plan,
        &pair,
        &root.join("send/native-1"),
        [&senders[0], &senders[1]],
        [&recipients[0], &recipients[1]],
    )?;
    cache.check_inspection(&plan)?;
    // This named scope probe still describes exactly selected native-4. Later
    // descendants use the live retained admission and cannot inherit its report.
    l::need(!scope_only || cache.selected_serial() == 4 && cache.pending_suffix.is_none())?;
    cache.probe = Some(ProbeState {
        deadline,
        gate_budget: Duration::from_millis(u64::from(budgets[0])),
        refresh_budgets: [
            Duration::from_millis(u64::from(budgets[1])),
            Duration::from_millis(u64::from(budgets[2])),
        ],
        challenges: vec![],
        requests: vec![],
        responses: vec![],
        denominators: vec![],
        failed: false,
    });
    let sender = coordinator(
        pair,
        senders.try_into().map_err(|_| Error::Invalid)?,
        root.join("send"),
        PathBuf::new(),
        clock.clone(),
    );
    let recipient = RecipientDelivery::from_recovery(
        recipient_pair,
        recipients.try_into().map_err(|_| Error::Invalid)?,
        root.join("recv"),
        clock.clone(),
        true,
    )?;
    let mut gate = retained_bootstrap(
        &sender.pair,
        &root.join("send/native-1"),
        &retained_evidence_file(&root.join("writer-context"), 40, None)?,
    )?;
    gate.version = RetainedVersion::RescueComplete;
    gate.rescue = Some(cache);
    let mut post_bootstrap = Some(gate);
    let mut driver = Driver {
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
        child_receipt_root: output.clone(),
        upload: None,
        draft: None,
        owner_backend: PathBuf::new(),
        owner_worker: File::open("/dev/null").map_err(|_| Error::StorageUnavailable)?,
        publication_serial: 0,
        native_upload: std::array::from_fn(|_| empty()),
        native_copies: vec![],
        startup_pending: None,
        evidence_fault: controls::EvidenceFault::None,
        same_failure_domain: false,
        lose_escape_ack: false,
        omit_reply: false,
        upload_domains: 3,
        skip_upload: None,
    };
    with_owned_probe_listener(&socket, |listener, socket_parent| {
        // Every fallible setup action after ownership is recorded shares the
        // same cleanup boundary as request handling and evidence persistence.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        socket_parent
            .sync_all()
            .map_err(|_| Error::PersistenceUncertain)?;
        l::write(
            &output.join("ready"),
            if scope_only {
                b"S23_SELECTED4_SCOPE_PROBE_READY\n"
            } else {
                b"S23_RESCUE_COMPLETE_PROTECTION_PROBE_READY\n"
            },
        )?;
        let mut framed_requests = 0;
        loop {
            l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
            match listener.accept() {
                Ok((mut stream, _)) => {
                    l::need(!scope_only || framed_requests < 2)?;
                    let started = Instant::now();
                    let result = local_request(
                        &mut stream,
                        &mut driver,
                        false,
                        false,
                        &mut post_bootstrap,
                        deadline,
                        false,
                        false,
                    );
                    if scope_only {
                        phase_result(
                            &output,
                            &format!("framed-request-{framed_requests}"),
                            started,
                            &result,
                        )?;
                        framed_requests += 1;
                    }
                    result?;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => return Err(Error::StorageUnavailable),
            }
            let cache = post_bootstrap
                .as_ref()
                .and_then(|gate| gate.rescue.as_ref())
                .ok_or(Error::Denied)?;
            let probe = cache.probe.as_ref().ok_or(Error::Denied)?;
            l::need(
                !probe.failed
                    && post_bootstrap.as_ref().ok_or(Error::Denied)?.state
                        != DiscoveryState::Failed,
            )?;
            if probe.responses.len() == if scope_only { 1 } else { 2 } {
                break;
            }
        }
        let cache = post_bootstrap
            .as_ref()
            .and_then(|gate| gate.rescue.as_ref())
            .ok_or(Error::Denied)?;
        cache.check_frozen(&root)?;
        let probe = cache.probe.as_ref().ok_or(Error::Denied)?;
        l::need(if scope_only {
            probe.challenges.len() == 4 && probe.denominators.len() == 1 && framed_requests == 2
        } else {
            probe.challenges.len() == 8
                && probe.denominators.len() == 2
                && probe.denominators[0] == probe.denominators[1]
        })?;
        inspect_original_funding(&root, &bootstrap)?;
        for (slot, expected) in gateway_hashes.iter().enumerate() {
            l::need(
                p::hash(
                    &retained_evidence_file(
                        &root.join(format!("gateway-{slot}.config")),
                        b::MAX_CONFIG,
                        None,
                    )?,
                    &metrics,
                ) == *expected,
            )?;
        }
        let hashes = |values: &[p::Id]| {
            values
                .iter()
                .map(|hash| format!("\"{}\"", hex_id(hash)))
                .collect::<Vec<_>>()
                .join(",")
        };
        let complete = plan.complete.as_ref().ok_or(Error::Denied)?;
        let (objects, bytes) = probe.denominators[0];
        if scope_only {
            let receipt = format!(
                concat!(
                    "{{\"schema\":\"cec-pndr-s23-selected4-scope-probe-v1\",\"status\":\"PASS\",\"selected_candidate\":4,",
                    "\"provider_domains\":2,\"namespaces\":4,\"fresh_refreshes\":1,\"distinct_synthetic_challenges\":4,",
                    "\"objects_per_refresh\":{},\"bytes_per_refresh\":{},\"server_op21_budget_seconds\":600,\"client_op21_budget_seconds\":610,",
                    "\"upload_requests\":0,\"application_mutations\":0,\"wallet_mutations\":0,\"signing_store_opened\":false,\"owner_worker_invocations\":0,",
                    "\"refresh_request_sha256\":[{}],\"refresh_response_sha256\":[{}],\"gateway_config_sha256\":[{}],\"namespace_config_sha256\":[{}]}}\n"
                ),
                objects,
                bytes,
                hashes(&probe.requests),
                hashes(&probe.responses),
                hashes(&gateway_hashes),
                hashes(&namespace_hashes)
            );
            l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
            l::write(&output.join("receipt.json"), receipt.as_bytes())?;
            l::write(
                &output.join("complete"),
                b"S23_SELECTED4_SCOPE_PROBE_PASS\n",
            )?;
            println!("S23_SELECTED4_SCOPE_PROBE_PASS");
            return Ok(());
        }
        let receipt = format!(
            concat!(
                "{{\"schema\":\"cec-pndr-s23-complete-provider-probe-v1\",\"status\":\"PASS\",",
                "\"provider_domains\":2,\"namespaces\":4,\"delivery_objects\":12,\"delivery_protected_sets\":4,",
                "\"objects_per_refresh\":{},\"bytes_per_refresh\":{},\"fresh_refreshes\":2,\"fresh_challenges\":8,\"distinct_challenges\":8,",
                "\"upload_requests\":0,\"application_mutations\":0,\"wallet_mutations\":0,\"signing_store_opened\":false,\"owner_worker_invocations\":0,",
                "\"upload_manifest_sha256\":\"{}\",\"inventory_sha256\":\"{}\",\"original_inventory_sha256\":\"{}\",\"discovery_sha256\":\"{}\",\"opened_sha256\":\"{}\",",
                "\"gateway_config_sha256\":[{}],\"namespace_config_sha256\":[{}],\"refresh_request_sha256\":[{}],\"refresh_response_sha256\":[{}]}}\n"
            ),
            objects,
            bytes,
            hex_id(&plan.manifest_hash),
            hex_id(&plan.inspection_hash.ok_or(Error::Denied)?),
            hex_id(&complete.original_inventory_hash),
            hex_id(&complete.discovery_hash),
            hex_id(&opened_hash),
            hashes(&gateway_hashes),
            hashes(&namespace_hashes),
            hashes(&probe.requests),
            hashes(&probe.responses)
        );
        l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
        l::write(&output.join("receipt.json"), receipt.as_bytes())?;
        l::write(
            &output.join("complete"),
            b"S23_RESCUE_COMPLETE_PROTECTION_PROBE_PASS\n",
        )?;
        println!("S23_RESCUE_COMPLETE_PROTECTION_PROBE_PASS");
        Ok(())
    })
}

fn with_owned_probe_listener<T>(
    socket: &Path,
    action: impl FnOnce(&UnixListener, &File) -> Result<T>,
) -> Result<T> {
    let socket_parent = pndr_mailbox::private_root(socket.parent().ok_or(Error::Denied)?)?;
    l::need(
        matches!(std::fs::symlink_metadata(socket),Err(error) if error.kind()==std::io::ErrorKind::NotFound),
    )?;
    let listener = UnixListener::bind(socket).map_err(|_| Error::StorageUnavailable)?;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let owned = std::fs::symlink_metadata(socket).map_err(|_| Error::StorageUnavailable)?;
    let result = action(&listener, &socket_parent);
    drop(listener);
    let current = std::fs::symlink_metadata(socket).map_err(|_| Error::StorageUnavailable)?;
    l::need(
        current.file_type().is_socket()
            && current.dev() == owned.dev()
            && current.ino() == owned.ino(),
    )?;
    std::fs::remove_file(socket).map_err(|_| Error::StorageUnavailable)?;
    socket_parent
        .sync_all()
        .map_err(|_| Error::PersistenceUncertain)?;
    result
}

/// Pre-debit probe shares the exact serving gate, using only the already opened
/// original context. No owner helper, Store or publication mutation is present.
pub(super) fn probe(reader: &mut l::Cursor<'_>) -> Result<()> {
    let root = reader.path()?;
    selected_root(&root)?;
    let opened = reader.path()?;
    l::need(
        opened
            == Path::new(l::PRIVATE_S23)
                .join("rescue-01/control/rescue-provider-retained-01/original-opened"),
    )?;
    let opened_hash: p::Id = reader.array()?;
    let clock = reader.path()?;
    l::need(clock == root.parent().ok_or(Error::Denied)?.join("clock"))?;
    let plan = Plan::parse(reader, true)?;
    let output = reader.path()?;
    l::need(
        output == Path::new(l::PRIVATE_S23).join("rescue-01/control/rescue-provider-probe-01"),
    )?;
    let remaining_ms = u32::from_be_bytes(reader.array()?);
    reader.end()?;
    l::need((1..=600000).contains(&remaining_ms))?;
    let deadline = Instant::now() + Duration::from_millis(u64::from(remaining_ms));
    pndr_mailbox::private_root(&output)?;
    l::need(retained_directory_entries(&output, 0)?.is_empty())?;
    let raw = retained_evidence_file(&opened, b::MAX_BYTES, None)?;
    let metrics = Metrics::default();
    l::need(
        p::hash(&raw, &metrics) == opened_hash
            && retained_evidence_file(&clock, 8, None)?.as_slice() == 100u64.to_be_bytes(),
    )?;
    let bootstrap = b::Bootstrap::decode(&raw)?;
    let mut kit = l::Cursor::new(bootstrap.original_kit());
    kit.tag(b"PNDRS19SK\x01")?;
    let pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let mut senders = Vec::new();
    let mut recipients = Vec::new();
    let mut gateway_hashes = Vec::new();
    let mut namespace_hashes = Vec::new();
    for domain in 0..2 {
        kit.array::<32>()?;
        let sender = s19::load_sender(&mut kit, &pair, domain, &metrics)?;
        let recipient = s19::load_recipient(&mut kit, &recipient_pair, domain, &metrics)?;
        l::need(
            sender.writer.is_none()
                && sender.endpoint == root.join(format!("g{}/m.sock", domain * 2))
                && recipient.endpoint == root.join(format!("g{}/m.sock", domain * 2 + 1)),
        )?;
        namespace_hashes.push(*sender.catalog.config_digest());
        namespace_hashes.push(*recipient.catalog.config_digest());
        senders.push(sender);
        recipients.push(recipient);
    }
    kit.end()?;
    let now = time()?;
    for (slot, config) in bootstrap.configs.iter().enumerate() {
        let raw = retained_evidence_file(
            &root.join(format!("gateway-{slot}.config")),
            b::MAX_CONFIG,
            None,
        )?;
        l::need(
            raw.as_slice() == config.encode().map_err(|_| Error::Denied)?.as_slice()
                && config.listen_socket == root.join(format!("g{slot}/m.sock")),
        )?;
        let (start, end) = config.route_validity().map_err(|_| Error::Denied)?;
        remaining_authority(start, end, now, (u64::from(remaining_ms) + 999) / 1000 + 60)?;
        gateway_hashes.push(p::hash(&raw, &metrics));
    }
    inspect_original_funding(&root, &bootstrap)?;
    layout(&root, true)?;
    let cache = inspect(
        &root,
        &plan,
        &pair,
        &root.join("send/native-1"),
        [&senders[0], &senders[1]],
        [&recipients[0], &recipients[1]],
    )?;
    cache.check_inspection(&plan)?;
    let sender = coordinator(
        pair,
        senders.try_into().map_err(|_| Error::Invalid)?,
        root.join("send"),
        PathBuf::new(),
        clock.clone(),
    );
    let recipient = RecipientDelivery::from_recovery(
        recipient_pair,
        recipients.try_into().map_err(|_| Error::Invalid)?,
        root.join("recv"),
        clock.clone(),
        true,
    )?;
    l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
    let observed = {
        let _scope = l::s23_request_scope(deadline);
        readonly_gate(&sender, &recipient, &cache, &output)
    };
    l::write(
        &output.join("probe.result"),
        if observed.is_ok() {
            b"PASS\n"
        } else {
            b"FAIL\n"
        },
    )?;
    let (objects, bytes) = observed?;
    for (slot, expected) in gateway_hashes.iter().enumerate() {
        l::need(
            p::hash(
                &retained_evidence_file(
                    &root.join(format!("gateway-{slot}.config")),
                    b::MAX_CONFIG,
                    None,
                )?,
                &metrics,
            ) == *expected,
        )?;
    }
    inspect_original_funding(&root, &bootstrap)?;
    l::need(
        !STOP.load(Ordering::SeqCst)
            && Instant::now() < deadline
            && retained_evidence_file(&clock, 8, None)?.as_slice() == 100u64.to_be_bytes(),
    )?;
    let hashes = |values: &[p::Id]| {
        values
            .iter()
            .map(|hash| format!("\"{}\"", hex_id(hash)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let result = format!(
        concat!(
            "{{\"schema\":\"cec-pndr-s23-rescue-provider-probe-v1\",\"status\":\"PASS\",",
            "\"provider_domains\":2,\"namespaces\":4,\"delivery_objects\":12,\"delivery_protected_sets\":3,",
            "\"fourth_delivery_set_absent\":true,\"objects_read\":{},\"bytes_read\":{},",
            "\"application_mutations\":0,\"wallet_mutations\":0,\"signing_store_opened\":false,",
            "\"upload_manifest_sha256\":\"{}\",\"inventory_sha256\":\"{}\",\"opened_sha256\":\"{}\",",
            "\"gateway_config_sha256\":[{}],\"namespace_config_sha256\":[{}]}}\n"
        ),
        objects,
        bytes,
        hex_id(&plan.manifest_hash),
        hex_id(&plan.inspection_hash.ok_or(Error::Denied)?),
        hex_id(&opened_hash),
        hashes(&gateway_hashes),
        hashes(&namespace_hashes)
    );
    l::write(&output.join("receipt.json"), result.as_bytes())?;
    l::need(!STOP.load(Ordering::SeqCst) && Instant::now() < deadline)?;
    l::write(
        &output.join("complete"),
        b"S23_RESCUE_RETAINED_UPLOAD_PROBE_PASS\n",
    )?;
    println!("S23_RESCUE_RETAINED_UPLOAD_PROBE_PASS");
    Ok(())
}

#[cfg(test)]
mod rescue_complete_protection_tests {
    use super::*;

    #[test]
    fn gated5_plan_keeps_exact_historical_and_successor_pins() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01");
        let mut raw = Vec::new();
        l::blob(
            &mut raw,
            root.join("control/rescue-retained-01/upload-manifest.bin")
                .as_os_str()
                .as_encoded_bytes(),
        )?;
        raw.extend([1; 32]);
        raw.extend([2; 32]);
        raw.extend([3; 32]);
        l::blob(
            &mut raw,
            root.join(format!("p/send/discovery-{}", "11".repeat(32)))
                .as_os_str()
                .as_encoded_bytes(),
        )?;
        raw.extend([4; 32]);
        raw.extend(SELECTED4_PLAN_TAG);
        raw.extend([5; 128]);
        raw.extend(GATED5_PLAN_TAG);
        raw.extend([6; 128]);
        raw.push(1);
        raw.extend([7; 96]);
        let mut reader = l::Cursor::new(&raw);
        let plan = Plan::parse_gated5(&mut reader)?;
        reader.end()?;
        assert!(plan.selected4.is_some() && plan.gated5.is_some());
        assert_eq!(plan.gated5.as_ref().unwrap().selected, [[6; 32]; 4]);
        assert_eq!(plan.gated5.as_ref().unwrap().pending, Some([[7; 32]; 3]));
        let mut wrong = raw.clone();
        let offset = wrong.len() - 97;
        wrong[offset] = 2;
        assert!(Plan::parse_gated5(&mut l::Cursor::new(&wrong)).is_err());
        let mut wrong = raw.clone();
        let offset = wrong.len() - 96;
        wrong[offset..offset + 32].fill(0);
        assert!(Plan::parse_gated5(&mut l::Cursor::new(&wrong)).is_err());
        assert!(Plan::parse_gated5(&mut l::Cursor::new(&raw[..raw.len() - 1])).is_err());
        Ok(())
    }

    #[test]
    fn gated6_plan_requires_distinct_tag_and_exact_selected_pending_pins() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01");
        let mut raw = Vec::new();
        path_blob(
            &mut raw,
            &root.join("control/rescue-retained-01/upload-manifest.bin"),
        )?;
        raw.extend([1; 96]);
        path_blob(
            &mut raw,
            &root.join(format!("p/send/discovery-{}", "11".repeat(32))),
        )?;
        raw.extend([2; 32]);
        raw.extend(SELECTED4_PLAN_TAG);
        raw.extend([3; 128]);
        let prefix = raw.len();
        raw.extend(GATED6_PLAN_TAG);
        raw.extend([4; 128]);
        raw.push(1);
        raw.extend([5; 96]);
        let mut reader = l::Cursor::new(&raw);
        let parsed = Plan::parse_gated6(&mut reader)?;
        reader.end()?;
        assert!(parsed.selected4.is_some() && parsed.gated5.is_none());
        let binding = parsed.gated6.ok_or(Error::Denied)?;
        assert_eq!(binding.selected, [[4; 32]; 4]);
        assert_eq!(binding.pending, [[5; 32]; 3]);
        assert!(Plan::parse_gated5(&mut l::Cursor::new(&raw)).is_err());
        let mut changed = raw.clone();
        changed[prefix..prefix + GATED6_PLAN_TAG.len()].copy_from_slice(GATED5_PLAN_TAG);
        assert!(Plan::parse_gated6(&mut l::Cursor::new(&changed)).is_err());
        let pending_marker = raw.len() - 97;
        for marker in [0, 2, 255] {
            let mut changed = raw.clone();
            changed[pending_marker] = marker;
            assert!(Plan::parse_gated6(&mut l::Cursor::new(&changed)).is_err());
        }
        for offset in (prefix + GATED6_PLAN_TAG.len()..pending_marker)
            .step_by(32)
            .chain((pending_marker + 1..raw.len()).step_by(32))
        {
            let mut changed = raw.clone();
            changed[offset..offset + 32].fill(0);
            assert!(Plan::parse_gated6(&mut l::Cursor::new(&changed)).is_err());
        }
        assert!(Plan::parse_gated6(&mut l::Cursor::new(&raw[..raw.len() - 1])).is_err());
        let mut extra = raw;
        extra.push(0);
        let mut reader = l::Cursor::new(&extra);
        Plan::parse_gated6(&mut reader)?;
        assert!(reader.end().is_err());
        Ok(())
    }

    #[test]
    fn gated6_layout_requires_native7_and_refuses_holes_or_extra_entries() -> Result<()> {
        let names = |serial| {
            let mut names = vec![std::ffi::OsString::from("admitted-delivery")];
            names.extend((1..=serial).map(|n| std::ffi::OsString::from(format!("native-{n}"))));
            names.extend((0..3).map(|n| std::ffi::OsString::from(format!("discovery-{n:064x}"))));
            names
        };
        gated6_work_serial(selected4_work_names(&names(7))?)?;
        for serial in [4, 5, 6] {
            assert!(gated6_work_serial(selected4_work_names(&names(serial))?).is_err());
        }
        assert!(selected4_work_names(&names(8)).is_err());
        for ordinal in 1..=7 {
            let mut hole = names(7);
            hole.retain(|name| name != &std::ffi::OsString::from(format!("native-{ordinal}")));
            assert!(
                selected4_work_names(&hole)
                    .and_then(gated6_work_serial)
                    .is_err()
            );
        }
        let mut extra = names(7);
        extra.push(std::ffi::OsString::from("unexpected"));
        assert!(selected4_work_names(&extra).is_err());
        Ok(())
    }

    #[test]
    fn selected4_fixture_fence_allows_only_parent_to_selected_head() {
        let original = w::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 2,
            archive_digest: [6; 32],
            archive_length: 17,
        };
        let mut fence = original.clone();
        fence.parent = fence.head;
        assert!(selected4_fixture_fence_binding(&original, &fence));
        assert!(!selected4_fixture_fence_binding(&original, &original));
        for field in 0..8 {
            let mut changed = fence.clone();
            match field {
                0 => changed.parent[0] ^= 1,
                1 => changed.head[0] ^= 1,
                2 => changed.private_manifest[0] ^= 1,
                3 => changed.public_record[0] ^= 1,
                4 => changed.command[0] ^= 1,
                5 => changed.command_kind = 1,
                6 => changed.archive_digest[0] ^= 1,
                _ => changed.archive_length += 1,
            }
            assert!(!selected4_fixture_fence_binding(&original, &changed));
        }
    }

    #[test]
    fn selected4_suffix_layout_requires_contiguous_bounded_ancestry_and_only_discovery_names()
    -> Result<()> {
        let names = |serial: usize, observations: usize| {
            let mut names = vec![std::ffi::OsString::from("admitted-delivery")];
            names.extend((1..=serial).map(|n| std::ffi::OsString::from(format!("native-{n}"))));
            names.extend(
                (0..observations).map(|n| std::ffi::OsString::from(format!("discovery-{n:064x}"))),
            );
            names
        };
        for serial in 4..=7 {
            assert_eq!(selected4_work_names(&names(serial, 3))?, serial);
            // Unchanged ordinary observations add evidence, not an archive.
            assert_eq!(selected4_work_names(&names(serial, 6))?, serial);
        }
        for serial in [3, 8] {
            assert!(selected4_work_names(&names(serial, 3)).is_err());
        }
        let mut missing = names(7, 3);
        missing.retain(|name| name != "native-5");
        assert!(selected4_work_names(&missing).is_err());
        let mut foreign = names(5, 3);
        foreign.push(std::ffi::OsString::from("unverified"));
        assert!(selected4_work_names(&foreign).is_err());
        assert!(selected4_work_names(&names(4, 2)).is_err());
        Ok(())
    }

    #[test]
    fn selected4_seventh_publication_requires_verified_ready_live_gate() {
        let work = Path::new(l::PRIVATE_S23).join("rescue-01/p/send");
        let allowed = |version, state, verified, probe, resumed| {
            selected4_publication_gate(
                version,
                state,
                w::Capacity::S18LabV1,
                &work,
                verified,
                probe,
                resumed,
            )
        };
        assert!(allowed(
            RetainedVersion::RescueSelected4,
            DiscoveryState::Ready,
            true,
            false,
            true
        ));
        for version in [
            RetainedVersion::RescueComplete,
            RetainedVersion::RescueSelected2,
            RetainedVersion::RescueSelected3,
        ] {
            assert!(!allowed(version, DiscoveryState::Ready, true, false, true));
        }
        for state in [DiscoveryState::Pending, DiscoveryState::Failed] {
            assert!(!allowed(
                RetainedVersion::RescueSelected4,
                state,
                true,
                false,
                true
            ));
        }
        assert!(!allowed(
            RetainedVersion::RescueSelected4,
            DiscoveryState::Ready,
            false,
            false,
            true
        ));
        assert!(!allowed(
            RetainedVersion::RescueSelected4,
            DiscoveryState::Ready,
            true,
            true,
            true
        ));
        assert!(!allowed(
            RetainedVersion::RescueSelected4,
            DiscoveryState::Ready,
            true,
            false,
            false
        ));
        assert!(!selected4_publication_gate(
            RetainedVersion::RescueSelected4,
            DiscoveryState::Ready,
            w::Capacity::Legacy,
            &work,
            true,
            false,
            true
        ));
        assert!(!selected4_publication_gate(
            RetainedVersion::RescueSelected4,
            DiscoveryState::Ready,
            w::Capacity::S18LabV1,
            &Path::new(l::PRIVATE_S23).join("rescue-01/s/send"),
            true,
            false,
            true
        ));
    }

    #[test]
    fn selected2_requires_explicit_plan_tag_and_four_nonzero_pins() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01");
        let mut raw = Vec::new();
        path_blob(
            &mut raw,
            &root.join("control/rescue-retained-01/upload-manifest.bin"),
        )?;
        for value in [1u8, 2, 3] {
            raw.extend([value; 32]);
        }
        path_blob(
            &mut raw,
            &root.join(format!("p/send/discovery-{}", "a".repeat(64))),
        )?;
        raw.extend([4; 32]);
        let pending = raw.clone();
        raw.extend(SELECTED2_PLAN_TAG);
        for value in 5..=8u8 {
            raw.extend([value; 32]);
        }
        let mut selected = l::Cursor::new(&raw);
        l::need(Plan::parse_selected2(&mut selected)?.selected2.is_some())?;
        selected.end()?;
        let mut ordinary = l::Cursor::new(&raw);
        l::need(
            Plan::parse_complete(&mut ordinary, true)?
                .selected2
                .is_none()
                && ordinary.end().is_err(),
        )?;
        l::need(Plan::parse_selected2(&mut l::Cursor::new(&pending)).is_err())?;
        let last = raw.len();
        raw[last - 32..].fill(0);
        l::need(Plan::parse_selected2(&mut l::Cursor::new(&raw)).is_err())
    }

    #[test]
    fn selected3_plan_never_falls_back_to_selected2_or_latest() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01");
        let mut raw = Vec::new();
        path_blob(
            &mut raw,
            &root.join("control/rescue-retained-01/upload-manifest.bin"),
        )?;
        for value in [1u8, 2, 3] {
            raw.extend([value; 32]);
        }
        path_blob(
            &mut raw,
            &root.join(format!("p/send/discovery-{}", "a".repeat(64))),
        )?;
        raw.extend([4; 32]);
        assert!(Plan::parse_selected3(&mut l::Cursor::new(&raw)).is_err());
        raw.extend(SELECTED3_PLAN_TAG);
        for value in 5..=8u8 {
            raw.extend([value; 32]);
        }
        let mut selected = l::Cursor::new(&raw);
        let plan = Plan::parse_selected3(&mut selected)?;
        assert!(plan.selected3.is_some() && plan.selected2.is_none());
        selected.end()?;
        assert!(Plan::parse_selected2(&mut l::Cursor::new(&raw)).is_err());
        let end = raw.len();
        raw[end - 32..].fill(0);
        assert!(Plan::parse_selected3(&mut l::Cursor::new(&raw)).is_err());
        Ok(())
    }

    #[test]
    fn selected4_scope_probe_hydrates_ordinary_order_without_duplicate_native_fetches() -> Result<()>
    {
        let association = |value: u8| a::Association {
            object: [value; 32],
            length: 1,
            digest: [value + 1; 32],
            grant: [value + 2; 32],
            request: [value + 3; 32],
            generation: 1,
        };
        let ordinary: [Upload; 4] = std::array::from_fn(|index| Upload {
            members: vec![association(index as u8 + 20), association(index as u8 + 10)],
            sets: vec![[index as u8 + 30; 64], [index as u8 + 40; 64]],
            receipts: vec![
                (vec![index as u8 + 30], vec![index as u8 + 31]),
                (vec![index as u8 + 40], vec![index as u8 + 41]),
            ],
        });
        let mut cached = ordinary.clone();
        for upload in &mut cached {
            upload.members.reverse();
            upload.sets.reverse();
            upload.receipts.reverse();
        }
        let mut delivery = Some(cached.clone());
        let mut native = [cached[1].clone(), cached[3].clone()];
        let observed = Observation {
            objects: 8,
            bytes: 8,
            providers: [vec![], vec![]],
            ordinary_uploads: Some(ordinary.clone()),
        };
        observed.hydrate_ordinary_uploads(&mut delivery, &mut native)?;
        let hydrated = delivery.as_ref().ok_or(Error::Denied)?;
        for index in 0..4 {
            l::need(
                hydrated[index].members == ordinary[index].members
                    && hydrated[index].sets == ordinary[index].sets
                    && hydrated[index].receipts == ordinary[index].receipts,
            )?;
        }
        l::need(
            native.iter().all(|upload| {
                upload.members.is_empty() && upload.sets.is_empty() && upload.receipts.is_empty()
            }) && hydrated
                .iter()
                .map(|upload| upload.members.len())
                .sum::<usize>()
                == 8,
        )?;
        // Legacy observations cannot silently substitute a cached ordering.
        let legacy = Observation {
            objects: 0,
            bytes: 0,
            providers: [vec![], vec![]],
            ordinary_uploads: None,
        };
        assert!(
            legacy
                .hydrate_ordinary_uploads(&mut delivery, &mut native)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn selected4_scope_probe_plan_is_explicit_and_cannot_select_live_or_other_tags() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01");
        let mut raw = Vec::new();
        path_blob(
            &mut raw,
            &root.join("control/rescue-retained-01/upload-manifest.bin"),
        )?;
        for value in [1u8, 2, 3] {
            raw.extend([value; 32]);
        }
        path_blob(
            &mut raw,
            &root.join(format!("p/send/discovery-{}", "a".repeat(64))),
        )?;
        raw.extend([4; 32]);
        assert!(Plan::parse_selected4(&mut l::Cursor::new(&raw)).is_err());
        raw.extend(SELECTED4_PLAN_TAG);
        for value in 5..=8u8 {
            raw.extend([value; 32]);
        }
        let mut reader = l::Cursor::new(&raw);
        let plan = Plan::parse_selected4(&mut reader)?;
        reader.end()?;
        assert!(plan.selected4.is_some() && plan.selected3.is_none() && plan.selected2.is_none());
        assert!(Plan::parse_selected3(&mut l::Cursor::new(&raw)).is_err());
        assert!(Plan::parse_selected2(&mut l::Cursor::new(&raw)).is_err());
        let length = raw.len();
        raw[length - 32..].fill(0);
        assert!(Plan::parse_selected4(&mut l::Cursor::new(&raw)).is_err());
        let output = root.join("control/rescue-provider-scope-probe-01");
        assert!(selected4_scope_probe_paths_allowed(
            &output,
            &root.join("j3/c.sock")
        ));
        assert!(!selected4_scope_probe_paths_allowed(
            &output,
            &root.join("p/c.sock")
        ));
        assert!(!selected4_scope_probe_paths_allowed(
            &output,
            &root.join("j3/./c.sock")
        ));
        assert!(!selected4_scope_probe_paths_allowed(
            &output,
            &PathBuf::from(format!("{}/j3//c.sock", root.display()))
        ));
        assert!(!selected4_scope_probe_paths_allowed(
            &root.join("control/rescue-provider-probe-03"),
            &root.join("j3/c.sock")
        ));
        Ok(())
    }

    #[test]
    fn selected4_complete_discovery_layout_rejects_missing_or_extra_control_history() -> Result<()>
    {
        let directory = std::env::temp_dir().join(format!(
            "s23-selected4-discovery-{}-{}",
            std::process::id(),
            hex_id(&l::random()?)
        ));
        std::fs::create_dir(&directory).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::StorageUnavailable)?;
        for ordinal in 0..4 {
            for prefix in ["control", "intent"] {
                std::fs::write(directory.join(format!("{prefix}-{ordinal}")), b"fixture")
                    .map_err(|_| Error::StorageUnavailable)?;
            }
            let owner = directory.join(format!("owner-{ordinal}"));
            std::fs::create_dir(&owner).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
            for suffix in ["exit", "request", "stderr", "stdout"] {
                std::fs::write(owner.join(format!("owner-5.{suffix}")), b"fixture")
                    .map_err(|_| Error::StorageUnavailable)?;
            }
        }
        completed_discovery_layout(&directory)?;
        std::fs::remove_file(directory.join("intent-3")).map_err(|_| Error::StorageUnavailable)?;
        assert!(completed_discovery_layout(&directory).is_err());
        std::fs::write(directory.join("intent-3"), b"fixture")
            .map_err(|_| Error::StorageUnavailable)?;
        std::fs::write(directory.join("unexpected"), b"fixture")
            .map_err(|_| Error::StorageUnavailable)?;
        assert!(completed_discovery_layout(&directory).is_err());
        std::fs::remove_dir_all(directory).map_err(|_| Error::StorageUnavailable)
    }

    #[test]
    #[ignore = "fresh isolated component-native2-resume-01; real funded receipts, no listeners, owners, wallet or native execution"]
    fn exact_native2_saved_candidate_authenticates_without_reupload_or_new_owner() -> Result<()> {
        native2_fixture(false, false)
    }

    #[test]
    #[ignore = "fresh isolated component-native2-selected-02; explicit selected admission, no listeners, owners, wallet or native execution"]
    fn selected_native2_requires_full_certificate_exact_current_and_challenged_state() -> Result<()>
    {
        native2_fixture(true, false)
    }

    fn fixture_certificate(
        pair: &w::Pair,
        statement: &w::Statement,
        seeds: &[[u8; 32]; 2],
        previous: Option<&v::Transaction>,
    ) -> Result<v::Transaction> {
        use ed25519_dalek::{Signer, SigningKey};
        let keys = seeds.map(|seed| SigningKey::from_bytes(&seed));
        let floors = if let Some(previous) = previous {
            [selected2_floor(previous, 0)?, selected2_floor(previous, 1)?]
        } else {
            [(0, checked(pair.identity())?); 2]
        };
        let mut records: Vec<w::Record> = Vec::new();
        for (index, (domain, phase, revision)) in [
            (0, w::PREPARED_A, 1),
            (1, w::PREPARED_B, 1),
            (0, w::COMMIT, 2),
            (1, w::RESOLVED_COMMIT, 2),
            (0, w::SETTLED_COMMIT, 3),
        ]
        .into_iter()
        .enumerate()
        {
            let previous = match index {
                2 => records[0].identity(),
                3 => records[1].identity(),
                4 => records[2].identity(),
                _ => floors[domain as usize].1,
            };
            let fields = w::RecordFields {
                pair: checked(pair.identity())?,
                request: statement.request,
                statement: checked(statement.identity())?,
                revision: floors[domain as usize].0 + revision,
                previous,
                peer_record: if index == 0 {
                    [0; 32]
                } else {
                    records[index - 1].identity()
                },
                phase,
                domain,
            };
            let mut raw = checked(fields.body())?;
            raw.extend(
                keys[domain as usize]
                    .sign(&w::signature_message(&raw))
                    .to_bytes(),
            );
            records.push(checked(w::Record::parse(&raw, &pair))?);
        }
        Ok(v::Transaction {
            statement: statement.clone(),
            records,
        })
    }

    fn fixture_native(
        base: &Path,
        directory: &Path,
        pair: &w::Pair,
        original: &w::Statement,
        services: &[Service],
        stores: &[Store],
        metrics: &Arc<Metrics>,
        serial: u8,
        archive: Vec<u8>,
        descriptor: Vec<u8>,
        copies: [(u8, Vec<u8>); 3],
    ) -> Result<w::Statement> {
        fixture_native_kind(
            base, directory, pair, original, services, stores, metrics, serial, archive,
            descriptor, copies, 2,
        )
    }
    fn fixture_native_kind(
        base: &Path,
        directory: &Path,
        pair: &w::Pair,
        original: &w::Statement,
        services: &[Service],
        stores: &[Store],
        metrics: &Arc<Metrics>,
        serial: u8,
        archive: Vec<u8>,
        descriptor: Vec<u8>,
        copies: [(u8, Vec<u8>); 3],
        command_kind: u8,
    ) -> Result<w::Statement> {
        let mut candidate = original.clone();
        candidate.request = l::random()?;
        candidate.native = w::NativeBinding {
            parent: original.native.head,
            head: [29 + serial; 32],
            private_manifest: [43 + serial; 32],
            public_record: if command_kind == 1 {
                original.native.public_record
            } else {
                [31 + serial; 32]
            },
            command: [0; 32],
            command_kind,
            archive_digest: p::hash(&archive, &metrics),
            archive_length: archive.len() as u64,
        };
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(candidate.native.parent);
        command.extend(candidate.native.private_manifest);
        command.extend(candidate.native.public_record);
        command.push(candidate.native.command_kind);
        candidate.native.command = p::hash(&command, metrics);
        let mut uploaded = [empty(), empty()];
        for domain in 0..2 {
            let sender = &services[domain];
            let store = &stores[domain];
            let call =
                |op: u8, cap: &a::Permission, request: p::Id, body: &[u8]| -> Result<Vec<u8>> {
                    let frame = a::request(op, cap, request, body)?;
                    let header = a::Header10::parse(
                        frame.len() - 4,
                        &frame[4..4 + a::HEADER],
                        &store.pin(),
                        &metrics,
                    )?;
                    store.handle10(&header, &frame[4 + a::HEADER..])
                };
            for (index, (_, bytes)) in copies.iter().enumerate() {
                let ordinal = if index == 2 { 127 } else { index };
                let slot = if index == 2 { 2 } else { 1 };
                let stage = sender
                    .funded
                    .iter()
                    .find(|cap| {
                        cap.fields().right == 1
                            && cap.fields().grant == sender.puts[slot].grant().id
                    })
                    .ok_or(Error::Denied)?;
                let request = l::random()?;
                let mut material = call(
                    1,
                    stage,
                    request,
                    &a::reserve_body(request, bytes.len() as u32, p::hash(bytes, &metrics), 140),
                )?;
                material.extend(bytes);
                let raw = call(2, stage, request, &material)?;
                let receipt = p::Receipt::verify(
                    &raw,
                    sender.catalog.pin(),
                    sender.catalog.namespace(),
                    &request,
                    &metrics,
                )?;
                uploaded[domain]
                    .members
                    .push(a::Association::from_receipt(&receipt));
                for (prefix, raw) in [
                    ("request", request.to_vec()),
                    ("admission", 100u64.to_be_bytes().to_vec()),
                    ("receipt", raw),
                ] {
                    l::write(
                        &directory.join(format!("{prefix}-{domain}-{ordinal:02}")),
                        &raw,
                    )?;
                }
            }
            for (batch, slot, subset) in [(0, 1, 0..2), (127, 2, 2..3)] {
                let sponsor = sender
                    .funded
                    .iter()
                    .find(|cap| {
                        cap.fields().right == 2
                            && cap.fields().stage == sender.puts[slot].grant().id
                    })
                    .ok_or(Error::Denied)?;
                let request = l::random()?;
                let mut members = uploaded[domain].members[subset].to_vec();
                members.sort_by_key(|member| member.object);
                let units = a::set_units(&members)?;
                let fields = a::ProtectedFields {
                    namespace: *sender.catalog.namespace(),
                    account: *sender.catalog.account(),
                    policy: *sender.catalog.policy(),
                    original_grant: sponsor.fields().grant,
                    original_request: request,
                    operation_grant: sponsor.fields().grant,
                    operation_request: request,
                    previous: [0; 32],
                    generation: 1,
                    admitted_at: 100,
                    recorded_at: 100,
                    until: 180,
                    charge: a::cost(units, 100, 180)?,
                    units,
                    step: 0,
                    members,
                };
                let expected = fields.expected_body(sender.catalog.pin())?;
                let raw = call(3, sponsor, request, &a::protect_body(180, &fields.members)?)?;
                a::Protected::verify(&raw, sender.catalog.pin(), &fields, &metrics)?;
                let mut reference = [0; 64];
                reference[..32].copy_from_slice(&sponsor.fields().grant);
                reference[32..].copy_from_slice(&request);
                uploaded[domain].sets.push(reference);
                for (prefix, raw) in [
                    ("set", request.to_vec()),
                    ("set-time", 100u64.to_be_bytes().to_vec()),
                    ("expected", expected),
                    ("protected", raw),
                ] {
                    l::write(&directory.join(format!("{prefix}-{domain}-{batch}")), &raw)?;
                }
            }
            candidate.closure[domain]
                .members
                .extend(uploaded[domain].members.iter().map(encode_association));
            candidate.closure[domain]
                .sets
                .extend(uploaded[domain].sets.clone());
            candidate.closure[domain].root = encode_association(&uploaded[domain].members[0]);
            candidate.intents[domain] = encode_association(&uploaded[domain].members[2]);
        }
        let intent = checked(checked(candidate.intent())?.encode())?;
        for (name, raw) in [
            ("archive", archive.clone()),
            ("restored-archive", archive.clone()),
            ("descriptor", descriptor.clone()),
            ("restored-descriptor", descriptor.clone()),
            ("capsule", copies[0].1.clone()),
            ("stream", copies[1].1.clone()),
            ("control", copies[2].1.clone()),
            ("intent", intent.clone()),
            ("control-restored", intent),
            ("statement", checked(candidate.encode())?),
            ("publication-request", candidate.request.to_vec()),
        ] {
            l::write(&directory.join(name), &raw)?;
        }
        for (role, names) in [
            (2u8, vec!["descriptor", "archive", "capsule", "stream"]),
            (
                3,
                vec![
                    "capsule",
                    "stream",
                    "restored-archive",
                    "restored-descriptor",
                ],
            ),
            (4, vec!["intent", "control"]),
            (5, vec!["control", "control-restored"]),
        ] {
            let mut request = b"PNDRS17A\x02".to_vec();
            request.push(role);
            for path in [
                base.join("originals/owner-1/original"),
                base.join("originals/owner-1/original-recovery-backend"),
            ] {
                path_blob(&mut request, &path)?;
            }
            for name in names {
                path_blob(&mut request, &directory.join(name))?;
            }
            let mut exit = b"PNDR-CHILD-EXIT-v1\n".to_vec();
            exit.extend(0i32.to_be_bytes());
            exit.extend(1u64.to_be_bytes());
            exit.push(0);
            for (suffix, raw) in [
                ("request", request),
                (
                    "stdout",
                    format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").into_bytes(),
                ),
                ("stderr", vec![]),
                ("exit", exit),
            ] {
                l::write(&directory.join(format!("owner-{role}.{suffix}")), &raw)?;
            }
        }
        Ok(candidate)
    }

    #[test]
    #[ignore = "fresh isolated component-native3-selected-01; funded exact DATA and signed1->2->3, no listeners, owners, wallet or native execution"]
    fn selected_native3_requires_exact_history_inventory_and_first_control_fragment() -> Result<()>
    {
        native2_fixture(true, true)
    }

    #[test]
    #[ignore = "fresh isolated component-native4-suffix-01; funded signed native1..7 DATA, no listeners, wallet or native execution"]
    fn selected_native4_committed_suffix_reopens_complete_chain_without_new_uploads() -> Result<()>
    {
        native_fixture(true, true, true)
    }

    #[test]
    fn prospective_native5_missing_protection_stays_pending_until_exact_completion() -> Result<()> {
        fn stage<T>(label: &'static str, result: Result<T>) -> Result<T> {
            result.map_err(|error| {
                eprintln!("S23_PENDING_COMPONENT_STAGE={label}");
                error
            })
        }
        // Disposable public component keys and stores only. No listener, owner,
        // wallet, retained rescue input, or publication command is invoked.
        let base = Path::new(l::PRIVATE_S23).join(format!(
            "component-pending-protection-{}-{}",
            std::process::id(),
            hex_id(&l::random()?)
        ));
        stage("FIXTURE_DIRECTORY", private_dir(&base))?;
        let root = base.join("p");
        private_dir(&root)?;
        private_dir(&root.join("send"))?;
        let directory = root.join("send/native-5");
        private_dir(&directory)?;
        let clock = base.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        let network = [141; 32];
        let session = [142; 32];
        let seeds = [[143; 32], [144; 32]];
        let metrics = Arc::new(Metrics::default());
        let mut originals = Vec::new();
        let mut stores = Vec::new();
        for (domain, name) in ["sa", "sb"].iter().enumerate() {
            let original = stage(
                "PROVISION",
                l::provision_s18_capacity_domain(
                    &root.join(name),
                    network,
                    session,
                    &clock,
                    &seeds[domain],
                    false,
                    w::Capacity::S18LabV1,
                ),
            )?;
            stores.push(stage(
                "STORE_OPEN",
                Store::open_with_clock(
                    &original.root,
                    metrics.clone(),
                    Arc::new(l::LogicalClock(clock.clone())),
                ),
            )?);
            originals.push(original);
        }
        let mut original_bytes = [11; 160];
        original_bytes[..32].copy_from_slice(&network);
        let pair = pair(original_bytes, &originals[0], &originals[1], &metrics);
        let services = originals.into_iter().map(service).collect::<Vec<_>>();
        let old_member = |domain: u8, control: bool| {
            encode_association(&a::Association {
                object: [if control { 86 + domain } else { 80 + domain }; 32],
                length: if control { 19 } else { 3 },
                digest: [81 + domain; 32],
                grant: [82 + domain; 32],
                generation: 1,
                request: [if control { 86 + domain } else { 80 + domain }; 32],
            })
        };
        let previous = w::Statement {
            capacity: pair.capacity,
            pair: checked(pair.identity())?,
            request: [21; 32],
            kind: w::PUBLISH,
            generation: 1,
            session,
            native: w::NativeBinding {
                parent: [0; 32],
                head: [22; 32],
                private_manifest: [23; 32],
                public_record: [24; 32],
                command: [25; 32],
                command_kind: 3,
                archive_digest: [26; 32],
                archive_length: 3,
            },
            intents: [old_member(0, true), old_member(1, true)],
            closure: std::array::from_fn(|domain| w::Closure {
                root: old_member(domain as u8, false),
                members: vec![
                    old_member(domain as u8, false),
                    old_member(domain as u8, true),
                ],
                sets: vec![[83 + domain as u8; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let parent = stage(
            "PARENT_CERTIFICATE",
            fixture_certificate(&pair, &previous, &seeds, None),
        )?;
        let archive = b"public-pending-archive".to_vec();
        let descriptor = b"public-pending-descriptor".to_vec();
        let statement = stage(
            "PROSPECTIVE_FIXTURE",
            fixture_native_kind(
                &base,
                &directory,
                &pair,
                &previous,
                &services,
                &stores,
                &metrics,
                5,
                archive.clone(),
                descriptor.clone(),
                [(0, vec![51; 17]), (1, vec![52; 29]), (2, vec![53; 19])],
                2,
            ),
        )?;
        l::write(
            &directory.join("native-binding"),
            &statement.native.encode(),
        )?;
        l::write(&directory.join("parent-committed"), &parent.encode()?)?;
        for domain in 0..2 {
            l::write(
                &directory.join(format!("writer-{domain}")),
                services[domain]
                    .writer
                    .as_ref()
                    .ok_or(Error::Denied)?
                    .bytes(),
            )?;
            l::write(&directory.join(format!("archive-slot-{domain}")), &[1])?;
        }
        let missing_path = directory.join("protected-1-127");
        let missing = retained_evidence_file(&missing_path, a::MAX_PROTECTED, None)?.to_vec();
        std::fs::remove_file(&missing_path).map_err(|_| Error::StorageUnavailable)?;
        let inspect = |committed| {
            inspect_native(
                &root,
                &pair,
                &previous,
                [&services[0], &services[1]],
                5,
                None,
                committed,
            )
        };
        let pending = stage("PENDING_INSPECTION", inspect(false))?;
        pending.matches(&statement.native, &descriptor, &archive)?;
        pending.check_frozen()?;
        assert!(!pending.protection_complete && pending.committed.is_none());
        assert_eq!(pending.upload[0].sets.len(), 2);
        assert_eq!(pending.upload[1].members.len(), 3);
        assert_eq!(pending.upload[1].sets.len(), 1);
        assert_eq!(pending.upload[1].receipts.len(), 1);
        assert!(
            native2_closure(
                &previous.closure[1],
                &statement.closure[1],
                statement.intents[1],
                &pending.upload[1],
                pair.capacity
            )
            .is_err()
        );
        // Missing responses belong only to a fully bound prospective proposal.
        // Required identity/request/time material and completed protections stay strict.
        for name in [
            "native-binding",
            "parent-committed",
            "writer-0",
            "writer-1",
            "archive-slot-0",
            "archive-slot-1",
            "receipt-0-127",
            "request-1-127",
            "admission-1-127",
            "expected-0-127",
            "set-1-127",
            "set-time-1-127",
        ] {
            let path = directory.join(name);
            let raw = std::fs::read(&path).map_err(|_| Error::StorageUnavailable)?;
            std::fs::remove_file(&path).map_err(|_| Error::StorageUnavailable)?;
            assert!(inspect(false).is_err(), "missing prospective component");
            l::write(&path, &raw)?;
        }
        for name in [
            "native-binding",
            "parent-committed",
            "writer-0",
            "writer-1",
            "archive-slot-1",
            "control",
            "expected-1-127",
            "set-time-1-127",
            "protected-0-127",
        ] {
            let path = directory.join(name);
            let raw = std::fs::read(&path).map_err(|_| Error::StorageUnavailable)?;
            let mut wrong = raw.clone();
            *wrong.first_mut().ok_or(Error::Denied)? ^= 1;
            std::fs::write(&path, &wrong).map_err(|_| Error::StorageUnavailable)?;
            assert!(inspect(false).is_err(), "altered prospective component");
            std::fs::write(&path, &raw).map_err(|_| Error::StorageUnavailable)?;
        }
        let committed = stage(
            "CANDIDATE_CERTIFICATE",
            fixture_certificate(&pair, &statement, &seeds, Some(&parent)),
        )?
        .encode()?;
        // The production publisher saves all requests, times, owner ciphertext
        // and the complete statement before the first deposit. A later domain
        // can stop partway through its first batch, before a ticket/receipt or
        // expected protection has been retained. Its proposed closure remains
        // exact, but these unsigned planned members are not retained obligations.
        let partial_names = [
            "receipt-1-01",
            "receipt-1-127",
            "protected-1-0",
            "expected-1-0",
            "expected-1-127",
        ];
        let mut removed = Vec::new();
        for name in partial_names {
            let path = directory.join(name);
            let raw = std::fs::read(&path).map_err(|_| Error::StorageUnavailable)?;
            std::fs::remove_file(&path).map_err(|_| Error::StorageUnavailable)?;
            removed.push((path, raw));
        }
        let partial = stage("PARTIAL_UPLOAD_INSPECTION", inspect(false))?;
        partial.matches(&statement.native, &descriptor, &archive)?;
        partial.check_frozen()?;
        assert!(!partial.protection_complete && partial.committed.is_none());
        assert_eq!(partial.upload[0].members.len(), 3);
        assert_eq!(partial.upload[1].members.len(), 1);
        assert!(partial.upload[1].sets.is_empty() && partial.upload[1].receipts.is_empty());
        l::write(&directory.join("committed"), &committed)?;
        assert!(inspect(true).is_err());
        assert!(inspect(false).is_err());
        std::fs::remove_file(directory.join("committed")).map_err(|_| Error::StorageUnavailable)?;
        // Existing malformed proof bytes are never interpreted as absence.
        let receipt_path = directory.join("receipt-1-00");
        let receipt = std::fs::read(&receipt_path).map_err(|_| Error::StorageUnavailable)?;
        let mut altered = receipt.clone();
        *altered.first_mut().ok_or(Error::Invalid)? ^= 1;
        std::fs::write(&receipt_path, altered).map_err(|_| Error::StorageUnavailable)?;
        assert!(inspect(false).is_err());
        std::fs::write(&receipt_path, receipt).map_err(|_| Error::StorageUnavailable)?;
        // A changed original parent is refused even for a partial upload.
        let mut wrong_parent = previous.clone();
        wrong_parent.native.head[0] ^= 1;
        assert!(
            inspect_native(
                &root,
                &pair,
                &wrong_parent,
                [&services[0], &services[1]],
                5,
                None,
                false,
            )
            .is_err()
        );
        for (path, raw) in removed {
            l::write(&path, &raw)?;
        }
        // The original inspection binds missing outputs too: a newly recovered
        // response requires a fresh full inspection, not a stale cache permit.
        assert!(partial.check_frozen().is_err());
        let hole = directory.join("receipt-1-00");
        let retained_receipt = std::fs::read(&hole).map_err(|_| Error::StorageUnavailable)?;
        std::fs::remove_file(&hole).map_err(|_| Error::StorageUnavailable)?;
        assert!(inspect(false).is_err());
        l::write(&hole, &retained_receipt)?;
        l::write(&directory.join("committed"), &committed)?;
        assert!(inspect(true).is_err());
        assert!(inspect(false).is_err());
        std::fs::remove_file(directory.join("committed")).map_err(|_| Error::StorageUnavailable)?;
        l::write(&missing_path, &missing)?;
        assert!(pending.check_frozen().is_err());
        let completed_upload = stage("PROTECTION_COMPLETE_INSPECTION", inspect(false))?;
        assert!(completed_upload.protection_complete && completed_upload.committed.is_none());
        assert_eq!(completed_upload.upload[1].sets.len(), 2);
        l::write(&directory.join("committed"), &committed)?;
        let committed_upload = stage("COMMITTED_INSPECTION", inspect(true))?;
        assert!(committed_upload.protection_complete);
        assert_eq!(
            committed_upload.committed.as_deref(),
            Some(committed.as_slice())
        );
        drop(stores);
        std::fs::remove_dir_all(base).map_err(|_| Error::StorageUnavailable)
    }

    fn fixture_discovery(
        root: &Path,
        directory: &Path,
        controls: &[(&w::Statement, &[u8])],
    ) -> Result<()> {
        fixture_discovery_prefix(root, directory, controls, controls.len())
    }
    fn fixture_discovery_prefix(
        root: &Path,
        directory: &Path,
        controls: &[(&w::Statement, &[u8])],
        present: usize,
    ) -> Result<()> {
        private_dir(directory)?;
        let mut controls = controls.to_vec();
        controls.sort_by_key(|(_, bytes)| p::hash(bytes, &Metrics::default()));
        for (ordinal, (statement, bytes)) in controls.into_iter().take(present).enumerate() {
            l::write(&directory.join(format!("control-{ordinal}")), bytes)?;
            l::write(
                &directory.join(format!("intent-{ordinal}")),
                &checked(checked(statement.intent())?.encode())?,
            )?;
            let owner = directory.join(format!("owner-{ordinal}"));
            private_dir(&owner)?;
            let original = root
                .parent()
                .ok_or(Error::Denied)?
                .join("originals/owner-1");
            let mut request = b"PNDRS17A\x02".to_vec();
            request.push(5);
            for path in [
                original.join("original"),
                original.join("original-recovery-backend"),
                directory.join(format!("control-{ordinal}")),
                directory.join(format!("intent-{ordinal}")),
            ] {
                path_blob(&mut request, &path)?;
            }
            let mut exit = b"PNDR-CHILD-EXIT-v1\n".to_vec();
            exit.extend(0i32.to_be_bytes());
            exit.extend(1u64.to_be_bytes());
            exit.push(0);
            for (name, raw) in [
                ("request", request),
                ("stdout", b"S17_ARCHIVE_OWNER_COMPLETE=5\n".to_vec()),
                ("stderr", vec![]),
                ("exit", exit),
            ] {
                l::write(&owner.join(format!("owner-5.{name}")), &raw)?;
            }
        }
        Ok(())
    }

    fn native2_fixture(selected: bool, selected3: bool) -> Result<()> {
        native_fixture(selected, selected3, false)
    }
    fn native_fixture(selected: bool, selected3: bool, suffix: bool) -> Result<()> {
        fn stage<T>(label: &'static str, result: Result<T>) -> Result<T> {
            assert!(result.is_ok(), "{label}");
            result
        }
        let base = Path::new(l::PRIVATE_S23).join(if suffix {
            "component-native4-suffix-01"
        } else if selected3 {
            "component-native3-selected-01"
        } else if selected {
            "component-native2-selected-02"
        } else {
            "component-native2-resume-01"
        });
        l::need(!base.exists())?;
        private_dir(&base)?;
        let root = base.join("p");
        private_dir(&root)?;
        private_dir(&root.join("send"))?;
        let directory = root.join("send/native-2");
        private_dir(&directory)?;
        let clock = base.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        let network = l::random()?;
        let session = l::random()?;
        let metrics = Arc::new(Metrics::default());
        let mut services = Vec::new();
        let mut stores = Vec::new();
        let mut original_values = Vec::new();
        let seeds = [l::random()?, l::random()?];
        for (index, name) in ["sa", "sb"].iter().enumerate() {
            let original = l::provision_s18_capacity_domain(
                &root.join(name),
                network,
                session,
                &clock,
                &seeds[index],
                false,
                w::Capacity::S18LabV1,
            )?;
            stores.push(Store::open_with_clock(
                &original.root,
                metrics.clone(),
                Arc::new(l::LogicalClock(clock.clone())),
            )?);
            original_values.push(original);
        }
        let mut original_bytes = [11; 160];
        original_bytes[..32].copy_from_slice(&network);
        let pair = pair(
            original_bytes,
            &original_values[0],
            &original_values[1],
            &metrics,
        );
        services.extend(original_values.into_iter().map(service));
        let archive = b"disposable-component-archive".to_vec();
        let descriptor = b"disposable-component-descriptor".to_vec();
        let copies = [(0u8, vec![51; 17]), (1, vec![52; 29]), (2, vec![53; 19])];
        let old_closure = |domain: u8| {
            let member = encode_association(&a::Association {
                object: [80 + domain; 32],
                length: 3,
                digest: [81 + domain; 32],
                grant: [82 + domain; 32],
                generation: 1,
                request: [80 + domain; 32],
            });
            w::Closure {
                root: member,
                members: vec![member],
                sets: vec![[83 + domain; 64]],
            }
        };
        // The caller's original certificate is tested independently. Here the
        // supplied original prefix is DATA; this fixture tests only the newly
        // admitted files/receipts and never invokes a publication authority.
        let mut original = w::Statement {
            capacity: pair.capacity,
            pair: checked(pair.identity())?,
            request: [21; 32],
            kind: w::PUBLISH,
            generation: 1,
            session,
            native: w::NativeBinding {
                parent: [0; 32],
                head: [22; 32],
                private_manifest: [23; 32],
                public_record: [24; 32],
                command: [25; 32],
                command_kind: 3,
                archive_digest: [26; 32],
                archive_length: 3,
            },
            intents: [[0; 140]; 2],
            closure: [old_closure(0), old_closure(1)],
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        if selected3 {
            for domain in 0..2 {
                let intent = encode_association(&a::Association {
                    object: [86 + domain as u8; 32],
                    length: 19,
                    digest: p::hash(&[57; 19], &metrics),
                    grant: [88 + domain as u8; 32],
                    generation: 1,
                    request: [86 + domain as u8; 32],
                });
                original.intents[domain] = intent;
                original.closure[domain].members.push(intent);
            }
        }
        let candidate = fixture_native(
            &base,
            &directory,
            &pair,
            &original,
            &services,
            &stores,
            &metrics,
            2,
            archive.clone(),
            descriptor.clone(),
            copies.clone(),
        )?;
        let retained =
            inspect_native2(&root, &pair, &original, [&services[0], &services[1]], None)?;
        let retained = if selected {
            use ed25519_dalek::{Signer, SigningKey};
            let keys = seeds.map(|seed| SigningKey::from_bytes(&seed));
            let original_certificate = if selected3 {
                Some(fixture_certificate(&pair, &original, &seeds, None)?)
            } else {
                None
            };
            let transaction =
                fixture_certificate(&pair, &candidate, &seeds, original_certificate.as_ref())?;
            let encoded = transaction.encode()?;
            stage(
                "S23_COMPONENT_SELECTED2_FULL_CERTIFICATE",
                selected2_certificate(&pair, &candidate, &encoded),
            )?;
            let mut pins = Selected2Plan {
                hashes: [
                    p::hash(&checked(candidate.encode())?, &metrics),
                    p::hash(&descriptor, &metrics),
                    p::hash(&archive, &metrics),
                    p::hash(&encoded, &metrics),
                ],
            };
            // Explicit selected mode never falls back to pending native-2.
            l::need(
                inspect_native2(
                    &root,
                    &pair,
                    &original,
                    [&services[0], &services[1]],
                    Some(&pins),
                )
                .is_err(),
            )?;
            let four = v::Transaction {
                statement: candidate.clone(),
                records: transaction.records[..4].to_vec(),
            };
            l::need(selected2_certificate(&pair, &candidate, &four.encode()?).is_err())?;
            l::write(&directory.join("committed"), &encoded)?;
            l::need(
                inspect_native2(&root, &pair, &original, [&services[0], &services[1]], None)
                    .is_err(),
            )?;
            let exact = stage(
                "S23_COMPONENT_SELECTED2_EXACT_INVENTORY",
                inspect_native2(
                    &root,
                    &pair,
                    &original,
                    [&services[0], &services[1]],
                    Some(&pins),
                ),
            )?;
            pins.hashes[3][0] ^= 1;
            l::need(
                inspect_native2(
                    &root,
                    &pair,
                    &original,
                    [&services[0], &services[1]],
                    Some(&pins),
                )
                .is_err(),
            )?;
            stage(
                "S23_COMPONENT_SELECTED2_CURRENT_A",
                selected2_current(&pair, &transaction, &transaction, 0),
            )?;
            stage(
                "S23_COMPONENT_SELECTED2_CURRENT_B_PREFIX",
                selected2_current(&pair, &transaction, &four, 1),
            )?;
            l::need(selected2_current(&pair, &transaction, &four, 0).is_err())?;
            let mut wrong = v::Transaction {
                statement: candidate.clone(),
                records: transaction.records[..4].to_vec(),
            };
            wrong.records[2] = wrong.records[1].clone();
            l::need(selected2_current(&pair, &transaction, &wrong, 1).is_err())?;
            wrong.statement = original.clone();
            l::need(selected2_current(&pair, &transaction, &wrong, 1).is_err())?;
            wrong.statement = candidate.clone();
            wrong.statement.native.head[0] ^= 1;
            l::need(selected2_current(&pair, &transaction, &wrong, 1).is_err())?;
            for domain in 0..2 {
                let challenge = [70 + domain as u8; 32];
                let (revision, cut) = selected2_floor(&transaction, domain)?;
                let fields = w::SnapshotFields {
                    pair: checked(pair.identity())?,
                    challenge,
                    generation: candidate.generation,
                    session: candidate.session,
                    head: candidate.native.head,
                    publication: checked(candidate.identity())?,
                    revision,
                    cut,
                    pending: [0; 32],
                    ready: true,
                    domain: domain as u8,
                };
                let observe = |fields: &w::SnapshotFields,
                               records: Vec<w::Record>|
                 -> Result<v::Observation> {
                    let mut snapshot = checked(fields.body())?;
                    snapshot.extend(
                        keys[domain]
                            .sign(&w::signature_message(&snapshot))
                            .to_bytes(),
                    );
                    Ok(v::Observation { snapshot, records })
                };
                stage(
                    "S23_COMPONENT_SELECTED2_CURRENT_OBSERVATION",
                    selected2_observation(
                        &pair,
                        &transaction,
                        domain,
                        challenge,
                        &stage(
                            "S23_COMPONENT_SELECTED2_POSITIVE_SNAPSHOT_ENCODING",
                            observe(&fields, vec![]),
                        )?,
                    ),
                )?;
                for change in 0..8 {
                    let mut wrong = fields.clone();
                    match change {
                        0 => wrong.head[0] ^= 1,
                        1 => wrong.publication[0] ^= 1,
                        2 => {
                            // A pending publication is a valid signed snapshot
                            // only when it is not ready. Test admission refusal
                            // after encoding instead of escaping from body().
                            wrong.pending[0] = 1;
                            wrong.ready = false;
                        }
                        3 => wrong.ready = false,
                        4 => wrong.generation += 1,
                        5 => wrong.session[0] ^= 1,
                        6 => wrong.revision += 1,
                        _ => wrong.challenge[0] ^= 1,
                    }
                    l::need(
                        selected2_observation(
                            &pair,
                            &transaction,
                            domain,
                            challenge,
                            &stage(
                                "S23_COMPONENT_SELECTED2_NEGATIVE_SNAPSHOT_ENCODING",
                                observe(&wrong, vec![]),
                            )?,
                        )
                        .is_err(),
                    )?;
                }
                l::need(
                    selected2_observation(
                        &pair,
                        &transaction,
                        domain,
                        challenge,
                        &observe(&fields, vec![transaction.records[domain].clone()])?,
                    )
                    .is_err(),
                )?;
            }
            if selected3 {
                let directory3 = root.join("send/native-3");
                private_dir(&directory3)?;
                let copies3 = [(0, vec![54; 17]), (1, vec![55; 29]), (2, vec![56; 19])];
                let candidate3 = fixture_native(
                    &base,
                    &directory3,
                    &pair,
                    &candidate,
                    &services,
                    &stores,
                    &metrics,
                    3,
                    archive.clone(),
                    descriptor.clone(),
                    copies3,
                )?;
                let transaction3 =
                    fixture_certificate(&pair, &candidate3, &seeds, Some(&transaction))?;
                let encoded3 = transaction3.encode()?;
                let pins3 = Selected2Plan {
                    hashes: [
                        p::hash(&checked(candidate3.encode())?, &metrics),
                        p::hash(&descriptor, &metrics),
                        p::hash(&archive, &metrics),
                        p::hash(&encoded3, &metrics),
                    ],
                };
                assert!(
                    inspect_native(
                        &root,
                        &pair,
                        &candidate,
                        [&services[0], &services[1]],
                        3,
                        Some(&pins3),
                        true
                    )
                    .is_err(),
                    "S23_COMPONENT_SELECTED3_MISSING_CERTIFICATE"
                );
                l::write(&directory3.join("committed"), &encoded3)?;
                let selected = stage(
                    "S23_COMPONENT_SELECTED3_EXACT_INVENTORY",
                    inspect_native(
                        &root,
                        &pair,
                        &candidate,
                        [&services[0], &services[1]],
                        3,
                        Some(&pins3),
                        true,
                    ),
                )?;
                let original_certificate = original_certificate.as_ref().ok_or(Error::Denied)?;
                let original_raw = original_certificate.encode()?;
                stage(
                    "S23_COMPONENT_SELECTED3_FULL_HISTORY",
                    selected_history_chain(&pair, &[&original_raw, &encoded, &encoded3]),
                )?;
                assert!(
                    selected_history_chain(&pair, &[&original_raw, &encoded3, &encoded]).is_err()
                );
                let wrong_chain =
                    fixture_certificate(&pair, &candidate3, &seeds, None)?.encode()?;
                assert!(
                    selected_history_chain(&pair, &[&original_raw, &encoded, &wrong_chain])
                        .is_err()
                );
                assert!(selected2_current(&pair, &transaction3, &transaction, 0).is_err());
                selected2_current(&pair, &transaction3, &transaction3, 0)?;
                let b4 = v::Transaction {
                    statement: candidate3.clone(),
                    records: transaction3.records[..4].to_vec(),
                };
                selected2_current(&pair, &transaction3, &b4, 1)?;
                for domain in 0..2 {
                    let challenge = [90 + domain as u8; 32];
                    let (revision, cut) = selected2_floor(&transaction3, domain)?;
                    let fields = w::SnapshotFields {
                        pair: checked(pair.identity())?,
                        challenge,
                        generation: candidate3.generation,
                        session: candidate3.session,
                        head: candidate3.native.head,
                        publication: checked(candidate3.identity())?,
                        revision,
                        cut,
                        pending: [0; 32],
                        ready: true,
                        domain: domain as u8,
                    };
                    let mut snapshot = checked(fields.body())?;
                    snapshot.extend(
                        keys[domain]
                            .sign(&w::signature_message(&snapshot))
                            .to_bytes(),
                    );
                    let observation = v::Observation {
                        snapshot,
                        records: vec![],
                    };
                    stage(
                        "S23_COMPONENT_SELECTED3_CHALLENGED_CURRENT",
                        selected2_observation(
                            &pair,
                            &transaction3,
                            domain,
                            challenge,
                            &observation,
                        ),
                    )?;
                    assert!(
                        selected2_observation(&pair, &transaction, domain, challenge, &observation)
                            .is_err()
                    );
                }
                let mut wrong_pins = Selected2Plan {
                    hashes: pins3.hashes,
                };
                wrong_pins.hashes[3][0] ^= 1;
                assert!(
                    inspect_native(
                        &root,
                        &pair,
                        &candidate,
                        [&services[0], &services[1]],
                        3,
                        Some(&wrong_pins),
                        true
                    )
                    .is_err()
                );
                let fragment = root
                    .join("send")
                    .join(format!("discovery-{}", "a".repeat(64)));
                private_dir(&fragment)?;
                private_dir(&fragment.join("owner-0"))?;
                let original_control = vec![57; 19];
                let controls = [
                    (&original_certificate.statement, original_control.as_slice()),
                    (
                        &candidate,
                        exact.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                    ),
                    (
                        &candidate3,
                        selected.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                    ),
                ];
                let first = controls
                    .iter()
                    .min_by_key(|(_, bytes)| p::hash(bytes, &metrics))
                    .ok_or(Error::Denied)?;
                l::write(&fragment.join("control-0"), first.1)?;
                l::write(
                    &fragment.join("intent-0"),
                    &checked(checked(first.0.intent())?.encode())?,
                )?;
                let mut request = b"PNDRS17A\x02".to_vec();
                request.push(5);
                for path in [
                    base.join("originals/owner-1/original"),
                    base.join("originals/owner-1/original-recovery-backend"),
                    fragment.join("control-0"),
                    fragment.join("intent-0"),
                ] {
                    path_blob(&mut request, &path)?;
                }
                let mut exit = b"PNDR-CHILD-EXIT-v1\n".to_vec();
                exit.extend(0i32.to_be_bytes());
                exit.extend(1u64.to_be_bytes());
                exit.push(0);
                for (name, raw) in [
                    ("request", request),
                    ("stdout", b"S17_ARCHIVE_OWNER_COMPLETE=5\n".to_vec()),
                    ("stderr", vec![]),
                    ("exit", exit),
                ] {
                    l::write(&fragment.join(format!("owner-0/owner-5.{name}")), &raw)?;
                }
                stage(
                    "S23_COMPONENT_SELECTED3_FIRST_CONTROL_FRAGMENT",
                    inspect_fragment(&root, &pair, &fragment, controls),
                )?;
                if suffix {
                    let mut history = vec![original_raw.clone(), encoded.clone(), encoded3.clone()];
                    let mut retained_suffix = Vec::new();
                    let mut previous = candidate3.clone();
                    let mut previous_tx = v::Transaction::parse(&encoded3, &pair)?;
                    for serial in 4u8..=7 {
                        let directory = root.join(format!("send/native-{serial}"));
                        private_dir(&directory)?;
                        let native = fixture_native_kind(
                            &base,
                            &directory,
                            &pair,
                            &previous,
                            &services,
                            &stores,
                            &metrics,
                            serial,
                            archive.clone(),
                            descriptor.clone(),
                            [
                                (0, vec![60 + serial * 3; 17]),
                                (1, vec![61 + serial * 3; 29]),
                                (2, vec![62 + serial * 3; 19]),
                            ],
                            if serial == 7 { 1 } else { 2 },
                        )?;
                        if serial == 7 {
                            assert_eq!(native.native.command_kind, 1);
                            assert_eq!(native.native.public_record, previous.native.public_record);
                            native_suffix_chain(&pair, &previous, &native)?;
                            for mutation in 0..4 {
                                let mut wrong = native.clone();
                                match mutation {
                                    0 => wrong.native.public_record[0] ^= 1,
                                    1 => wrong.native.command_kind = 2,
                                    2 => {
                                        wrong.native.private_manifest =
                                            previous.native.private_manifest
                                    }
                                    _ => wrong.native.command[0] ^= 1,
                                }
                                assert!(native_suffix_chain(&pair, &previous, &wrong).is_err());
                            }
                        }
                        let transaction =
                            fixture_certificate(&pair, &native, &seeds, Some(&previous_tx))?;
                        let committed = transaction.encode()?;
                        let pins = Selected2Plan {
                            hashes: [
                                p::hash(&checked(native.encode())?, &metrics),
                                p::hash(&descriptor, &metrics),
                                p::hash(&archive, &metrics),
                                p::hash(&committed, &metrics),
                            ],
                        };
                        if serial == 7 {
                            // Reuse this fixture's authentic native7 certificate.
                            // This checks action admission DATA, not a Store call;
                            // actual terminal replication is qualified separately.
                            let prefix = v::Transaction {
                                statement: native.clone(),
                                records: transaction.records[..4].to_vec(),
                            }
                            .encode()?;
                            let mut action = super::super::CompletedTerminalDescriptor {
                                attempt_index: 12,
                                output: PathBuf::from("/public-fixture"),
                                authority_before: [1; 32],
                                selected: pins.hashes,
                                expected_b_prefix: l::s23_terminal_sha256(&prefix),
                                allow_already_exact: false,
                            };
                            assert!(!super::super::completed_terminal_precheck(
                                &pair, &action, &committed, &committed, &prefix
                            )?);
                            assert!(
                                super::super::completed_terminal_precheck(
                                    &pair, &action, &committed, &committed, &committed
                                )
                                .is_err()
                            );
                            action.allow_already_exact = true;
                            assert!(super::super::completed_terminal_precheck(
                                &pair, &action, &committed, &committed, &committed
                            )?);
                            action.selected[0][0] ^= 1;
                            assert!(
                                super::super::completed_terminal_precheck(
                                    &pair, &action, &committed, &committed, &prefix
                                )
                                .is_err()
                            );
                            action.selected = pins.hashes;
                            assert!(
                                super::super::completed_terminal_precheck(
                                    &pair, &action, &committed, &encoded3, &prefix
                                )
                                .is_err()
                            );
                            action.expected_b_prefix[0] ^= 1;
                            assert!(
                                super::super::completed_terminal_precheck(
                                    &pair, &action, &committed, &committed, &prefix
                                )
                                .is_err()
                            );
                        }
                        if serial >= 5 {
                            l::write(&directory.join("native-binding"), &native.native.encode())?;
                            for domain in 0..2 {
                                l::write(&directory.join(format!("archive-slot-{domain}")), &[1])?;
                            }
                            let pending = inspect_native(
                                &root,
                                &pair,
                                &previous,
                                [&services[0], &services[1]],
                                serial,
                                None,
                                false,
                            )?;
                            pending.matches(&native.native, &descriptor, &archive)?;
                            assert!(pending.committed.is_none());
                            pending.check_frozen()?;
                            if serial == 7 {
                                // Exercise GATE6 with the real authenticated
                                // fixture ancestry and retained owner/receipt files.
                                let suffix6: &[RetainedNative2] = &retained_suffix[1..];
                                let sixth = suffix6.last().ok_or(Error::Denied)?;
                                let binding = Gated6Plan {
                                    selected: [
                                        p::hash(&checked(sixth.statement.encode())?, &metrics),
                                        p::hash(&sixth.descriptor, &metrics),
                                        p::hash(&sixth.archive, &metrics),
                                        p::hash(
                                            sixth.committed.as_deref().ok_or(Error::Denied)?,
                                            &metrics,
                                        ),
                                    ],
                                    pending: [pins.hashes[0], pins.hashes[1], pins.hashes[2]],
                                };
                                check_gated6_selection(&binding, suffix6, Some(&pending))?;
                                assert!(check_gated6_selection(&binding, suffix6, None).is_err());
                                assert!(
                                    check_gated6_selection(&binding, &suffix6[..1], Some(&pending))
                                        .is_err()
                                );
                                assert!(
                                    check_gated6_selection(
                                        &binding,
                                        &retained_suffix,
                                        Some(&pending)
                                    )
                                    .is_err()
                                );
                                for index in 0..7 {
                                    let mut wrong = Gated6Plan {
                                        selected: binding.selected,
                                        pending: binding.pending,
                                    };
                                    if index < 4 {
                                        wrong.selected[index][0] ^= 1;
                                    } else {
                                        wrong.pending[index - 4][0] ^= 1;
                                    }
                                    assert!(
                                        check_gated6_selection(&wrong, suffix6, Some(&pending))
                                            .is_err()
                                    );
                                }
                                let mut wrong = pending.clone();
                                wrong.statement.native.command_kind = 2;
                                assert!(
                                    check_gated6_selection(&binding, suffix6, Some(&wrong))
                                        .is_err()
                                );
                                wrong = pending.clone();
                                wrong.committed = Some(committed.clone());
                                assert!(
                                    check_gated6_selection(&binding, suffix6, Some(&wrong))
                                        .is_err()
                                );
                                let mut wrong_suffix = suffix6.to_vec();
                                wrong_suffix[1].statement.native.command_kind = 1;
                                assert!(
                                    check_gated6_selection(&binding, &wrong_suffix, Some(&pending))
                                        .is_err()
                                );
                                let mut body = native.native.encode().to_vec();
                                l::blob(&mut body, &descriptor)?;
                                body.extend((archive.len() as u64).to_be_bytes());
                                body.extend(&archive);
                                pending.matches_publication_body(&body)?;
                                assert!(sixth.matches_publication_body(&body).is_err());
                                for offset in [32, 201 + 4, body.len() - 1] {
                                    let mut wrong = body.clone();
                                    wrong[offset] ^= 1;
                                    assert!(pending.matches_publication_body(&wrong).is_err());
                                }
                                body.push(0);
                                assert!(pending.matches_publication_body(&body).is_err());
                            }
                        }
                        // An uncertain prepared descendant is never skipped.
                        assert!(
                            inspect_native(
                                &root,
                                &pair,
                                &previous,
                                [&services[0], &services[1]],
                                serial,
                                if serial == 4 { Some(&pins) } else { None },
                                true
                            )
                            .is_err()
                        );
                        if serial > 4 {
                            let prefix = history[..4].iter().map(Vec::as_slice).collect::<Vec<_>>();
                            assert!(
                                inspect_committed_suffix(
                                    &root,
                                    &pair,
                                    [&services[0], &services[1]],
                                    &prefix,
                                    serial as usize
                                )
                                .is_err()
                            );
                        }
                        l::write(&directory.join("committed"), &committed)?;
                        let retained = inspect_native(
                            &root,
                            &pair,
                            &previous,
                            [&services[0], &services[1]],
                            serial,
                            if serial == 4 { Some(&pins) } else { None },
                            true,
                        )?;
                        if serial == 4 {
                            let mut wrong = Selected2Plan {
                                hashes: pins.hashes,
                            };
                            wrong.hashes[3][0] ^= 1;
                            assert!(
                                inspect_native(
                                    &root,
                                    &pair,
                                    &previous,
                                    [&services[0], &services[1]],
                                    serial,
                                    Some(&wrong),
                                    true
                                )
                                .is_err()
                            );
                            assert!(
                                inspect_native(
                                    &root,
                                    &pair,
                                    &previous,
                                    [&services[0], &services[1]],
                                    serial,
                                    None,
                                    true
                                )
                                .is_err()
                            );
                        }
                        previous = native;
                        previous_tx = transaction;
                        history.push(committed);
                        retained_suffix.push(retained);
                        let prefix = history[..4].iter().map(Vec::as_slice).collect::<Vec<_>>();
                        let reentry = inspect_committed_suffix(
                            &root,
                            &pair,
                            [&services[0], &services[1]],
                            &prefix,
                            serial as usize,
                        )?;
                        assert_eq!(reentry.len(), serial as usize - 4);
                        for candidate in &reentry {
                            candidate.check_frozen()?;
                        }
                        if serial == 7 {
                            check_completed_tail7_selection(&pins.hashes, &reentry, None)?;
                            assert!(
                                check_completed_tail7_selection(&pins.hashes, &reentry[..2], None)
                                    .is_err()
                            );
                            assert!(
                                check_completed_tail7_selection(
                                    &pins.hashes,
                                    &reentry,
                                    reentry.last()
                                )
                                .is_err()
                            );
                            for index in 0..4 {
                                let mut wrong = pins.hashes;
                                wrong[index][0] ^= 1;
                                assert!(
                                    check_completed_tail7_selection(&wrong, &reentry, None)
                                        .is_err()
                                );
                            }
                            let mut wrong = reentry.clone();
                            wrong[2].committed = None;
                            assert!(
                                check_completed_tail7_selection(&pins.hashes, &wrong, None)
                                    .is_err()
                            );
                            wrong = reentry.clone();
                            wrong[2].statement.native.command_kind = 2;
                            assert!(
                                check_completed_tail7_selection(&pins.hashes, &wrong, None)
                                    .is_err()
                            );
                        }
                        let mut raw = history.iter().map(Vec::as_slice).collect::<Vec<_>>();
                        raw.swap(serial as usize - 2, serial as usize - 1);
                        assert!(selected_history_chain(&pair, &raw).is_err());
                        let mut controls = vec![
                            (&original_certificate.statement, original_control.as_slice()),
                            (
                                &candidate,
                                exact.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                            ),
                            (
                                &candidate3,
                                selected.copies.last().ok_or(Error::Denied)?.1.as_slice(),
                            ),
                        ];
                        controls.extend(retained_suffix.iter().map(|retained| {
                            (
                                &retained.statement,
                                retained.copies.last().unwrap().1.as_slice(),
                            )
                        }));
                        let partial = root
                            .join("send")
                            .join(format!("discovery-{:064x}", serial + 20));
                        fixture_discovery_prefix(&root, &partial, &controls, 1)?;
                        assert!(
                            inspect_complete_discovery(&root, &pair, &partial, &controls).is_err()
                        );
                        inspect_partial_discovery(&root, &pair, &partial, &controls)?;
                        let before = partial_discovery_shape(&partial, controls.len())?;
                        l::write(&partial.join("control-1"), controls[0].1)?;
                        assert_ne!(partial_discovery_shape(&partial, controls.len())?, before);
                        // Retain the deliberately altered partial as failed DATA;
                        // do not let it stand in for the complete ordinary capture.
                        let control_map = controls
                            .iter()
                            .map(|(_, bytes)| (p::hash(bytes, &metrics), bytes.to_vec()))
                            .collect();
                        assert!(
                            s19::existing_discovery(
                                &root.join("send"),
                                &control_map,
                                pair.capacity
                            )?
                            .is_none()
                        );
                        let discovery = root.join("send").join(format!("discovery-{serial:064x}"));
                        fixture_discovery(&root, &discovery, &controls)?;
                        inspect_complete_discovery(&root, &pair, &discovery, &controls)?;
                        assert_eq!(
                            s19::existing_discovery(
                                &root.join("send"),
                                &control_map,
                                pair.capacity
                            )?,
                            Some(discovery.clone())
                        );
                        assert_eq!(
                            s19::existing_discovery(
                                &root.join("send"),
                                &control_map,
                                pair.capacity
                            )?,
                            Some(discovery.clone())
                        );
                        let mut reversed = controls.clone();
                        reversed.swap(0, 1);
                        // Control ordering is canonical digest order, independent
                        // of the caller's list order.
                        inspect_complete_discovery(&root, &pair, &discovery, &reversed)?;
                        assert!(
                            inspect_complete_discovery(
                                &root,
                                &pair,
                                &discovery,
                                &controls[..controls.len() - 1]
                            )
                            .is_err()
                        );
                    }
                    let cache = Cache {
                        manifest: Manifest {
                            pin_sha256: [0; 32],
                            projection_sha256: [0; 32],
                            delivery: vec![],
                            native: vec![],
                        },
                        inventory: vec![],
                        delivery: std::array::from_fn(|_| empty()),
                        native: [empty(), empty()],
                        copies: vec![(2, original_control.clone())],
                        committed: original_raw.clone(),
                        pending_set: [0; 64],
                        files: vec![],
                        upload_dispatched: false,
                        complete: true,
                        probe: None,
                        repeat_discovery_started: false,
                        native2: Some(exact.clone()),
                        native2_resumed: false,
                        selected2: false,
                        native3: Some(selected.clone()),
                        native4: Some(retained_suffix[0].clone()),
                        suffix: retained_suffix[1..].to_vec(),
                        pending_suffix: None,
                        suffix_discoveries: vec![],
                        fragment: None,
                        completed_discovery: None,
                        gated5: false,
                        gated6: false,
                    };
                    assert_eq!(cache.selected_serial(), 7);
                    assert_eq!(
                        cache.current()?,
                        history.last().ok_or(Error::Denied)?.as_slice()
                    );
                    for upload in cache.native_union() {
                        assert_eq!(upload.members.len(), 18);
                        assert_eq!(upload.sets.len(), 12);
                        assert_eq!(upload.receipts.len(), 12);
                        assert_eq!(
                            upload
                                .members
                                .iter()
                                .map(|member| member.object)
                                .collect::<std::collections::BTreeSet<_>>()
                                .len(),
                            18
                        );
                    }
                    assert_eq!(cache.copies_union().len(), 19);
                    let observed = Observation {
                        objects: 0,
                        bytes: 0,
                        providers: [vec![], vec![]],
                        ordinary_uploads: None,
                    };
                    let first = discovery_response(&cache, &observed, pair.capacity)?;
                    let second = discovery_response(&cache, &observed, pair.capacity)?;
                    assert_eq!(first, second);
                    let mut response = l::Cursor::new(&first);
                    response.tag(b"PNDRS19RD\x01")?;
                    assert_eq!(response.blob(pair.capacity.max_body())?, cache.current()?);
                    assert_eq!(response.byte()?, 7);
                    for raw in &history {
                        assert_eq!(response.blob(pair.capacity.max_body())?, raw.as_slice());
                    }
                    assert_eq!(response.byte()?, 0);
                    assert_eq!(response.byte()?, 0);
                    response.end()?;
                    for domain in 0..2 {
                        selected2_current(&pair, &previous_tx, &previous_tx, domain)?;
                        assert!(
                            selected2_current(&pair, &previous_tx, &transaction3, domain).is_err()
                        );
                    }
                    // A complete signed leaf with an altered retained byte is
                    // still refused; authenticated certificates never waive DATA.
                    let leaf = retained_suffix.last().ok_or(Error::Denied)?;
                    l::write(&root.join("send/native-7/extra"), b"unexpected")?;
                    assert!(leaf.check_frozen().is_err());
                }
                l::write(&fragment.join("extra"), b"unexpected")?;
                assert!(inspect_fragment(&root, &pair, &fragment, controls).is_err());
                l::write(&directory3.join("extra"), b"unexpected")?;
                assert!(selected.check_frozen().is_err());
            }
            exact
        } else {
            retained
        };
        let uploaded = retained.upload.clone();
        retained.matches(&candidate.native, &descriptor, &archive)?;
        l::need(directory.join("committed").exists() == selected)?;
        let mut wrong = candidate.native.clone();
        wrong.head[0] ^= 1;
        l::need(
            retained.matches(&wrong, &descriptor, &archive).is_err()
                && retained
                    .matches(&candidate.native, b"foreign-descriptor", &archive)
                    .is_err()
                && retained
                    .matches(&candidate.native, &descriptor, b"foreign-archive")
                    .is_err(),
        )?;
        for change in 0..4 {
            let mut wrong = candidate.clone();
            match change {
                0 => wrong.native.parent[0] ^= 1,
                1 => wrong.generation += 1,
                2 => wrong.session[0] ^= 1,
                _ => wrong.native.command_kind = 1,
            }
            l::need(native2_chain(&pair, &original, &wrong).is_err())?;
        }
        let mut extra = candidate.closure[0].clone();
        extra.members.push(extra.members[0]);
        l::need(
            native2_closure(
                &original.closure[0],
                &extra,
                candidate.intents[0],
                &uploaded[0],
                pair.capacity,
            )
            .is_err(),
        )?;
        let mut excessive = uploaded[0].clone();
        excessive.sets.resize(33, [99; 64]);
        l::need(
            native2_closure(
                &original.closure[0],
                &candidate.closure[0],
                candidate.intents[0],
                &excessive,
                pair.capacity,
            )
            .is_err(),
        )?;
        // Preserve the original failed-files prefix; only this disposable
        // fixture is intentionally corrupted to exercise frozen-read refusal.
        std::fs::write(directory.join("descriptor"), b"changed")
            .map_err(|_| Error::StorageUnavailable)?;
        l::need(retained.check_frozen().is_err())?;
        std::fs::write(directory.join("descriptor"), &descriptor)
            .map_err(|_| Error::StorageUnavailable)?;
        retained.check_frozen()?;
        l::write(
            &directory.join(if selected { "unexpected" } else { "committed" }),
            b"not-a-certificate",
        )?;
        l::need(retained.check_frozen().is_err())?;
        Ok(())
    }

    #[test]
    fn complete_serving_discovery_admits_only_initial_and_one_readonly_repeat() {
        let mut state = DiscoveryState::Pending;
        let mut repeated = false;
        let mut observations = vec![];
        for expected in [false, true] {
            let response =
                complete_discovery_attempt(&mut state, true, false, &mut repeated, &[], |repeat| {
                    observations.push(repeat);
                    Ok(vec![u8::from(repeat)])
                })
                .unwrap();
            assert_eq!(response, [u8::from(expected)]);
            assert!(state == DiscoveryState::Ready);
        }
        assert_eq!(observations, [false, true]);
        assert!(repeated);
        assert!(
            complete_discovery_attempt(
                &mut state,
                true,
                false,
                &mut repeated,
                &[],
                |_| -> Result<()> { panic!("third discovery must not read providers") }
            )
            .is_err()
        );
        let mut probe_state = DiscoveryState::Pending;
        let mut probe_repeat = false;
        complete_discovery_attempt(
            &mut probe_state,
            true,
            true,
            &mut probe_repeat,
            &[],
            |repeat| {
                assert!(!repeat);
                Ok(())
            },
        )
        .unwrap();
        assert!(probe_state == DiscoveryState::Ready && !probe_repeat);
        assert!(
            complete_discovery_attempt(
                &mut probe_state,
                true,
                true,
                &mut probe_repeat,
                &[],
                |_| -> Result<()> { panic!("probe permits only its initial discovery") }
            )
            .is_err()
        );
        for (complete, probe, initial, body) in [
            (true, true, DiscoveryState::Ready, vec![]),
            (false, false, DiscoveryState::Ready, vec![]),
            (true, false, DiscoveryState::Ready, vec![1]),
            (true, false, DiscoveryState::Pending, vec![1]),
        ] {
            let mut state = initial;
            let mut repeated = false;
            assert!(
                complete_discovery_attempt(
                    &mut state,
                    complete,
                    probe,
                    &mut repeated,
                    &body,
                    |_| -> Result<()> { panic!("refused discovery must not read providers") }
                )
                .is_err()
            );
        }
    }

    #[test]
    fn failed_complete_repeat_is_consumed_and_cannot_reopen_the_gate() {
        let mut state = DiscoveryState::Ready;
        let mut repeated = false;
        let response: Result<()> =
            complete_discovery_attempt(&mut state, true, false, &mut repeated, &[], |repeat| {
                assert!(repeat);
                Err(Error::StorageUnavailable)
            });
        assert_eq!(response, Err(Error::StorageUnavailable));
        assert!(repeated && state == DiscoveryState::Failed);
        assert!(
            complete_discovery_attempt(
                &mut state,
                true,
                false,
                &mut repeated,
                &[],
                |_| -> Result<()> { panic!("failed repeated snapshot cannot be replayed") }
            )
            .is_err()
        );
    }

    #[test]
    fn repeat_discovery_evidence_is_fresh_and_never_overwrites_the_initial_snapshot() {
        let parent = std::env::temp_dir().join(format!(
            "s23-repeat-discovery-{}-{}",
            std::process::id(),
            hex_id(&l::random().unwrap())
        ));
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let original = parent.join("current-0.raw");
        std::fs::write(&original, b"first-authenticated-snapshot").unwrap();
        let root = fresh_repeat_discovery_evidence(&parent).unwrap();
        assert_eq!(root, parent.join("repeat-discovery"));
        let retained = root.join("current-0.raw");
        std::fs::write(&retained, b"second-authenticated-snapshot").unwrap();
        assert!(fresh_repeat_discovery_evidence(&parent).is_err());
        assert_eq!(
            std::fs::read(&original).unwrap(),
            b"first-authenticated-snapshot"
        );
        assert_eq!(
            std::fs::read(&retained).unwrap(),
            b"second-authenticated-snapshot"
        );
        std::fs::remove_file(retained).unwrap();
        std::fs::remove_dir(root).unwrap();
        std::fs::remove_file(original).unwrap();
        std::fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn complete_probe_paths_require_exact_paired_generations() {
        let root = Path::new(l::PRIVATE_S23);
        let output_two = root.join("rescue-01/control/rescue-provider-probe-02");
        let output_three = root.join("rescue-01/control/rescue-provider-probe-03");
        let socket_two = root.join("rescue-01/j2/c.sock");
        let socket_three = root.join("rescue-01/j3/c.sock");
        assert!(complete_probe_paths_allowed(&output_two, &socket_two));
        assert!(complete_probe_paths_allowed(&output_three, &socket_three));
        for (output, socket) in [
            (output_two.clone(), socket_three.clone()),
            (output_three.clone(), socket_two.clone()),
            (
                root.join("rescue-01/control/rescue-provider-probe-04"),
                socket_three.clone(),
            ),
            (output_three.clone(), root.join("rescue-01/j4/c.sock")),
            (output_three.join("."), socket_three.clone()),
            (output_three.clone(), root.join("rescue-01/j3/./c.sock")),
            (output_three.clone(), root.join("rescue-01/j3/../j3/c.sock")),
            (
                PathBuf::from(format!(
                    "{}//rescue-01/control/rescue-provider-probe-03",
                    l::PRIVATE_S23
                )),
                socket_three.clone(),
            ),
            (
                output_three.clone(),
                PathBuf::from(format!("{}//rescue-01/j3/c.sock", l::PRIVATE_S23)),
            ),
            (
                root.join("rescue-02/control/rescue-provider-probe-03"),
                socket_three.clone(),
            ),
            (output_three.clone(), root.join("rescue-02/j3/c.sock")),
        ] {
            assert!(!complete_probe_paths_allowed(&output, &socket));
        }
    }

    #[test]
    fn failed_postbind_setup_removes_only_the_owned_probe_socket() {
        let root = std::env::temp_dir().join(format!(
            "s23-probe-cleanup-{}-{}",
            std::process::id(),
            hex_id(&l::random().unwrap())
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("p.sock");
        let result: Result<()> = with_owned_probe_listener(&socket, |listener, _| {
            listener.set_nonblocking(true).unwrap();
            // A setup/evidence failure occurs before the accept loop starts.
            Err(Error::StorageUnavailable)
        });
        assert_eq!(result, Err(Error::StorageUnavailable));
        assert!(
            matches!(std::fs::symlink_metadata(&socket),Err(error) if error.kind()==std::io::ErrorKind::NotFound)
        );
        let mut replacement = None;
        let result: Result<()> = with_owned_probe_listener(&socket, |_, _| {
            std::fs::remove_file(&socket).unwrap();
            replacement = Some(UnixListener::bind(&socket).unwrap());
            Err(Error::StorageUnavailable)
        });
        assert!(result.is_err());
        use std::os::unix::fs::FileTypeExt;
        assert!(
            std::fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
        drop(replacement);
        std::fs::remove_file(&socket).unwrap();
        std::fs::remove_dir(&root).unwrap();
    }

    fn inventory_fixture() -> (Vec<u8>, Vec<(PathBuf, usize, p::Id)>, PathBuf, PathBuf) {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        let discovery = root
            .join("send")
            .join(format!("discovery-{}", "a".repeat(64)));
        let mut prior = b"PNDRS23CACHE\x01".to_vec();
        prior.extend([17; 32]);
        let mut files = Vec::new();
        for scope in 0..2 {
            let dir = root
                .join(if scope == 0 { "recv" } else { "send" })
                .join("admitted-delivery");
            for (index, name) in names(scope).into_iter().enumerate() {
                let path = dir.join(name);
                let hash = [1 + (scope * 26 + index) as u8; 32];
                path_blob(&mut prior, &path).unwrap();
                prior.extend(hash);
                files.push((path, 865, hash));
            }
        }
        assert_eq!(files.len(), 50);
        for path in [
            root.join("send/admitted-delivery/expected-1-0"),
            root.join("send/admitted-delivery/protected-1-0"),
            root.join("send/native-1/intent"),
            original_inventory_path(),
            discovery.join("intent-0"),
        ] {
            files.push((path, 865, [99; 32]));
        }
        (prior, files, root, discovery)
    }

    #[test]
    fn completed_inventory_retains_all_fifty_original_hashes_and_only_adds_original_pair() {
        let (prior, files, root, discovery) = inventory_fixture();
        assert!(original_files_unchanged(&prior, &files, &root, &discovery, [17; 32]).is_ok());
        let mut changed = files.clone();
        changed[17].2 = [88; 32];
        assert!(original_files_unchanged(&prior, &changed, &root, &discovery, [17; 32]).is_err());
        let mut missing = files.clone();
        missing.remove(4);
        assert!(original_files_unchanged(&prior, &missing, &root, &discovery, [17; 32]).is_err());
        let mut extra = files.clone();
        extra.push((
            root.join("send/admitted-delivery/request-1-03"),
            32,
            [7; 32],
        ));
        assert!(original_files_unchanged(&prior, &extra, &root, &discovery, [17; 32]).is_err());
        assert!(original_files_unchanged(&prior, &files, &root, &discovery, [18; 32]).is_err());
        let mut duplicate = prior;
        path_blob(&mut duplicate, &files[0].0).unwrap();
        duplicate.extend(files[0].2);
        assert!(original_files_unchanged(&duplicate, &files, &root, &discovery, [17; 32]).is_err());
        assert_eq!(names_for(0, true).len() + names_for(1, true).len(), 52);
        assert!(names_for(1, true).contains(&std::ffi::OsString::from("expected-1-0")));
        assert!(names_for(1, true).contains(&std::ffi::OsString::from("protected-1-0")));
    }

    #[test]
    fn complete_history_rejects_hidden_extra_or_renewal_events() {
        assert!(complete_event_history(24, 20, 4, 0).is_ok());
        assert!(complete_event_history(4, 3, 1, 0).is_ok());
        for (count, objects, sets, renewals) in [
            (25, 20, 4, 0),
            (24, 20, 4, 1),
            (23, 20, 4, 0),
            (24, 19, 4, 0),
            (24, 20, 3, 0),
        ] {
            assert!(complete_event_history(count, objects, sets, renewals).is_err());
        }
    }

    #[test]
    fn two_actual_refresh_requests_require_eight_distinct_nonzero_challenges() {
        let first = (1..=4u8).flat_map(|value| [value; 32]).collect::<Vec<_>>();
        let second = (5..=8u8).flat_map(|value| [value; 32]).collect::<Vec<_>>();
        let mut seen = vec![];
        append_challenges(&mut seen, &first).unwrap();
        append_challenges(&mut seen, &second).unwrap();
        assert_eq!(seen.len(), 8);
        assert!(append_challenges(&mut seen, &first).is_err());
        let mut duplicated = second.clone();
        duplicated[32..64].copy_from_slice(&second[..32]);
        assert!(append_challenges(&mut vec![], &duplicated).is_err());
        let mut zero = second;
        zero[..32].fill(0);
        assert!(append_challenges(&mut vec![], &zero).is_err());
        assert!(append_challenges(&mut vec![], &first[..127]).is_err());
    }
}

#[cfg(test)]
mod rescue_partial_upload_tests {
    use super::*;

    fn body_fixture() -> (Cache, Vec<u8>) {
        let payloads = (1..=6u8)
            .map(|value| vec![value; value as usize])
            .collect::<Vec<_>>();
        let delivery = payloads
            .iter()
            .enumerate()
            .map(|(index, bytes)| Object {
                scope: (index / 3) as u8,
                slot: (index % 3) as u8,
                role: (index % 3) as u8,
                length: bytes.len() as u32,
                sha256: p::hash(bytes, &Metrics::default()),
            })
            .collect();
        let copies = vec![(0, vec![7; 3]), (1, vec![8; 4]), (2, vec![9; 5])];
        let mut body = vec![9];
        for (index, bytes) in payloads.iter().enumerate() {
            body.extend([(index / 3) as u8, (index % 3) as u8]);
            l::blob(&mut body, bytes).unwrap();
        }
        for (index, (_, bytes)) in copies.iter().enumerate() {
            body.extend([1, 3 + index as u8]);
            l::blob(&mut body, bytes).unwrap();
        }
        (
            Cache {
                manifest: Manifest {
                    pin_sha256: [0; 32],
                    projection_sha256: [0; 32],
                    delivery,
                    native: vec![],
                },
                inventory: vec![],
                delivery: std::array::from_fn(|_| empty()),
                native: [empty(), empty()],
                copies,
                committed: vec![],
                pending_set: [0; 64],
                files: vec![],
                upload_dispatched: false,
                complete: false,
                probe: None,
                repeat_discovery_started: false,
                native2: None,
                native2_resumed: false,
                selected2: false,
                native3: None,
                native4: None,
                suffix: vec![],
                pending_suffix: None,
                suffix_discoveries: vec![],
                fragment: None,
                completed_discovery: None,
                gated5: false,
                gated6: false,
            },
            body,
        )
    }

    #[test]
    fn exact_upload_rejects_foreign_extra_reordered_slot_and_changed_native_bytes() {
        let (cache, body) = body_fixture();
        assert!(check_upload(&body, &cache).is_ok());
        for (offset, value) in [(0, 10), (1, 1), (2, 1), (body.len() - 1, 10)] {
            let mut wrong = body.clone();
            wrong[offset] = value;
            assert!(check_upload(&wrong, &cache).is_err());
        }
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(check_upload(&trailing, &cache).is_err());
        let mut extra = body;
        extra[0] += 1;
        extra.extend([1, 6]);
        l::blob(&mut extra, b"foreign").unwrap();
        assert!(check_upload(&extra, &cache).is_err());
    }

    #[test]
    fn authenticated_inventory_requires_exact_members_and_three_completed_sets() {
        let members = vec![[1; 140], [2; 140], [3; 140]];
        let sets = vec![
            b"original-A".as_slice(),
            b"original-B".as_slice(),
            b"original-C".as_slice(),
        ];
        assert!(
            match_inventory(members.clone(), sets.clone(), members.clone(), sets.clone()).is_ok()
        );
        let mut extra = sets.clone();
        extra.push(b"pending-fourth");
        assert!(match_inventory(members.clone(), extra, members.clone(), sets.clone()).is_err());
        let mut foreign = members.clone();
        foreign[1] = [4; 140];
        assert!(match_inventory(foreign, sets.clone(), members.clone(), sets.clone()).is_err());
        assert!(
            match_inventory(
                members[..2].to_vec(),
                sets.clone(),
                members.clone(),
                sets.clone()
            )
            .is_err()
        );
        let duplicated = vec![[1; 140], [1; 140], [3; 140]];
        assert!(
            match_inventory(duplicated.clone(), sets.clone(), duplicated, sets.clone()).is_err()
        );
        let mut wrong = sets.clone();
        wrong[1] = b"foreign-set";
        assert!(match_inventory(members.clone(), wrong, members, sets).is_err());
    }
    #[test]
    fn exact_fifty_file_shape_preserves_original_ids_and_missing_pair() {
        let recipient = names(0);
        let sender = names(1);
        assert_eq!(recipient.len() + sender.len(), 50);
        for name in [
            "set-1-0",
            "set-time-1-0",
            "receipt-1-00",
            "request-1-00",
            "admission-1-00",
        ] {
            assert!(sender.contains(&name.into()));
        }
        assert!(!sender.contains(&"expected-1-0".into()));
        assert!(!sender.contains(&"protected-1-0".into()));
        assert!(recipient.contains(&"protected-1-0".into()));
        let mut wrong = sender.clone();
        wrong.push("protected-1-0".into());
        wrong.sort();
        assert_ne!(wrong, names(1));
        let mut missing = sender;
        missing.retain(|name| name != "request-1-00");
        assert_ne!(missing, names(1));
    }
    #[test]
    fn completion_evidence_is_fresh_canonical_selected_control_output_only() {
        let control = Path::new(l::PRIVATE_S23).join("rescue-01/control");
        for name in ["03", "04", "99", "100", "4294967295"] {
            let path = control.join(format!("rescue-provider-completion-{name}"));
            assert!(complete_evidence_path(&path, true).is_ok());
            assert!(complete_evidence_path(&path, false).is_err());
        }
        for name in ["0", "02", "3", "003", "+3", "4294967296", "3/x", ""] {
            let path = control.join(format!("rescue-provider-completion-{name}"));
            assert!(complete_evidence_path(&path, true).is_err());
        }
        assert!(
            complete_evidence_path(&control.join("other/rescue-provider-completion-03"), true)
                .is_err()
        );
        assert!(complete_evidence_path(&control.join("rescue-provider-reopen-02"), true).is_ok());
    }
    #[test]
    fn storage_recovery_evidence_has_distinct_canonical_positive_attempt_identity() {
        let control = Path::new(l::PRIVATE_S23).join("rescue-01/control");
        for name in ["0001", "0002", "9999", "10000", "4294967295"] {
            let path = control.join(format!("rescue-provider-storage-recovery-{name}"));
            assert!(complete_evidence_path(&path, true).is_ok());
            assert!(complete_evidence_path(&path, false).is_err());
        }
        for name in [
            "",
            "0",
            "0000",
            "1",
            "001",
            "00001",
            "+0001",
            "-001",
            "4294967296",
            "0001/x",
        ] {
            let path = control.join(format!("rescue-provider-storage-recovery-{name}"));
            assert!(complete_evidence_path(&path, true).is_err());
        }
        assert!(
            complete_evidence_path(
                &control.join("other/rescue-provider-storage-recovery-0001"),
                true,
            )
            .is_err()
        );
    }
    #[test]
    fn independent_manifest_rejects_wrong_scope_slot_role_length_and_digest() {
        let mut object = Object {
            scope: 1,
            slot: 2,
            role: 2,
            length: 3,
            sha256: [17; 32],
        };
        assert!(object_matches(&object, 1, 2, 3, [17; 32]).is_ok());
        for (scope, slot, length, digest) in [
            (0, 2, 3, [17; 32]),
            (1, 1, 3, [17; 32]),
            (1, 2, 4, [17; 32]),
            (1, 2, 3, [18; 32]),
        ] {
            assert!(object_matches(&object, scope, slot, length, digest).is_err());
        }
        object.role = 1;
        assert!(object_matches(&object, 1, 2, 3, [17; 32]).is_err());
    }
}
