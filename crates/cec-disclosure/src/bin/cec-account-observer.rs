//! Private, owner-free headless account observation. Launch configuration supplies
//! independent trust; neither a package nor provider chooses code or public pins.
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_disclosure::{
    AuthenticatedReceipt, SpentStatus,
    account_observer::{self, ControlInput, Histories, Observer},
    account_reader::{Endpoint, Limits, PinnedReader},
    account_view::{self, ImportExpectations, PinnedHelpers},
    account_view_wire::NativeContext,
    control::MAX_ATTACHMENT_BYTES,
    grant,
    observation_cache::{CacheKey, ObservationCache},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Helpers {
    crypto: Pin,
    scopes: Pin,
    reader: Pin,
    native: Pin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    network: String,
    configuration: String,
    profile: String,
    genesis: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    profile: PathBuf,
    genesis: PathBuf,
    genesis_sha256: String,
    configuration_hash: String,
    blocks: PathBuf,
    local_authorization: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    role: u8,
    domain: u8,
    service: String,
    public_key: String,
    path: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderLimits {
    milliseconds: u32,
    max_events: u32,
    max_objects: u32,
    max_bytes: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    transaction: String,
    output_index: u16,
    challenge: String,
    anchor: u64,
    attachment_path: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    package_path: PathBuf,
    approved_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    deadline_unix_ms: u64,
    owner: String,
    context: Context,
    package_digest: String,
    package_path: PathBuf,
    recipient_identity_path: PathBuf,
    cache_key_path: PathBuf,
    cache_path: PathBuf,
    helpers: Helpers,
    history: History,
    anchor: u64,
    endpoints: Vec<Mapping>,
    reader_limits: ReaderLimits,
    #[serde(default)]
    controls: Vec<Control>,
    replacement: Option<Replacement>,
}
fn id(v: &str) -> Result<[u8; 32]> {
    if v.len() != 64
        || !v
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("IDENTITY");
    }
    hex::decode(v)
        .map_err(|_| "IDENTITY")?
        .try_into()
        .map_err(|_| "IDENTITY")
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn private(m: &Metadata, directory: bool) -> bool {
    m.uid() == unsafe { libc::geteuid() }
        && m.mode() & 0o7777 == if directory { 0o700 } else { 0o600 }
        && if directory {
            m.is_dir()
        } else {
            m.is_file() && m.nlink() == 1
        }
}
fn parent(path: &Path) -> Result<Metadata> {
    if !path.is_absolute()
        || fs::canonicalize(path)
            .map_err(|_| "PRIVATE_FILE")?
            .as_os_str()
            != path.as_os_str()
    {
        return Err("PRIVATE_FILE");
    }
    let m = fs::symlink_metadata(path).map_err(|_| "PRIVATE_FILE")?;
    if !private(&m, true) {
        return Err("PRIVATE_FILE");
    }
    Ok(m)
}
fn read_private(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let p = path.parent().ok_or("PRIVATE_FILE")?;
    let p_before = parent(p)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "PRIVATE_FILE")?;
    let before = f.metadata().map_err(|_| "PRIVATE_FILE")?;
    if !private(&before, false) || before.len() > limit as u64 {
        return Err("PRIVATE_FILE");
    }
    let mut v = Zeroizing::new(Vec::new());
    Read::by_ref(&mut f)
        .take(limit as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|_| "PRIVATE_FILE")?;
    let after = f.metadata().map_err(|_| "PRIVATE_FILE")?;
    let visible = fs::symlink_metadata(path).map_err(|_| "PRIVATE_FILE")?;
    if v.len() > limit
        || !same(&before, &after)
        || !same(&after, &visible)
        || !private(&after, false)
        || !private(&visible, false)
        || after.len() != v.len() as u64
        || visible.len() != v.len() as u64
        || !same(&p_before, &parent(p)?)
    {
        return Err("PRIVATE_FILE");
    }
    Ok(v)
}
fn read_public(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "PUBLIC_INPUT")?;
    let m = f.metadata().map_err(|_| "PUBLIC_INPUT")?;
    if !m.is_file() || m.len() > limit as u64 {
        return Err("PUBLIC_INPUT");
    }
    let mut out = Zeroizing::new(Vec::new());
    f.take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "PUBLIC_INPUT")?;
    if out.len() > limit {
        return Err("PUBLIC_INPUT");
    }
    Ok(out)
}
fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err("DEADLINE");
    }
    Ok(())
}
fn deadline(c: &Config) -> Result<Instant> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "DEADLINE")?
        .as_millis();
    let left = u128::from(c.deadline_unix_ms)
        .checked_sub(now)
        .filter(|v| *v > 0 && *v <= 600_000)
        .ok_or("DEADLINE")?;
    Instant::now()
        .checked_add(Duration::from_millis(left as u64))
        .ok_or("DEADLINE")
}
fn native_pin(pin: &Pin, deadline: Instant) -> Result<()> {
    let expected = id(&pin.sha256)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&pin.path)
        .map_err(|_| "NATIVE_PIN")?;
    let m = f.metadata().map_err(|_| "NATIVE_PIN")?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o222 != 0
        || m.mode() & 0o111 == 0
        || m.mode() & 0o7000 != 0
        || m.len() == 0
        || m.len() > 2 * 1024 * 1024 * 1024
    {
        return Err("NATIVE_PIN");
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        check_deadline(deadline)?;
        let n = f.read(&mut buffer).map_err(|_| "NATIVE_PIN")?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    if <[u8; 32]>::from(hash.finalize()) != expected {
        return Err("NATIVE_PIN");
    }
    // The existing native loader separately descriptor-pins its compiled verifier
    // digest before execution. A pathname race cannot substitute another verifier.
    Ok(())
}
fn initialize(c: &Config, deadline: Instant) -> Result<ApplicationGenesis> {
    native_pin(&c.helpers.native, deadline)?;
    let authorization = c
        .history
        .local_authorization
        .as_deref()
        .map(|p| read_public(p, 64 * 1024))
        .transpose()?;
    let profile = NamProfileFiles::load(&c.history.profile).map_err(|_| "PROFILE")?;
    check_deadline(deadline)?;
    profile
        .load_application(
            &c.helpers.native.path,
            &c.history.genesis,
            id(&c.history.genesis_sha256)?,
            id(&c.history.configuration_hash)?,
            authorization.as_ref().map(|v| v.as_slice()),
            deadline.min(Instant::now() + Duration::from_secs(120)),
        )
        .map_err(|_| "INITIALIZATION")
}
fn replay(
    c: &Config,
    genesis: &ApplicationGenesis,
    heights: BTreeSet<u64>,
    deadline: Instant,
) -> Result<Histories> {
    let mut out = Histories::new();
    for height in heights {
        if !(2..=4096).contains(&height) {
            return Err("HEIGHT");
        }
        check_deadline(deadline)?;
        let history = VerifiedReplay::replay_until(
            genesis,
            &c.helpers.native.path,
            &c.history.genesis,
            &c.history.blocks,
            height,
            deadline.min(Instant::now() + Duration::from_secs(120)),
        )
        .map_err(|_| "HISTORY")?;
        out.insert(height, history);
    }
    Ok(out)
}
fn cut(r: &AuthenticatedReceipt) -> Value {
    json!({"F":r.cut_height(),"F_state_hash":hex::encode(r.cut_state_hash()),
        "R":r.anchor_height(),"R_block_hash":hex::encode(r.anchor_block_hash())})
}
fn spent(status: SpentStatus) -> Value {
    match status {
        SpentStatus::NotChecked => json!({"status":"UNKNOWN"}),
        SpentStatus::Unspent { cut_height } => {
            json!({"status":"UNSPENT_AT_CUT","cut_height":cut_height})
        }
        SpentStatus::Spent {
            cut_height,
            height,
            transaction_index,
            transaction,
        } => json!({"status":"SPENT_AT_CUT",
            "cut_height":cut_height,"height":height,"transaction_index":transaction_index,"transaction":hex::encode(transaction)}),
    }
}
fn report(observer: &Observer, command: &str, poll_scopes: Value) -> Result<Value> {
    let mut notes = Vec::new();
    for note in observer.notes().map_err(|_| "CACHE")? {
        let r = note.receipt();
        let record = r.disclosure();
        let proof = note
            .original_control()
            .map(|p| json!({"cut":cut(p.receipt()),"spent":spent(p.spent_status())}));
        let later = note
            .later()
            .map(|p| json!({"cut":cut(p.receipt()),"spent":spent(p.spent_status())}));
        let status = note
            .later()
            .map(|p| p.spent_status())
            .or_else(|| note.original_control().map(|p| p.spent_status()))
            .unwrap_or(SpentStatus::NotChecked);
        notes.push(json!({"transaction":hex::encode(record.transaction),"output_index":record.output_index,
            "asset":hex::encode(record.opening.asset),"amount":record.opening.amount.to_string(),
            "commitment":hex::encode(r.commitment()),"position":r.position(),"role":note.role(),
            "inclusion_height":r.committed_height(),"transaction_index":r.transaction_index(),
            "receipt_cut":cut(r),"original_proof":proof,"later_observation":later,"spent":spent(status)}));
    }
    let objects: Vec<_> = observer.objects().map_err(|_| "CACHE")?.iter().map(|o| json!({
        "package_digest":hex::encode(o.package_digest),"scope":o.scope,"object":hex::encode(o.object),
        "length":o.length,"status":format!("{:?}",o.status)})).collect();
    let scopes: Vec<_> = observer.scopes().map_err(|_| "CACHE")?.map(|s| json!({
        "package_digest":hex::encode(s.package_digest),"scope":s.scope,
        "outcome":format!("{:?}",s.outcome),
        "accepted_floor":s.accepted_floor.map(|f|json!({"count":f.count,"tail":hex::encode(f.tail)}))})).collect();
    let gaps: Vec<_> = observer.incomplete_scopes().map_err(|_| "CACHE")?.iter().map(|(p,s)|
        json!({"package_digest":hex::encode(p),"scope":s,"status":"INCOMPLETE_RETAINED_POLL"})).collect();
    Ok(
        json!({"schema":"cec-account-observer-report-v1","status":"VERIFIED","command":command,
        "package_digest":hex::encode(observer.package_digest().map_err(|_| "CACHE")?),
        "latest_anchor":observer.latest_anchor().map_err(|_| "CACHE")?,"notes":notes,"objects":objects,
        "scopes":scopes,"incomplete_scopes":gaps,"poll_scopes":poll_scopes,
        "coverage":"Selected signed provider scopes and ordinary receipts only; no all-origin completeness, available balance, spendability or freshness after stated cuts."}),
    )
}
fn run(command: &str, path: &Path) -> Result<Value> {
    if !matches!(
        command,
        "create" | "poll" | "reopen" | "observe" | "replace"
    ) {
        return Err("ARGUMENTS");
    }
    // Every schema node is a deny_unknown_fields struct. Serde also refuses
    // duplicate fields, including nested pins/controls; no JSON map loses them.
    let raw = read_private(path, 128 * 1024)?;
    let c: Config = serde_json::from_slice(&raw).map_err(|_| "CONFIG")?;
    let deadline = deadline(&c)?;
    if !(2..=4096).contains(&c.anchor)
        || c.endpoints.len() != 4
        || c.controls.len() > 128
        || (command != "observe" && !c.controls.is_empty())
        || (command == "replace") != c.replacement.is_some()
        || !(1..=120_000).contains(&c.reader_limits.milliseconds)
        || !(1..=512).contains(&c.reader_limits.max_events)
        || !(1..=128).contains(&c.reader_limits.max_objects)
        || !(4096..=4 * 1024 * 1024).contains(&c.reader_limits.max_bytes)
    {
        return Err("CONFIG");
    }
    let expected = ImportExpectations {
        owner: id(&c.owner)?,
        context: NativeContext {
            network: id(&c.context.network)?,
            configuration: id(&c.context.configuration)?,
            profile: id(&c.context.profile)?,
            genesis: id(&c.context.genesis)?,
        },
        content_digest: id(&c.package_digest)?,
    };
    let secret = read_private(&c.cache_key_path, 32)?;
    let key = CacheKey::new(Zeroizing::new(
        secret.as_slice().try_into().map_err(|_| "CACHE_KEY")?,
    ));
    let identity_bytes =
        grant::read_audit_key(&c.recipient_identity_path).map_err(|_| "RECIPIENT")?;
    let recipient: account_view::Identity = std::str::from_utf8(&identity_bytes)
        .map_err(|_| "RECIPIENT")?
        .strip_suffix('\n')
        .ok_or("RECIPIENT")?
        .parse()
        .map_err(|_| "RECIPIENT")?;
    let helpers = PinnedHelpers::pin(
        &c.helpers.crypto.path,
        id(&c.helpers.crypto.sha256)?,
        &c.helpers.scopes.path,
        id(&c.helpers.scopes.sha256)?,
    )
    .map_err(|_| "HELPER_PIN")?
    .with_deadline(deadline);
    let reader = PinnedReader::pin(&c.helpers.reader.path, id(&c.helpers.reader.sha256)?)
        .map_err(|_| "READER_PIN")?;
    let genesis = initialize(&c, deadline)?;
    let mut controls = Vec::new();
    for control in &c.controls {
        if !(2..=c.anchor).contains(&control.anchor) {
            return Err("CONTROL_ANCHOR");
        }
        controls.push(ControlInput {
            transaction: id(&control.transaction)?,
            output_index: control.output_index,
            challenge: id(&control.challenge)?,
            anchor: control.anchor,
            attachment: read_private(&control.attachment_path, MAX_ATTACHMENT_BYTES)?,
        });
    }
    let mut poll_scopes = Value::Null;
    let mut observer;
    if command == "create" {
        let package = read_private(&c.package_path, account_view::MAX_CIPHERTEXT_BYTES)?;
        observer = Observer::create(
            &c.cache_path,
            key,
            &package,
            &recipient,
            &expected,
            &helpers,
            &genesis,
        )
        .map_err(|_| "CREATE")?;
    } else {
        let cache = ObservationCache::reopen(
            &c.cache_path,
            key,
            account_observer::cache_identity(&expected, &genesis),
        )
        .map_err(|_| "CACHE")?;
        let mut heights =
            account_observer::required_histories(cache.snapshot().map_err(|_| "CACHE")?)
                .map_err(|_| "CACHE_ENCODING")?;
        if matches!(command, "poll" | "observe") {
            heights.insert(c.anchor);
        }
        heights.extend(controls.iter().map(|v| v.anchor));
        let histories = replay(&c, &genesis, heights, deadline)?;
        observer = Observer::reopen(
            cache, &recipient, &expected, &helpers, &reader, &histories, &genesis, deadline,
        )
        .map_err(|_| "REOPEN")?;
        match command {
            "poll" => {
                let endpoints = c
                    .endpoints
                    .iter()
                    .map(|e| {
                        Ok(Endpoint {
                            role: e.role,
                            domain: e.domain,
                            service: id(&e.service)?,
                            public_key: id(&e.public_key)?,
                            path: e.path.clone(),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let limits = Limits {
                    milliseconds: c.reader_limits.milliseconds,
                    max_events: c.reader_limits.max_events,
                    max_objects: c.reader_limits.max_objects,
                    max_bytes: c.reader_limits.max_bytes,
                };
                let request = observer.request(endpoints, limits).map_err(|_| "REQUEST")?;
                let (evidence, authenticated) =
                    reader.poll(&request, deadline).map_err(|_| "POLL")?;
                poll_scopes = json!(authenticated.scopes().iter().enumerate().map(|(i,s)|json!({"scope":i,
                    "outcome":format!("{:?}",s.outcome),"floor":s.floor.map(|f|json!({"count":f.count,"tail":hex::encode(f.tail)}))})).collect::<Vec<_>>());
                observer
                    .accept_poll(
                        &request, &evidence, c.anchor, &recipient, &expected, &helpers, &reader,
                        &histories, &genesis, deadline,
                    )
                    .map_err(|_| "ACCEPT_POLL")?;
            }
            "observe" => observer
                .observe(
                    controls, c.anchor, &recipient, &expected, &helpers, &reader, &histories,
                    &genesis, deadline,
                )
                .map_err(|_| "OBSERVE")?,
            "replace" => {
                let replacement = c.replacement.as_ref().ok_or("REPLACEMENT")?;
                let package = read_private(
                    &replacement.package_path,
                    account_view::MAX_CIPHERTEXT_BYTES,
                )?;
                observer
                    .replace(
                        expected.content_digest,
                        &package,
                        id(&replacement.approved_digest)?,
                        &recipient,
                        &helpers,
                        &reader,
                        &histories,
                        &genesis,
                        deadline,
                    )
                    .map_err(|_| "REPLACE")?;
            }
            "reopen" => {}
            _ => return Err("ARGUMENTS"),
        }
    }
    check_deadline(deadline)?;
    report(&observer, command, poll_scopes)
}
fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next();
    let path = args.next();
    if args.next().is_some() || command.is_none() || path.is_none() {
        eprintln!("ACCOUNT_OBSERVER_ARGUMENTS");
        std::process::exit(2);
    }
    match run(
        command.as_deref().unwrap_or(""),
        Path::new(path.as_deref().unwrap_or("")),
    ) {
        Ok(report) => println!("{report}"),
        Err(code) => {
            eprintln!("ACCOUNT_OBSERVER_{code}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_disclosure::{
        control::Mode, observe_later_spent, verify_control, verify_transfer_receipt,
    };

    #[test]
    #[ignore = "explicit frozen S05 public inputs and private observer cache COPY only"]
    fn genuine_original_controls_refuse_rebinding_and_substitution() {
        let config_path = PathBuf::from(
            std::env::var_os("CEC_W03_S05_CONTROL_TEST_CONFIG")
                .expect("independently prepared private test config"),
        );
        let raw = read_private(&config_path, 128 * 1024).expect("private test config");
        let c: Config = serde_json::from_slice(&raw).expect("strict observer config");
        // A fresh copied directory beside this test's config is mandatory. The
        // native observer's real cache must never be opened or locked here.
        assert_eq!(
            c.cache_path,
            config_path
                .parent()
                .unwrap()
                .join("control-test-cache-copy")
        );
        assert!(!c.controls.is_empty() && c.controls.len() <= 128);
        assert!(c.controls.iter().all(|p| (2..c.anchor).contains(&p.anchor)));
        assert!(c.replacement.is_none());
        let deadline = deadline(&c).expect("bounded test deadline");
        let expected = ImportExpectations {
            owner: id(&c.owner).unwrap(),
            context: NativeContext {
                network: id(&c.context.network).unwrap(),
                configuration: id(&c.context.configuration).unwrap(),
                profile: id(&c.context.profile).unwrap(),
                genesis: id(&c.context.genesis).unwrap(),
            },
            content_digest: id(&c.package_digest).unwrap(),
        };
        let secret = read_private(&c.cache_key_path, 32).expect("independent cache key");
        let key = CacheKey::new(Zeroizing::new(secret.as_slice().try_into().unwrap()));
        let identity_bytes = grant::read_audit_key(&c.recipient_identity_path).unwrap();
        let recipient: account_view::Identity = std::str::from_utf8(&identity_bytes)
            .unwrap()
            .strip_suffix('\n')
            .unwrap()
            .parse()
            .unwrap();
        let helpers = PinnedHelpers::pin(
            &c.helpers.crypto.path,
            id(&c.helpers.crypto.sha256).unwrap(),
            &c.helpers.scopes.path,
            id(&c.helpers.scopes.sha256).unwrap(),
        )
        .unwrap()
        .with_deadline(deadline);
        let reader = PinnedReader::pin(
            &c.helpers.reader.path,
            id(&c.helpers.reader.sha256).unwrap(),
        )
        .unwrap();
        let genesis = initialize(&c, deadline).expect("independent public initialization");
        let cache = ObservationCache::reopen(
            &c.cache_path,
            key,
            account_observer::cache_identity(&expected, &genesis),
        )
        .expect("authenticated copied cache");
        let mut heights = account_observer::required_histories(cache.snapshot().unwrap()).unwrap();
        heights.insert(c.anchor);
        heights.extend(c.controls.iter().map(|p| p.anchor));
        let histories = replay(&c, &genesis, heights, deadline).expect("genuine signed prefixes");
        let observer = Observer::reopen(
            cache, &recipient, &expected, &helpers, &reader, &histories, &genesis, deadline,
        )
        .expect("reconstruct original evidence from copied cache");
        let notes = observer.notes().unwrap().collect::<Vec<_>>();
        let later = histories.get(&c.anchor).unwrap();
        for supplied in &c.controls {
            let transaction = id(&supplied.transaction).unwrap();
            let selected = notes
                .iter()
                .find(|note| {
                    let record = note.receipt().disclosure();
                    record.transaction == transaction
                        && record.output_index == supplied.output_index
                })
                .expect("control selects an existing canonical observed record");
            let record = selected.receipt().disclosure();
            let bytes = record.encode().unwrap();
            let attachment = read_private(&supplied.attachment_path, MAX_ATTACHMENT_BYTES).unwrap();
            let challenge = id(&supplied.challenge).unwrap();
            let original_history = histories.get(&supplied.anchor).unwrap();
            let original = verify_control(
                &bytes,
                &attachment,
                Mode::Nullifier,
                challenge,
                original_history,
                &genesis,
            )
            .expect("genuine attachment verifies at its exact original cut");
            let original_binding = *original.control().binding();
            let original_status = original.spent_status();
            let cached = selected
                .original_control()
                .expect("retained original control");
            assert!(cached.control().binding() == &original_binding);
            assert_eq!(cached.spent_status(), original_status);
            assert!(
                verify_control(
                    &bytes,
                    &attachment,
                    Mode::Nullifier,
                    challenge,
                    later,
                    &genesis,
                )
                .is_err(),
                "original attachment must refuse a changed direct-verification cut"
            );
            let mut wrong_challenge = challenge;
            wrong_challenge[0] ^= 1;
            assert!(
                verify_control(
                    &bytes,
                    &attachment,
                    Mode::Nullifier,
                    wrong_challenge,
                    original_history,
                    &genesis,
                )
                .is_err(),
                "wrong independently supplied challenge must refuse"
            );
            assert!(
                verify_control(
                    &bytes,
                    &attachment,
                    Mode::ControlOnly,
                    challenge,
                    original_history,
                    &genesis,
                )
                .is_err(),
                "wrong independently supplied mode must refuse"
            );
            let other = notes
                .iter()
                .find_map(|note| {
                    let candidate = note.receipt().disclosure();
                    if candidate == record {
                        return None;
                    }
                    let encoded = candidate.encode().unwrap();
                    verify_transfer_receipt(&encoded, original_history, &genesis)
                        .ok()
                        .map(|_| encoded)
                })
                .expect("another canonical receipt valid at the original cut");
            assert!(
                verify_control(
                    &other,
                    &attachment,
                    Mode::Nullifier,
                    challenge,
                    original_history,
                    &genesis,
                )
                .is_err(),
                "attachment substitution onto another genuine record must refuse"
            );
            let observation = observe_later_spent(&original, later, &genesis, record)
                .expect("separate later composition preserves original proof authority");
            assert!(observation.original_binding() == &original_binding);
            assert_eq!(observation.receipt().anchor_height(), c.anchor);
            assert!(original.control().binding() == &original_binding);
            assert_eq!(original.spent_status(), original_status);
            verify_control(
                &bytes,
                &attachment,
                Mode::Nullifier,
                challenge,
                original_history,
                &genesis,
            )
            .expect("historical proof remains valid after all refusals and later observation");
        }
        check_deadline(deadline).unwrap();
        println!(
            "PASS: genuine original-cut controls, four refusal classes, later composition and historical preservation"
        );
    }
}
