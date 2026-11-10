//! Portable reusable account-view authority. Confidentiality is provided by a
//! caller-selected native age recipient. Independent owner/context/content
//! expectations and both pinned native validators establish the import boundary.
//! No owner runtime, store, transport endpoint, or executable path is imported.
use super::{account_view_wire as wire, bounded_worker as process};
pub use age::x25519::{Identity, Recipient};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::Path,
    time::{Duration, Instant},
};
pub use wire::{Content, Delivery, NativeContext, ReadScope};
use zeroize::Zeroizing;

pub const OUTER_TAG: &[u8; 8] = b"CECAVE01";
pub const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);
const RECIPIENT_DOMAIN: &[u8] = b"CEC-W03-ACCOUNT-VIEW-RECIPIENT-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Encoding,
    Authentication,
    Encryption,
    NativeValidation,
    Helper,
    Expectation,
    StalePreview,
    PriorIdentity,
    File,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ACCOUNT_VIEW_{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<wire::WireError> for Error {
    fn from(_: wire::WireError) -> Self {
        Self::Encoding
    }
}

/// Nonsecret exact disclosed signed-scope inventory. Public identifiers remain
/// privacy-sensitive; the package keeps them inside encrypted plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopePreview {
    pub role: u8,
    pub domain: u8,
    pub network: [u8; 32],
    pub service: [u8; 32],
    pub public_key: [u8; 32],
    pub failure_domain: [u8; 32],
    pub namespace: [u8; 32],
    pub account: [u8; 32],
    pub policy: [u8; 32],
    pub catalog: [u8; 32],
    pub configuration: [u8; 32],
    pub max_events: u64,
    pub generation: u64,
    pub discover_digest: [u8; 32],
    pub read_digest: [u8; 32],
    pub object_grant: [u8; 32],
    pub object_right: u8,
    pub capacity_version: u8,
    pub max_object: u32,
    pub max_bytes: u64,
    pub max_objects: u32,
    pub discover_grant: [u8; 32],
    pub discover_right: u8,
    pub max_page: u8,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryPreview {
    pub role: u8,
    pub generation: u64,
    pub contact_root: [u8; 32],
    pub bundle_digest: [u8; 32],
}
/// Approval commits the complete canonical content, independent recipient, and
/// exact inventory. Raw delivery-key possession remains key-wide authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preview {
    pub owner: [u8; 32],
    pub context: NativeContext,
    pub content_digest: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub deliveries: Vec<DeliveryPreview>,
    pub scopes: Vec<ScopePreview>,
}
impl Preview {
    /// Verify this preview's recipient against the independently selected one.
    pub fn matches_recipient(&self, recipient: &Recipient) -> bool {
        self.recipient_commitment == recipient_commitment(recipient)
    }
    pub fn disclosed_field_classes(&self) -> &'static str {
        "Original delivery seeds, signed receiving bundles, contact public roots, public native account/context, exact signed object READ/catalog DISCOVER credentials and required public enrollment associations."
    }
    pub fn limitations(&self) -> &'static str {
        "Delivery seeds convey key-wide decryption, including separately valid alternate contexts and future reuse of those keys. READ/DISCOVER are original signed scopes, not proof of current registration, availability, completeness, spent state, balance, revocation, or latest arrangement."
    }
}
/// These values must arrive independently of the untrusted package. An age
/// recipient is public: encryption alone authenticates no financial owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportExpectations {
    pub owner: [u8; 32],
    pub context: NativeContext,
    pub content_digest: [u8; 32],
}

/// Two separately selected immutable executable descriptors. Hashes and paths
/// originate in trusted installation configuration, never package fields.
pub struct PinnedHelpers {
    crypto: process::PinnedSealWorker,
    scopes: process::PinnedSealWorker,
    enclosing_deadline: Option<Instant>,
}
impl PinnedHelpers {
    pub fn pin(
        crypto_path: &Path,
        crypto_sha256: [u8; 32],
        scopes_path: &Path,
        scopes_sha256: [u8; 32],
    ) -> Result<Self, Error> {
        Ok(Self {
            crypto: process::PinnedSealWorker::pin(crypto_path, crypto_sha256)
                .map_err(|_| Error::Helper)?,
            scopes: process::PinnedSealWorker::pin(scopes_path, scopes_sha256)
                .map_err(|_| Error::Helper)?,
            enclosing_deadline: None,
        })
    }
    /// Clip every pure helper operation to the caller's original enclosing
    /// budget. The existing per-operation 30-second maximum is unchanged.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.enclosing_deadline = Some(deadline);
        self
    }
    fn call(
        &self,
        worker: &process::PinnedSealWorker,
        raw: &[u8],
        args: &[&str],
        input: usize,
        output: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let deadline = Instant::now()
            .checked_add(HELPER_TIMEOUT)
            .ok_or(Error::Helper)?;
        let deadline = self
            .enclosing_deadline
            .map_or(deadline, |end| deadline.min(end));
        process::exchange(
            worker,
            raw,
            deadline,
            process::Limits {
                input,
                output,
                diagnostic: 4096,
            },
            args,
        )
        .map(|x| x.into_stdout())
        .map_err(|_| Error::NativeValidation)
    }
    fn receipt(
        &self,
        worker: &process::PinnedSealWorker,
        raw: &[u8],
        tag: &[u8; 8],
        args: &[&str],
    ) -> Result<(), Error> {
        let response = self.call(worker, raw, args, wire::MAX_PLAINTEXT_BYTES, 40)?;
        if response.len() != 40
            || &response[..8] != tag
            || response[8..] != wire::content_digest(raw)
        {
            return Err(Error::NativeValidation);
        }
        Ok(())
    }
    fn validate_bytes(&self, raw: &[u8]) -> Result<(), Error> {
        self.receipt(&self.crypto, raw, b"AVCRYP01", &[])?;
        self.receipt(&self.scopes, raw, b"AVSCOP01", &[])
    }
    /// Explicitly validates the entire canonical owner projection, never a
    /// caller supplied boolean. Import still repeats both checks on exact bytes.
    pub fn validate_content(&self, content: &Content) -> Result<[u8; 32], Error> {
        let raw = wire::encode(content)?;
        wire::decode(&raw)?;
        self.validate_bytes(&raw)?;
        Ok(wire::content_digest(&raw))
    }
    /// Owner-local bounded projection seam. The trusted native scope parser
    /// extracts the allowlist from original retained containers; none is copied
    /// into the portable format. Endpoints bind original local source only.
    pub fn project_original_scopes(
        &self,
        original: &[u8],
        enrollment: &[u8],
        own_enrollment: &[u8],
        receive_rk: &[u8],
        change_rk: &[u8],
        endpoints: [&[u8]; 4],
    ) -> Result<Vec<ReadScope>, Error> {
        let mut raw = Zeroizing::new(Vec::new());
        raw.extend_from_slice(b"AVPROJ01");
        for blob in [
            original,
            enrollment,
            own_enrollment,
            receive_rk,
            change_rk,
            endpoints[0],
            endpoints[1],
            endpoints[2],
            endpoints[3],
        ] {
            let length = u32::try_from(blob.len()).map_err(|_| Error::Length)?;
            if raw
                .len()
                .checked_add(4 + blob.len())
                .is_none_or(|n| n > 64 * 1024)
            {
                return Err(Error::Length);
            }
            raw.extend_from_slice(&length.to_be_bytes());
            raw.extend_from_slice(blob);
        }
        let result = self.call(
            &self.scopes,
            &raw,
            &["project"],
            64 * 1024,
            wire::MAX_PLAINTEXT_BYTES + 8,
        )?;
        if !result.starts_with(b"AVPROJOK") {
            return Err(Error::NativeValidation);
        }
        wire::decode_scopes(&result[8..]).map_err(Into::into)
    }
}
fn recipient_commitment(recipient: &Recipient) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RECIPIENT_DOMAIN);
    h.update(recipient.to_string().as_bytes());
    h.finalize().into()
}
fn inventory(content: &Content, digest: [u8; 32], recipient: [u8; 32]) -> Preview {
    Preview {
        owner: content.owner,
        context: content.context,
        content_digest: digest,
        recipient_commitment: recipient,
        deliveries: content
            .deliveries
            .iter()
            .map(|d| DeliveryPreview {
                role: d.role,
                generation: d.generation,
                contact_root: d.contact_root,
                bundle_digest: Sha256::digest(&d.bundle).into(),
            })
            .collect(),
        scopes: content
            .scopes
            .iter()
            .map(|s| ScopePreview {
                role: s.role,
                domain: s.domain,
                network: s.network,
                service: s.service,
                public_key: s.public_key,
                failure_domain: s.failure_domain,
                namespace: s.namespace,
                account: s.account,
                policy: s.policy,
                catalog: s.catalog,
                configuration: s.configuration,
                max_events: s.max_events,
                generation: s.generation,
                discover_digest: Sha256::digest(&s.discover).into(),
                read_digest: Sha256::digest(&s.read).into(),
                object_grant: s.read[105..137].try_into().expect("fixed READ length"),
                object_right: s.read[137],
                capacity_version: s.read[8],
                max_object: u32::from_be_bytes(
                    s.read[138..142].try_into().expect("fixed READ length"),
                ),
                max_bytes: u64::from_be_bytes(
                    s.read[142..150].try_into().expect("fixed READ length"),
                ),
                max_objects: u32::from_be_bytes(
                    s.read[150..154].try_into().expect("fixed READ length"),
                ),
                discover_grant: s.discover[137..169]
                    .try_into()
                    .expect("fixed DISCOVER length"),
                discover_right: s.discover[177],
                max_page: s.discover[178],
            })
            .collect(),
    }
}
pub fn preview(content: &Content, recipient: &Recipient) -> Result<Preview, Error> {
    let raw = wire::encode(content)?;
    wire::decode(&raw)?;
    Ok(inventory(
        content,
        wire::content_digest(&raw),
        recipient_commitment(recipient),
    ))
}
/// Ciphertext only; this type contains no recipient identity or plaintext copy.
pub struct ProtectedPackage {
    ciphertext: Vec<u8>,
    content_digest: [u8; 32],
}
impl ProtectedPackage {
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
    pub fn content_digest(&self) -> [u8; 32] {
        self.content_digest
    }
    pub fn save_new(&self, path: &Path) -> Result<(), Error> {
        save_ciphertext_new(path, &self.ciphertext)
    }
}
/// Owner must reproject under its existing leases before calling this function.
/// A stale or altered approval refuses before encryption or file publication.
pub fn protect(
    content: &Content,
    recipient: &Recipient,
    approved: &Preview,
    helpers: &PinnedHelpers,
) -> Result<ProtectedPackage, Error> {
    let raw = wire::encode(content)?;
    wire::decode(&raw)?;
    let digest = wire::content_digest(&raw);
    if &inventory(content, digest, recipient_commitment(recipient)) != approved {
        return Err(Error::StalePreview);
    }
    helpers.validate_bytes(&raw)?;
    let encrypted = age::encrypt(recipient, &raw).map_err(|_| Error::Encryption)?;
    if encrypted.len() + OUTER_TAG.len() > MAX_CIPHERTEXT_BYTES {
        return Err(Error::Length);
    }
    let mut ciphertext = Vec::with_capacity(encrypted.len() + 8);
    ciphertext.extend_from_slice(OUTER_TAG);
    ciphertext.extend_from_slice(&encrypted);
    Ok(ProtectedPackage {
        ciphertext,
        content_digest: digest,
    })
}
fn decrypt(ciphertext: &[u8], identity: &Identity) -> Result<Zeroizing<Vec<u8>>, Error> {
    if ciphertext.len() <= 8 || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(Error::Length);
    }
    if !ciphertext.starts_with(OUTER_TAG) {
        return Err(Error::Encoding);
    }
    let decryptor =
        age::Decryptor::new_buffered(&ciphertext[8..]).map_err(|_| Error::Authentication)?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| Error::Authentication)?;
    let mut raw = Zeroizing::new(Vec::with_capacity(wire::MAX_PLAINTEXT_BYTES + 1));
    // A successful bounded read below the MAX+1 limit has observed the actual
    // authenticated stream EOF. Truncated final chunks refuse before parsing.
    reader
        .take(wire::MAX_PLAINTEXT_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Authentication)?;
    if raw.len() > wire::MAX_PLAINTEXT_BYTES {
        return Err(Error::Length);
    }
    Ok(raw)
}
/// Immutable fully imported authority. There is no public constructor, mutable
/// content access, raw seed getter, Debug, Clone, or Serialize implementation.
pub struct ValidatedAccountView {
    content: Content,
    raw: Zeroizing<Vec<u8>>,
    digest: [u8; 32],
}
impl ValidatedAccountView {
    pub fn owner(&self) -> [u8; 32] {
        self.content.owner
    }
    pub fn context(&self) -> NativeContext {
        self.content.context
    }
    pub fn content_digest(&self) -> [u8; 32] {
        self.digest
    }
    /// Reprotect this immutable validated view for native custody or recovery.
    /// No plaintext delivery seed or mutable content leaves this capability.
    /// The host independently selects the new recipient; every original scope
    /// is revalidated with the pinned helpers before encrypted output is made.
    pub fn protect_for_custody(
        &self,
        recipient: &Recipient,
        helpers: &PinnedHelpers,
    ) -> Result<ProtectedPackage, Error> {
        let approval = preview(&self.content, recipient)?;
        protect(&self.content, recipient, &approval, helpers)
    }
    /// Exact validated immutable native READ/DISCOVER scopes. No delivery seed
    /// or mutable content reference is exposed by this accessor.
    pub fn read_scopes(&self) -> &[ReadScope] {
        &self.content.scopes
    }
    /// Open one obtained ND1 delivery through the pinned native crypto helper.
    /// This does not authenticate blockchain inclusion, spent status, or history.
    pub fn open_delivery(
        &self,
        helpers: &PinnedHelpers,
        role: u8,
        frame: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !matches!(role, 1 | 2) || frame.is_empty() || frame.len() > 16384 {
            return Err(Error::Length);
        }
        let mut request = Zeroizing::new(Vec::new());
        request.extend_from_slice(b"AVOPEN01");
        request.extend_from_slice(&(self.raw.len() as u32).to_be_bytes());
        request.extend_from_slice(&self.raw);
        request.push(role);
        request.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        request.extend_from_slice(frame);
        let response = helpers.call(&helpers.crypto, &request, &["open"], 64 * 1024, 16428)?;
        if response.len() < 44 || !response.starts_with(b"AVOPENOK") {
            return Err(Error::NativeValidation);
        }
        let mut h = Sha256::new();
        h.update(b"CEC-W03-ACCOUNT-VIEW-OPEN-v1\0");
        h.update((request.len() as u64).to_be_bytes());
        h.update(request.as_slice());
        let binding: [u8; 32] = h.finalize().into();
        let length = u32::from_be_bytes(
            response[40..44]
                .try_into()
                .map_err(|_| Error::NativeValidation)?,
        ) as usize;
        if length > 16384 || response.len() != 44 + length || response[8..40] != binding {
            return Err(Error::NativeValidation);
        }
        Ok(Zeroizing::new(response[44..].to_vec()))
    }
    /// Compare an independently authenticated offer against the exact original
    /// validated inventory and the recipient that opened it.
    pub fn matches_preview(&self, recipient: &Recipient, offered: &Preview) -> bool {
        inventory(&self.content, self.digest, recipient_commitment(recipient)) == *offered
    }
    pub fn scope_inventory(&self) -> Vec<ScopePreview> {
        inventory(&self.content, self.digest, [0; 32]).scopes
    }
    pub fn delivery_inventory(&self) -> Vec<DeliveryPreview> {
        inventory(&self.content, self.digest, [0; 32]).deliveries
    }
    /// Real native cryptographic positive/refusal checks on this exact validated
    /// package. The helper's `utility` role has no store or network operations.
    pub fn verify_delivery_utility(&self, helpers: &PinnedHelpers) -> Result<(), Error> {
        helpers.receipt(&helpers.crypto, &self.raw, b"AVCRYP01", &["utility"])
    }
}
pub fn import(
    ciphertext: &[u8],
    identity: &Identity,
    expected: &ImportExpectations,
    helpers: &PinnedHelpers,
) -> Result<ValidatedAccountView, Error> {
    let raw = decrypt(ciphertext, identity)?;
    let content = wire::decode(&raw)?;
    let digest = wire::content_digest(&raw);
    if content.owner != expected.owner
        || content.context != expected.context
        || digest != expected.content_digest
    {
        return Err(Error::Expectation);
    }
    helpers.validate_bytes(&raw)?;
    Ok(ValidatedAccountView {
        content,
        raw,
        digest,
    })
}
/// Explicit replacement is a new handle, never in-place partial mutation. All
/// failures leave `current` borrowed and usable. Authority is never unioned.
pub fn replace(
    current: &ValidatedAccountView,
    expected_prior: [u8; 32],
    ciphertext: &[u8],
    identity: &Identity,
    approved_new_digest: [u8; 32],
    helpers: &PinnedHelpers,
) -> Result<ValidatedAccountView, Error> {
    if current.digest != expected_prior {
        return Err(Error::PriorIdentity);
    }
    import(
        ciphertext,
        identity,
        &ImportExpectations {
            owner: current.owner(),
            context: current.context(),
            content_digest: approved_new_digest,
        },
        helpers,
    )
}

fn private_parent(path: &Path) -> Result<File, Error> {
    if !path.is_absolute()
        || fs::canonicalize(path).map_err(|_| Error::File)?.as_os_str() != path.as_os_str()
    {
        return Err(Error::File);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::File)?;
    let m = file.metadata().map_err(|_| Error::File)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7777 != 0o700 {
        return Err(Error::File);
    }
    Ok(file)
}
fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
/// Exclusive checked private publication of ciphertext only. Parent descriptor
/// pins creation/readback/cleanup; no plaintext temporary or key sidecar exists.
fn save_ciphertext_new(path: &Path, ciphertext: &[u8]) -> Result<(), Error> {
    if ciphertext.len() <= 8
        || ciphertext.len() > MAX_CIPHERTEXT_BYTES
        || !ciphertext.starts_with(OUTER_TAG)
    {
        return Err(Error::Encoding);
    }
    let parent_path = path.parent().ok_or(Error::File)?;
    let parent = private_parent(parent_path)?;
    let parent_meta = parent.metadata().map_err(|_| Error::File)?;
    let name = path.file_name().ok_or(Error::File)?;
    if parent_path.join(name).as_os_str() != path.as_os_str() {
        return Err(Error::File);
    }
    let name = CString::new(name.as_bytes()).map_err(|_| Error::File)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(Error::File);
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let original = file.metadata().map_err(|_| Error::File)?;
    let result = (|| {
        if !original.is_file()
            || original.uid() != unsafe { libc::geteuid() }
            || original.mode() & 0o7777 != 0o600
            || original.nlink() != 1
        {
            return Err(Error::File);
        }
        file.write_all(ciphertext).map_err(|_| Error::File)?;
        file.sync_all().map_err(|_| Error::File)?;
        file.seek(SeekFrom::Start(0)).map_err(|_| Error::File)?;
        let mut readback = Vec::with_capacity(ciphertext.len() + 1);
        Read::by_ref(&mut file)
            .take(MAX_CIPHERTEXT_BYTES as u64 + 1)
            .read_to_end(&mut readback)
            .map_err(|_| Error::File)?;
        let descriptor = file.metadata().map_err(|_| Error::File)?;
        let visible = fs::symlink_metadata(path).map_err(|_| Error::File)?;
        let current_parent = private_parent(parent_path)?
            .metadata()
            .map_err(|_| Error::File)?;
        if readback != ciphertext
            || !same(&original, &descriptor)
            || !same(&original, &visible)
            || !same(&parent_meta, &current_parent)
            || descriptor.len() != ciphertext.len() as u64
            || descriptor.mode() & 0o7777 != 0o600
            || descriptor.nlink() != 1
            || visible.file_type().is_symlink()
        {
            return Err(Error::File);
        }
        parent.sync_all().map_err(|_| Error::File)?;
        Ok(())
    })();
    if result.is_err() {
        // Delete only this invocation's still-identical inode through the held
        // original directory. A replaced or moved leaf is retained, not erased.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && stat.st_dev == original.dev()
            && stat.st_ino == original.ino()
        {
            unsafe {
                libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0);
            }
            let _ = parent.sync_all();
        }
    }
    result
}

/// Owner adapter publication alias; only a protected ciphertext object is accepted.
pub fn publish_private(path: &Path, package: &ProtectedPackage) -> Result<(), Error> {
    package.save_new(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };
    #[test]
    fn age_authenticated_eof_and_purpose_are_required() {
        let recipient = Identity::generate();
        let raw = wire::encode(&wire::tests::content()).unwrap();
        let sealed = age::encrypt(&recipient.to_public(), &raw).unwrap();
        let mut cipher = OUTER_TAG.to_vec();
        cipher.extend_from_slice(&sealed);
        assert_eq!(
            decrypt(&cipher, &recipient).unwrap().as_slice(),
            raw.as_slice()
        );
        assert!(decrypt(&cipher, &Identity::generate()).is_err());
        let mut changed = cipher.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(decrypt(&changed, &recipient).is_err());
        assert!(decrypt(&cipher[..cipher.len() - 1], &recipient).is_err());
        changed = cipher.clone();
        changed[..8].copy_from_slice(b"CECVAG01");
        assert!(decrypt(&changed, &recipient).is_err());
        changed = cipher.clone();
        changed.extend_from_slice(b"trailing");
        assert!(decrypt(&changed, &recipient).is_err());
        let mut fixed = b"CECVAG01".to_vec();
        fixed.extend_from_slice(&sealed);
        assert!(decrypt(&fixed, &recipient).is_err());
        // The established fixed grant importer refuses the account-view purpose.
        use age::secrecy::ExposeSecret;
        let key = recipient.to_string();
        let mut key_bytes = Zeroizing::new(key.expose_secret().as_bytes().to_vec());
        key_bytes.push(b'\n');
        assert!(crate::grant::decrypt_snapshot(&cipher, &key_bytes).is_err());
        // The inner purpose is independent of the unauthenticated outer tag.
        let mut wrong_inner = Zeroizing::new(raw.to_vec());
        wrong_inner[..8].copy_from_slice(b"CECVSB01");
        let sealed = age::encrypt(&recipient.to_public(), &wrong_inner).unwrap();
        let mut mixed = OUTER_TAG.to_vec();
        mixed.extend_from_slice(&sealed);
        assert!(wire::decode(&decrypt(&mixed, &recipient).unwrap()).is_err());
    }
    #[test]
    fn exclusive_ciphertext_publication_rejects_existing_and_symlink_paths() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cec-account-view-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.join("package.age");
        let mut cipher = OUTER_TAG.to_vec();
        cipher.extend_from_slice(b"ciphertext-only-test");
        save_ciphertext_new(&path, &cipher).unwrap();
        assert_eq!(fs::read(&path).unwrap(), cipher);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
        assert!(save_ciphertext_new(&path, &cipher).is_err());
        let linked = root.join("linked");
        symlink(&path, &linked).unwrap();
        assert!(save_ciphertext_new(&linked, &cipher).is_err());
        let parent_link = root.with_extension("link");
        symlink(&root, &parent_link).unwrap();
        assert!(save_ciphertext_new(&parent_link.join("new"), &cipher).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(save_ciphertext_new(&root.join("public"), &cipher).is_err());
        fs::remove_file(parent_link).unwrap();
        fs::remove_file(linked).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
