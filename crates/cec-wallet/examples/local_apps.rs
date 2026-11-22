//! Ordinary Linux S14 caller. Uses disposable methods-only custody, actual
//! Unix connections and independently authenticated cold wallet processes.

use cec_wallet::{
    native_network::{
        AccountRoute, DraftFields, DraftView, InstalledNetwork, NativeNetwork,
        NetworkConfiguration, NetworkKind, ReleaseDefault,
        local_apps::{
            AppPermissions, ClientHandshake, ClientResponse, LocalAppEndpoint, LocalAppGrant,
            LocalAppRequest, Reply, Request, request_digest,
        },
    },
    native_session::{NativeWallet, Session},
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use cec_wallet_catalog::BackendReference;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[path = "support/recipient_offer.rs"]
mod recipient_offer;

type Id = [u8; 32];
const A_NETWORK: Id = [21; 32];
const B_NETWORK: Id = [22; 32];
const CONTEXT: AccountContext = AccountContext {
    network: [11; 32],
    configuration: [12; 32],
    profile: [13; 32],
    genesis: [14; 32],
};
const SLOT: [u8; 16] = [7; 16];
const PASSWORD: &[u8] = b"S14 disposable protected wallet";
const APP_A: &str = "Fixture Notes";
const APP_B: &str = "Fixture Readiness";
const GRANTS: &str = "local-app-grants-v1";
const GRANT_LOCK: &str = "local-app-grants-v1-lock";
const FENCE: &str = "local-app-grant-fence-v1";
const ATOMS: u64 = 17;

fn random() -> Id {
    random_package_id().unwrap()
}

fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}

fn configuration() -> NetworkConfiguration {
    let foreign = AccountContext {
        network: [99; 32],
        ..CONTEXT
    };
    NetworkConfiguration::new(
        [
            (A_NETWORK, CONTEXT, "S14 selected fixture"),
            (B_NETWORK, foreign, "S14 alternate fixture"),
        ]
        .into_iter()
        .map(|(id, context, label)| InstalledNetwork {
            id,
            context,
            label: label.into(),
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        })
        .collect(),
        ReleaseDefault::PublicTestnet { testnet: A_NETWORK },
    )
    .unwrap()
}

fn account_binding() -> AccountBinding {
    AccountBinding {
        context: CONTEXT,
        backend: BackendReference {
            opaque_id: [31; 32],
            version: 1,
            genesis: CONTEXT.genesis,
            configuration: CONTEXT.configuration,
            profile: CONTEXT.profile,
        },
    }
}

fn wallet_directory(root: &Path) -> PathBuf {
    root.join("wallet")
}
fn socket_path(root: &Path) -> PathBuf {
    root.join("ipc/app.sock")
}

fn fence_path(directory: &Path, vault: Id) -> PathBuf {
    let canonical = fs::canonicalize(directory).unwrap();
    let suffix = Sha256::new()
        .chain_update(b"CEC-S14-LOCAL-APP-FENCE-DIRECTORY-v1\0")
        .chain_update(vault)
        .chain_update(canonical.as_os_str().as_encoded_bytes())
        .finalize();
    canonical
        .parent()
        .unwrap()
        .join(format!(
            ".cec-local-app-grant-fence-v1-{}",
            hex::encode(suffix)
        ))
        .join(FENCE)
}

struct Host {
    network: NativeNetwork,
    wallet: NativeWallet,
    session: Session,
    account: AccountRoute,
}

impl Host {
    fn open(root: &Path, vault: Id, create: bool) -> Self {
        let directory = wallet_directory(root);
        let mut setup = if create {
            let mut setup = ProtectedSetup::create(
                &directory,
                vault,
                Protection::Password {
                    slot: SLOT,
                    password: PASSWORD,
                },
                random(),
                random(),
                "S14 disposable Derived account",
            )
            .unwrap();
            setup.allocate_initial_catalog(credential()).unwrap();
            setup
        } else {
            ProtectedSetup::open(&directory, vault, credential()).unwrap()
        };
        let mut network = NativeNetwork::open(&mut setup, credential(), configuration()).unwrap();
        let account = AccountRoute::authenticate(&setup, &account_binding()).unwrap();
        drop(setup);
        let (wallet, session) = NativeWallet::begin_open(&directory, vault)
            .unwrap()
            .open_methods(credential())
            .unwrap();
        network.attach_native(&wallet, &session).unwrap();
        Self {
            network,
            wallet,
            session,
            account,
        }
    }

    fn bind(&self, path: &Path) -> cec_wallet::Result<LocalAppEndpoint> {
        self.network
            .bind_local_apps(&self.wallet, &self.session, &self.account, path)
    }

    fn grants(&self) -> cec_wallet::Result<Vec<LocalAppGrant>> {
        self.network
            .local_app_grants(&self.wallet, &self.session, &self.account)
    }

    fn enroll(
        &mut self,
        key: &SigningKey,
        label: &str,
        permissions: AppPermissions,
    ) -> LocalAppGrant {
        let change = self
            .network
            .preview_local_app_enrollment(
                &self.wallet,
                &self.session,
                &self.account,
                public(key),
                label,
                permissions,
            )
            .unwrap();
        assert!(
            self.wallet
                .approve(&self.session, change.authorization_preview())
                .is_err()
        );
        assert!(
            self.wallet
                .authorize_sensitive(
                    &self.session,
                    change.authorization_preview(),
                    Credential::Password {
                        slot: SLOT,
                        password: b"wrong fixture factor"
                    },
                )
                .is_err()
        );
        let challenge = change.enrollment_challenge().unwrap();
        let proof = key.sign(&challenge).to_bytes();
        let approval = self
            .wallet
            .authorize_sensitive(&self.session, change.authorization_preview(), credential())
            .unwrap();
        self.network
            .apply_local_app_grant(
                &self.wallet,
                &self.session,
                &self.account,
                change,
                &approval,
                Some(proof),
            )
            .unwrap()
    }

    fn reject_enrollment_without_possession(&mut self, claimed: &SigningKey, wrong: &SigningKey) {
        let change = self
            .network
            .preview_local_app_enrollment(
                &self.wallet,
                &self.session,
                &self.account,
                public(claimed),
                APP_A,
                a_permissions(),
            )
            .unwrap();
        let proof = wrong
            .sign(&change.enrollment_challenge().unwrap())
            .to_bytes();
        let approval = self
            .wallet
            .authorize_sensitive(&self.session, change.authorization_preview(), credential())
            .unwrap();
        assert!(
            self.network
                .apply_local_app_grant(
                    &self.wallet,
                    &self.session,
                    &self.account,
                    change,
                    &approval,
                    Some(proof),
                )
                .is_err()
        );
        assert!(self.grants().unwrap().is_empty());
    }

    fn revoke(&mut self, key: &SigningKey) -> LocalAppGrant {
        let change = self
            .network
            .preview_local_app_revocation(&self.wallet, &self.session, &self.account, public(key))
            .unwrap();
        assert!(change.enrollment_challenge().is_none());
        let approval = self
            .wallet
            .authorize_sensitive(&self.session, change.authorization_preview(), credential())
            .unwrap();
        self.network
            .apply_local_app_grant(
                &self.wallet,
                &self.session,
                &self.account,
                change,
                &approval,
                None,
            )
            .unwrap()
    }

    fn draft(&self) -> Option<DraftView> {
        self.network
            .working_draft(&self.network.token().unwrap(), &self.account)
            .unwrap()
    }

    fn authenticate(
        &mut self,
        listener: &LocalAppEndpoint,
        path: &Path,
        key: &SigningKey,
        request: &Request,
    ) -> (LocalAppRequest, ClientResponse) {
        let client = ClientHandshake::connect(path, public(key)).unwrap();
        let hello = accept(listener).hello().unwrap();
        let challenge = self
            .network
            .challenge_local_app(listener, &self.wallet, &self.session, &self.account, hello)
            .unwrap();
        let response = client.challenge().unwrap().send(key, request).unwrap();
        (challenge.authenticate().unwrap(), response)
    }

    fn finish(&mut self, listener: &LocalAppEndpoint, request: LocalAppRequest) -> io::Result<()> {
        self.network.finish_local_app(
            listener,
            &self.wallet,
            &self.session,
            &self.account,
            request,
        )
    }

    fn call(
        &mut self,
        listener: &LocalAppEndpoint,
        path: &Path,
        key: &SigningKey,
        request: &Request,
    ) -> Reply {
        let (request, response) = self.authenticate(listener, path, key, request);
        self.finish(listener, request).unwrap();
        response.reply().unwrap()
    }

    fn close(self) {
        assert!(
            self.wallet.close().unwrap().is_none(),
            "fixture unexpectedly owned a runtime"
        );
    }
}

fn accept(endpoint: &LocalAppEndpoint) -> cec_wallet::native_network::local_apps::LocalAppIncoming {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(incoming) = endpoint.accept().unwrap() {
            return incoming;
        }
        assert!(
            Instant::now() < deadline,
            "local app connection did not arrive"
        );
        thread::yield_now();
    }
}

fn public(key: &SigningKey) -> Id {
    key.verifying_key().to_bytes()
}

fn a_permissions() -> AppPermissions {
    AppPermissions {
        ready: true,
        read_own_draft: true,
        create_draft: true,
    }
}

fn b_permissions() -> AppPermissions {
    AppPermissions {
        ready: true,
        read_own_draft: true,
        create_draft: false,
    }
}

fn b_draft_permissions() -> AppPermissions {
    AppPermissions {
        ready: true,
        read_own_draft: false,
        create_draft: true,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ColdFixture {
    vault: Id,
    a: Id,
    b: Id,
    request: Id,
    receiver: Vec<u8>,
    recipient: Id,
    draft: Id,
    revision: Id,
    request_digest: Id,
    app_fingerprint: Id,
    app_generation: Id,
    grant_digests: [Id; 2],
}

impl Drop for ColdFixture {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.a.zeroize();
        self.b.zeroize();
    }
}

impl ColdFixture {
    fn create(&self, request_id: Id) -> Request {
        Request::CreateDraft {
            request_id,
            receiver: self.receiver.clone(),
            asset: [0; 32],
            atoms: ATOMS,
        }
    }

    fn accepted(&self) -> Reply {
        Reply::DraftAccepted {
            id: self.draft,
            revision: self.revision,
        }
    }

    fn status(&self) -> Request {
        Request::DraftStatus {
            request_id: self.request,
        }
    }

    fn verify_draft(&self, host: &Host, revoked: bool) {
        let draft = host.draft().unwrap();
        assert_eq!(
            (draft.id, draft.revision, draft.parent),
            (self.draft, self.revision, None)
        );
        assert_eq!(draft.fields.rows.len(), 1);
        let row = &draft.fields.rows[0];
        assert!(row.input == self.receiver);
        assert_eq!(row.payment.root_hex, hex::encode(self.recipient));
        assert_eq!(row.payment.asset_hex, hex::encode([0; 32]));
        assert_eq!(row.payment.amount, ATOMS);
        assert_eq!(draft.fields.fee, 0);
        assert!(draft.fields.private_note.is_empty());
        assert_eq!(draft.selected_fee, None);
        let source = draft.app_source.unwrap();
        assert_eq!(source.label, APP_A);
        assert_eq!(source.fingerprint, self.app_fingerprint);
        assert_eq!(source.request_id, self.request);
        assert_eq!(source.request_digest, self.request_digest);
        assert_eq!(source.grant_generation, self.app_generation);
        assert_eq!(source.permission_revoked, revoked);
    }
}

fn private_file(path: &Path) -> fs::Metadata {
    let meta = fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    meta
}

fn bind_checked(host: &Host, path: &Path) -> LocalAppEndpoint {
    assert!(UnixStream::connect(path).is_err());
    let listener = host.bind(path).unwrap();
    let meta = fs::symlink_metadata(path).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.mode() & 0o777, 0o600);
    let parent = fs::symlink_metadata(path.parent().unwrap()).unwrap();
    assert!(parent.is_dir());
    assert_eq!(parent.mode() & 0o777, 0o700);
    assert_eq!(parent.uid(), meta.uid());
    listener
}

fn stop(endpoint: LocalAppEndpoint, path: &Path) {
    drop(endpoint);
    assert!(!path.parent().unwrap().exists());
    assert!(UnixStream::connect(path).is_err());
}

fn grant_receipt(grant: &LocalAppGrant) -> Value {
    json!({
        "label": grant.label,
        "fingerprint": hex::encode(grant.fingerprint),
        "scope": hex::encode(grant.scope),
        "digest": hex::encode(grant.digest),
        "generation": hex::encode(grant.generation),
        "revoked": grant.revoked,
        "ready": grant.permissions.ready,
        "read_own_draft": grant.permissions.read_own_draft,
        "create_draft": grant.permissions.create_draft,
    })
}

fn raw_frame(connection: &mut UnixStream, bytes: &[u8]) {
    connection
        .write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
        .unwrap();
    connection.write_all(bytes).unwrap();
}

fn raw_read(connection: &mut UnixStream) -> Value {
    let mut length = [0; 4];
    connection.read_exact(&mut length).unwrap();
    let length = u32::from_be_bytes(length) as usize;
    assert!(length <= 1024);
    let mut payload = vec![0; length];
    connection.read_exact(&mut payload).unwrap();
    serde_json::from_slice(&payload).unwrap()
}

fn raw_challenge(
    host: &Host,
    endpoint: &LocalAppEndpoint,
    path: &Path,
    key: Id,
) -> (
    UnixStream,
    cec_wallet::native_network::local_apps::LocalAppChallenge,
    Id,
    Id,
) {
    let mut stream = UnixStream::connect(path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let hello = format!(
        r#"{{"version":1,"payload":{{"key":{}}}}}"#,
        serde_json::to_string(&key).unwrap()
    );
    raw_frame(&mut stream, hello.as_bytes());
    let hello = accept(endpoint).hello().unwrap();
    let challenged = host
        .network
        .challenge_local_app(endpoint, &host.wallet, &host.session, &host.account, hello)
        .unwrap();
    let response = raw_read(&mut stream);
    assert_eq!(response["version"], 1);
    assert_eq!(response["payload"]["type"], "challenge");
    let nonce = serde_json::from_value(response["payload"]["nonce"].clone()).unwrap();
    let binding = serde_json::from_value(response["payload"]["binding"].clone()).unwrap();
    (stream, challenged, nonce, binding)
}

fn raw_ready(key: &SigningKey, claimed: Id, nonce: Id, binding: Id) -> String {
    let mut digest = Sha256::new();
    digest.update(b"CEC_LOCAL_APP_SIGNED_COMMAND\0");
    digest.update([1]);
    digest.update(claimed);
    digest.update(nonce);
    digest.update(binding);
    digest.update(request_digest(&Request::Ready).unwrap());
    let signature = hex::encode(key.sign(&digest.finalize()).to_bytes());
    format!(
        r#"{{"version":1,"payload":{{"request":{{"type":"ready"}},"signature":"{signature}"}}}}"#
    )
}

fn raw_refused(
    stream: &mut UnixStream,
    challenge: cec_wallet::native_network::local_apps::LocalAppChallenge,
    request: &str,
) {
    raw_frame(stream, request.as_bytes());
    stream.shutdown(Shutdown::Write).unwrap();
    assert!(challenge.authenticate().is_err());
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
}

fn reject_invalid_wire(
    host: &mut Host,
    endpoint: &LocalAppEndpoint,
    path: &Path,
    a: &SigningKey,
    b: &SigningKey,
) {
    let (mut original, challenge, nonce, binding) = raw_challenge(host, endpoint, path, public(a));
    let frame = raw_ready(a, public(a), nonce, binding);
    raw_frame(&mut original, frame.as_bytes());
    original.shutdown(Shutdown::Write).unwrap();
    host.finish(endpoint, challenge.authenticate().unwrap())
        .unwrap();
    assert_eq!(
        raw_read(&mut original),
        json!({"version":1,"payload":{"type":"ready"}})
    );
    let (mut replay, challenge, fresh_nonce, _) = raw_challenge(host, endpoint, path, public(a));
    assert_ne!(nonce, fresh_nonce);
    raw_refused(&mut replay, challenge, &frame);
    let (mut wrong, challenge, nonce, binding) = raw_challenge(host, endpoint, path, public(a));
    raw_refused(
        &mut wrong,
        challenge,
        &raw_ready(b, public(a), nonce, binding),
    );
    let (mut internal, challenge, _, _) = raw_challenge(host, endpoint, path, public(a));
    raw_refused(
        &mut internal,
        challenge,
        r#"{"version":1,"payload":{"request":{"type":"confirm"},"signature":""}}"#,
    );
}

fn start(root: &Path, kem: &Path, expected_kem: &str) -> Value {
    assert!(root.is_absolute() && kem.is_absolute());
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(kem).unwrap())),
        expected_kem
    );
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    let directory = wallet_directory(root);
    let socket = socket_path(root);
    let (issuer, receiver) = recipient_offer::receiving_proposal(CONTEXT, kem);
    let mut fixture = ColdFixture {
        vault: random(),
        a: random(),
        b: random(),
        request: random(),
        receiver,
        recipient: issuer.public_key().contact_exchange_bytes(),
        draft: [0; 32],
        revision: [0; 32],
        request_digest: [0; 32],
        app_fingerprint: [0; 32],
        app_generation: [0; 32],
        grant_digests: [[0; 32]; 2],
    };
    drop(issuer);
    let a = SigningKey::from_bytes(&fixture.a);
    let b = SigningKey::from_bytes(&fixture.b);
    let mut host = Host::open(root, fixture.vault, true);
    assert!(!socket.parent().unwrap().exists());
    assert!(host.grants().unwrap().is_empty());
    let protected_before = protected_inventory(&directory);
    assert!(!protected_before.is_empty());
    assert!(!directory.join("account").exists());
    let endpoint = bind_checked(&host, &socket);

    assert_eq!(
        host.call(&endpoint, &socket, &a, &Request::Ready),
        Reply::Denied
    );
    host.reject_enrollment_without_possession(&a, &b);
    let first_grant_a = host.enroll(&a, APP_A, a_permissions());
    let first_grant_b = host.enroll(&b, APP_B, b_permissions());
    assert!(host.draft().is_none());
    let (revoked_before_create, pending_reply) =
        host.authenticate(&endpoint, &socket, &a, &fixture.create(random()));
    let first_revocation = host.revoke(&a);
    assert!(first_revocation.revoked);
    assert_eq!(first_revocation.generation, first_grant_a.generation);
    host.finish(&endpoint, revoked_before_create).unwrap();
    assert_eq!(pending_reply.reply().unwrap(), Reply::Denied);
    assert!(host.draft().is_none());
    let grant_a = host.enroll(&a, APP_A, a_permissions());
    assert_eq!(grant_a.scope, first_grant_a.scope);
    assert_ne!(grant_a.generation, first_grant_a.generation);
    assert_ne!(grant_a.fingerprint, first_grant_b.fingerprint);
    let owner_grants = host.grants().unwrap();
    assert_eq!(owner_grants.len(), 3);
    assert!(owner_grants.contains(&first_revocation));
    assert!(owner_grants.contains(&grant_a));
    assert!(owner_grants.contains(&first_grant_b));
    assert_eq!(
        host.call(&endpoint, &socket, &a, &Request::Ready),
        Reply::Ready
    );
    assert_eq!(
        host.call(&endpoint, &socket, &b, &Request::Ready),
        Reply::Ready
    );
    assert_eq!(
        host.call(&endpoint, &socket, &b, &fixture.create(random())),
        Reply::Denied
    );
    reject_invalid_wire(&mut host, &endpoint, &socket, &a, &b);
    let mut bad_receiver = fixture.receiver.clone();
    *bad_receiver.last_mut().unwrap() ^= 1;
    assert_eq!(
        host.call(
            &endpoint,
            &socket,
            &a,
            &Request::CreateDraft {
                request_id: random(),
                receiver: bad_receiver,
                asset: [0; 32],
                atoms: ATOMS,
            }
        ),
        Reply::ReceiverUpdateRequired
    );
    let (_, foreign_receiver) = recipient_offer::receiving_proposal(
        AccountContext {
            network: [99; 32],
            ..CONTEXT
        },
        kem,
    );
    assert_eq!(
        host.call(
            &endpoint,
            &socket,
            &a,
            &Request::CreateDraft {
                request_id: random(),
                receiver: foreign_receiver,
                asset: [0; 32],
                atoms: ATOMS,
            }
        ),
        Reply::ReceiverUpdateRequired
    );
    assert!(host.draft().is_none());

    let token = host.network.token().unwrap();
    let manual = random();
    let manual_revision = random();
    host.network
        .edit_draft(
            &token,
            &host.account,
            manual,
            None,
            manual_revision,
            DraftFields {
                rows: vec![],
                memo: "Ordinary owner draft".into(),
                private_note: String::new(),
                request_id: None,
                fee: 0,
            },
        )
        .unwrap();
    assert_eq!(
        host.call(&endpoint, &socket, &a, &fixture.create(fixture.request)),
        Reply::DraftOccupied
    );
    let manual_view = host.draft().unwrap();
    assert_eq!(
        (manual_view.id, manual_view.revision),
        (manual, manual_revision)
    );
    assert!(manual_view.app_source.is_none());
    host.network
        .discard_draft(
            &host.network.token().unwrap(),
            &host.account,
            manual,
            manual_revision,
            random(),
        )
        .unwrap();

    let (request, response) =
        host.authenticate(&endpoint, &socket, &a, &fixture.create(fixture.request));
    drop(response);
    if let Err(error) = host.finish(&endpoint, request) {
        assert!(matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
        ));
    }
    let original = host.draft().unwrap();
    fixture.draft = original.id;
    fixture.revision = original.revision;
    fixture.app_fingerprint = grant_a.fingerprint;
    fixture.app_generation = grant_a.generation;
    fixture.request_digest = original.app_source.unwrap().request_digest;
    assert_eq!(
        fixture.request_digest,
        request_digest(&fixture.create(fixture.request)).unwrap()
    );
    fixture.verify_draft(&host, false);
    assert_eq!(
        host.call(&endpoint, &socket, &a, &fixture.create(random())),
        Reply::DraftOccupied
    );
    assert_eq!(
        host.call(&endpoint, &socket, &b, &fixture.status()),
        Reply::DraftUnknown
    );
    assert_eq!(
        host.call(&endpoint, &socket, &b, &fixture.create(fixture.request)),
        Reply::Denied
    );
    let revoked_b = host.revoke(&b);
    assert!(revoked_b.revoked);
    assert_eq!(revoked_b.generation, first_grant_b.generation);
    assert_eq!(
        host.call(&endpoint, &socket, &b, &Request::Ready),
        Reply::Denied
    );
    let grant_b = host.enroll(&b, APP_B, b_draft_permissions());
    assert_ne!(grant_b.generation, first_grant_b.generation);
    assert_eq!(grant_b.fingerprint, first_grant_b.fingerprint);
    assert_eq!(grant_b.scope, first_grant_b.scope);
    assert_eq!(
        host.call(&endpoint, &socket, &b, &Request::Ready),
        Reply::Ready
    );
    assert_eq!(
        host.call(&endpoint, &socket, &b, &fixture.status()),
        Reply::Denied
    );
    assert_eq!(
        host.call(&endpoint, &socket, &b, &fixture.create(fixture.request)),
        Reply::DraftOccupied
    );
    assert_eq!(
        host.call(&endpoint, &socket, &b, &fixture.create(random())),
        Reply::DraftOccupied
    );
    fixture.verify_draft(&host, false);
    fixture.grant_digests = [grant_a.digest, grant_b.digest];
    assert_eq!(
        host.call(
            &endpoint,
            &socket,
            &a,
            &Request::CreateDraft {
                request_id: fixture.request,
                receiver: fixture.receiver.clone(),
                asset: [0; 32],
                atoms: ATOMS + 1,
            }
        ),
        Reply::RequestConflict
    );

    let (hidden, hidden_reply) = host.authenticate(&endpoint, &socket, &a, &fixture.status());
    host.network.set_hide_amounts(random(), true).unwrap();
    host.finish(&endpoint, hidden).unwrap();
    assert_eq!(hidden_reply.reply().unwrap(), Reply::Denied);
    assert_eq!(
        host.call(&endpoint, &socket, &a, &Request::Ready),
        Reply::Denied
    );
    host.network.set_hide_amounts(random(), false).unwrap();

    let (stale, stale_reply) = host.authenticate(&endpoint, &socket, &a, &Request::Ready);
    host.network.select(random(), B_NETWORK).unwrap();
    assert!(host.bind(&root.join("foreign/app.sock")).is_err());
    host.network.select(random(), A_NETWORK).unwrap();
    host.finish(&endpoint, stale).unwrap();
    assert_eq!(stale_reply.reply().unwrap(), Reply::Denied);
    stop(endpoint, &socket);
    let endpoint = bind_checked(&host, &socket);
    let (locked, locked_reply) = host.authenticate(&endpoint, &socket, &a, &Request::Ready);
    assert!(host.wallet.lock().unwrap().is_none());
    host.finish(&endpoint, locked).unwrap();
    assert_eq!(locked_reply.reply().unwrap(), Reply::Denied);
    assert_eq!(
        host.call(&endpoint, &socket, &a, &Request::Ready),
        Reply::Denied
    );
    stop(endpoint, &socket);
    host.close();

    let registry = directory.join(GRANTS);
    let grant_lock = directory.join(GRANT_LOCK);
    let fence = fence_path(&directory, fixture.vault);
    assert!(!fence.starts_with(&directory));
    assert_eq!(
        fs::symlink_metadata(fence.parent().unwrap())
            .unwrap()
            .mode()
            & 0o777,
        0o700
    );
    private_file(&registry);
    private_file(&fence);
    let original_lock_inode = private_file(&grant_lock).ino();
    let stale_grants = fs::read(&registry).unwrap();
    let stale_lock = fs::read(&grant_lock).unwrap();
    let pre_revoke_fence = record_digest(&fence);
    let retained = cold_child("--cold-revoke", root, &fixture);
    let revoked = cold_child("--cold-revoked", root, &fixture);
    let selected_registry = fs::read(&registry).unwrap();
    let selected_fence = record_digest(&fence);
    let draft_store = directory.join("network-view-v1");
    let selected_draft = record_digest(&draft_store);
    assert!(selected_registry != stale_grants);
    assert_ne!(pre_revoke_fence, selected_fence);
    assert_eq!(fs::read(&grant_lock).unwrap(), stale_lock);
    assert_eq!(private_file(&grant_lock).ino(), original_lock_inode);

    // Restore every in-wallet grant record, first on the original lock inode.
    // Leave the native encrypted draft, CURRENT and exterior fence selected.
    replace_owned_record(&registry, &stale_grants);
    let mut lock = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&grant_lock)
        .unwrap();
    lock.write_all(&stale_lock).unwrap();
    lock.sync_all().unwrap();
    drop(lock);
    assert_eq!(private_file(&grant_lock).ino(), original_lock_inode);
    let stale_same_lock = cold_child("--cold-stale-same-lock", root, &fixture);
    assert_eq!(record_digest(&fence), selected_fence);
    assert_eq!(record_digest(&draft_store), selected_draft);

    // Exercise a copied wallet-side lock, then reinstall the original inode so
    // the genuine external revocation record can authenticate again.
    let saved_lock = root.join("fixture-retained-grant-lock");
    assert!(!saved_lock.exists());
    fs::rename(&grant_lock, &saved_lock).unwrap();
    write_new_private_record(&grant_lock, &stale_lock);
    fs::File::open(&directory).unwrap().sync_all().unwrap();
    fs::File::open(root).unwrap().sync_all().unwrap();
    let copied_lock_inode = private_file(&grant_lock).ino();
    assert_ne!(copied_lock_inode, original_lock_inode);
    assert_eq!(fs::read(&grant_lock).unwrap(), stale_lock);
    assert_eq!(fs::read(&registry).unwrap(), stale_grants);
    let stale_copied_lock = cold_child("--cold-stale-copied-lock", root, &fixture);
    assert_eq!(record_digest(&fence), selected_fence);
    assert_eq!(record_digest(&draft_store), selected_draft);

    fs::rename(saved_lock, &grant_lock).unwrap();
    fs::File::open(root).unwrap().sync_all().unwrap();
    replace_owned_record(&registry, &selected_registry);
    assert_eq!(private_file(&grant_lock).ino(), original_lock_inode);
    let restored = cold_child("--cold-revoked", root, &fixture);
    assert_eq!(record_digest(&fence), selected_fence);
    assert_eq!(record_digest(&draft_store), selected_draft);

    assert_eq!(protected_inventory(&directory), protected_before);
    assert!(!directory.join("account").exists());
    assert!(!socket.parent().unwrap().exists());
    json!({
        "fixture": "cec-s14-local-apps-v1",
        "pid": std::process::id(),
        "kind": "password-protected Derived methods-only Linux wallet",
        "network": hex::encode(A_NETWORK),
        "network_context": hex::encode(CONTEXT.network),
        "configuration": hex::encode(CONTEXT.configuration),
        "profile": hex::encode(CONTEXT.profile),
        "genesis": hex::encode(CONTEXT.genesis),
        "kem_fixture_sha256": expected_kem,
        "accounts": 1,
        "grants": [grant_receipt(&grant_a), grant_receipt(&grant_b)],
        "empty_slot_revocation": {"before": grant_receipt(&first_grant_a), "after": grant_receipt(&first_revocation), "draft_count": 0},
        "app_b_permission_change": {"before": grant_receipt(&first_grant_b), "revoked": grant_receipt(&revoked_b), "after": grant_receipt(&grant_b)},
        "draft": {"id": hex::encode(fixture.draft), "revision": hex::encode(fixture.revision),
            "request": hex::encode(fixture.request), "request_digest": hex::encode(fixture.request_digest),
            "receiver_policy_digest": hex::encode(Sha256::digest(&fixture.receiver)), "atomic_amount": ATOMS },
        "checks": {"default_off": true, "factor_and_possession": true, "scoped_ready": true,
            "invalid_receiver": true, "crossed_receiver_context": true, "manual_slot_occupied": true, "app_slot_occupied": true,
            "different_payload": true, "cross_app_status": true, "cross_app_overwrite_refused": true,
            "authorized_second_app_slot_occupied": true,
            "lost_reply": true, "revoke_before_create_empty_slot": true, "create_committed_before_final_revoke": true,
            "hide_amounts": true, "a_b_a": true, "lock": true, "wrong_app_signature": true,
            "challenge_replay": true, "financial_command_refused": true},
        "cold": [retained, revoked, stale_same_lock, stale_copied_lock, restored],
        "stale_restore": {"all_wallet_grant_files_restored": true,
            "same_lock_refused": true, "copied_lock_refused": true,
            "external_fence_before_revoke_sha256": hex::encode(pre_revoke_fence),
            "external_fence_current_sha256": hex::encode(selected_fence),
            "external_fence_unchanged_by_restore": true,
            "encrypted_ordinary_draft_sha256": hex::encode(selected_draft),
            "ordinary_draft_store_unchanged_by_restore": true},
        "effects": {"accepted_app_drafts": 1, "runtime_owners": 0, "financial_heads": 0, "financial_commands": 0,
            "financial_originals": 0, "monetary_signatures": 0, "proofs": 0, "reservations": 0,
            "fees": 0, "payments": 0, "dispatches": 0},
        "protected_inventory_files_unchanged": protected_before.len(),
        "socket_removed": true,
    })
}

fn protected_inventory(root: &Path) -> BTreeMap<PathBuf, Id> {
    fn walk(root: &Path, at: &Path, files: &mut BTreeMap<PathBuf, Id>) {
        for entry in fs::read_dir(at).unwrap() {
            let entry = entry.unwrap();
            if at == root {
                let name = entry.file_name();
                let name = name.to_str().unwrap();
                if name.starts_with("network-view-v1") || name.starts_with("local-app-grant") {
                    continue;
                }
            }
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(root, &path, files);
            } else {
                assert!(entry.file_type().unwrap().is_file());
                files.insert(
                    path.strip_prefix(root).unwrap().into(),
                    Sha256::digest(fs::read(&path).unwrap()).into(),
                );
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files);
    files
}

fn replace_owned_record(path: &Path, bytes: &[u8]) {
    private_file(path);
    let temporary = path.with_extension("fixture-swap");
    write_new_private_record(&temporary, bytes);
    fs::rename(temporary, path).unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    private_file(path);
}

fn write_new_private_record(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn record_digest(path: &Path) -> Id {
    Sha256::digest(fs::read(path).unwrap()).into()
}

fn cold_child(mode: &str, root: &Path, fixture: &ColdFixture) -> Value {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg(mode)
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    assert_ne!(pid, std::process::id());
    let bytes = Zeroizing::new(serde_json::to_vec(fixture).unwrap());
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{mode} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["pid"], pid);
    assert_eq!(receipt["mode"], mode);
    receipt
}

fn cold(root: &Path, mode: &str, fixture: &ColdFixture) -> Value {
    let socket = socket_path(root);
    let a = SigningKey::from_bytes(&fixture.a);
    let b = SigningKey::from_bytes(&fixture.b);
    let mut host = Host::open(root, fixture.vault, false);
    let endpoint = bind_checked(&host, &socket);
    let listener = &endpoint;
    let details = match mode {
        "--cold-revoke" => {
            fixture.verify_draft(&host, false);
            let grants = host.grants().unwrap();
            assert!(fixture.grant_digests.iter().all(|digest| {
                grants
                    .iter()
                    .any(|grant| grant.digest == *digest && !grant.revoked)
            }));
            assert_eq!(
                host.call(listener, &socket, &a, &fixture.status()),
                fixture.accepted()
            );
            assert_eq!(
                host.call(listener, &socket, &a, &fixture.create(fixture.request)),
                fixture.accepted()
            );
            let (read_won, read_won_reply) =
                host.authenticate(listener, &socket, &a, &fixture.status());
            host.finish(listener, read_won).unwrap();
            let (read_lost, read_lost_reply) =
                host.authenticate(listener, &socket, &a, &fixture.status());
            let revoked = host.revoke(&a);
            assert!(revoked.revoked);
            assert_eq!(revoked.generation, fixture.app_generation);
            host.finish(listener, read_lost).unwrap();
            assert_eq!(read_won_reply.reply().unwrap(), fixture.accepted());
            assert_eq!(read_lost_reply.reply().unwrap(), Reply::Denied);
            assert_eq!(
                host.call(listener, &socket, &a, &Request::Ready),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &a, &fixture.create(random())),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &b, &Request::Ready),
                Reply::Ready
            );
            assert_eq!(
                host.call(listener, &socket, &b, &fixture.status()),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &b, &fixture.create(random())),
                Reply::DraftOccupied
            );
            fixture.verify_draft(&host, true);
            json!({"same_lost_reply_original": true, "read_before_revoke": true,
                "create_replay_before_revoke": true, "revoke_before_inflight_read": true,
                "post_revoke_create_refused": true, "second_app_scope_retained": true,
                "second_app_slot_occupied": true, "new_grant": grant_receipt(&revoked)})
        }
        "--cold-revoked" => {
            fixture.verify_draft(&host, true);
            assert!(
                host.grants()
                    .unwrap()
                    .iter()
                    .any(|grant| grant.public_key == public(&a)
                        && grant.generation == fixture.app_generation
                        && grant.revoked)
            );
            assert_eq!(
                host.call(listener, &socket, &a, &Request::Ready),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &a, &fixture.status()),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &a, &fixture.create(random())),
                Reply::Denied
            );
            let (pending, response) = host.authenticate(listener, &socket, &b, &Request::Ready);
            let directory = wallet_directory(root);
            let moved = root.join("temporarily-unavailable-wallet");
            fs::rename(&directory, &moved).unwrap();
            let finish = host.finish(listener, pending);
            fs::rename(moved, directory).unwrap();
            finish.unwrap();
            assert_eq!(response.reply().unwrap(), Reply::Denied);
            json!({"revoked_grant": true, "revoked_owner_draft": true, "unavailable_current": true})
        }
        "--cold-stale-same-lock" | "--cold-stale-copied-lock" => {
            assert!(host.grants().is_err());
            fixture.verify_draft(&host, true);
            assert_eq!(
                host.call(listener, &socket, &a, &Request::Ready),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &a, &fixture.status()),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &a, &fixture.create(random())),
                Reply::Denied
            );
            assert_eq!(
                host.call(listener, &socket, &b, &Request::Ready),
                Reply::Denied
            );
            json!({"stale_registry_refused": true, "ipc_ready_status_create_refused": true,
                "both_apps_fail_closed": true, "same_owner_draft_retained_with_revoked_source": true})
        }
        _ => panic!("invalid cold fixture mode"),
    };
    stop(endpoint, &socket);
    host.close();
    json!({"pid": std::process::id(), "mode": mode, "checks": details, "socket_removed": true})
}

fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let receipt = match args.as_slice() {
        [mode, root, kem, sha] if mode == "--fresh" => {
            start(Path::new(root), Path::new(kem), sha.to_str().unwrap())
        }
        [mode, root] => {
            let mut bytes = Zeroizing::new(Vec::new());
            io::stdin()
                .lock()
                .take(64 * 1024)
                .read_to_end(&mut bytes)
                .unwrap();
            let fixture = serde_json::from_slice(&bytes).unwrap();
            cold(Path::new(root), mode.to_str().unwrap(), &fixture)
        }
        _ => panic!("expected --fresh <new absolute root> <pinned KEM helper> <SHA-256>"),
    };
    println!("{}", serde_json::to_string(&receipt).unwrap());
}
