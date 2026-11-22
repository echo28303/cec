//! An authenticated app proposal in the selected protected Send draft slot.
use super::*;
use cec_wallet::native_network::{
    DraftView,
    local_apps::{
        ClientHandshake, ClientResponse, LocalAppEndpoint, LocalAppRequest, Reply, Request,
        request_digest,
    },
};

#[path = "../../support/recipient_offer.rs"]
mod recipient_offer;

const APP: &str = "S16 disposable payment draft";
const ATOMS: u64 = 17;

struct App {
    key: SigningKey,
    request: Request,
    id: Id,
}

impl App {
    fn prepare(context: AccountContext) -> Self {
        let kem = PathBuf::from(std::env::var_os("CEC_S16_KEM_FIXTURE").unwrap());
        let (_, receiver) = recipient_offer::receiving_proposal(context, &kem);
        let key = SigningKey::from_bytes(&random());
        let id = random();
        put(&evidence().join("app-seed"), &key.to_bytes());
        put(&evidence().join("app-recipient.public"), &receiver);
        put(&evidence().join("app-request-id"), &id);
        Self::new(key, id, receiver)
    }

    fn reopen() -> Self {
        let seed = zeroize::Zeroizing::new(
            fs::read(evidence().join("app-seed"))
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let id = fs::read(evidence().join("app-request-id"))
            .unwrap()
            .try_into()
            .unwrap();
        let receiver = fs::read(evidence().join("app-recipient.public")).unwrap();
        Self::new(SigningKey::from_bytes(&seed), id, receiver)
    }

    fn new(key: SigningKey, id: Id, receiver: Vec<u8>) -> Self {
        Self {
            key,
            id,
            request: Request::CreateDraft {
                request_id: id,
                receiver,
                asset: NATIVE,
                atoms: ATOMS,
            },
        }
    }

    fn public(&self) -> Id {
        self.key.verifying_key().to_bytes()
    }

    fn authenticate(
        &self,
        owner: &Owner,
        endpoint: &LocalAppEndpoint,
        path: &Path,
        request: &Request,
    ) -> (LocalAppRequest, ClientResponse) {
        let client = ClientHandshake::connect(path, self.public()).unwrap();
        let hello = endpoint.accept().unwrap().unwrap().hello().unwrap();
        let challenge = owner
            .network
            .challenge_local_app(
                endpoint,
                &owner.wallet,
                &owner.session,
                &owner.account,
                hello,
            )
            .unwrap();
        let response = client
            .challenge()
            .unwrap()
            .send(&self.key, request)
            .unwrap();
        (challenge.authenticate().unwrap(), response)
    }

    fn call(
        &self,
        owner: &mut Owner,
        endpoint: &LocalAppEndpoint,
        path: &Path,
        request: &Request,
    ) -> Reply {
        let (request, response) = self.authenticate(owner, endpoint, path, request);
        finish(owner, endpoint, request).unwrap();
        response.reply().unwrap()
    }

    fn verify(&self, owner: &Owner, grant: &LocalAppGrant) -> Value {
        let draft = working(owner);
        let Request::CreateDraft { receiver, .. } = &self.request else {
            unreachable!()
        };
        assert_eq!(draft.parent, None);
        assert_eq!(draft.fields.rows.len(), 1);
        let row = &draft.fields.rows[0];
        assert_eq!(row.input, *receiver);
        assert_eq!(row.payment.root_hex, hex::encode(&receiver[11..43]));
        assert_eq!(row.payment.asset_hex, hex::encode(NATIVE));
        assert_eq!(row.payment.amount, ATOMS);
        assert_eq!(draft.fields.fee, 0);
        assert!(draft.selected_fee.is_none() && draft.fields.private_note.is_empty());
        let source = draft.app_source.unwrap();
        assert_eq!(source.label, APP);
        assert_eq!(source.fingerprint, grant.fingerprint);
        assert_eq!(source.grant_generation, grant.generation);
        assert_eq!(source.request_id, self.id);
        assert_eq!(
            source.request_digest,
            request_digest(&self.request).unwrap()
        );
        assert_eq!(source.permission_revoked, grant.revoked);
        json!({
            "id": draft.id, "revision": draft.revision, "request": hex::encode(self.id),
            "request_digest": hex::encode(source.request_digest),
            "fingerprint": hex::encode(source.fingerprint), "generation": hex::encode(source.grant_generation),
            "grant": hex::encode(grant.digest), "revoked": source.permission_revoked,
            "asset": row.payment.asset_hex, "atoms": ATOMS.to_string(), "fee_selected": false,
        })
    }
}

fn finish(
    owner: &mut Owner,
    endpoint: &LocalAppEndpoint,
    request: LocalAppRequest,
) -> std::io::Result<()> {
    owner.network.finish_local_app(
        endpoint,
        &owner.wallet,
        &owner.session,
        &owner.account,
        request,
    )
}

fn working(owner: &Owner) -> DraftView {
    owner
        .network
        .working_draft(&owner.network.token().unwrap(), &owner.account)
        .unwrap()
        .unwrap()
}

fn socket() -> PathBuf {
    PathBuf::from("/tmp/cec-s16-app/s16-client.sock")
}

fn bind(owner: &Owner, path: &Path) -> LocalAppEndpoint {
    let endpoint = owner
        .network
        .bind_local_apps(&owner.wallet, &owner.session, &owner.account, path)
        .unwrap();
    let dir = fs::symlink_metadata(path.parent().unwrap()).unwrap();
    let socket = fs::symlink_metadata(path).unwrap();
    assert_eq!(dir.mode() & 0o7777, 0o700);
    assert_eq!(socket.mode() & 0o7777, 0o600);
    endpoint
}

fn stop(endpoint: LocalAppEndpoint, path: &Path) {
    drop(endpoint);
    assert!(!path.parent().unwrap().exists());
}

fn grant(owner: &Owner, app: &App) -> LocalAppGrant {
    grants(
        &owner.network,
        &owner.wallet,
        &owner.session,
        &owner.account,
    )
    .into_iter()
    .find(|grant| grant.public_key == app.public())
    .unwrap()
}

pub(super) fn create(
    owner: &mut Owner,
    before_lock: impl FnOnce(&Owner) -> PresentationToken,
) -> (PresentationToken, Value) {
    let app = App::prepare(owner.account.context());
    let enrollment = owner
        .network
        .preview_local_app_enrollment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            app.public(),
            APP,
            AppPermissions {
                ready: true,
                read_own_draft: true,
                create_draft: true,
            },
        )
        .unwrap();
    let proof = app.key.sign(&enrollment.enrollment_challenge().unwrap());
    let consent = owner
        .wallet
        .authorize_sensitive(
            &owner.session,
            enrollment.authorization_preview(),
            credential(),
        )
        .unwrap();
    let grant = owner
        .network
        .apply_local_app_grant(
            &owner.wallet,
            &owner.session,
            &owner.account,
            enrollment,
            &consent,
            Some(proof.to_bytes()),
        )
        .unwrap();
    let path = socket();
    let endpoint = bind(owner, &path);
    let existing = working(owner);
    assert_eq!(
        app.call(owner, &endpoint, &path, &app.request),
        Reply::DraftOccupied
    );
    assert_eq!(working(owner).revision, existing.revision);
    owner
        .network
        .discard_draft(
            &owner.network.token().unwrap(),
            &owner.account,
            existing.id,
            existing.revision,
            random(),
        )
        .unwrap();

    let (request, response) = app.authenticate(owner, &endpoint, &path, &app.request);
    drop(response);
    if let Err(error) = finish(owner, &endpoint, request) {
        use std::io::ErrorKind;
        assert!(matches!(
            error.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
        ));
    }
    let observed = app.verify(owner, &grant);

    let token = before_lock(owner);
    let (ready, response) = app.authenticate(owner, &endpoint, &path, &Request::Ready);
    owner.wallet.lock().unwrap();
    finish(owner, &endpoint, ready).unwrap();
    assert_eq!(response.reply().unwrap(), Reply::Denied);
    stop(endpoint, &path);
    (
        token,
        json!({"draft": observed, "occupied_slot_preserved": true, "reply_dropped": true, "in_flight_lock_denied": true}),
    )
}

pub(super) fn retry_and_revoke(owner: &mut Owner, expected: &Value) -> Value {
    let app = App::reopen();
    let before = grant(owner, &app);
    assert!(!before.revoked);
    assert_eq!(app.verify(owner, &before), expected["draft"]);
    let path = socket();
    let endpoint = bind(owner, &path);
    let draft = working(owner);
    assert_eq!(
        app.call(owner, &endpoint, &path, &app.request),
        Reply::DraftAccepted {
            id: draft.id,
            revision: draft.revision
        }
    );
    let status = Request::DraftStatus { request_id: app.id };
    let (waiting, response) = app.authenticate(owner, &endpoint, &path, &status);
    let revocation = owner
        .network
        .preview_local_app_revocation(&owner.wallet, &owner.session, &owner.account, app.public())
        .unwrap();
    let consent = owner
        .wallet
        .authorize_sensitive(
            &owner.session,
            revocation.authorization_preview(),
            credential(),
        )
        .unwrap();
    let revoked = owner
        .network
        .apply_local_app_grant(
            &owner.wallet,
            &owner.session,
            &owner.account,
            revocation,
            &consent,
            None,
        )
        .unwrap();
    finish(owner, &endpoint, waiting).unwrap();
    assert_eq!(response.reply().unwrap(), Reply::Denied);
    assert!(revoked.revoked);
    let mut still_expected = expected["draft"].clone();
    still_expected["revoked"] = json!(true);
    still_expected["grant"] = json!(hex::encode(revoked.digest));
    let observed = app.verify(owner, &revoked);
    assert_eq!(observed, still_expected);
    stop(endpoint, &path);
    json!({"draft": observed, "same_draft_after_cold_retry": true, "in_flight_revocation_denied": true})
}

pub(super) fn verify_revoked(owner: &mut Owner, cold: &Value) -> Value {
    let app = App::reopen();
    let revoked = grant(owner, &app);
    assert!(revoked.revoked);
    let observed = app.verify(owner, &revoked);
    assert_eq!(observed, cold["app"]["draft"]);
    let path = socket();
    let endpoint = bind(owner, &path);
    assert_eq!(
        app.call(owner, &endpoint, &path, &app.request),
        Reply::Denied
    );
    stop(endpoint, &path);
    json!({"draft": observed, "revoked_request_denied_after_cold": true})
}
