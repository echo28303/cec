//! A separate app for the ordinary Linux Connected Apps qualification.

use cec_wallet::native_network::local_apps::{
    ClientHandshake, Reply, Request, fingerprint, request_digest,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;

const MAX_POLICY: u64 = cec_crypto::pndr_contacts::OBJECT_CAP as u64;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn identity(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes)?;
    if hex::encode(bytes) != value {
        return Err("expected a lowercase hexadecimal identity".into());
    }
    Ok(bytes)
}

fn publish(value: Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &value)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn create_key(path: &Path) -> Result<()> {
    let mut seed = Zeroizing::new([0; 32]);
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| io::Error::other("unable to generate a disposable app key"))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    output.write_all(seed.as_ref())?;
    output.sync_all()?;
    let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    publish(json!({"public": hex::encode(key), "fingerprint": hex::encode(fingerprint(key))}))
}

fn wait_for(input: &mut impl Read, control: &[u8]) -> Result<()> {
    let mut bytes = vec![0; control.len()];
    input.read_exact(&mut bytes)?;
    if bytes != control {
        return Err("the controller withdrew this exchange".into());
    }
    Ok(())
}

#[derive(Serialize)]
struct ReplyFrame {
    version: u8,
    payload: Reply,
}

fn local_request(
    endpoint: &Path,
    request: Request,
    key: &SigningKey,
    input: &mut impl Read,
    control: Option<&str>,
) -> Result<()> {
    let authorized =
        ClientHandshake::connect(endpoint, key.verifying_key().to_bytes())?.challenge()?;
    if control == Some("wait") {
        publish(json!({"phase": "challenge_received"}))?;
        wait_for(input, b"send\n")?;
    }
    let digest = hex::encode(request_digest(&request)?);
    let response = authorized
        .send(key, &request)
        .and_then(|response| response.reply());
    let reply = match response {
        Ok(reply) => reply,
        Err(error) if control == Some("wait") => {
            return publish(
                json!({"phase": "exchange_retired", "transport": format!("{:?}", error.kind())}),
            );
        }
        Err(error) => return Err(error.into()),
    };
    if control != Some("drop-reply") {
        return publish(json!({"reply": reply, "request_digest": digest}));
    }
    if !matches!(reply, Reply::DraftAccepted { .. }) {
        return Err("the native wallet did not accept the draft".into());
    }
    // The actual response has reached the app transport. The caller only
    // gets a digest while the independent owner audits and joins the desktop.
    let frame = serde_json::to_vec(&ReplyFrame {
        version: 1,
        payload: reply,
    })?;
    publish(
        json!({"phase": "reply_held", "reply_sha256": hex::encode(Sha256::digest(&frame)),
                   "request_digest": digest}),
    )?;
    wait_for(input, b"discard\n")?;
    publish(json!({"phase": "reply_discarded"}))
}

fn receiving_policy(path: &Path) -> Result<Vec<u8>> {
    let mut receiver = Vec::new();
    File::open(path)?
        .take(MAX_POLICY + 1)
        .read_to_end(&mut receiver)?;
    if receiver.is_empty() || receiver.len() as u64 > MAX_POLICY {
        return Err("invalid receiving policy file length".into());
    }
    Ok(receiver)
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if let ["generate", path] = args.as_slice() {
        return create_key(Path::new(path));
    }
    let mut input = io::stdin().lock();
    let mut seed = Zeroizing::new([0; 32]);
    input.read_exact(seed.as_mut())?;
    let key = SigningKey::from_bytes(&seed);
    if let ["prove", challenge] = args.as_slice() {
        return publish(json!({"proof": hex::encode(key.sign(&identity(challenge)?).to_bytes())}));
    }
    let (control, request_args) = match args.split_first() {
        Some((mode, remaining)) if matches!(*mode, "wait" | "drop-reply") => {
            (Some(*mode), remaining)
        }
        _ => (None, args.as_slice()),
    };
    let (endpoint, request) = match request_args {
        ["ready", endpoint] => (endpoint, Request::Ready),
        ["status", endpoint, id] => (
            endpoint,
            Request::DraftStatus {
                request_id: identity(id)?,
            },
        ),
        ["create", endpoint, id, receiver, asset, atoms] => (
            endpoint,
            Request::CreateDraft {
                request_id: identity(id)?,
                receiver: receiving_policy(Path::new(receiver))?,
                asset: identity(asset)?,
                atoms: atoms.parse()?,
            },
        ),
        _ => return Err("expected generate, prove, ready, status or create".into()),
    };
    local_request(Path::new(endpoint), request, &key, &mut input, control)
}

fn main() -> Result<()> {
    run()
}
