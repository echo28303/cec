#![no_main]

use age::{secrecy::ExposeSecret, x25519};
use cec_wallet::Wallet;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::LazyLock,
};

const HEAD_PREFIX: &[u8] = b"CEC-WALLET-HEAD-v1\n";

struct PublicEnvelope {
    wallet: PathBuf,
    keyring: PathBuf,
    identity: x25519::Identity,
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .expect("create public synthetic wallet envelope");
    file.write_all(bytes)
        .expect("write public synthetic wallet envelope");
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .expect("set public synthetic wallet permissions");
}

static ENVELOPE: LazyLock<PublicEnvelope> = LazyLock::new(|| {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".scratch")
        .join(format!("wallet-artifact-{}", std::process::id()));
    let wallet = root.join("wallet");
    let keyring = root.join("keyring");
    fs::create_dir_all(&wallet).expect("create synthetic wallet directory");
    fs::create_dir_all(&keyring).expect("create synthetic keyring directory");
    fs::set_permissions(&wallet, fs::Permissions::from_mode(0o700))
        .expect("set synthetic wallet permissions");
    fs::set_permissions(&keyring, fs::Permissions::from_mode(0o700))
        .expect("set synthetic keyring permissions");
    let identity = x25519::Identity::generate();
    write_private(
        &keyring.join("identity.txt"),
        identity.to_string().expose_secret().as_bytes(),
    );
    File::options()
        .create(true)
        .write(true)
        .mode(0o600)
        .open(keyring.join("writer.lock"))
        .expect("create synthetic writer lock");
    PublicEnvelope {
        wallet,
        keyring,
        identity,
    }
});

fuzz_target!(|data: &[u8]| {
    // The envelope key and ciphertext are fresh public synthetic test data.
    // Wallet::open performs the real age decryption and then invokes the
    // private production decode_disk/validate_disk artifact path.
    let ciphertext = age::encrypt(&ENVELOPE.identity.to_public(), data)
        .expect("encrypt public synthetic fuzz input");
    write_private(&ENVELOPE.wallet.join("wallet.age"), &ciphertext);
    let mut head = HEAD_PREFIX.to_vec();
    head.extend_from_slice(&Sha256::digest(&ciphertext));
    write_private(&ENVELOPE.keyring.join("current-head"), &head);
    let _ = Wallet::open(&ENVELOPE.wallet, &ENVELOPE.keyring);
});
