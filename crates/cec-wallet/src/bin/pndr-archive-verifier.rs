//! Inactive native archive verifier and isolated protected DATA importer.
//! Success follows the complete native/private audit; no mode activates authority.

use cec_wallet::{Result, WalletError};
use std::io::{Read, Write};
use zeroize::Zeroizing;

fn seal_installed_provider_capsule(recipient: &str) -> Result<()> {
    const MAX_PROVIDER_EVIDENCE: u64 = 128 * 1024;
    let recipient_key = recipient
        .parse::<age::x25519::Recipient>()
        .map_err(|_| WalletError::Artifact)?;
    if recipient_key.to_string() != recipient {
        return Err(WalletError::Artifact);
    }
    let mut evidence = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(MAX_PROVIDER_EVIDENCE + 1)
        .read_to_end(&mut evidence)
        .map_err(|_| WalletError::Io)?;
    if evidence.len() as u64 > MAX_PROVIDER_EVIDENCE {
        return Err(WalletError::Limit);
    }
    cec_core::pndr_s28_grant::parse_dpos_receiver_endpoint_evidence(&evidence)
        .map_err(|_| WalletError::Artifact)?;
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient_key as &dyn age::Recipient))
            .map_err(|_| WalletError::Encryption)?;
    let mut output = encryptor
        .wrap_output(std::io::stdout().lock())
        .map_err(|_| WalletError::Encryption)?;
    output.write_all(&evidence).map_err(|_| WalletError::Io)?;
    output.finish().map_err(|_| WalletError::Io)?;
    Ok(())
}

fn run() -> std::result::Result<(), &'static str> {
    let args: Vec<_> = std::env::args().collect();
    if matches!(
        args.get(1).map(String::as_str),
        Some("--seal-installed-provider-capsule")
    ) {
        return match args.as_slice() {
            [_, _, recipient] => seal_installed_provider_capsule(recipient),
            _ => Err(WalletError::Artifact),
        }
        .map_err(|_| "PNDR_INSTALLED_PROVIDER_CAPSULE_REFUSED");
    }
    cec_wallet::pndr_archive_verifier::run_stdio().map_err(|error| error.label())
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("PNDR_NATIVE_ARCHIVE_VERIFY_PANIC")));
    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => (),
        Ok(Err(label)) => {
            eprintln!("{label}");
            std::process::exit(1);
        }
        Err(_) => std::process::exit(1),
    }
}
