//! Bounded genuine external components. Native negotiation is explicitly
//! synthetic; these entrypoints grant no native funding/recovery permission.
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

#[path = "swap_recovery_external_btc_component.rs"]
mod btc;
#[path = "swap_recovery_external_evm_component.rs"]
mod evm;

fn execute(mut v: Value) -> Result<Value, Box<dyn std::error::Error>> {
    // Actor factors always come from independently selected private files. An
    // imported invocation selects the installed replacement factor path.
    if v["request"]["public_only"] == true {
        v["request"]
            .as_object_mut()
            .ok_or("request")?
            .remove("key_file");
        v["request"]
            .as_object_mut()
            .ok_or("request")?
            .remove("evm_key");
        v["request"].as_object_mut().ok_or("request")?.remove("key");
    }
    v["request"]
        .as_object_mut()
        .ok_or("request")?
        .remove("public_only");
    if let Some(path) = v["request"]["key_file"].as_str() {
        let raw = cec_swap_core::private_io::read_private(Path::new(path), 32)?;
        if raw.len() != 32 {
            return Err("external factor length".into());
        }
        if v["backend"] == "bitcoin" {
            v["request"]["key"] = hex::encode(raw).into();
        } else if v["backend"] == "evm" {
            v["request"]["evm_key"] = json!(raw);
        }
        v["request"]
            .as_object_mut()
            .ok_or("request")?
            .remove("key_file");
    }
    match v["backend"].as_str() {
        Some("bitcoin") => btc::execute(&v["request"]),
        Some("evm") => evm::execute(v["request"].clone()),
        Some("package") => package(v["request"].clone()),
        _ => Err("closed component backend".into()),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ComponentExpectation {
    inputs: crate::swap_recovery::CaptureInputs,
    selection_digest: [u8; 32],
    journal: cec_swap_core::store::JournalCheckpoint,
    checkpoint: [u8; 32],
}
fn path<'a>(v: &'a Value, key: &str) -> Result<&'a Path, Box<dyn std::error::Error>> {
    Ok(Path::new(v[key].as_str().ok_or("selected component path")?))
}
fn save(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::File::open(path.parent().ok_or("parent")?)?.sync_all()?;
    Ok(())
}
fn package(v: Value) -> Result<Value, Box<dyn std::error::Error>> {
    use crate::swap_recovery as recovery;
    use age::secrecy::ExposeSecret;
    use cec_swap_core::{nam_terms::*, store::EncryptedJournal};
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    let opening = path(&v, "opening_file")?;
    if (v["phase"] == "capture" || v["phase"] == "create-opening") && !opening.exists() {
        save(
            opening,
            recovery::Identity::generate()
                .to_string()
                .expose_secret()
                .as_bytes(),
        )?;
    }
    if v["phase"] == "create-opening" {
        return Ok(json!({"created":true}));
    }
    let identity: recovery::Identity =
        std::str::from_utf8(&cec_swap_core::private_io::read_private(opening, 256)?)?
            .parse()
            .map_err(|_| "component opening")?;
    let workspace = opening.parent().ok_or("parent")?.join("offline-checks");
    if !workspace.exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&workspace)?;
    }
    let checker = recovery::OfflineChecker {
        worker: crate::pndr_recovery_kit::ArchiveWorkerPin {
            path: std::env::current_exe()?,
            sha256: [1; 32],
        },
        workspace,
    };
    let expected_path = path(&v, "expected_file")?;
    let receipt_path = path(&v, "receipt_file")?;
    let package_path = path(&v, "package_file")?;
    if v["phase"] == "capture" {
        // The fixture approval is independent input, never learned from an offer.
        let approved: Terms = serde_json::from_value(v["approved_terms"].clone())?;
        let role: Role = serde_json::from_value(v["role"].clone())?;
        let native = SigningKey::from_bytes(&[41; 32]);
        let external = SigningKey::from_bytes(&[42; 32]);
        let n = ExpectedTerms::new(
            &approved,
            Role::NativeContributor,
            native.verifying_key().to_bytes(),
        )?;
        let e = ExpectedTerms::new(
            &approved,
            Role::ExternalContributor,
            external.verifying_key().to_bytes(),
        )?;
        let signed =
            SignedOffer::create(approved.clone(), &native, &n, 1)?.countersign(&external, &e, 1)?;
        let expected = if role == Role::NativeContributor {
            n
        } else {
            e
        };
        let inputs = recovery::CaptureInputs {
            backend: if v["backend"] == "bitcoin" {
                recovery::Backend::Bitcoin
            } else {
                recovery::Backend::LocalEvm
            },
            owner: match role {
                Role::NativeContributor => approved.beneficiaries.native_refund,
                Role::ExternalContributor => approved.beneficiaries.native_claim,
            },
            trade: approved.digest()?,
            role,
            identity: expected.identity(),
            signed_terms: signed.canonical()?,
            expected_terms: expected.encode_private(),
            native_context: approved.context,
        };
        let (journal, _) = EncryptedJournal::open(path(&v, "directory")?, path(&v, "keyring")?)?;
        let portable = journal.capture_complete()?;
        let independent = ComponentExpectation {
            inputs: inputs.clone(),
            selection_digest: Sha256::digest(cec_swap_core::private_io::read_private(
                path(&v, "selection_file")?,
                32768,
            )?)
            .into(),
            journal: portable.checkpoint()?,
            checkpoint: [81; 32],
        };
        let intended = recovery::IntendedCapture {
            inputs,
            selection_digest: independent.selection_digest,
            journal: independent.journal,
            native: recovery::NativeExpectation::SyntheticComponent {
                checkpoint: independent.checkpoint,
            },
        };
        let mut guard = recovery::CaptureGuard::synthetic_component(
            &journal,
            path(&v, "selection_file")?,
            path(&v, "signer_file")?,
            independent.checkpoint,
        )?;
        let capture = recovery::capture(
            intended.inputs.clone(),
            &intended,
            &identity.to_public(),
            &mut guard,
            &checker,
        )?;
        let checked = recovery::export_saved(
            &capture,
            capture.preview(),
            &identity.to_public(),
            &identity,
            &intended,
            &checker,
            package_path,
            &mut guard,
        )?;
        save(expected_path, &serde_json::to_vec(&independent)?)?;
        save(receipt_path, &serde_json::to_vec(checked.receipt())?)?;
        return Ok(
            json!({"trade":hex::encode(independent.inputs.trade),"journal":independent.journal,
            "receipt":checked.receipt()}),
        );
    }
    let independent: ComponentExpectation = serde_json::from_slice(
        &cec_swap_core::private_io::read_private(expected_path, 65536)?,
    )?;
    let intended = recovery::IntendedCapture {
        inputs: independent.inputs,
        selection_digest: independent.selection_digest,
        journal: independent.journal,
        native: recovery::NativeExpectation::SyntheticComponent {
            checkpoint: independent.checkpoint,
        },
    };
    let receipt: recovery::Receipt = serde_json::from_slice(
        &cec_swap_core::private_io::read_private(receipt_path, 65536)?,
    )?;
    let imported = recovery::import_file(package_path, &identity, &intended, &receipt, &checker)?;
    if v["phase"] == "import" {
        return Ok(json!({"inactive":true,"summary":imported.summary()}));
    }
    if v["phase"] != "activate" {
        return Err("component package phase".into());
    }
    let destination = path(&v, "destination")?;
    let trade = hex::encode(intended.inputs.trade);
    let directory = destination.join("swap-external").join(&trade);
    let keyring = destination
        .join("swap-external")
        .join(format!("{trade}-keyring"));
    let signer = destination.join("swap-external-key");
    let selection_path = destination.join("swap-external-selection.json");
    if !destination.exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(destination)?;
    }
    let runtime = crate::swap_recovery_activation::ExternalActivation {
        selection: serde_json::to_vec(&v["selection"])?,
        selection_path: selection_path.clone(),
        signer_path: signer.clone(),
        directory: directory.clone(),
        keyring: keyring.clone(),
    };
    let active = crate::swap_recovery_activation::activate_external(&imported, &runtime)?;
    drop(active);
    Ok(
        json!({"directory":directory,"keyring":keyring,"key_file":signer,"selection_file":selection_path,
        "imported_checkpoint":intended.journal}),
    )
}

#[test]
#[ignore = "requires explicitly selected isolated Core/EVM component runtime"]
fn genuine_external_recovery_phase() {
    let input = std::env::var_os("CEC_SWAP_S08_COMPONENT_REQUEST").expect("private request path");
    let output =
        std::env::var_os("CEC_SWAP_S08_COMPONENT_RESPONSE").expect("private response path");
    let bytes = cec_swap_core::private_io::read_private(Path::new(&input), 128 * 1024 * 1024)
        .expect("bounded private component request");
    let result = serde_json::from_slice::<Value>(&bytes)
        .map_err(|_| "component request".into())
        .and_then(execute);
    // Responses deliberately omit request bytes, raw errors and signing factors.
    let reply = match result {
        Ok(value) => json!({"status":"PASS", "result":value}),
        Err(error) => {
            let class = if let Some(error) = error.downcast_ref::<crate::WalletError>() {
                error.to_string()
            } else if let Some(error) = error.downcast_ref::<cec_swap_core::Error>() {
                error.to_string()
            } else {
                "COMPONENT_VALIDATION".to_owned()
            };
            json!({"status":"REFUSED","error_class":class})
        }
    };
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(Path::new(&output))
        .expect("no-clobber private component response");
    file.write_all(&serde_json::to_vec(&reply).unwrap())
        .unwrap();
    file.sync_all().unwrap();
    println!("S08_EXTERNAL_COMPONENT_PHASE_COMPLETE");
}
