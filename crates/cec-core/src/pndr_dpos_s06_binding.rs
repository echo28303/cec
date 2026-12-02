//! Fresh S06 owner/worker selection; native admission requires its distinct
//! exact permit. No retained NAM or DPoS selection is converted.
use crate::{Error, Result, pndr_p6_binding, pndr_wallet_installed_binding as installed};
pub use pndr_p6_binding::{Binding, Owner, ROLES, Worker, abi};
use serde_json::Value;

pub const RUN_ROOT: &str = crate::pndr_s28_grant::S06_ROOTS[0];

pub const PREFLIGHT_ROOT: &str = crate::pndr_s28_grant::S06_ROOTS[1];
pub const FINANCIAL_ROOTS: [&str; 5] = crate::pndr_s28_grant::WALLET_W16_W20_S06_ROOTS;
pub const FINANCIAL_BINDING_SCHEMA: &str = "cec-wallet-w16-w20-s06-binding-v1";
pub const LIFECYCLE_ROOT: &str = crate::pndr_s28_grant::WALLET_W16_W20_S07_ROOT;
pub const LIFECYCLE_BINDING_SCHEMA: &str = "cec-wallet-w16-w20-s07-activity-binding-v1";
pub const LIFECYCLE_R2_ROOT: &str = crate::pndr_s28_grant::WALLET_W16_W20_S07_R2_ROOT;
pub const LIFECYCLE_R2_BINDING_SCHEMA: &str = "cec-wallet-w16-w20-s07-activity-r2-binding-v1";
pub const LIFECYCLE_R3_ROOT: &str = crate::pndr_s28_grant::WALLET_W16_W20_S07_R3_ROOT;
pub const LIFECYCLE_R3_BINDING_SCHEMA: &str = "cec-wallet-w16-w20-s07-activity-r3-binding-v1";
pub const DIRECT_R1_ROOT: &str = crate::pndr_s28_grant::WALLET_W16_W20_S08_R1_ROOT;
pub const DIRECT_R1_BINDING_SCHEMA: &str = "cec-wallet-w16-w20-s08-direct-r1-binding-v1";
pub const DIRECT_R2_ROOT: &str = crate::pndr_s28_grant::WALLET_W16_W20_S08_R2_ROOT;
pub const DIRECT_R2_BINDING_SCHEMA: &str = "cec-wallet-w16-w20-s08-direct-r2-binding-v1";
pub const REPEAT_ROOT: &str = crate::pndr_s28_grant::WALLET_W21_W27_S13_ROOT;
pub const REPEAT_BINDING_SCHEMA: &str = "cec-wallet-w21-w27-s13-repeat-binding-v1";
pub const REPEAT_R2_ROOT: &str = crate::pndr_s28_grant::WALLET_W21_W27_S13_R2_ROOT;
pub const REPEAT_R2_BINDING_SCHEMA: &str = "cec-wallet-w21-w27-s13-repeat-r2-binding-v1";
pub const REPEAT_R3_ROOT: &str = crate::pndr_s28_grant::WALLET_W21_W27_S13_R3_ROOT;
pub const REPEAT_R3_BINDING_SCHEMA: &str = "cec-wallet-w21-w27-s13-repeat-r3-binding-v1";

pub const MANAGED_BALANCE_ROOT: &str = crate::pndr_s28_grant::WALLET_W21_W27_S16_MANAGED_ROOT;
pub const MANAGED_BALANCE_R2_ROOT: &str = crate::pndr_s28_grant::WALLET_W21_W27_S16_MANAGED_R2_ROOT;
pub const MANAGED_BALANCE_BINDING_SCHEMA: &str = "cec-wallet-w21-w27-s16-managed-balance-binding-v1";
pub const GUI_S02_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S02_ROOT;
pub const GUI_S02_BINDING_SCHEMA: &str = "cec-wallet-gui-s02-direct-binding-v1";
pub const GUI_S02_R2_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S02_R2_ROOT;
pub const GUI_S02_R2_BINDING_SCHEMA: &str = "cec-wallet-gui-s02-direct-r2-binding-v1";
pub const GUI_S02_R3_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S02_R3_ROOT;
pub const GUI_S02_R3_BINDING_SCHEMA: &str = "cec-wallet-gui-s02-direct-r3-binding-v1";
pub const GUI_S03_R1_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S03_R1_ROOT;
pub const GUI_S03_R1_BINDING_SCHEMA: &str = "cec-wallet-gui-s03-incoming-r1-binding-v1";
pub const GUI_S04_R1_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S04_R1_ROOT;
pub const GUI_S04_R1_BINDING_SCHEMA: &str = "cec-wallet-gui-s04-requests-r1-binding-v1";
pub const GUI_S04_SERVICE_SECONDS: u64 = 3_600;
pub const GUI_S04_REQUEST_ABI: &str = "pndr-fixed-request-stdio-v1";
pub const GUI_S05_R1_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S05_R1_ROOT;
pub const GUI_S05_R1_BINDING_SCHEMA: &str = "cec-wallet-gui-s05-batch-r1-binding-v1";
pub const GUI_S05_R2_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S05_R2_ROOT;
pub const GUI_S05_R2_BINDING_SCHEMA: &str = "cec-wallet-gui-s05-batch-r2-binding-v1";
pub const GUI_S05_R3_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S05_R3_ROOT;
pub const GUI_S05_R3_BINDING_SCHEMA: &str = "cec-wallet-gui-s05-batch-r3-binding-v1";
pub const GUI_S05_SERVICE_SECONDS: u64 = 7_200;
pub const GUI_S07_R1_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S07_R1_ROOT;
pub const GUI_S07_R1_BINDING_SCHEMA: &str = "cec-wallet-gui-s07-repeat-r1-binding-v1";
pub const GUI_S07_R2_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S07_R2_ROOT;
pub const GUI_S07_R2_BINDING_SCHEMA: &str = "cec-wallet-gui-s07-repeat-r2-binding-v1";
pub const GUI_S07_R3_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S07_R3_ROOT;
pub const GUI_S07_R3_BINDING_SCHEMA: &str = "cec-wallet-gui-s07-composition-r3-binding-v1";
pub const GUI_S07_SERVICE_SECONDS: u64 = 7_200;
pub const GUI_S18_R1_ROOT: &str = crate::pndr_s28_grant::WALLET_GUI_S18_R1_ROOT;
pub const GUI_S18_R1_BINDING_SCHEMA: &str = "cec-wallet-gui-s18-installed-r1-binding-v1";
pub const GUI_S18_AUTHORIZATION_SCHEMA: &str =
    "cec-wallet-gui-s18-installed-local-network-authorization-v1";

/// The installed application accepts these exact, independently admitted
/// purposes. The caller still verifies the corresponding native permit.
pub fn installed_payment_root(manifest: &Value) -> Option<&'static std::path::Path> {
    match (
        manifest["schema_version"].as_str(),
        manifest["pndr_binding"]["schema_version"].as_str(),
    ) {
        (Some(GUI_S18_AUTHORIZATION_SCHEMA), Some(GUI_S18_R1_BINDING_SCHEMA)) => {
            Some(std::path::Path::new(GUI_S18_R1_ROOT))
        }
        (
            Some(crate::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA),
            Some(crate::pndr_wallet_gui_s25_binding::SCHEMA),
        ) => Some(std::path::Path::new(crate::pndr_wallet_gui_s25_binding::RUN_ROOT)),
        (Some(installed::AUTHORIZATION_SCHEMA), Some(installed::BINDING_SCHEMA)) => {
            Some(std::path::Path::new(installed::RUN_ROOT))
        }
        _ => None,
    }
}
pub const GUI_PAYMENT_BINDINGS: [(&str, &str); 13] = [
    (GUI_S02_ROOT, GUI_S02_BINDING_SCHEMA),
    (GUI_S02_R2_ROOT, GUI_S02_R2_BINDING_SCHEMA),
    (GUI_S02_R3_ROOT, GUI_S02_R3_BINDING_SCHEMA),
    (GUI_S03_R1_ROOT, GUI_S03_R1_BINDING_SCHEMA),
    (GUI_S04_R1_ROOT, GUI_S04_R1_BINDING_SCHEMA),
    (GUI_S05_R1_ROOT, GUI_S05_R1_BINDING_SCHEMA),
    (GUI_S05_R2_ROOT, GUI_S05_R2_BINDING_SCHEMA),
    (GUI_S05_R3_ROOT, GUI_S05_R3_BINDING_SCHEMA),
    (GUI_S07_R1_ROOT, GUI_S07_R1_BINDING_SCHEMA),
    (GUI_S07_R2_ROOT, GUI_S07_R2_BINDING_SCHEMA),
    (GUI_S07_R3_ROOT, GUI_S07_R3_BINDING_SCHEMA),
    (GUI_S18_R1_ROOT, GUI_S18_R1_BINDING_SCHEMA),
    (
        crate::pndr_wallet_gui_s25_binding::RUN_ROOT,
        crate::pndr_wallet_gui_s25_binding::SCHEMA,
    ),
];

/// The installed role uses the allocation created by the ordinary desktop.
/// The other exact disposable roles retain their established layout.
pub fn financial_owner_root(root: &std::path::Path, role: &str) -> std::path::PathBuf {
    if role == "q"
        && (root.as_os_str() == std::path::Path::new(GUI_S18_R1_ROOT).as_os_str()
            || installed::is_root(root)
            || crate::pndr_wallet_gui_s25_binding::is_fixture_root(root))
    {
        root.join("desktop/source/account")
    } else {
        root.join("custody").join(role).join("account")
    }
}

fn gui_runtime_roles(root: &str) -> Value {
    let onward = if gui_mixed_service_seconds(std::path::Path::new(root)).is_some() {
        "ordinary"
    } else {
        "receive_only"
    };
    serde_json::json!({"p": "ordinary", "q": "ordinary", "r": onward})
}

pub fn gui_runtime_role_root(schema: &Value) -> Option<&'static std::path::Path> {
    Some(std::path::Path::new(match schema.as_str()? {
        GUI_S03_R1_BINDING_SCHEMA => GUI_S03_R1_ROOT,
        GUI_S04_R1_BINDING_SCHEMA => GUI_S04_R1_ROOT,
        GUI_S05_R1_BINDING_SCHEMA => GUI_S05_R1_ROOT,
        GUI_S05_R2_BINDING_SCHEMA => GUI_S05_R2_ROOT,
        GUI_S05_R3_BINDING_SCHEMA => GUI_S05_R3_ROOT,
        GUI_S07_R1_BINDING_SCHEMA => GUI_S07_R1_ROOT,
        GUI_S07_R2_BINDING_SCHEMA => GUI_S07_R2_ROOT,
        GUI_S07_R3_BINDING_SCHEMA => GUI_S07_R3_ROOT,
        GUI_S18_R1_BINDING_SCHEMA => GUI_S18_R1_ROOT,
        installed::BINDING_SCHEMA => installed::RUN_ROOT,
        crate::pndr_wallet_gui_s25_binding::SCHEMA => crate::pndr_wallet_gui_s25_binding::RUN_ROOT,
        _ => return None,
    }))
}

pub fn is_gui_s05_root(root: &std::path::Path) -> bool {
    [GUI_S05_R1_ROOT, GUI_S05_R2_ROOT, GUI_S05_R3_ROOT]
        .into_iter().any(|path| root == std::path::Path::new(path))
}

pub fn gui_mixed_service_seconds(root: &std::path::Path) -> Option<u64> {
    if is_gui_s07_root(root) {
        Some(GUI_S07_SERVICE_SECONDS)
    } else {
        is_gui_s05_root(root).then_some(GUI_S05_SERVICE_SECONDS)
    }
}

pub fn is_gui_s07_root(root: &std::path::Path) -> bool {
    [GUI_S07_R1_ROOT, GUI_S07_R2_ROOT, GUI_S07_R3_ROOT]
        .into_iter().any(|path| root == std::path::Path::new(path))
}

fn gui_s04_signer(value: &Value) -> Result<Worker> {
    let signer = value.as_object().ok_or(Error::InvalidAuthorization)?;
    let worker = signer.get("worker").and_then(Value::as_object)
        .ok_or(Error::InvalidAuthorization)?;
    if signer.len() != 3
        || value["role"] != "q"
        || value["service_seconds"] != GUI_S04_SERVICE_SECONDS
        || worker.len() != 3
        || value["worker"]["abi"] != GUI_S04_REQUEST_ABI
    {
        return Err(Error::InvalidAuthorization);
    }
    Ok(Worker {
        path: pndr_p6_binding::path(&value["worker"]["path"])?,
        sha256: pndr_p6_binding::id(&value["worker"]["sha256_hex"])?,
    })
}

/// Select the sole portable request signer from an authenticated S04 binding.
pub fn gui_s04_request_signer(binding: &Value) -> Result<Worker> {
    if binding["schema_version"] != GUI_S04_R1_BINDING_SCHEMA {
        return Err(Error::InvalidAuthorization);
    }
    gui_s04_signer(&binding["request_signer"])
}

pub fn lifecycle_binding_schema(root: &std::path::Path) -> Option<&'static str> {
    [
        (LIFECYCLE_ROOT, LIFECYCLE_BINDING_SCHEMA),
        (LIFECYCLE_R2_ROOT, LIFECYCLE_R2_BINDING_SCHEMA),
        (LIFECYCLE_R3_ROOT, LIFECYCLE_R3_BINDING_SCHEMA),
        (DIRECT_R1_ROOT, DIRECT_R1_BINDING_SCHEMA),
        (DIRECT_R2_ROOT, DIRECT_R2_BINDING_SCHEMA),
        (REPEAT_ROOT, REPEAT_BINDING_SCHEMA),
        (REPEAT_R2_ROOT, REPEAT_R2_BINDING_SCHEMA),
        (REPEAT_R3_ROOT, REPEAT_R3_BINDING_SCHEMA),
        (MANAGED_BALANCE_ROOT, MANAGED_BALANCE_BINDING_SCHEMA),
        (MANAGED_BALANCE_R2_ROOT, MANAGED_BALANCE_BINDING_SCHEMA),
        (installed::RUN_ROOT, installed::BINDING_SCHEMA),
    ]
        .into_iter()
        .chain(GUI_PAYMENT_BINDINGS)
        .find_map(|(path, schema)| (root.as_os_str() == std::path::Path::new(path).as_os_str()).then_some(schema))
}

pub fn financial_fixture_roots() -> impl Iterator<Item = &'static str> {
    crate::pndr_s28_grant::w16_w20_dpos_financial_roots()
        .chain([crate::pndr_wallet_gui_s25_binding::RUN_ROOT])
}

pub fn is_financial_fixture_root(root: &std::path::Path) -> bool {
    financial_fixture_roots().any(|allowed| root.as_os_str() == std::path::Path::new(allowed).as_os_str())
}
pub fn is_wallet_financial_schema(value: &Value) -> bool {
    matches!(
        value.as_str(),
        Some(
            FINANCIAL_BINDING_SCHEMA
                | LIFECYCLE_BINDING_SCHEMA
                | LIFECYCLE_R2_BINDING_SCHEMA
                | LIFECYCLE_R3_BINDING_SCHEMA
                | DIRECT_R1_BINDING_SCHEMA
                | DIRECT_R2_BINDING_SCHEMA
                | REPEAT_BINDING_SCHEMA
                | REPEAT_R2_BINDING_SCHEMA
                | REPEAT_R3_BINDING_SCHEMA
                | MANAGED_BALANCE_BINDING_SCHEMA
                | installed::BINDING_SCHEMA
        )
    ) || GUI_PAYMENT_BINDINGS.iter().any(|(_, schema)| value.as_str() == Some(*schema))
}
pub const RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FAST/v1/run-02/restored/bob";
pub const PREFLIGHT_RESTORED_OWNER_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FAST/v1/preflight-02/restored/bob";
pub const WALLET_W03_ROOTS: [&str; 2] = crate::pndr_s28_grant::WALLET_W03_S03_ROOTS;
pub const WALLET_W03_S05_ROOTS: [&str; 2] = crate::pndr_s28_grant::WALLET_W03_S05_ROOTS;
pub const WALLET_W03_S07_ROOTS: [&str; 2] = crate::pndr_s28_grant::WALLET_W03_S07_ROOTS;
pub const WALLET_W03_S08_ROOTS: [&str; 1] = crate::pndr_s28_grant::WALLET_W03_S08_ROOTS;
pub const VIEW_ROOTS: [&str; 2] = crate::pndr_s28_grant::VIEW_S03_ROOTS;
pub const VIEW_CONTROL_ROOTS: [&str; 2] = crate::pndr_s28_grant::VIEW_S04_ROOTS;
pub const VIEW_SNAPSHOT_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s05/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s05/r2",
];
pub const VIEW_GRANT_ROOTS: [&str; 2] = [
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s06/r1",
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local/view-s06/r2",
];
pub const VIEW_INTEGRATED_ROOTS: [&str; 2] = crate::pndr_s28_grant::VIEW_S07_ROOTS;
pub fn fixture_roots() -> impl Iterator<Item = &'static str> {
    [RUN_ROOT, PREFLIGHT_ROOT]
        .into_iter()
        .chain(VIEW_ROOTS)
        .chain(VIEW_CONTROL_ROOTS)
        .chain(VIEW_SNAPSHOT_ROOTS)
        .chain(VIEW_GRANT_ROOTS)
        .chain(VIEW_INTEGRATED_ROOTS)
        .chain(WALLET_W03_ROOTS)
        .chain(WALLET_W03_S05_ROOTS)
        .chain(WALLET_W03_S08_ROOTS)
}
pub fn is_fixture_root(root: &std::path::Path) -> bool {
    if installed::is_root(root)
        || is_financial_fixture_root(root)
        || crate::pndr_wallet_w06_s10_binding::is_fixture_root(root)
        || crate::pndr_wallet_w06_s09_binding::is_fixture_root(root)
        || crate::pndr_dpos_b06_binding::is_fixture_root(root)
        || crate::pndr_dpos_b04_binding::is_fixture_root(root)
        || crate::pndr_wallet_s01b_binding::is_fixture_root(root)
        || crate::pndr_wallet_s08_binding::is_fixture_root(root)
        || crate::pndr_wallet_s09_binding::is_fixture_root(root)
        || crate::pndr_wallet_w06_s06_r2_binding::is_fixture_root(root)
        || crate::pndr_wallet_w06_s06_binding::is_fixture_root(root)
        || crate::pndr_wallet_s05b_binding::is_fixture_root(root)
        || crate::pndr_wallet_gui_s11_binding::is_fixture_root(root)
        || crate::pndr_wallet_s07r1_binding::is_fixture_root(root)
        || crate::pndr_wallet_s10_binding::is_fixture_root(root)
    {
        return true;
    }
    fixture_roots()
        .chain(WALLET_W03_S07_ROOTS)
        .any(|allowed| root == std::path::Path::new(allowed))
}
/// The selected destination is data authenticated by the original binding;
/// a path match never supplies FENCE or writable-owner authority.
pub fn restored_owner_root(root: &std::path::Path) -> Option<std::path::PathBuf> {
    if crate::pndr_wallet_gui_s25_binding::is_fixture_root(root) {
        return Some(crate::pndr_wallet_gui_s25_binding::RESTORED_OWNER_ROOT.into());
    }
    if is_financial_fixture_root(root) {
        return Some(root.join("restored/bob"));
    }
    if crate::pndr_wallet_w06_s10_binding::is_fixture_root(root) {
        return crate::pndr_wallet_w06_s10_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_w06_s09_binding::is_fixture_root(root) {
        return crate::pndr_wallet_w06_s09_binding::restored_owner_root(root);
    }
    if crate::pndr_dpos_b04_binding::is_fixture_root(root) {
        return crate::pndr_dpos_b04_binding::restored_owner_root(root);
    }
    if crate::pndr_dpos_b06_binding::is_fixture_root(root) {
        return crate::pndr_dpos_b06_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_s10_binding::is_fixture_root(root) {
        return crate::pndr_wallet_s10_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_w06_s06_r2_binding::is_fixture_root(root) {
        return crate::pndr_wallet_w06_s06_r2_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_w06_s06_binding::is_fixture_root(root) {
        return crate::pndr_wallet_w06_s06_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_s07r1_binding::is_fixture_root(root) {
        return crate::pndr_wallet_s07r1_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_s05b_binding::is_fixture_root(root) {
        return crate::pndr_wallet_s05b_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_gui_s11_binding::is_fixture_root(root) {
        return crate::pndr_wallet_gui_s11_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_s09_binding::is_fixture_root(root) {
        return crate::pndr_wallet_s09_binding::restored_owner_root(root);
    }
    if crate::pndr_wallet_s01b_binding::is_fixture_root(root) {
        return crate::pndr_wallet_s01b_binding::restored_owner_root(root);
    }
    fixture_roots()
        .any(|allowed| root == std::path::Path::new(allowed))
        .then(|| root.join("restored/bob"))
}
/// Both selected destinations belong to one immutable public S07 permit.
/// This route carries no owner secret and grants no FENCE/currentness authority.
pub fn wallet_w03_s07_restored_root(
    root: &std::path::Path,
    role: &str,
) -> Option<std::path::PathBuf> {
    (WALLET_W03_S07_ROOTS
        .iter()
        .any(|allowed| root == std::path::Path::new(allowed))
        && matches!(role, "p" | "q"))
    .then(|| root.join("restored").join(role))
}
fn verify_w03_s07(value: &Value) -> Result<Binding> {
    let mut original = value.clone();
    let selected = original
        .as_object_mut()
        .ok_or(Error::Malformed)?
        .remove("restored_owner_roots")
        .ok_or(Error::InvalidAuthorization)?;
    WALLET_W03_S07_ROOTS
        .into_iter()
        .find_map(|root| {
            if selected
                != serde_json::json!({
                    "alice":format!("{root}/restored/p"),
                    "bob":format!("{root}/restored/q")
                })
            {
                return None;
            }
            pndr_p6_binding::verify_for_capacity(
                &original,
                root,
                &[("alice", "p", "p"), ("bob", "q", "q"), ("carol", "r", "r")],
                crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
            )
            .ok()
        })
        .ok_or(Error::InvalidAuthorization)
}
/// Preserve the exact protected custody paths around the common worker parser.
pub(super) fn verify_financial_owners(mut value: Value, selected_root: &str) -> Result<Binding> {
    let root = std::path::Path::new(selected_root);
    let owners = value["owners"].as_array_mut().ok_or(Error::Malformed)?;
    let roles = [("alice", "p", "p"), ("bob", "q", "q"), ("carol", "r", "r")];
    for (owner, (_, role, _)) in owners.iter_mut().zip(roles) {
        if owner["owner_root"] != serde_json::json!(financial_owner_root(root, role)) {
            return Err(Error::InvalidAuthorization);
        }
        owner["owner_root"] = serde_json::json!(root.join("w").join(role));
    }
    let mut binding = pndr_p6_binding::verify_for_capacity(
        &value,
        selected_root,
        &roles,
        crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
    )?;
    for (owner, (_, role, _)) in binding.owners.iter_mut().zip(roles) {
        owner.owner_root = financial_owner_root(root, role);
    }
    Ok(binding)
}

pub fn verify(value: &Value) -> Result<Binding> {
    if value["schema_version"] == crate::pndr_wallet_gui_s25_binding::SCHEMA {
        return crate::pndr_wallet_gui_s25_binding::verify(value);
    }
    if value["schema_version"] == installed::BINDING_SCHEMA {
        return installed::verify(value);
    }
    if is_wallet_financial_schema(&value["schema_version"]) {
        let mut original = value.clone();
        let fields = original.as_object_mut().ok_or(Error::Malformed)?;
        fields.remove("schema_version");
        let restored = fields.remove("restored_owner_root").ok_or(Error::InvalidAuthorization)?;
        let selected_root = financial_fixture_roots()
            .filter(|allowed| {
                let root = std::path::Path::new(allowed);
                value["schema_version"] == lifecycle_binding_schema(root).unwrap_or(FINANCIAL_BINDING_SCHEMA)
            })
            .find(|allowed| restored == serde_json::json!(std::path::Path::new(allowed).join("restored/bob")))
            .ok_or(Error::InvalidAuthorization)?;
        if gui_runtime_role_root(&value["schema_version"]).is_some()
            && fields.remove("runtime_roles") != Some(gui_runtime_roles(selected_root))
        {
            return Err(Error::InvalidAuthorization);
        }
        if selected_root == GUI_S04_R1_ROOT {
            let signer = fields.remove("request_signer").ok_or(Error::InvalidAuthorization)?;
            gui_s04_signer(&signer)?;
        }
        if let Some(seconds) = gui_mixed_service_seconds(std::path::Path::new(selected_root))
            && fields.remove("service_seconds") != Some(serde_json::json!(seconds))
        {
            return Err(Error::InvalidAuthorization);
        }
        return verify_financial_owners(original, selected_root);
    }
    if value["schema_version"] == crate::pndr_wallet_w06_s10_binding::SCHEMA {
        return crate::pndr_wallet_w06_s10_binding::verify(value);
    }
    if value["schema_version"]
        .as_str()
        .and_then(crate::pndr_wallet_w06_s09_binding::for_schema)
        .is_some()
    {
        return crate::pndr_wallet_w06_s09_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_dpos_b04_binding::SCHEMA {
        return crate::pndr_dpos_b04_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_dpos_b06_binding::SCHEMA {
        return crate::pndr_dpos_b06_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_s10_binding::SCHEMA {
        return crate::pndr_wallet_s10_binding::verify(value);
    }
    if crate::pndr_wallet_w06_s06_r2_binding::ROUTES
        .iter()
        .any(|r| value["schema_version"] == r.schema)
    {
        return crate::pndr_wallet_w06_s06_r2_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_w06_s06_binding::SCHEMA {
        return crate::pndr_wallet_w06_s06_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_s07r1_binding::SCHEMA {
        return crate::pndr_wallet_s07r1_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_s05b_binding::SCHEMA {
        return crate::pndr_wallet_s05b_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_gui_s11_binding::SCHEMA {
        return crate::pndr_wallet_gui_s11_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_s09_binding::SCHEMA {
        return crate::pndr_wallet_s09_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_s08_binding::SCHEMA {
        return crate::pndr_wallet_s08_binding::verify(value);
    }
    if value["schema_version"] == crate::pndr_wallet_s02_binding::SCHEMA {
        return crate::pndr_wallet_s02_binding::verify(value);
    }
    if value.get("schema_version").is_some() {
        return crate::pndr_wallet_s01b_binding::verify(value);
    }
    if value.get("restored_owner_roots").is_some() {
        return verify_w03_s07(value);
    }
    let mut original = value.clone();
    let selected = original
        .as_object_mut()
        .ok_or(Error::Malformed)?
        .remove("restored_owner_root")
        .ok_or(Error::InvalidAuthorization)?;

    fixture_roots()
        .find_map(|root| {
            if selected.as_str() != restored_owner_root(std::path::Path::new(root))?.to_str() {
                return None;
            }
            pndr_p6_binding::verify_for_capacity(
                &original,
                root,
                &[("alice", "p", "p"), ("bob", "q", "q"), ("carol", "r", "r")],
                crate::pndr_publication::Capacity::DposI5LocalV1.identity(),
            )
            .ok()
        })
        .ok_or(Error::InvalidAuthorization)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn binding(root: &str) -> Value {
        json!({"capacity_id_hex":hex::encode(crate::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "restored_owner_root":format!("{root}/restored/bob"),
            "owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(owner,role))|
                json!({"owner":owner,"owner_key_hex":hex::encode([i as u8+1;32]),"owner_root":format!("{root}/w/{role}"),"endpoint_root":format!("{root}/{role}")})).collect::<Vec<_>>(),
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()})
    }
    #[test]
    fn financial_binding_requires_its_exact_typed_root() {
        for root in financial_fixture_roots()
            .filter(|root| *root != crate::pndr_wallet_gui_s25_binding::RUN_ROOT)
        {
            let mut selected = binding(root);
            assert!(verify(&selected).is_err());
            let schema = lifecycle_binding_schema(std::path::Path::new(root))
                .unwrap_or(FINANCIAL_BINDING_SCHEMA);
            selected["schema_version"] = json!(schema);
            for (index, role) in ["p", "q", "r"].into_iter().enumerate() {
                selected["owners"][index]["owner_root"] =
                    json!(financial_owner_root(std::path::Path::new(root), role));
            }
            if gui_runtime_role_root(&selected["schema_version"]).is_some() {
                assert!(verify(&selected).is_err());
                selected["runtime_roles"] = gui_runtime_roles(root);
                let wrong_onward = if gui_mixed_service_seconds(std::path::Path::new(root)).is_some() {
                    "receive_only"
                } else {
                    "ordinary"
                };
                for (role, mode) in [("p", "receive_only"), ("q", "receive_only"), ("r", wrong_onward)] {
                    let mut wrong_role = selected.clone();
                    wrong_role["runtime_roles"][role] = json!(mode);
                    assert!(verify(&wrong_role).is_err());
                }
            }
            if schema == GUI_S04_R1_BINDING_SCHEMA {
                assert!(verify(&selected).is_err());
                selected["request_signer"] = json!({
                    "role":"q", "service_seconds":GUI_S04_SERVICE_SECONDS,
                    "worker":{"path":"/immutable/request","sha256_hex":hex::encode([41;32]),
                              "abi":GUI_S04_REQUEST_ABI}
                });
                assert!(gui_s04_request_signer(&selected).is_ok());
                for (name, value) in [("role", json!("p")), ("service_seconds", json!(3601))] {
                    let mut wrong_signer = selected.clone();
                    wrong_signer["request_signer"][name] = value;
                    assert!(verify(&wrong_signer).is_err());
                }
            }
            if let Some(seconds) = gui_mixed_service_seconds(std::path::Path::new(root)) {
                assert!(verify(&selected).is_err());
                selected["service_seconds"] = json!(seconds);
                let mut altered = selected.clone();
                altered["service_seconds"] = json!(seconds + 1);
                assert!(verify(&altered).is_err());
            }
            assert!(verify(&selected).is_ok());
            if schema == MANAGED_BALANCE_BINDING_SCHEMA {
                let other = [MANAGED_BALANCE_ROOT, MANAGED_BALANCE_R2_ROOT]
                    .into_iter()
                    .find(|candidate| *candidate != root)
                    .unwrap();
                let mut crossed = selected.clone();
                crossed["restored_owner_root"] = json!(format!("{other}/restored/bob"));
                assert!(verify(&crossed).is_err());
            }
            if GUI_PAYMENT_BINDINGS.iter().any(|(_, binding)| *binding == schema) {
                for (other, _) in GUI_PAYMENT_BINDINGS.into_iter().filter(|(other, _)| *other != root) {
                    let mut crossed = selected.clone();
                    crossed["restored_owner_root"] = json!(format!("{other}/restored/bob"));
                    assert!(verify(&crossed).is_err());
                }
            }
            for crossed_schema in [
                FINANCIAL_BINDING_SCHEMA,
                LIFECYCLE_BINDING_SCHEMA,
                LIFECYCLE_R2_BINDING_SCHEMA,
                LIFECYCLE_R3_BINDING_SCHEMA,
                DIRECT_R1_BINDING_SCHEMA,
                DIRECT_R2_BINDING_SCHEMA,
                REPEAT_BINDING_SCHEMA,
                REPEAT_R2_BINDING_SCHEMA,
                REPEAT_R3_BINDING_SCHEMA,
                MANAGED_BALANCE_BINDING_SCHEMA,
            ]
            .into_iter()
            .chain(GUI_PAYMENT_BINDINGS.into_iter().map(|(_, schema)| schema)) {
                if crossed_schema != schema {
                    let mut crossed_schema_binding = selected.clone();
                    crossed_schema_binding["schema_version"] = json!(crossed_schema);
                    assert!(verify(&crossed_schema_binding).is_err());
                }
            }
            let mut crossed = binding(RUN_ROOT);
            crossed["schema_version"] = json!(FINANCIAL_BINDING_SCHEMA);
            assert!(verify(&crossed).is_err());
            selected["owners"][0]["owner_root"] = json!(format!("{root}/w/q"));
            assert!(verify(&selected).is_err());
            assert!(!is_fixture_root(&std::path::PathBuf::from(format!("{root}/."))));
        }
    }
    #[test]
    fn wallet_w03_s08_binds_only_authorized_independent_case() {
        let root = WALLET_W03_S08_ROOTS[0];
        assert!(is_fixture_root(std::path::Path::new(root)));
        assert!(verify(&binding(root)).is_ok());
        let other = std::path::Path::new(root).parent().unwrap().join("r2");
        assert!(!is_fixture_root(&other));
        assert!(verify(&binding(other.to_str().unwrap())).is_err());
        let mut wrong = binding(root);
        wrong["capacity_id_hex"] = json!(hex::encode(
            crate::pndr_publication::Capacity::S28LocalV1.identity()
        ));
        assert!(verify(&wrong).is_err());
        wrong = binding(root);
        wrong["owners"][1]["owner_root"] = json!(format!("{root}/w/p"));
        assert!(verify(&wrong).is_err());
        wrong = binding(root);
        wrong["restored_owner_root"] = json!(format!("{}/restored/bob", WALLET_W03_S07_ROOTS[0]));
        assert!(verify(&wrong).is_err());
        assert!(wallet_w03_s07_restored_root(std::path::Path::new(root), "q").is_none());
    }
    #[test]
    fn wallet_w03_s07_binds_both_selected_owners_without_crossing_attempts() {
        for root in WALLET_W03_S07_ROOTS {
            let mut value = binding(root);
            value.as_object_mut().unwrap().remove("restored_owner_root");
            value["restored_owner_roots"] = json!({
                "alice":format!("{root}/restored/p"), "bob":format!("{root}/restored/q")
            });
            assert!(verify(&value).is_ok());
            assert!(is_fixture_root(std::path::Path::new(root)));
            assert!(restored_owner_root(std::path::Path::new(root)).is_none());
            assert!(verify(&binding(root)).is_err());
            for role in ["p", "q"] {
                assert_eq!(
                    wallet_w03_s07_restored_root(std::path::Path::new(root), role),
                    Some(std::path::Path::new(root).join("restored").join(role))
                );
            }
            for (pointer, replacement) in [
                (
                    "/restored_owner_roots/alice",
                    json!(format!("{root}/restored/q")),
                ),
                (
                    "/restored_owner_roots/bob",
                    json!(format!("{root}/restored/bob")),
                ),
                (
                    "/restored_owner_roots",
                    json!({"alice":format!("{root}/restored/p")}),
                ),
                ("/owners/0/owner_root", json!(format!("{root}/w/q"))),
                (
                    "/owners/0/owner_key_hex",
                    value["owners"][1]["owner_key_hex"].clone(),
                ),
            ] {
                let mut bad = value.clone();
                *bad.pointer_mut(pointer).unwrap() = replacement;
                assert!(verify(&bad).is_err(), "{pointer}");
            }
            for other in WALLET_W03_S07_ROOTS
                .into_iter()
                .chain(fixture_roots())
                .filter(|other| *other != root)
            {
                let mut crossed = value.clone();
                crossed["restored_owner_roots"]["alice"] = json!(format!("{other}/restored/p"));
                assert!(verify(&crossed).is_err());
                let mut crossed = value.clone();
                crossed["owners"][1]["endpoint_root"] = json!(format!("{other}/q"));
                assert!(verify(&crossed).is_err());
            }
            let mut extra = value.clone();
            extra["restored_owner_root"] = json!(format!("{root}/restored/bob"));
            assert!(verify(&extra).is_err());
        }
        let r3 = std::path::Path::new(WALLET_W03_S07_ROOTS[0])
            .parent()
            .unwrap()
            .join("r3");
        assert!(!is_fixture_root(&r3));
        assert!(wallet_w03_s07_restored_root(&r3, "p").is_none());
    }
    #[test]
    fn wallet_w03_scope_is_exact_and_cannot_cross_attempts() {
        for root in WALLET_W03_ROOTS
            .into_iter()
            .chain(WALLET_W03_S05_ROOTS)
            .chain(WALLET_W03_S08_ROOTS)
        {
            assert!(is_fixture_root(std::path::Path::new(root)));
            assert!(verify(&binding(root)).is_ok());
            for other in fixture_roots().filter(|other| *other != root) {
                let mut crossed = binding(root);
                crossed["restored_owner_root"] = json!(format!("{other}/restored/bob"));
                assert!(verify(&crossed).is_err());
                crossed = binding(root);
                crossed["owners"][0]["owner_root"] = json!(format!("{other}/w/p"));
                assert!(verify(&crossed).is_err());
            }
            assert!(!is_fixture_root(std::path::Path::new(&format!(
                "{root}-other"
            ))));
        }
        for roots in [WALLET_W03_ROOTS, WALLET_W03_S05_ROOTS] {
            let third = std::path::Path::new(roots[0]).parent().unwrap().join("r3");
            assert!(!is_fixture_root(&third));
            assert!(verify(&binding(third.to_str().unwrap())).is_err());
        }
    }
    #[test]
    fn view_s03_scope_is_exact_and_cannot_cross_attempts() {
        for root in VIEW_ROOTS {
            assert!(is_fixture_root(std::path::Path::new(root)));
            assert!(verify(&binding(root)).is_ok());
            let mut changed = binding(root);
            changed["restored_owner_root"] = json!(format!("{RUN_ROOT}/restored/bob"));
            assert!(verify(&changed).is_err());
            changed = binding(root);
            changed["owners"][1]["owner_root"] = json!(format!("{RUN_ROOT}/w/q"));
            assert!(verify(&changed).is_err());
            assert!(verify(&binding(&format!("{root}-other"))).is_err());
        }
        assert!(!is_fixture_root(
            std::path::Path::new(VIEW_ROOTS[0])
                .parent()
                .unwrap()
                .join("r3")
                .as_path()
        ));
    }
    #[test]
    fn view_s04_scope_is_exact_and_keeps_prior_roots_distinct() {
        for root in VIEW_CONTROL_ROOTS {
            assert!(is_fixture_root(std::path::Path::new(root)));
            assert!(verify(&binding(root)).is_ok());
            let mut crossed = binding(root);
            crossed["restored_owner_root"] = json!(format!("{}/restored/bob", VIEW_ROOTS[1]));
            assert!(verify(&crossed).is_err());
            crossed = binding(root);
            crossed["owners"][0]["owner_root"] = json!(format!("{RUN_ROOT}/w/p"));
            assert!(verify(&crossed).is_err());
            assert!(verify(&binding(&format!("{root}-other"))).is_err());
        }
        assert!(!is_fixture_root(
            std::path::Path::new(VIEW_CONTROL_ROOTS[0])
                .parent()
                .unwrap()
                .join("r3")
                .as_path()
        ));
        for root in [RUN_ROOT, PREFLIGHT_ROOT].into_iter().chain(VIEW_ROOTS) {
            assert!(verify(&binding(root)).is_ok());
        }
    }
    #[test]
    fn view_s05_scope_is_exact_and_keeps_prior_roots_distinct() {
        for root in VIEW_SNAPSHOT_ROOTS {
            assert!(is_fixture_root(std::path::Path::new(root)));
            assert!(verify(&binding(root)).is_ok());
            let mut crossed = binding(root);
            crossed["restored_owner_root"] =
                json!(format!("{}/restored/bob", VIEW_CONTROL_ROOTS[0]));
            assert!(verify(&crossed).is_err());
            crossed = binding(root);
            crossed["owners"][0]["owner_root"] = json!(format!("{RUN_ROOT}/w/p"));
            assert!(verify(&crossed).is_err());
            assert!(verify(&binding(&format!("{root}-other"))).is_err());
        }
        let third = std::path::Path::new(VIEW_SNAPSHOT_ROOTS[0])
            .parent()
            .unwrap()
            .join("r3");
        assert!(!is_fixture_root(&third));
        for root in [RUN_ROOT, PREFLIGHT_ROOT]
            .into_iter()
            .chain(VIEW_ROOTS)
            .chain(VIEW_CONTROL_ROOTS)
        {
            assert!(verify(&binding(root)).is_ok());
        }
    }
    #[test]
    fn view_s06_scope_is_exact_and_keeps_prior_roots_distinct() {
        for root in VIEW_GRANT_ROOTS {
            assert!(is_fixture_root(std::path::Path::new(root)));
            assert!(verify(&binding(root)).is_ok());
            for old in VIEW_ROOTS
                .into_iter()
                .chain(VIEW_CONTROL_ROOTS)
                .chain(VIEW_SNAPSHOT_ROOTS)
            {
                let mut crossed = binding(root);
                crossed["restored_owner_root"] = json!(format!("{old}/restored/bob"));
                assert!(verify(&crossed).is_err());
                crossed = binding(root);
                crossed["owners"][0]["owner_root"] = json!(format!("{old}/w/p"));
                assert!(verify(&crossed).is_err());
            }
            assert!(verify(&binding(&format!("{root}-other"))).is_err());
        }
        let third = std::path::Path::new(VIEW_GRANT_ROOTS[0])
            .parent()
            .unwrap()
            .join("r3");
        assert!(!is_fixture_root(&third));
        for root in [RUN_ROOT, PREFLIGHT_ROOT]
            .into_iter()
            .chain(VIEW_ROOTS)
            .chain(VIEW_CONTROL_ROOTS)
            .chain(VIEW_SNAPSHOT_ROOTS)
        {
            assert!(verify(&binding(root)).is_ok());
        }
    }
    #[test]
    fn view_s07_live_scope_is_exact_and_cannot_cross_any_attempt() {
        for root in VIEW_INTEGRATED_ROOTS {
            assert!(is_fixture_root(std::path::Path::new(root)));
            assert!(verify(&binding(root)).is_ok());
            for other in fixture_roots().filter(|other| *other != root) {
                for (pointer, path) in [
                    ("/restored_owner_root", format!("{other}/restored/bob")),
                    ("/owners/0/owner_root", format!("{other}/w/p")),
                    ("/owners/0/endpoint_root", format!("{other}/p")),
                ] {
                    let mut crossed = binding(root);
                    *crossed.pointer_mut(pointer).unwrap() = json!(path);
                    assert!(verify(&crossed).is_err(), "{root}: {pointer} from {other}");
                }
            }
            let mut wrong_capacity = binding(root);
            wrong_capacity["capacity_id_hex"] = json!(hex::encode(
                crate::pndr_publication::Capacity::S28LocalV1.identity()
            ));
            assert!(verify(&wrong_capacity).is_err());
            assert!(verify(&binding(&format!("{root}-other"))).is_err());
        }
        let third = std::path::Path::new(VIEW_INTEGRATED_ROOTS[0])
            .parent()
            .unwrap()
            .join("r3");
        assert!(!is_fixture_root(&third));
        assert!(verify(&binding(third.to_str().unwrap())).is_err());
        for root in fixture_roots() {
            assert!(verify(&binding(root)).is_ok());
        }
    }
    #[test]
    fn exact_fresh_original_pair_and_destination_refuse_crossed_authority() {
        for root in [RUN_ROOT, PREFLIGHT_ROOT] {
            assert_eq!(
                restored_owner_root(std::path::Path::new(root)).unwrap(),
                std::path::Path::new(if root == RUN_ROOT {
                    RESTORED_OWNER_ROOT
                } else {
                    PREFLIGHT_RESTORED_OWNER_ROOT
                })
            );
            let selected = binding(root);
            assert!(verify(&selected).is_ok());
            assert!(crate::pndr_nam_s10_binding::verify(&selected).is_err());
            assert!(crate::pndr_nam_s12_binding::verify(&selected).is_err());
            assert!(crate::pndr_nam_binding::verify(&selected).is_err());
            for (pointer, value) in [
                ("/restored_owner_root", json!(format!("{root}/w/q"))),
                ("/owners/1/owner_root", json!(format!("{RUN_ROOT}/w/p"))),
                (
                    "/owners/1/owner_key_hex",
                    selected["owners"][0]["owner_key_hex"].clone(),
                ),
                (
                    "/capacity_id_hex",
                    json!(hex::encode(
                        crate::pndr_publication::Capacity::S28LocalV1.identity()
                    )),
                ),
                ("/workers/seal/abi", json!(abi("envelope"))),
            ] {
                let mut changed = selected.clone();
                *changed.pointer_mut(pointer).unwrap() = value;
                assert!(verify(&changed).is_err(), "{pointer}");
            }
            let mut crossed = selected.clone();
            crossed["restored_owner_root"] = json!(format!(
                "{}/restored/bob",
                if root == RUN_ROOT {
                    PREFLIGHT_ROOT
                } else {
                    RUN_ROOT
                }
            ));
            assert!(verify(&crossed).is_err());
        }
        assert!(verify(&binding(crate::pndr_nam_s10_binding::RUN_ROOT)).is_err());
        for refused in [
            "preflight-01",
            "preflight-03",
            "preflight-04",
            "preflight-05",
            "preflight-06",
            "cold-05",
            "run-01",
            "run-03",
            "run-04",
        ] {
            let root = format!(
                "{}/{}",
                std::path::Path::new(RUN_ROOT).parent().unwrap().display(),
                refused
            );
            assert!(verify(&binding(&root)).is_err());
            assert!(!is_fixture_root(std::path::Path::new(&root)));
        }
        for root in [
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1/run-04",
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1/preflight-06",
        ] {
            assert!(verify(&binding(root)).is_err());
            assert!(!is_fixture_root(std::path::Path::new(root)));
        }
    }
}
