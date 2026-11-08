//! Finite P-before-Q setup; no campaign or dynamic account-routing framework.
use super::*;
use crate::dpos_genesis::w03_fixture;
impl Run {
    pub(super) fn w03_staged_create(&self, n: usize) -> Check {
        need(
            (self.w03_s07_journey() || w03_fixture::independent_root(&self.root)) && n < 2,
            "W03_STAGED_SELECTION",
        )?;
        if n == 1 && self.w03_s07_journey() {
            w03_fixture::allocate_later_q(&self.root)?;
        }
        if n == 0 {
            need(
                !self.root.join("q").exists()
                    && if w03_fixture::independent_root(&self.root) {
                        !self.root.join("w/q/setup-secrets").exists()
                            && !self.root.join("w/q/setup-command").exists()
                    } else {
                        !self.root.join("w/q").exists()
                    },
                "W03_P_BEFORE_Q",
            )?;
        }
        let directory = self.owner(n);
        if !directory.exists() {
            ck(
                setup::new_directory(&directory),
                "W03_STAGED_ACCOUNT_DIRECTORY",
            )?;
        }
        self.create_owner(n)?;
        save(
            &self
                .root
                .join(format!("results/w03-staged-create-{n}.json")),
            &json!({"status":"PASS","account":n,"later_q":n==1 && self.w03_s07_journey(),"q_private_absent":if n==0 && self.w03_s07_journey(){Some(true)}else{None},"q_setup_material_absent":if n==0{Some(true)}else{None}}),
        )
    }
    pub(super) fn w03_staged_protect(&self, n: usize) -> Check {
        need(
            (self.w03_s07_journey() || w03_fixture::independent_root(&self.root)) && n < 2,
            "W03_STAGED_SELECTION",
        )?;
        self.protect_owner(n)?;
        save(
            &self
                .root
                .join(format!("results/w03-staged-protect-{n}.json")),
            &json!({"status":"PASS","account":n,"original_kit_saved_and_checked":true,"actual_two_copy_protection":true}),
        )
    }
    pub(super) fn w03_s07_settings_value(
        &self,
        n: usize,
        change: bool,
        setup_mode: bool,
    ) -> Check<Value> {
        need(
            (self.w03_s07_journey() || w03_fixture::independent_root(&self.root)) && n < 2,
            "W03_STAGED_SELECTION",
        )?;
        let label = ["p", "q"][n];
        let owner = self.owner(n);
        let endpoint = self.endpoint(n);
        let mut recipients = serde_json::Map::new();
        for name in ["p", "q"] {
            // During P's setup Q has no delivery material. The original
            // self route remains available after Q is genuinely provisioned.
            let peer = self.root.join(name);
            let key = peer.join("delivery-key-cipher");
            if !key.try_exists().map_err(|_| "W03_ROUTE_METADATA")? {
                continue;
            }
            if setup_mode && name != label {
                continue;
            }
            let locator = hex::encode(Sha256::digest(read(&key, 65536)?));
            recipients.insert(locator.clone(),json!({"enrollment":pin(&endpoint.join("routes").join(&locator).join("enrollment"))?,"key_cipher":pin(&key)?}));
        }
        need(!recipients.is_empty(), "W03_SELF_RECEIVE_REQUIRED")?;
        Ok(
            json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":pin(&self.root.join(format!("provider-setup-plan-{label}")))?,
            "endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"))?,"receive_enrollment":pin(&endpoint.join("own-receive-enrollment"))?,"writer_context":pin(&endpoint.join("writer-context"))?,
            "original":pin(&owner.join("original"))?,"recovery_backend":pin(&owner.join("recovery-backend"))?,"clock":self.root.join("clock"),"recipients":recipients,
            "sender_key_cipher":pin(&owner.join("change-key.cipher"))?,"discovery_original":pin(&endpoint.join(if change{"sender-original"}else{"own-receive-original"}))?,
            "discovery_key_cipher":pin(&owner.join(if change{"change-key.cipher"}else{"receive-key.cipher"}))?,"archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":self.until()?}),
        )
    }
}
