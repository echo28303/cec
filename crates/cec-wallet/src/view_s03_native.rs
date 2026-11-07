//! Bounded S03 integration over the genuine owner actor and protected stores.
use super::*;
use crate::pndr_disclosure::{DisclosureRole, DisclosureSelector};

impl Run {
    pub(super) fn view_s03_profile(&self) -> Check {
        need(
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS
                .iter()
                .any(|selected| self.root == Path::new(selected)),
            "VIEW_EXACT_ROOT",
        )?;
        let epoch = self
            .genesis
            .ledger()
            .staking()
            .ok_or("VIEW_STAKING_REQUIRED")?
            .config()
            .epoch_blocks();
        need(epoch == 5, "VIEW_ACTUAL_FIVE_BLOCK_EPOCH")?;
        save(
            &self.root.join("results/view-profile.json"),
            &json!({"status":"PASS", "epoch_blocks":epoch,
            "profile":"DposS06Local", "network":hex::encode(self.genesis.ledger().context().network),
            "config":hex::encode(self.genesis.ledger().context().config),
            "proof_profile":hex::encode(self.genesis.ledger().context().profile),
            "genesis":hex::encode(self.genesis.ledger().genesis_hash()),
            "engine_genesis_sha256":hex::encode(self.genesis.engine_sha256())}),
        )
    }
    fn view_financial_snapshot(&self, owner: usize, target: u64) -> Check<Id> {
        let mut state = self.published(owner, &self.config(owner, target, owner == 0)?)?;
        let locks = ck(state.wallet.store.inspection_locks(), "VIEW_LOCKS")?;
        let active = ck(state.wallet.store.metadata(), "VIEW_METADATA")?.active_ordinary;
        if owner == 1 {
            need(
                active > 0 && !locks.is_empty(),
                "VIEW_NONEMPTY_RESERVATION_REQUIRED",
            )?;
            let paid: Value = ck(
                serde_json::from_slice(&read(&self.root.join("results/view-payment.json"), 16384)?),
                "VIEW_PAYMENT",
            )?;
            let original = hash(paid["transaction"].as_str().ok_or("VIEW_PAYMENT")?)?;
            let mut selected_reserved = false;
            for (nf, _) in &locks {
                if let Some(note) = ck(state.wallet.store.nam_note(nf), "VIEW_RESERVED_NOTE")? {
                    let opening = ck(note.opening(), "VIEW_RESERVED_OPENING")?;
                    if note.origin == original
                        && opening.asset == cec_nam::note::NATIVE
                        && opening.amount == 5
                    {
                        let association = ck(
                            state.wallet.store.pndr_association(nf),
                            "VIEW_RESERVED_ASSOCIATION",
                        )?
                        .ok_or("VIEW_RESERVED_ASSOCIATION")?;
                        need(
                            association.tid == original
                                && association.nullifier == *nf
                                && association.commitment == note.commitment,
                            "VIEW_RESERVED_ORIGINAL_BINDING",
                        )?;
                        selected_reserved = true;
                    }
                }
            }
            need(
                selected_reserved,
                "VIEW_EXACT_HISTORICAL_RECIPIENT_NOTE_RESERVED",
            )?;
        }
        let mut digest = Sha256::new();
        digest.update(
            ck(
                state.wallet.store.financial_metadata_bytes(),
                "VIEW_METADATA",
            )?
            .as_slice(),
        );
        digest.update(ck(serde_json::to_vec(&locks), "VIEW_LOCKS_ENCODING")?);
        for label in if owner == 0 {
            vec!["view-payment"]
        } else {
            vec!["view-reservation"]
        } {
            let saved: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("requests/{label}-approval.json")),
                    16384,
                )?),
                "VIEW_APPROVAL",
            )?;
            let command: [u8; 16] = ck(
                hex::decode(saved["command"].as_str().ok_or("VIEW_COMMAND")?),
                "VIEW_COMMAND",
            )?
            .try_into()
            .map_err(|_| "VIEW_COMMAND")?;
            let operation = ck(
                state.wallet.store.pndr_workflow_operation(&command),
                "VIEW_OPERATION",
            )?
            .ok_or("VIEW_OPERATION")?;
            digest.update(ck(
                state
                    .wallet
                    .store
                    .pndr_send_local_state(&operation.native_command),
                "VIEW_SEND_STATE",
            )?);
            let outbox = ck(
                state.wallet.store.pndr_outbox(&operation.native_command),
                "VIEW_OUTBOX",
            )?
            .ok_or("VIEW_OUTBOX")?;
            digest.update(ck(
                serde_json::to_vec(&ck(
                    state.wallet.store.state_data(&outbox.tx),
                    "VIEW_STATE",
                )?),
                "VIEW_STATE_ENCODING",
            )?);
        }
        Ok(digest.finalize().into())
    }
    pub(super) fn view_s03_export(&self, target: u64) -> Check {
        need(
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS
                .iter()
                .any(|root| self.root == Path::new(root)),
            "VIEW_EXACT_ROOT",
        )?;
        let saved: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("requests/view-payment-approval.json"),
                16384,
            )?),
            "VIEW_APPROVAL",
        )?;
        let workflow: [u8; 16] = ck(
            hex::decode(saved["command"].as_str().ok_or("VIEW_COMMAND")?),
            "VIEW_COMMAND",
        )?
        .try_into()
        .map_err(|_| "VIEW_COMMAND")?;
        // Opening discovery stays in the sole protected owner access path. The
        // driver retains only indices/roles/assets, never openings or rho.
        let (tx, rows) = {
            let mut payer = self.published(0, &self.config(0, target, true)?)?;
            let operation = ck(
                payer.wallet.store.pndr_workflow_operation(&workflow),
                "VIEW_OPERATION",
            )?
            .ok_or("VIEW_OPERATION")?;
            let outbox = ck(
                payer.wallet.store.pndr_outbox(&operation.native_command),
                "VIEW_OUTBOX",
            )?
            .ok_or("VIEW_OUTBOX")?;
            let mut rows = Vec::new();
            for output in &outbox.outputs {
                let payload = ck(
                    cec_nam::private::Payload::decode(&output.payload),
                    "VIEW_RETAINED_OPENING",
                )?;
                rows.push((payload.output_index, output.role, payload.opening.asset));
            }
            (outbox.tx, rows)
        };
        let destination = self.root.join("disclosures");
        new_dir(&destination)?;
        let before = [
            self.view_financial_snapshot(0, target)?,
            self.view_financial_snapshot(1, target)?,
        ];
        let mut exported = Vec::new();
        for (index, role, asset) in rows {
            let change = role == 2;
            need(role == 1 || change, "VIEW_OUTPUT_ROLE")?;
            let outgoing = DisclosureSelector::Outgoing {
                workflow_id: workflow,
                output_index: index,
                include_change: change,
            };
            let tag = format!("{}-{index}", if change { "change" } else { "recipient" });
            let payer_path = destination.join(format!("payer-{tag}.cecv"));
            self.actor(
                0,
                target,
                true,
                &format!("view-export-payer-{index}"),
                |client, _actor| {
                    if change {
                        let refused = DisclosureSelector::Outgoing {
                            workflow_id: workflow,
                            output_index: index,
                            include_change: false,
                        };
                        need(
                            client.disclosure_preview(refused).is_err(),
                            "VIEW_DEFAULT_CHANGE_REFUSED",
                        )?;
                    }
                    let preview = ck(
                        client.disclosure_preview(outgoing.clone()),
                        "VIEW_PAYER_PREVIEW",
                    )?;
                    need(
                        preview.transaction_id == tx
                            && preview.asset_id == asset
                            && preview.role
                                == if change {
                                    DisclosureRole::Change
                                } else {
                                    DisclosureRole::OutgoingRecipient
                                },
                        "VIEW_EXACT_PREVIEW",
                    )?;
                    if !change {
                        let sibling = DisclosureSelector::Outgoing {
                            workflow_id: workflow,
                            output_index: if index == 0 { 1 } else { 0 },
                            include_change: false,
                        };
                        need(
                            client
                                .disclosure_export(
                                    sibling,
                                    preview.preview_digest,
                                    &destination.join(format!("wrong-selection-{index}.cecv")),
                                )
                                .is_err(),
                            "VIEW_CHANGED_SELECTOR_REFUSED",
                        )?;
                        need(
                            client
                                .disclosure_preview(DisclosureSelector::Incoming {
                                    transaction_id: self.genesis.ledger().genesis_hash(),
                                    output_index: index,
                                    include_change: false,
                                })
                                .is_err(),
                            "VIEW_UNSUPPORTED_GENESIS_ORIGIN_REFUSED",
                        )?;
                        need(
                            client
                                .disclosure_preview(DisclosureSelector::Outgoing {
                                    workflow_id: [0; 16],
                                    output_index: index,
                                    include_change: false,
                                })
                                .is_err(),
                            "VIEW_UNKNOWN_WORKFLOW_REFUSED",
                        )?;
                    }
                    let mut wrong_digest = preview.preview_digest;
                    wrong_digest[0] ^= 1;
                    need(
                        client
                            .disclosure_export(
                                outgoing.clone(),
                                wrong_digest,
                                &destination.join(format!("refused-{index}.cecv")),
                            )
                            .is_err(),
                        "VIEW_STALE_PREVIEW_REFUSED",
                    )?;
                    ck(
                        client.disclosure_export(
                            outgoing.clone(),
                            preview.preview_digest,
                            &payer_path,
                        ),
                        "VIEW_PAYER_EXPORT",
                    )?;
                    need(
                        client
                            .disclosure_export(
                                outgoing.clone(),
                                preview.preview_digest,
                                &payer_path,
                            )
                            .is_err(),
                        "VIEW_EXISTING_FILE_REFUSED",
                    )?;
                    let symlink = destination.join(format!("symlink-{index}.cecv"));
                    ck(
                        std::os::unix::fs::symlink(&payer_path, &symlink),
                        "VIEW_SYMLINK",
                    )?;
                    need(
                        client
                            .disclosure_export(outgoing.clone(), preview.preview_digest, &symlink)
                            .is_err(),
                        "VIEW_SYMLINK_REFUSED",
                    )?;
                    Ok(())
                },
            )?;
            let payer_bytes = read(&payer_path, 274)?;
            need(payer_bytes.len() == 274, "VIEW_EXACT_RECORD_LENGTH")?;
            if !change {
                let incoming = DisclosureSelector::Incoming {
                    transaction_id: tx,
                    output_index: index,
                    include_change: false,
                };
                let recipient_path = destination.join(format!("recipient-{index}.cecv"));
                self.actor(
                    1,
                    target,
                    false,
                    &format!("view-export-recipient-{index}"),
                    |client, _actor| {
                        let preview = ck(
                            client.disclosure_preview(incoming.clone()),
                            "VIEW_RECIPIENT_PREVIEW",
                        )?;
                        need(
                            preview.transaction_id == tx
                                && preview.asset_id == asset
                                && preview.atomic_amount == "5",
                            "VIEW_RECIPIENT_VALUES",
                        )?;
                        ck(
                            client.disclosure_export(
                                incoming.clone(),
                                preview.preview_digest,
                                &recipient_path,
                            ),
                            "VIEW_RECIPIENT_EXPORT",
                        )
                    },
                )?;
                need(
                    read(&recipient_path, 274)? == payer_bytes,
                    "VIEW_PAYER_RECIPIENT_IDENTICAL",
                )?;
            }
            exported.push(json!({"index":index,"role":role,"asset":hex::encode(asset),
                "file":payer_path,"bytes":274,"sha256":hex::encode(Sha256::digest(&payer_bytes))}));
        }
        need(
            exported
                .iter()
                .any(|r| r["role"] == 1 && r["asset"] == hex::encode([0; 32]))
                && exported
                    .iter()
                    .any(|r| r["role"] == 1 && r["asset"] == hex::encode([1; 32]))
                && exported.iter().any(|r| r["role"] == 2),
            "VIEW_CEC_NAM_CHANGE",
        )?;
        let after = [
            self.view_financial_snapshot(0, target)?,
            self.view_financial_snapshot(1, target)?,
        ];
        need(before == after, "VIEW_FINANCIAL_NONMUTATION")?;
        save(
            &self.root.join("results/view-exports.json"),
            &json!({"status":"PASS",
            "transaction":hex::encode(tx),"height":target+1,"cut_height":target,"records":exported,
            "actual_owner_ipc":true,"payer_recipient_identical":true,
            "financial_nonmutation":true,"nonempty_recipient_reservation":true,
            "unsupported_genesis_origin_refused":true,"unknown_workflow_refused":true,
            "exact_selected_historical_cec_note_reserved":true}),
        )
    }
}
