# First-run Linux setup qualification

The ordinary desktop accepts an independently selected local installation through `CEC_WALLET_INSTALL_SELECTION` and `CEC_WALLET_INSTALL_SHA256`. The Linux adapter loads the bounded on-disk selection through `cec_wallet::installed_setup::InstalledSetup`. A missing installation leaves setup unavailable. The selection binds the public manifest, observer, immutable worker roles and the separately owned Ed25519 admission key. The native loader authenticates the DPoS local profile and replays the retained signed history through H10. The wallet stays unfunded and opens without financial Start.

## Provision the network

Use the ordinary desktop binary and the separate bootstrap test executable. Freeze both from their compiler-selected paths and record the source and dependency closures. Build the bootstrap test with the ordinary accounts and local-network features plus `local-fault-tests` only on the separate native test binary. The sole selector is `installed_setup_fixture::prepare_empty_installation_network`. Select the Go worker that provides `TestS07SignedEvidenceFixture` from the pinned CometBFT tree and exact Go sources. Preserve the worker role manifest and immutable hashes. Historical worker executables can be reused when the selected ABI is compatible and the actual run verifies the current owning operation.

```bash
python3 -B scripts/wallet-gui-s13-network.py \
  --backing /dev/shm/cec-tauri-s13-v1 \
  --roles "$ROLE_SELECTION" --roles-sha256 "$ROLE_SELECTION_SHA256" \
  --fixture "$FROZEN_CEC_WALLET_TEST" --fixture-sha256 "$FROZEN_CEC_WALLET_TEST_SHA256" \
  --signed-fixture "$FROZEN_SIGNED_FIXTURE" --signed-fixture-sha256 "$FROZEN_SIGNED_FIXTURE_SHA256" \
  --provisioner "$FROZEN_PROVISIONER" --provisioner-sha256 "$FROZEN_PROVISIONER_SHA256"
```

Keep the original controller running through desktop Close and cold reopening. It publishes `empty-install.json` for the actual empty application backing and `network-ready.json` after the signed H1, H5 and H10 checks and isolated loopback history bind. The native profile binds 12-second blocks and five-block epochs. This is signed checkpoint history served by an isolated current process. It does not establish a continuously producing validator network.

A diagnosed controller repair before provider admission can retain the same setup and history. Join the stopped history service, preserve the original ready and process-stop receipts and pass their digests through `--resume-network-ready-sha256` and `--resume-stop-sha256` on the same backing. The controller checks the retained wallet's `source/vault-v1/CURRENT`, absence of any provider request and the unchanged installer, worker roles and admission issuer. It reports a new namespace binding in `network-ready-resume-01.json` for the next desktop process. The signed genesis and checkpoints are reused as originally produced.

The isolated provisioner must support the selected wall-clock funding term. The legacy W06 worker manifest remains valid for the original local request ABIs. A separately pinned compatible provisioner can host the actual Unix providers and reports its exact binary in the readiness receipt. A diagnosed failure before creation of any provider store permits a continuation against the stopped predecessor named by `--resume-from`, using a fresh `--resume-label`. The controller preserves the original funding clock and provider identity material and checks all four re-staged inputs against the retained setup commitment before launching it.

## Desktop mount and admission

Bind the fresh `wallet` backing at the exact logical root in `network-ready.json`. It has a private `desktop` directory for the setup locator and lifecycle socket. The protected `source` directory does not exist at first launch. Overlay `run/public-retained`, `run/clock`, and `run/admission` at the corresponding logical paths read-only. Mount exact selected worker executable paths read-only, including the history observer. Mount `run/w/p` at the corresponding logical path only for initial setup and protection. Join the verified loopback history network. The launcher passes the logical `public-retained/installation.json` pathname and its independent digest, never any private provider inputs.

The fixed internal path accommodates the existing local worker ABI. Use only a fresh namespace and physical backing. The reported logical path also identifies a historical test outside the namespace and must never be opened directly by this launcher. Prior permits, wallet state, provider custody and worker scratch are excluded.

A deliberate Protect action stages the exact enrolled original in the permitted private tmpfs. The narrow handoff includes the SoftwareBackend recovery credential and encrypted receive/change key payloads required by the existing isolated provider worker. The owner’s local password, vault root and account seed stay in native custody. The controller checks that the request belongs to the installed network and original, launches the separate isolated provider coordinator, signs one exact owner-specific permit and projects only the required route files and Unix socket identities. It exposes readiness after the complete provider role is present. The wallet checks the independent signature, original digest, actual protected owner and unchanged network permit before running the owning protection checks.

For a cold process, mount the same encrypted wallet, verified public history and signed admission with admitted runtime endpoints. Deny the initial `w/p` handoff, original minting/fixture scratch, private provider state and admission signer. The cold app can read the existing exact admission and runs its normal native unlock. No setup replay or signer authority is granted by the cold mount.

After the desktop processes join, create `stop-requested` at the controller backing root. The controller joins its owned coordinator and history workers, checks that its projected socket identities no longer accept connections and writes `process-stop.json`. It removes the inspected disposable handoff copies only after service shutdown and confirmation that the native encrypted original still exists. Keep the remaining private run artifacts outside Git. Failed runs keep their selected state and evidence. Use a fresh versioned backing for an independent run and preserve exact-original state for recovery.
