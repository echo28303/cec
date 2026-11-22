#!/usr/bin/env python3
"""Build, select and verify the W21–W27.03 S11 disposable signer journey."""

import argparse
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tomllib

# Reuse the unchanged S01 fixture, independent signed-history verifier and
# scoped S10 process/endpoint evidence without reopening their old roots.

SOURCE = Path(__file__).resolve()
CHECKOUT = SOURCE.parents[1]
spec = importlib.util.spec_from_file_location("local_node_lifecycle", SOURCE.with_name("dpos-s10-local-node.py"))
s10 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s10)
s01, a8, artifacts = s10.s01, s10.a8, s10.artifacts
build_source, inherited_source = s10.source_build, s10.s05_build
need, read, save, digest = s10.need, s10.read, s10.save, s10.digest
MANAGED, PEERS = s10.MANAGED, s10.PEERS
PURPOSE = "W21–W27.03 S11 independent local signer"
WALLET = "local_signer_lifecycle"
SCHEMA = "cec-s11-local-signer-selection-v1"
RUST_ROLES = {**build_source.RUST_ROLES,
              "wallet": (WALLET, False, ["build", "-p", "cec-wallet", "--example", WALLET])}
SCRIPTS = (
    "dpos-s01-build.py", "dpos-s01.py", "dpos-b10-a8.py", "dpos-b10-a7.py",
    "dpos-b10-a8-journey.py", "cec_artifacts.py", "dpos-s05-staking-read-build.py",
    "dpos-s08-operational-entry.py", "dpos-b01-native-lifecycle.py", "dpos-b07.py",
    "cec-lab", "dpos-s10-local-node.py", "dpos-s11-local-service-entry.py",
    "engine-guard-build.py", SOURCE.name,
)


def rust_build(output, target_dir, *, rust_roles=RUST_ROLES, build_label="s11"):
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    output.mkdir(mode=0o700)
    store = artifacts.Store(create=False)
    before = build_source.rust_inputs()
    env = build_source.cargo_environment(target_dir)
    receipts = {}
    for role, (name, is_test, options) in rust_roles.items():
        features = {
            "node": "pndr-local-network-candidate",
            "fixture": "pndr-local-network-candidate",
            "owner": "pndr-local-network-candidate,wallet-accounts-candidate",
            "wallet": "s10-local-node-test",
        }
        receipts.update(build_source.build_roles(
            output, f"{build_label}-{role}", env, {role: (name, is_test)},
            [*options, "--features", features[role], "--offline"], store,
        ))
        need(build_source.rust_inputs() == before, "S11_RUST_SOURCE_CHANGED_DURING_BUILD")
    keys = ("CARGO_BUILD_JOBS", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET", "RUSTFLAGS",
            "RUSTC", "RUSTC_WRAPPER", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN",
            "CLANG_PATH", "LIBCLANG_PATH", "CARGO_PROFILE_RELEASE_DEBUG",
            "CARGO_PROFILE_RELEASE_STRIP", "CARGO_PROFILE_RELEASE_OPT_LEVEL",
            "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS")
    save(output / "rust-receipt.json", {
        "source": before, "roles": receipts,
        "cargo": subprocess.check_output(["cargo", "--version"], cwd=CHECKOUT, env=env, text=True).strip(),
        "rustc": subprocess.check_output(["rustc", "-vV"], cwd=CHECKOUT, env=env, text=True),
        "build_environment": {name: env[name] for name in keys if name in env},
    })


def freeze(output, candidate, *, rust_roles=RUST_ROLES, build_label="s11", purpose=PURPOSE, scripts=SCRIPTS):
    store = artifacts.Store(create=False)
    _, inherited = store.select(s10.ORIGINAL_PINNED_BUILD)
    provenance = inherited["provenance"]
    old = inherited["roles"]
    engine_lock_path = CHECKOUT / "artifacts/abci-engine-lock.json"
    lock_sha = digest(engine_lock_path)
    engine_lock = read(engine_lock_path)
    engine = engine_lock["engine"]
    lock_cargo = tomllib.loads((CHECKOUT / "Cargo.lock").read_text())
    for package in engine_lock["rust_abci"]["packages"]:
        need(any(all(actual.get(field) == value for field, value in package.items())
                 for actual in lock_cargo["package"]), "S11_COMET_WIRE_PACKAGE")
    observer = provenance["observer"]
    need(provenance["boundary"] == "DPOS-S01" and provenance["profile"] == s01.PROFILE
         and old["engine"]["sha256"] == engine["binary_sha256"]
         and observer["engine_commit"] == engine["commit"] and observer["engine_lock_sha256"] == lock_sha
         and observer == read(CHECKOUT / inherited_source.OBSERVER_LOCK)
         and observer["binary_sha256"] == old["helper"]["sha256"], "S11_ENGINE_OBSERVER_PIN")
    inherited_source.checked_source(provenance["observer_source_commit"], observer["sources_sha256"])
    archive_path = store.root / "builds" / f'{provenance["archive"]["s01_build"]}.json'
    need(digest(archive_path) == provenance["archive"]["s01_build"]
         and read(archive_path)["roles"]["archive"] == old["archive"], "S11_UNUSED_ARCHIVE_PIN")
    roles = {role: store.verify(old[role]["sha256"], old[role]["bytes"])
             for role in ("engine", "helper", "archive")}

    guard = read(candidate)
    required = {"module-verify", "build", "vet", "compile-tests", "guard-tests",
                "upstream-native-semantics", "native-source-unchanged"}
    guard_commands = inherited_source.successful_build_commands(candidate.parent, required)
    guard_files = {f"tools/engine-guard/{name}": value for name, value in guard["source_sha256"].items()}
    need(guard["status"] == "COMPONENT_TESTS_PASS" and guard["upstream_commit"] == engine["commit"]
         and guard["original_engine_lock_sha256"] == lock_sha and guard["go_mod_sha256"] == engine["go_mod_sha256"]
         and guard["go_sum_sha256"] == engine["go_sum_sha256"]
         and guard["go_toolchain"] == engine_lock["go_toolchain"], "S11_CURRENT_GUARD_DEPENDENCIES")
    compile_command = next(row["argv"] for row in read(candidate.parent / "commands.json") if row["name"] == "build")
    frozen_files = [Path(path) for path in compile_command if path.endswith(".go")]
    expected_compiled = {"sync_control.go", "sync_protocol.go", "journal.go", "operational_entry.go"}
    need(expected_compiled <= {path.name for path in frozen_files}
         and all(path.is_absolute() and path.name in guard["source_sha256"]
                 and digest(path) == guard["source_sha256"][path.name] for path in frozen_files),
         "S11_ACTUAL_COMPILED_GUARD_FILES")
    build_source.verify_hashes(guard_files)
    build_source.verify_hashes(guard["test_dependency_sha256"])
    roles["guard"] = Path(guard["binary"])
    artifacts.observe(roles["guard"], guard["binary_sha256"], readonly=True)
    need(Path(compile_command[compile_command.index("-o") + 1]) == roles["guard"], "S11_GUARD_OUTPUT_BINDING")

    rust_path = output / "rust-receipt.json"
    rust = read(rust_path)
    need(rust["source"] == build_source.rust_inputs() and set(rust["roles"]) == set(rust_roles),
         "S11_CURRENT_RUST_INPUTS")
    for role, (name, is_test, _) in rust_roles.items():
        compiled = rust["roles"][role]
        entry = compiled["artifact"]
        target_kind = ["example"] if role == "wallet" else ["bin"] if role == "node" else ["lib"]
        need(entry["target"]["name"] == name and entry["target"]["kind"] == target_kind
             and entry["profile"]["test"] is is_test and "pndr-local-network-candidate" in entry["features"]
             and ("s10-local-node-test" in entry["features"]) == (role == "wallet")
             and "local-fault-tests" not in entry["features"]
             and digest(output / f"{build_label}-{role}.jsonl") == compiled["log_sha256"], "S11_EXACT_CARGO_ARTIFACT")
        if role != "wallet":
            roles[role] = store.verify(compiled["binary_sha256"])
    wallet_sha = rust["roles"]["wallet"]["binary_sha256"]
    store.verify(wallet_sha)

    sources = {f"scripts/{path}": digest(CHECKOUT / "scripts" / path) for path in scripts}
    sources.update(guard_files)
    sources.update(guard["test_dependency_sha256"])
    sources.update({path: digest(CHECKOUT / path) for path in
                    ("artifacts/abci-engine-lock.json", inherited_source.OBSERVER_LOCK)})
    sources.update({path: value for path, value in rust["source"]["files"].items() if not Path(path).is_absolute()})
    build_id = store.publish_build(roles, {
        "boundary": "DPOS-S01", "profile": s01.PROFILE, "purpose": purpose,
        "source_commit": rust["source"]["head"], "selected_source_sha256": sources,
        "rust": rust, "rust_receipt_sha256": digest(rust_path), "guard": guard,
        "guard_receipt_sha256": digest(candidate), "guard_commands_sha256": guard_commands,
        "engine_lock_sha256": lock_sha, "observer": observer,
        "observer_source_commit": provenance["observer_source_commit"],
        "inherited_native_build": s10.ORIGINAL_PINNED_BUILD,
        "wallet_sha256": wallet_sha, "guard_compiled_sources": sorted(path.name for path in frozen_files),
    })
    _, selected = store.select(build_id)
    need(selected["roles"]["guard"]["sha256"] == guard["binary_sha256"], "S11_FROZEN_GUARD")
    save(output / "selected.json", {"build_id": build_id, "wallet_sha256": wallet_sha,
                                     "managed_roles": selected["roles"]})
    print(build_id)


def signer_manifest(live, schema):
    root = live.root
    home = root / f"v{MANAGED}"
    key_path = home / "engine/config/priv_validator_key.json"
    return {
        "schema": schema, "source_commit": live.selection["source_commit"],
        "node_config_sha256_hex": digest(home / "node.json"),
        "authorization_sha256_hex": live.prepared["permit_sha256"],
        "signer_public_key_hex": live.nodes[MANAGED]["public_key_hex"],
        "signer_key_file_sha256_hex": digest(key_path),
        "initial_journal_sha256_hex": digest(home / "guard/journal.bin"),
        "initial_file_pv_sha256_hex": digest(home / "engine/data/priv_validator_state.json"),
        "roles": {role: live.selection["native_artifacts"][f"{field}_sha256_hex"]
                  for role, field in (("node", "node"), ("guard", "guard"),
                                      ("engine", "engine"), ("helper", "observer"))},
    }


def select_wallet_signer(live, wallet_image):
    root = live.root
    selection = signer_manifest(live, SCHEMA)
    wrong_key = live.nodes[PEERS[0]]["public_key_hex"]
    need(wrong_key != selection["signer_public_key_hex"], "S11_WRONG_KEY_PROBE_REQUIRES_DISTINCT_ROSTER")
    manifest = root / "s11-operator.json"
    save(manifest, {**selection, "signer_public_key_hex": wrong_key})
    live.owned.finite("wrong-announced-key-refused",
                      [wallet_image, root, "--refuse-installation", digest(manifest)], 30)
    # Preserve the refused bytes separately. No accepted selection or native
    # actor has yet existed in this root.
    retained = root / "refused-wrong-key-selection.json"
    need(not os.path.lexists(retained), "S11_FIRST_WRONG_KEY_PROBE_ONLY")
    manifest.rename(retained)
    artifacts.fsync_dir(root)
    save(manifest, selection)
    return selection


def public_roles(live, wallet):
    permit = read(live.root / "authorization.json")
    descriptor = read(live.root / "engine-genesis.json")["app_state"]["network_descriptor_hex"]
    descriptor = json.loads(bytes.fromhex(descriptor))
    candidate = descriptor["s01_membership"]
    originals = live.public["nodes"]
    roles = {"wallet_spending_owner": wallet, "synthetic_funding_owner": permit["owner_key_hex"],
             "membership_administrator": candidate["operator_key_hex"]}
    for index, node in enumerate(permit["nodes"]):
        roles[f"validator_{index}"] = node["comet_public_key_hex"]
    for index, node in enumerate(originals):
        roles[f"writer_{index}"] = node["financial_public_key_hex"]
        roles[f"pool_operator_{index}"] = node["operator_hex"]
    roles["entrant_writer"] = candidate["financial_key_hex"]
    need(all(re.fullmatch(r"[0-9a-f]{64}", value) for value in roles.values())
         and len(roles) == len(set(roles.values())), "S11_FRESH_DISJOINT_PUBLIC_ROLES")
    return roles


def check_native_owner_locks(home, *, held):
    for name in ("guard/owner.lock", "engine/config/priv_validator_key.json"):
        path = home / name
        fd = os.open(path, os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            info = os.fstat(fd)
            need(os.path.samestat(info, path.lstat()) and info.st_mode == 0o100600
                 and info.st_uid == os.getuid() and info.st_nlink == 1, "S11_EXACT_OWNED_LOCK_PATH")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                need(held, "S11_STOPPED_SIGNER_LOCK_NOT_RELEASED")
            else:
                need(not held, "S11_LIVE_SIGNER_LOCK_AVAILABLE_TO_COMPETITOR")
        finally:
            os.close(fd)


def check_financial_history(root, through, *, expected_payment=None):
    # The existing S01 app can put its sole retained-segment selection in a
    # block with no financial dispatch. Check its exact frame and context as
    # in the A8 retained controller and the native retained_lifetime reader.
    permit = read(root / "authorization.json")
    context = b"".join(bytes.fromhex(permit[key]) for key in (
        "network_id_hex", "config_hash_hex", "proof_profile_id_hex",
        "genesis_hash_hex", "engine_genesis_sha256_hex",
    ))
    segments, payments = [], []
    for height in range(1, through + 1):
        block = read(root / f"history/block-{height}.json")["result"]["block"]
        transactions = block["data"]["txs"]
        if not transactions:
            continue
        entries = []
        for tx in transactions:
            raw = base64.b64decode(tx, validate=True)
            need(len(raw) >= 4 and int.from_bytes(raw[:4], "little") == len(raw) - 4,
                 "MALFORMED_FINANCIAL_HISTORY_ENTRY")
            receipt = s01.journey.receipt_fields(raw[4:]) if expected_payment is not None else None
            if receipt and receipt[1] and receipt[2] and hashlib.sha256(receipt[0]).hexdigest() == expected_payment:
                payments.append(height)
            else:
                entries.append(raw)
        if not entries:
            continue
        need(len(entries) == 1 and height % 20 == 19, "UNEXPECTED_FINANCIAL_HISTORY_ENTRY")
        raw = entries[0]
        header = block["header"]
        need(len(raw) == 388 and raw[4:12] == b"CECRSG01" and raw[44:204] == context
             and int.from_bytes(raw[204:212], "little") == (height + 1) // 20
             and int.from_bytes(raw[244:252], "little") == height + 1
             and int.from_bytes(raw[252:260], "little") == height - 1
             and raw[260:292] == bytes.fromhex(header["app_hash"])
             and raw[292:324] == bytes.fromhex(header["last_block_id"]["hash"]),
             "S11_UNEXPECTED_RETAINED_SEGMENT_FRAME")
        segments.append({"height": height, "sha256": hashlib.sha256(raw).hexdigest()})
    result = {"through_height": through, "retained_segment_selections": segments,
              "financial_operations": len(payments)}
    if expected_payment is not None:
        need(len(payments) == 1, "EXACT_ORIGINAL_FINANCIAL_ENTRY_COUNT")
        result["included_payment_height"] = payments[0]
    return result


def checked_stop(receipt, live, wallet, current, *, earlier_sequence=0, signed_height=None,
                 financial_duties_clear=True):
    root = live.root
    home = root / f"v{MANAGED}"
    endpoints = s10.endpoints_for(live.nodes[MANAGED])
    s10.expect_endpoints_closed(endpoints)
    check_native_owner_locks(home, held=False)
    continuity = home / "writer/identity/cec-continuity.bin"
    stop = receipt["last_stop"]
    rows, raw = a8.b01.s11.journal(home / "guard/journal.bin")
    state = read(home / "engine/data/priv_validator_state.json")
    commits = [(row, json.loads(bytes.fromhex(row["data"]["native_state_hex"])))
               for row in rows if row["kind"] == "COMMIT"]
    journal_sha = hashlib.sha256(raw).hexdigest()
    need(receipt["state"] == "stopped" and receipt["current"] is None
         and all(stop[name] is True for name in ("financial_drained", "native_exited", "application_joined",
                                                "endpoints_closed", "locks_released"))
         and stop["financial_duties_clear"] is financial_duties_clear
         and stop["final_durable_sequence"] >= stop["drain_durable_sequence"]
         and commits and commits[-1][1] == state
         and stop["private_height"] == max(int(native["height"]) for _, native in commits) == int(state["height"])
         and stop["private_journal_sequence"] == len(rows)
         and bytes(stop["private_journal_sha256"]).hex() == journal_sha
         and not s10.child_pids(wallet.pid), "S11_STOPPED_ORIGINAL_FILEPV_JOURNAL_JOIN")
    observed_seq = current["journal_sequence"]
    need(0 < observed_seq <= len(rows), "S11_OBSERVATION_SEQUENCE_OUTSIDE_STOPPED_ORIGINAL")
    observed_tip = rows[observed_seq]["previous"] if observed_seq < len(rows) else raw[-32:].hex()
    observed_state = next(native for row, native in reversed(commits) if row["sequence"] <= observed_seq)
    need(current["journal_tip_sha256"] == observed_tip
         and (current["height"], current["round"], current["step"]) ==
         (int(observed_state["height"]), observed_state["round"], observed_state["step"]),
         "S11_LIVE_HRS_AND_JOURNAL_TIP_MATCH_STOPPED_ORIGINAL")
    selected_address = hashlib.sha256(bytes.fromhex(current["public_key_hex"])).hexdigest()[:40].upper()
    # A genuine quorum can omit one validator. Look for one actual precommit
    # from the managed key in the already independently verified prefix.
    for candidate_height in range(10, 0, -1) if signed_height is None else (signed_height,):
        commit = read(root / f"history/commit-{candidate_height}.json")["result"]["signed_header"]["commit"]
        matches = [signature for signature in commit["signatures"]
                   if signature["block_id_flag"] == 2 and signature["validator_address"] == selected_address]
        if matches:
            signed_height = candidate_height
            break
    need(len(matches) == 1, "S11_SELECTED_PRECOMMIT_ABSENT")
    signature = base64.b64decode(matches[0]["signature"], validate=True)
    durable = [row["sequence"] for row, native in commits
               if row["sequence"] > earlier_sequence
               and rows[row["data"]["intent_sequence"] - 1]["kind"] == "PREPARE"
               and row["data"]["intent_sequence"] > earlier_sequence
               and int(native["height"]) == signed_height
               and native["round"] == int(commit["round"]) and native["step"] == 3
               and base64.b64decode(native["signature"], validate=True) == signature]
    need(len(durable) == 1, "S11_PUBLIC_PRECOMMIT_MATCHES_ONE_DURABLE_PRIVATE_INTENT")
    return {"native": {
                "highest_private_height": int(state["height"]), "round": state["round"], "step": state["step"],
                "journal_sequence": len(rows), "journal_bytes": len(raw), "journal_sha256": journal_sha,
                "custody_sha256": digest(home / "engine/config/priv_validator_key.json"),
                "config_sha256": digest(home / "engine/config/config.toml"),
                "state_sha256": digest(home / "engine/data/priv_validator_state.json"),
            },
            "signed_precommit": {"height": signed_height, "journal_sequence": durable[0],
                                 "signature_sha256": hashlib.sha256(signature).hexdigest()},
            "financial_bytes": continuity.stat().st_size,
            "financial_sha256": digest(continuity),
            "financial_key_sha256": digest(home / "writer/identity/cec-signing-key.bin")}


def stage_stopped_copy(live):
    # Deliberately copy private data only after Stop, into a private sibling
    # without executable installation or wallet authority. The original is
    # preserved and the copy never reaches an engine or guard process.
    root = live.root
    copy = root.with_name(root.name + "-stopped-copy")
    a8.b07.private_directory(copy)
    for name in ("bin", "profile", "history", f"v{MANAGED}/writer/db", f"v{MANAGED}/writer/identity"):
        (copy / name).mkdir(mode=0o700, parents=True, exist_ok=True)
    files = ("s11-operator.json", "authorization.json", f"v{MANAGED}/node.json",
             f"v{MANAGED}/engine/config/genesis.json", f"v{MANAGED}/engine/config/config.toml",
             f"v{MANAGED}/engine/config/cec-native-authority.json",
             f"v{MANAGED}/engine/config/priv_validator_key.json",
             f"v{MANAGED}/engine/data/priv_validator_state.json")
    for name in files:
        target = copy / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(root / name, target)
    original_guard = root / f"v{MANAGED}/guard"
    copied_guard = copy / f"v{MANAGED}/guard"
    a8.b07.private_directory(copied_guard)
    for source in original_guard.iterdir():
        info = source.lstat()
        need(info.st_uid == os.getuid() and info.st_mode == 0o100600,
             "S11_STOPPED_COPY_ONLY_REGULAR_PRIVATE_GUARD_FILES")
        shutil.copyfile(source, copied_guard / source.name)
    for name in (*files, f"v{MANAGED}/guard/journal.bin", f"v{MANAGED}/guard/owner.lock"):
        need((copy / name).stat().st_mode == 0o100600 and digest(root / name) == digest(copy / name),
             "S11_EXACT_INERT_PRIVATE_COPY_BYTES")
    need(not any((copy / "bin").iterdir()), "S11_COPIED_CUSTODY_HAS_NO_EXECUTABLE")
    return copy


def exercise(live, wallet, selection):
    root, output = live.root, live.output
    home = root / f"v{MANAGED}"
    endpoints = s10.endpoints_for(live.nodes[MANAGED])
    actors = [*live.apps.values(), *live.engines.values(), wallet]
    roles = (*PEERS, MANAGED)

    def marker(name, budget=90, finishing=False):
        path = output / name

        def published():
            if path.is_file():
                return path
            need(wallet.poll() is None, "S11_WALLET_EXITED_BEFORE_" + name)
            return None

        return read(live.wait(published, name, budget, [] if finishing else actors))

    def check_no_effect():
        s10.expect_endpoints_closed(endpoints)
        need(not s10.child_pids(wallet.pid)
             and not os.path.lexists(home / "s10-operator.used")
             and not any(home.glob("s10-node-*")) and not any(home.glob("s10-guard-*"))
             and digest(home / "guard/journal.bin") == selection["initial_journal_sha256_hex"]
             and digest(home / "engine/data/priv_validator_state.json") == selection["initial_file_pv_sha256_hex"],
             "S11_PASSIVE_WALLET_CHANGED_NATIVE_CUSTODY_OR_SPAWNED_ACTOR")

    def checked_current(name):
        receipt = marker(name)
        current = receipt["current"]
        published_ms = (output / name).stat().st_mtime_ns // 1_000_000
        need(receipt["state"] == "signing_ready"
             and receipt["public_key_hex"] == current["public_key_hex"] == selection["signer_public_key_hex"]
             and receipt["enrolled_profile_hex"] == s01.PROFILE
             and current["source"] == "owned-native-guard"
             and 0 <= published_ms - current["sampled_unix_ms"] <= current["fresh_for_ms"],
             "S11_FRESH_CURRENT_SELECTED_SIGNER_FACTS")
        return receipt, current

    default = marker("wallet-default.json")
    check_no_effect()
    need(default["state"] == "not_enrolled", "S11_DEFAULT_NOT_ENROLLED")
    save(output / "public-role-check.json", public_roles(live, default["wallet_owner_hex"]))
    save(output / "default-ready.json", {"selected_endpoints_closed": len(endpoints), "children": 0})
    enabled = marker("wallet-enabled.json")
    check_no_effect()
    need(enabled["state"] == "enabled", "S11_APPROVED_ENABLE_NO_START")
    save(output / "start-ready.json", {"selected_endpoints_closed": len(endpoints), "children": 0})

    # Open and Enable finish offline. Give all four startup paths the same
    # opportunity to reach the first block rather than advancing the peers
    # during protected enrollment and native preflight.
    live.launch(PEERS)
    actors.extend((*live.apps.values(), *live.engines.values()))
    marker("wallet-started.json", 210)
    first = live.wait(lambda: s10.managed_processes(root, wallet), "S11_ORIGINAL_OWNED_ACTORS", 30, actors)
    check_native_owner_locks(home, held=True)
    for label, height in (("first_block", 1), ("one_epoch", 5), ("two_epochs", 10)):
        live.wait(lambda: live.tip(roles) >= height, f"S11_{label}", 150, actors)
        observed = s10.observe_signed(live, height)
        verified = s10.verify_history(live, height, f"verify-{label}", wallet)
        live.mark(label, **observed, verification_sha256=verified)
    save(output / "basic-ready.json", {"height": 10, "processes": first, "native_owner_lock_collision": True})
    first_status, first_current = checked_current("wallet-first-signing.json")
    stopped = checked_stop(marker("wallet-stopped.json"), live, wallet, first_current)
    need(stopped["native"]["custody_sha256"] == selection["signer_key_file_sha256_hex"],
         "S11_STOPPED_SAME_SELECTED_KEY")
    stopped_height = stopped["native"]["highest_private_height"]
    successor = max(live.tip(PEERS), stopped_height) + 1
    live.wait(lambda: live.tip(PEERS) >= successor, "S11_PEERS_AFTER_STOP", 75, actors)
    proof = s10.observe_signed(live, successor, present=False)
    need(proof is not None, "S11_SELECTED_KEY_SIGNED_WHILE_STOPPED")
    retained = live.tip(PEERS)
    s10.capture_history(live, retained, wallet)
    copy = stage_stopped_copy(live)
    save(output / "history-ready.json", {"stopped": stopped, "survivor": proof, "copy": str(copy)})

    marker("wallet-resumed.json", 210)
    reopened = live.wait(lambda: s10.managed_processes(root, wallet), "S11_REOPENED_OWNED_ACTORS", 30, actors)
    check_native_owner_locks(home, held=True)
    need(all(reopened[role]["kernel_start_clock_ticks"] > previous["kernel_start_clock_ticks"]
             for role, previous in first.items()), "S11_REOPEN_REUSED_OLD_PROCESSES")
    height = successor + 1

    def resumed_signature():
        nonlocal height
        for checked in range(height, live.tip(roles) + 1):
            proof = s10.observe_signed(live, checked, present=True)
            if proof:
                return proof
            height = checked + 1
        return None

    proof = live.wait(resumed_signature, "S11_GENUINE_RESUMED_SIGNER", 105, actors)
    verified = s10.verify_history(live, proof["height"], "verify-reopened-original", wallet)
    save(output / "resume-ready.json", {"resumed": proof, "verification_sha256": verified, "processes": reopened})
    resumed_status, resumed_current = checked_current("wallet-resumed-signing.json")
    need(resumed_current["incarnation"] != first_current["incarnation"]
         and resumed_current["owner_generation"] > first_current["owner_generation"], "S11_EXACT_REOPEN_STATUS")
    final = checked_stop(marker("wallet-final-stopped.json"), live, wallet, resumed_current,
                         earlier_sequence=stopped["native"]["journal_sequence"], signed_height=proof["height"])
    native, before = final["native"], stopped["native"]
    need(native["highest_private_height"] >= proof["height"] > stopped_height
         and native["custody_sha256"] == before["custody_sha256"]
         and native["config_sha256"] == before["config_sha256"]
         and final["financial_key_sha256"] == stopped["financial_key_sha256"], "S11_ORIGINAL_NOT_CONTINUED")
    for path, size, expected in (
        ("guard/journal.bin", before["journal_bytes"], before["journal_sha256"]),
        ("writer/identity/cec-continuity.bin", stopped["financial_bytes"], stopped["financial_sha256"]),
    ):
        need(s01.journey.prefix_hash(root / f"v{MANAGED}" / path, size) == expected, "S11_ORIGINAL_PREFIX_CHANGED")
    finish = marker("wallet-finished.json", finishing=True)
    need(wallet.wait(timeout=15) == 0 and finish["locked_session_refused"] is True
         and finish["copied_selection_refused"] is True and finish["wallet_reopened"] is True
         and finish["active_imported_signer_unavailable"] is True, "S11_FINISH")
    # Comet headers commit the application state of the previous block.
    # Incremental capture keeps the original checked files immutable.
    through = max(first_current["committed_height"], resumed_current["committed_height"]) + 1
    peers = [*live.apps.values(), *live.engines.values()]
    observation_proof = verified
    if through > proof["height"]:
        live.wait(lambda: live.capture(through, 0) or True, "S11_CAPTURE_CURRENT_NATIVE_CUTS", 55, peers)
        label = "verify-current-native-observations"
        live.owned.finite(label, [root / "bin/helper", "--cec-dpos-s01-candidate", "--verify-evidence",
                                 "--genesis", root / "engine-genesis.json", "--genesis-sha256",
                                 live.prepared["genesis_sha256"], "--height", str(through),
                                 "--blocks", root / "history"], 60)
        observation_proof = digest(output / f"{label}.stdout")
    for current in (first_current, resumed_current):
        height = current["committed_height"]
        native = read(root / f"history/block-{height}.json")["result"]
        successor = read(root / f"history/block-{height + 1}.json")["result"]
        need(current["block_id_hash"] == native["block_id"]["hash"].lower()
             and current["app_hash"] == successor["block"]["header"]["app_hash"].lower(),
             "S11_STATUS_CUT_MATCHES_AUTHENTICATED_HISTORY")
    accounting = check_financial_history(root, max(through, proof["height"]))
    return {"first_status": first_status, "resumed_status": resumed_status,
            "stopped": stopped, "final": final, "resumed_signature": proof,
            "public_history_verified": [1, 5, 10, proof["height"]],
            "native_observation_closure": {"height": max(through, proof["height"]),
                                           "verification_sha256": observation_proof},
            "accounting": accounting,
            "wallet": finish}


def run(args):
    root = s01.root_path(args.name)
    output = root.with_name(root.name + "-wallet")
    need(args.min_free_bytes > 0 and args.min_free_inodes > 0
         and not any(os.path.lexists(path) for path in (root, output, root.with_name(root.name + "-stopped-copy"))),
         "S11_FRESH_RUN_AND_POSITIVE_RESOURCE_FLOORS")
    store, _, frozen = s01.load_build(args.build)
    provenance = frozen["provenance"]
    need(provenance["purpose"] == PURPOSE and provenance["rust"]["source"] == build_source.rust_inputs(),
         "S11_CURRENT_FROZEN_BUILD_REQUIRED")
    wallet_image = store.verify(provenance["wallet_sha256"])
    s01.prepare(args)
    a8.b07.private_directory(output)
    with s01.controller_lock(root):
        live = s01.Live(root, output)
        wallet = failure = None
        try:
            selection = select_wallet_signer(live, wallet_image)
            manifest = digest(root / "s11-operator.json")
            live.mark("prepared", source=live.selection["source_commit"], build_id=live.prepared["build_id"],
                      manifest_sha256=manifest, wallet_sha256=provenance["wallet_sha256"],
                      profile=live.public["profile"], block_interval_ms=12_000, epoch_blocks=5,
                      role=MANAGED, genesis_sha256=live.prepared["genesis_sha256"],
                      authorization_sha256=live.prepared["permit_sha256"],
                      genesis_possession_sha256={i: digest(root / f"genesis-pop-{i}.json")
                                                 for i in (*PEERS, MANAGED)})
            wallet = live.owned.spawn("s11-wallet-example", [wallet_image, root, output, manifest])
            need(os.path.samestat(wallet_image.stat(), Path(f"/proc/{wallet.pid}/exe").stat()),
                 "S11_RUNNING_WALLET_EXECUTABLE_IDENTITY")
            result = exercise(live, wallet, selection)
        except BaseException as error:
            failure = error
            try:
                save(output / "abort.json", {})
                if wallet is not None and wallet.poll() is None:
                    wallet.wait(timeout=285)
            except (OSError, subprocess.TimeoutExpired) as shutdown_error:
                failure.add_note(f"Wallet ordered abort: {type(shutdown_error).__name__}")
            raise
        finally:
            s10.cleanup(live, failure)
    endpoints = [endpoint for node in live.nodes for endpoint in s10.endpoints_for(node)]
    s10.expect_endpoints_closed(endpoints)
    save(output / "result.json", {"status": "PASS", "financial_operations": 0,
                                  "selected_endpoints_closed": len(endpoints), "role": MANAGED, **result})
    print(output / "result.json")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    rust = commands.add_parser("rust", help="seal Rust role inputs and build in one shared target")
    rust.add_argument("name")
    rust.add_argument("--target-dir", type=Path, required=True)
    select = commands.add_parser("freeze", help="select exact current Rust and Go inputs")
    select.add_argument("name")
    select.add_argument("--guard-candidate", type=Path, required=True)
    live = commands.add_parser("run", help="prepare fresh custody and check native signatures")
    live.add_argument("name")
    live.add_argument("--build", required=True)
    live.add_argument("--support-commit", required=True)
    live.add_argument("--min-free-bytes", type=int, default=2**30)
    live.add_argument("--min-free-inodes", type=int, default=1024)
    args = parser.parse_args()
    need(re.fullmatch(r"s11-[a-z0-9-]{1,40}", args.name), "S11_VERSIONED_NEW_NAME")
    output = CHECKOUT / ".local" / "w21-s11-builds" / args.name
    if args.command == "rust":
        rust_build(output, args.target_dir)
    elif args.command == "freeze":
        freeze(output, args.guard_candidate)
    else:
        def interrupted(_signum, _frame):
            raise InterruptedError("S11 fixture interrupted")

        signal.signal(signal.SIGTERM, interrupted)
        run(args)


if __name__ == "__main__":
    main()
