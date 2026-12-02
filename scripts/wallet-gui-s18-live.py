#!/usr/bin/env python3
"""Own one isolated installed-wallet live network and its independent peer."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
from urllib.error import HTTPError

from cec_artifacts import Store, need, read_json, write_json

sys.dont_write_bytecode = True
import wallet_gui_s20 as s20
import wallet_gui_s21 as s21
import wallet_gui_s22 as s22
import wallet_gui_s23 as s23
import wallet_gui_s25 as s25

SOURCE = Path(__file__).resolve().parents[1]
CEC = Path("/media/echo/WD4TB1/privacy_coin/cec")
ROOT = CEC / ".local/gui-s18/r1"
NATIVE = ROOT / "native"
HISTORY = ROOT / "history"
SCHEMA = "cec-wallet-gui-s18-installed-r1-fixture-v1"
BINDING = "cec-wallet-gui-s18-installed-r1-binding-v1"
AUTHORIZATION = "cec-wallet-gui-s18-installed-local-network-authorization-v1"
ROLES = {"p": "ordinary", "q": "ordinary", "r": "receive_only"}
WINDOW = 3600
HELD_TAG = b"CEC-ISOLATED-MANAGED-ADMISSION\x01"
PIN_TAG = b"CEC-ISOLATED-MANAGED-HEADER-PIN\x01"
TERM_TAG = b"CEC-ISOLATED-MANAGED-TERM-SUCCESSOR\x01"
TERM_PIN_TAG = b"CEC-ISOLATED-MANAGED-SUCCESSOR-HEADER-PIN\x01"
DISCOVERY_TAG = b"CEC-GUI-S18-RECEIVER-DISCOVERY\x01"
INITIAL_DISCOVERY_TAG = b"CEC-GUI-S18-INITIAL-RECEIVER-DISCOVERY\x01"
INITIAL_INSTALLATION_SCHEMA = "cec-isolated-linux-managed-installation-v2"
INITIAL_RECEIVER_ONLY_SOURCE = "6a7c7f52bfdce442999429be433cf5d40cfeab68"
S19_SELECTION = "cec-wallet-gui-s19-fresh-v2-fixture-v1"
S19_OBSERVE_FIRST = "cec-wallet-gui-s19-fresh-v2-fixture-v2"
S19_SELECTIONS = (S19_SELECTION, S19_OBSERVE_FIRST)
S19_BACKING = re.compile(r"gui-s19-r1-[0-9]{2}")
S19_BASE_SELECTION = "0b66c8314d44b4f12f734da0683d6c776ca05e80a6b1a5d19aa1a527a93d29d7"
S19_BASE_BUILD = "3f46b58575b40261abdb32e00ec80934c9ad239129b8bf0a5619c9fa44ac0695"
S19_SETUP_HEAD = "cb44b5d64016ee88dd4a3d63539f2f2874541855"
S19_SETUP_TREE = "ef1a25f1d933ed214e003a5728c40e01115bd85e"
S19_SETUP_INPUT_ROOT = CEC.parent / "cec_subagents/tauri-gui-s18/cec"
S19_SETUP_PINS = {
    "send_financial": "c75f3cc4e954c6e2996e936d3faa6ed76dbe8f45685e95bb466de127db169471",
    "send_financial.d": "95f419b717bed409df69b802595bf08a345631b24a813c4791b950aa7b8ed504",
    "compiler.jsonl": "de179733e327c53ec6550e89280d20fba8f89fd545d9e25e03b594dd9eb1b5b2",
}
REVIEW_STAGED = "cec-wallet-gui-s18-onward-review-staged-v1"
APPROVAL_ENABLED = "cec-wallet-gui-s18-onward-approval-enabled-v1"
S02_BUILD = "d9e155c6e6c0df5a689eef1f8dd0d537351fb1c2c8e9075abfb5f3accf0c5a99"
GUARD = CEC.parent / "cec_subagents/dpos-source/.local/engine-guard-builds/s06-fast-v3-01/evidence/candidate-lock.json"
RESOURCE = CEC.parent / "cec-support/config/resource-policy.json"
RESOURCE_SHA = "a7709a113ab3026cf28800b951026323a0cca1fb6270caa1772b7a3dc72ce695"
FILES = ("pndr-local-authorization.json", "engine-genesis.json")
STAGING = ("original", "recovery-backend", "receive-key.cipher", "change-key.cipher")
SERVICES = ("enrollment", "own-receive-enrollment", "writer-context", "own-receive-original",
            "sender-original", "original-recovery-kit", "sa/config", "sb/config")
SOCKETS = ("c.sock", "sa/m.sock", "sb/m.sock", "ra/m.sock", "rb/m.sock")
TMP_DIRS = ("w", "p", "q", "r", "runtime-captures", "public-view")
PROJECTION = Path("/tmp/s18-socket-projection")
PAID_CONTINUATION = "continuation-05"
PAID_RESTART = "continuation-06"
PAID_FRESH_RESTART = "continuation-07"
PAID_REVIEW_RESTART = "continuation-08"
PAID_RESTARTS = (PAID_RESTART, PAID_FRESH_RESTART, PAID_REVIEW_RESTART)
PAID_RUNS = (PAID_CONTINUATION, *PAID_RESTARTS)
INITIAL_PAID_SCOPES = {
    "gui-s18-r1-05": ("run05-paid-continuation-01", 43, "main/independent-funding-h43-h44-v1.log"),
    "gui-s18-r1-06": ("run06-paid-continuation-01", 44, "p-public-only-h44-h45-replay.json"),
}
INITIAL_PAID_RUNS = tuple(scope[0] for scope in INITIAL_PAID_SCOPES.values())
SETTLED_OBSERVATION = "run06-settled-observation-01"
CONTINUATIONS = ("continuation-01", "continuation-02", "continuation-03", "continuation-04",
                 *PAID_RUNS, *INITIAL_PAID_RUNS, SETTLED_OBSERVATION)
ADMISSION_FILES = ("history-trust", "runtime.json", "live-authorization.json", "signature")
s13 = __import__("wallet-w21-w27-s13")
s07 = __import__("wallet-w16-w20-s07")
s13_setup = __import__("wallet-gui-s13-network")
owner_file = s13_setup.owner_file
publish = s13_setup.publish
canonical = s13_setup.canonical_json


def digest(path):
    return s13_setup.BASE.sha(path)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=SOURCE, text=True).strip()


def file_pin(path):
    return {"path": str(path), "sha256_hex": digest(path)}


def build_roles(store, rows, directory, names, *, fixture=False, historic_source=None, compiled_test_inputs=None):
    found = {}
    for name, role in names.items():
        raw = rows.read_bytes()
        artifacts = [row for row in map(json.loads, raw.splitlines()) if row["reason"] == "compiler-artifact"]
        matching = [row for row in artifacts if row["target"]["name"] == name and row.get("executable")]
        need(len(matching) == 1, f"S18_COMPILER_ROLE {role}")
        need(not matching[0]["profile"]["test"], f"S18_ORDINARY_COMPILER_ARTIFACT {role}")
        for row in artifacts:
            if "local-fault-tests" in row["features"]:
                need(fixture and row["target"]["name"] == "cec_node" and row["target"]["kind"] == ["lib"],
                     f"S18_FAULT_FEATURE_SEPARATION {role}")
        image = directory / name
        depfile = directory / (name + ".d")
        if not image.exists():
            image = Path(matching[0]["executable"])
            depfile = image.with_suffix(".d")
        else:
            # A frozen build role must match the compiler-selected .d, including
            # standalone worker source that Cargo can otherwise report fresh.
            need(depfile.is_file(), f"S18_ROLE_DEPS {role}")
        need(image.resolve(strict=True) == image and image.stat().st_mode & 0o100,
             f"S18_COMPILER_EXECUTABLE {role}")
        dep_time = depfile.stat().st_mtime_ns
        dependencies = shlex.split(depfile.read_text().split(": ", 1)[1].splitlines()[0])
        inputs = {}
        input_root = S19_SETUP_INPUT_ROOT if historic_source else SOURCE
        for value in dependencies:
            path = Path(os.path.normpath(value)) if historic_source else Path(value).resolve(strict=True)
            if path.is_relative_to(input_root) and not path.is_relative_to(input_root / "target"):
                relative = str(path.relative_to(input_root))
                if historic_source:
                    inputs[relative] = digest(SOURCE / relative)
                    need(inputs[relative] == git_file_digest(historic_source, relative),
                         f"S19_SETUP_COMPILER_INPUT {relative}")
                elif relative in (compiled_test_inputs or {}):
                    inputs[relative] = compiled_test_inputs[relative]
                else:
                    need(path.stat().st_mtime_ns <= dep_time, f"S18_INPUT_CHANGED_AFTER_BUILD {role} {path.name}")
                    inputs[relative] = digest(path)
        need(inputs, f"S18_SELECTED_SOURCE_INPUTS {role}")
        sha = store.import_file(image) if store is not None else digest(image)
        if role in ("node", "wallet", "coordinator", "archive", "setup"):
            # Existing scope routing is compiled into the actual consuming image.
            selected = store.object(sha) if store is not None else image
            with selected.open("rb") as binary:
                import mmap
                with mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as data:
                    need(data.find(os.fsencode(ROOT)) >= 0, f"S18_NEW_ROOT_IN_EXECUTABLE {role}")
        found[role] = {
            "binary_sha256": sha, "compiler_sha256": hashlib.sha256(raw).hexdigest(),
            "depfile_sha256": digest(depfile), "inputs": inputs, "artifact": matching[0],
        }
    return found


def git_file_digest(head, path):
    raw = subprocess.check_output(["git", "show", f"{head}:{path}"], cwd=SOURCE)
    return hashlib.sha256(raw).hexdigest()


def retain_provider_role(store, selection, selected_sha256):
    retained, build, old_store = select_build(selection, selected_sha256, retained=True)
    role = build["provenance"]["frozen_roles"]["coordinator"]
    expected = retained["workers"]["coordinator"]
    original = retained["source"]["head"]
    for path, value in role["inputs"].items():
        prior = subprocess.check_output(["git", "show", f"{original}:{path}"], cwd=SOURCE)
        need(hashlib.sha256(prior).hexdigest() == value, "S18_EXACT_HISTORIC_PROVIDER_COMPILER_INPUT")
    changes = sorted(path for path, value in role["inputs"].items() if digest(SOURCE / path) != value)
    reviewed_receiver_paths = [f"experiments/pndr-mailbox/src/bin/s17_coordinator/{name}"
                               for name in ("delivery.rs", "mod.rs")]
    need(old_store.root == store.root and expected == retained["workers"]["provider"]
         and role["binary_sha256"] == expected["sha256_hex"]
         and changes == reviewed_receiver_paths
         and git("merge-base", INITIAL_RECEIVER_ONLY_SOURCE, "HEAD") == INITIAL_RECEIVER_ONLY_SOURCE
         and not git("diff", "--name-only", INITIAL_RECEIVER_ONLY_SOURCE, "HEAD", "--", *changes),
         "S18_RETAINED_DAEMON_WITH_ONLY_SCOPED_DISCOVERY_SOURCE_SUCCESSOR")
    return {**role, "retained_daemon_source": retained["source"], "retained_build": retained["artifact_build"],
            "retained_selection_sha256": selected_sha256, "discovery_only_source": INITIAL_RECEIVER_ONLY_SOURCE,
            "discovery_only_inputs": changes}


def seal(args):
    store = Store(CEC / ".local/artifact-store", create=False)
    _, previous = store.select(S02_BUILD)
    previous_provenance = previous["provenance"]
    need(git("merge-base", s13.PROVIDER_BASELINE, "HEAD") == s13.PROVIDER_BASELINE, "S18_PROVIDER_BASELINE")
    provider_paths = ("admission.rs", "publication.rs", "store.rs")
    provider = {name: digest(SOURCE / "experiments/pndr-mailbox/src" / name) for name in provider_paths}
    for filename, symbol in (("store.rs", "pub fn get_batch("), ("publication.rs", "pub fn publication_get_batch(")):
        need(symbol in (SOURCE / "experiments/pndr-mailbox/src" / filename).read_text(),
             "S18_PROVIDER_AGGREGATION")
    need(digest(RESOURCE) == RESOURCE_SHA, "S18_RESOURCE_CONFIG")
    need(digest(GUARD) == previous_provenance["guard_candidate_sha256"], "S18_REVIEWED_GUARD")
    config = {"head": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
              "dirty_tree": git("status", "--porcelain", "--untracked-files=no").splitlines()}
    need(not config["dirty_tree"], "S18_SEALED_COMMITTED_SOURCE")
    lab = s13.load("gui_s18_host_lab", SOURCE / "scripts/cec-lab")
    inherited = {role: store.object(previous["roles"][role]["sha256"]) for role in ("engine", "engine_guard", "helper")}
    lab.reviewed_guard_candidate(GUARD, inherited["engine_guard"],
                                 SOURCE / "artifacts/abci-engine-lock.json", dpos_s06=True)
    native = build_roles(store, args.native_receipt, args.native, {
        "cec-node": "node", "cec-wallet": "wallet", "cec-lab": "generator",
        "pndr-archive-verifier": "verifier",
    })
    helpers = build_roles(store, args.helpers / "s17-archive-owner.compiler.jsonl", args.helpers,
                          {"s17-archive-owner": "archive"})
    need(bool(args.retained_provider) == bool(args.retained_provider_sha256)
         and (not args.retained_provider or args.initial_receiver), "S18_EXACT_RETAINED_PROVIDER_ROLE_REQUEST")
    if args.retained_provider:
        helpers["coordinator"] = retain_provider_role(store, args.retained_provider, args.retained_provider_sha256)
    else:
        helpers.update(build_roles(store, args.helpers / "s17-coordinator.compiler.jsonl", args.helpers,
                                   {"s17-coordinator": "coordinator"}))
    helpers.update(build_roles(store, args.setup_receipt, args.setup, {"send_financial": "setup"}, fixture=True))
    if args.initial_receiver:
        helpers.update(build_roles(store, args.initial_receiver / "s17-coordinator.compiler.jsonl", args.initial_receiver,
                                   {"s17-coordinator": "initial_receiver"}))
    all_roles = native | helpers
    def pin(role):
        sha = all_roles[role]["binary_sha256"]
        return {"path": str(store.object(sha)), "sha256_hex": sha}
    workers = {role: previous_provenance["workers"][role] for role in ("contact", "envelope", "seal")}
    # These three workers consume public contact/envelope formats and have no
    # root admission role. The selected source and package locks must match.
    for path in ("crates/cec-crypto", "crates/cec-nam", "experiments/pndr-private/Cargo.lock"):
        need(not git("diff", "--name-only", previous_provenance["source"]["head"], "--", path),
             f"S18_INHERITED_WORKER_INPUT {path}")
    for row in workers.values():
        need(store.verify(row["sha256_hex"]) == Path(row["path"]), "S18_RETAINED_WORKER_PIN")
    workers |= {role: pin(role) for role in ("archive", "coordinator", "verifier")}
    workers["provider"] = workers["coordinator"]
    build_roles_map = inherited | {role: Path(pin(role)["path"]) for role in ("node", "wallet", "generator")}
    build_roles_map |= {name: SOURCE / "scripts" / filename for name, filename in (
        ("driver", "cec-lab"), ("artifact_helper", "cec_artifacts.py"))}
    build = store.publish_build(build_roles_map, {
        "purpose": "S18 ordinary installed live account and independently authenticated peer",
        "source": config, "providers": provider, "provider_baseline": s13.PROVIDER_BASELINE,
        "frozen_roles": all_roles, "inherited_build": S02_BUILD,
        "inherited_roles": [*inherited, "contact", "envelope", "seal"],
        "guard_candidate_sha256": digest(GUARD), "resource_policy_sha256": RESOURCE_SHA,
    })
    selection = {
        "schema": SCHEMA, "fixture": str(ROOT), "funded_seconds": WINDOW,
        "source": config, "script_sha256": digest(Path(__file__)),
        "workers": workers, "history_helper": file_pin(inherited["helper"]),
        "executable": pin("setup"), "wallet": pin("wallet"), "artifact_export": str(store.root),
        "artifact_build": build, "guard_candidate": str(GUARD),
    }
    if args.initial_receiver:
        receiver = pin("initial_receiver")
        need(receiver["sha256_hex"] != workers["coordinator"]["sha256_hex"]
             and not Path(receiver["path"]).stat().st_mode & 0o222, "S18_SEPARATE_IMMUTABLE_INITIAL_RECEIVER_WORKER")
        selection.update(installation_schema=INITIAL_INSTALLATION_SCHEMA, initial_receiver_worker=receiver)
    write_json(args.output, selection)
    print(digest(args.output), flush=True)


def seal_s19(args):
    output = args.output.resolve()
    need(output.parent == SOURCE / ".local/s19-selections" and not os.path.lexists(output),
         "S19_NEW_OWNED_SELECTION")
    retained, build, _ = select_build(args.retained_selection, S19_BASE_SELECTION, retained=True)
    need(retained["artifact_build"] == S19_BASE_BUILD
         and retained["installation_schema"] == INITIAL_INSTALLATION_SCHEMA
         and retained["artifact_export"] == str(CEC / ".local/artifact-store"), "S19_IMMUTABLE_ROLE_CATALOG")
    provenance = build["provenance"]
    need(digest(RESOURCE) == RESOURCE_SHA == provenance["resource_policy_sha256"]
         and digest(GUARD) == provenance["guard_candidate_sha256"], "S19_REVIEWED_GUARD_AND_RESOURCES")
    need(git("merge-base", s13.PROVIDER_BASELINE, "HEAD") == s13.PROVIDER_BASELINE
         and git("merge-base", S19_SETUP_HEAD, "HEAD") == S19_SETUP_HEAD
         and git("rev-parse", S19_SETUP_HEAD + "^{tree}") == S19_SETUP_TREE, "S19_ROLE_SOURCE_ANCESTRY")
    delta = {f"experiments/pndr-mailbox/src/bin/s17_coordinator/{name}" for name in ("delivery.rs", "mod.rs")}
    coordinator = provenance["frozen_roles"]["coordinator"]
    daemon = coordinator["retained_daemon_source"]
    need(daemon["dirty_tree"] == [] and git("rev-parse", daemon["head"] + "^{tree}") == daemon["tree"]
         and git("merge-base", s13.PROVIDER_BASELINE, daemon["head"]) == s13.PROVIDER_BASELINE
         and git("merge-base", daemon["head"], "HEAD") == daemon["head"]
         and coordinator["discovery_only_source"] == INITIAL_RECEIVER_ONLY_SOURCE
         and set(coordinator["discovery_only_inputs"]) == delta
         and git("merge-base", INITIAL_RECEIVER_ONLY_SOURCE, "HEAD") == INITIAL_RECEIVER_ONLY_SOURCE
         and not git("diff", "--name-only", INITIAL_RECEIVER_ONLY_SOURCE, "HEAD", "--", *sorted(delta)),
         "S19_EXACT_PROVIDER_READER_SOURCE_SUCCESSION")
    for role, row in provenance["frozen_roles"].items():
        if role == "setup":
            continue
        head = daemon["head"] if role == "coordinator" else retained["source"]["head"]
        need(not row["artifact"]["profile"]["test"] and int(row["artifact"]["profile"]["opt_level"]) > 0,
             f"S19_OPTIMIZED_ROLE {role}")
        mismatches = set()
        for path, expected in row["inputs"].items():
            need(git_file_digest(head, path) == expected, f"S19_EXACT_HISTORICAL_ROLE_INPUT {role} {path}")
            if digest(SOURCE / path) != expected:
                mismatches.add(path)
        need(mismatches == (delta if role == "coordinator" else set()), f"S19_COMPATIBLE_ROLE_INPUTS {role}")
    inherited = retained["source"]["head"]
    need(not git("diff", "--name-only", inherited, "HEAD", "--", "crates/cec-crypto", "crates/cec-nam",
                 "experiments/pndr-private/Cargo.lock"), "S19_INHERITED_WORKERS_COMPATIBLE")
    for role, path in (("driver", "scripts/cec-lab"), ("artifact_helper", "scripts/cec_artifacts.py")):
        need(digest(SOURCE / path) == build["roles"][role]["sha256"], f"S19_EXACT_EXECUTION_DRIVER {role}")
    source = {"head": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"), "dirty_tree": []}
    local_store = Store(SOURCE / ".local/s19-role-store")
    if args.observe_first:
        need((args.peer_build / "send_financial").is_file()
             and (args.peer_build / "send_financial.d").is_file(), "S19_NEW_FROZEN_SETUP_ARTIFACT")
        head, tree = (args.peer_build / "source.txt").read_text().splitlines()
        need(re.fullmatch("[0-9a-f]{40}", head) and re.fullmatch("[0-9a-f]{40}", tree)
             and git("merge-base", head, "HEAD") == head and git("rev-parse", head + "^{tree}") == tree,
             "S19_EXACT_OBSERVE_FIRST_COMPILER_SOURCE")
        setup_source = {"head": head, "tree": tree}
    else:
        for file, expected in S19_SETUP_PINS.items():
            need(digest(args.peer_build / file) == expected, f"S19_EXACT_SETUP_BUILD {file}")
        setup_source = {"head": S19_SETUP_HEAD, "tree": S19_SETUP_TREE}
    setup = build_roles(local_store, args.peer_build / "compiler.jsonl", args.peer_build,
                        {"send_financial": "setup"}, fixture=True,
                        historic_source=None if args.observe_first else S19_SETUP_HEAD)["setup"]
    executable = local_store.object(setup["binary_sha256"])
    if args.observe_first:
        import mmap
        with executable.open("rb") as binary:
            with mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as data:
                # Optimized string matching can use immediate comparisons.
                # This phase's emitted diagnostic is an actual byte string.
                need(data.find(b"S19_PAYER_PHASE phase=") >= 0, "S19_PASSIVE_PAYER_PHASE_IN_EXECUTABLE")
        need(int(setup["artifact"]["profile"]["opt_level"]) > 0
             and setup["inputs"].get("crates/cec-wallet/examples/send_financial/gui_s18_installed.rs")
             == digest(SOURCE / "crates/cec-wallet/examples/send_financial/gui_s18_installed.rs"),
             "S19_CURRENT_OPTIMIZED_SETUP_COMPILER_INPUT")
        for path, expected in setup["inputs"].items():
            need(git_file_digest(setup_source["head"], path) == expected, f"S19_EXACT_SETUP_SOURCE_BYTES {path}")
    else:
        need(setup["binary_sha256"] == S19_SETUP_PINS["send_financial"] and len(setup["inputs"]) == 626,
             "S19_FROZEN_SETUP_ARTIFACT")
    selected = {**retained, "source": source, "script_sha256": digest(Path(__file__)),
                "executable": file_pin(executable),
                "qualification": {"schema": S19_OBSERVE_FIRST if args.observe_first else S19_SELECTION,
                                  "role_catalog": S19_BASE_BUILD,
                                  "historical_selection_sha256": S19_BASE_SELECTION,
                                  "catalog_source": retained["source"],
                                  "setup_source": setup_source,
                                  "setup_store": str(local_store.root), "setup_role": setup}}
    output.parent.mkdir(mode=0o700, exist_ok=True)
    write_json(output, selected)
    print(digest(output), flush=True)


def append_history(src, target, through):
    target.mkdir(mode=0o700)
    prefix, vectors, formats = [], [], set()
    for height in range(1, through + 1):
        checked = src.checkpoints[height]
        row = {"height": height, "replay": {
            "engine_block_hash_hex": checked.engine_block_hash.hex(), "state_hash_hex": checked.state_hash.hex(),
            "root_hex": checked.root.hex(), "tree_size": checked.tree_size,
        }}
        for kind in ("block", "commit"):
            name = f"{kind}-{height}.json"
            raw = owner_file(HISTORY / name, 4_194_304)
            obj = json.loads(raw)
            formats.add("cometbft_rpc_v1" if "result" in obj else "cometbft_result_v1")
            publish(target / name, raw, mode=0o400)
            row[f"{kind}_sha256"] = hashlib.sha256(raw).hexdigest()
            row[f"{kind}_bytes"] = len(raw)
        vector = HISTORY / f"validators-{height + 1}.json"
        if vector.exists():
            raw = owner_file(vector, 262_144)
            publish(target / vector.name, raw, mode=0o400)
            vectors.append({"height": height + 1, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
        prefix.append(row)
    need(len(formats) == 1, "S18_BOOTSTRAP_HISTORY_FORMAT")
    manifest = target / "manifest.json"
    publish(manifest, {"schema": "cec-retained-checkpoint-history-v3", "checkpoint_format": formats.pop(),
                       "archived_height": through, "checkpoints": prefix, "native_validators": vectors}, mode=0o400)
    return manifest


def public_key(key):
    raw = subprocess.check_output(["/usr/bin/openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
    need(len(raw) == 44 and raw.startswith(bytes.fromhex("302a300506032b6570032100")), "S18_ISSUER_ED25519")
    return raw[-32:]


def sign(key, message):
    # OpenSSL Ed25519 needs the full exact file length and cannot use a pipe.
    data = key.parent / "signing-message"
    fd = os.open(data, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(message)
        signature = subprocess.check_output(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin",
                                             "-inkey", key, "-in", data], timeout=15)
        need(len(signature) == 64, "S18_EXACT_ED25519_SIGNATURE")
        return signature
    finally:
        data.unlink()


def verify_signature(key, message, signature):
    verify_signature_bytes(key, message, owner_file(signature, 64))


def verify_signature_bytes(key, message, signature):
    need(len(signature) == 64, "S18_EXACT_ED25519_SIGNATURE")
    with (os.fdopen(os.memfd_create("s18-message", os.MFD_CLOEXEC), "w+b") as data,
          os.fdopen(os.memfd_create("s18-signature", os.MFD_CLOEXEC), "w+b") as proof):
        data.write(message)
        proof.write(signature)
        data.seek(0)
        proof.seek(0)
        checked = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-inkey", key,
                                  "-in", f"/proc/self/fd/{data.fileno()}", "-sigfile", f"/proc/self/fd/{proof.fileno()}"],
                                 timeout=15, pass_fds=(data.fileno(), proof.fileno()),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        need(checked.returncode == 0, "S18_RETAINED_ADMISSION_SIGNATURE")


def bootstrap_selection(history, selected, issuer):
    public = ROOT / "public-retained"
    public.mkdir(mode=0o700)
    for name in FILES:
        shutil.copyfile(NATIVE / name, public / name)
        (public / name).chmod(0o400)
    shutil.copytree(NATIVE / "profile", public / "profile")
    manifest = append_history(history, public / "history", 10)
    origin = int(time.time())
    for name in ("clock", "funding-origin"):
        seconds = origin.to_bytes(8, "big")
        if name == "clock":
            (ROOT / name).write_bytes(seconds)
        else:
            publish(ROOT / name, seconds)
    path = public / "installation.json"
    term_owner = installation_term_owner(selected)
    seconds = term_owner.initial_action_seconds(sys.modules[__name__], selected)
    initial = {"initial_action_seconds": seconds} if seconds != WINDOW else {}
    publish(path, {
        "schema": selected.get("installation_schema", "cec-isolated-linux-managed-installation-v1"),
        "bootstrap_permit_sha256": digest(public / "pndr-local-authorization.json"),
        "history_manifest_sha256": digest(manifest), "history_tip_hash": history.checkpoint_hash(10),
        "history_helper": selected["history_helper"], "admission_public_key": issuer.hex(),
        "clock_seconds": origin, "funded_until": origin + seconds, **initial,
    }, mode=0o400)
    return path, origin


def clock_update(origin, valid_until):
    now = int(time.time())
    need(origin <= now < valid_until, "S18_SELECTED_ORIGINAL_TERM")
    with (ROOT / "clock").open("r+b", buffering=0) as clock:
        need(os.pwrite(clock.fileno(), now.to_bytes(8, "big"), 0) == 8, "S18_CLOCK_WRITE")


def installation_term_owner(selected):
    return next((module for module in (s25, s23, s22, s21) if module.is_selected(selected)), s20)


def install_runtime(selection, permit, setup, until):
    desktop = ROOT / "desktop/source/account"
    q = ROOT / "q"
    def installed_pin(name):
        # The selected native account reads encrypted records through its
        # protected owner. Bootstrap staging comes from that same owner's
        # canonical view, so its digest must not commit the disk ciphertext.
        raw = owner_file(ROOT / "w/q" / name, 65536)
        return {"path": str(desktop / name), "sha256_hex": hashlib.sha256(raw).hexdigest()}
    recipients = {}
    for role in ("p", "r"):
        receive = file_pin(ROOT / f"w/{role}/receive-key.cipher")
        recipient = receive["sha256_hex"]
        recipients[recipient] = {
            "enrollment": file_pin(q / "routes" / recipient / "enrollment"), "key_cipher": receive,
        }
    service = {
        "archive_codec": "dpos_i5_local_v1", "current_local_plan": file_pin(ROOT / "provider-setup-plan"),
        "endpoint_root": str(q), "enrollment": file_pin(q / "enrollment"),
        "receive_enrollment": file_pin(q / "own-receive-enrollment"),
        "writer_context": file_pin(q / "writer-context"), "original": installed_pin("original"),
        "replacement_bootstrap": None, "recovery_backend": installed_pin("recovery-backend"),
        "clock": str(ROOT / "clock"), "recipients": recipients,
        "sender_key_cipher": installed_pin("change-key.cipher"),
        "discovery_original": file_pin(q / "own-receive-original"),
        "discovery_key_cipher": installed_pin("receive-key.cipher"),
        "required_until": until,
    }
    for field, role in (("archive_worker", "archive"), ("archive_verifier", "verifier"),
                        ("envelope_worker", "envelope"), ("provider_worker", "provider"),
                        ("current_discovery_worker", "provider")):
        service[field] = selection["workers"][role]
    if s25.is_selected(selection):
        service["current_discovery_worker"] = selection["initial_receiver_worker"]
    installed_public = ROOT / "public-retained"
    live_path = ROOT / "admission/live-authorization.json"
    assert live_path.is_file()
    return {
        "schema": "cec-pndr-owner-runtime-v3", "owner_root": str(desktop),
        "wallet_directory": str(desktop / "wallet"), "restored_indexed_directory": None,
        "keyring_directory": str(desktop / "keyring"), "socket": str(desktop / "actor.sock"),
        "open_mode": "published", "receive_only": False,
        "expected": {name: permit[source] for name, source in (
            ("network_hex", "network_id_hex"), ("config_hex", "config_hash_hex"),
            ("profile_hex", "proof_profile_id_hex"), ("genesis_hex", "genesis_hash_hex"))},
        "own_contact_root_hex": setup[96:128].hex(), "own_change_root_hex": setup[128:160].hex(),
        "engine_genesis": file_pin(installed_public / "engine-genesis.json"),
        "profile_directory": str(installed_public / "profile"),
        "history_helper": selection["history_helper"], "history_blocks": str(HISTORY),
        "public_pages": str(desktop / "public-pages"), "contact_history_worker": selection["workers"]["contact"],
        "seal_worker": selection["workers"]["seal"], "escrow_worker": None, "services": service,
        "release": {"mode": "local", "authorization": file_pin(live_path),
                    "api_address": permit["nodes"][0]["api_address"], "maximum_response_bytes": 1048576,
                    "timeout_ms": 30000},
        "requests": None, "startup_timeout_seconds": 300, "proof_timeout_seconds": 1800,
        "seal_timeout_ms": 120000, "history_target": None,
    }


def provider_projection(backing):
    source, target = backing / "q", backing / "public-view/q"
    relative = list(SERVICES)
    paths = {}
    for role in ("p", "r"):
        raw = owner_file(backing / f"w/{role}/receive-key.cipher", 65536)
        pin = hashlib.sha256(raw).hexdigest()
        relative.append(f"routes/{pin}/enrollment")
        paths[backing / f"public-view/w/{role}/receive-key.cipher"] = raw
    for name in relative:
        paths[target / name] = owner_file(source / name, 32768)
    return paths


def stable_publish(path, raw):
    if not os.path.lexists(path):
        publish(path, raw)
    need(owner_file(path, len(raw)) == raw and stat.S_IMODE(path.stat().st_mode) == 0o600,
         "S18_RETAINED_IMMUTABLE_ADMISSION_OR_PROJECTION")


def private_inode(path, kind):
    info = path.lstat()
    need(kind(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
         "S18_PRIVATE_PROVIDER_PROJECTION_NODE")
    return info.st_dev, info.st_ino


def project_provider():
    for dest, raw in provider_projection(ROOT).items():
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        stable_publish(dest, raw)
    for name in ("q", "public-view/q"):
        need(private_inode(PROJECTION / name, stat.S_ISDIR) == private_inode(ROOT / name, stat.S_ISDIR),
             "S18_SAME_PRIVATE_PROVIDER_PROJECTION_MOUNT")
    for name in SOCKETS:
        selected = PROJECTION / "q" / name
        expected = private_inode(ROOT / "q" / name, stat.S_ISSOCK)
        need(private_inode(selected, stat.S_ISSOCK) == expected, "S18_EXACT_SOCKET_ORIGIN")
        dest = PROJECTION / "public-view/q" / name
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not os.path.lexists(dest):
            os.link(selected, dest, follow_symlinks=False)
        need(private_inode(ROOT / "public-view/q" / name, stat.S_ISSOCK) == expected,
             "S18_EXACT_PROJECTED_SOCKET_INODE")


def publish_admission(history, selected, path, issuer, origin, setup, confirmation, *, tick):
    admit = ROOT / "admission"
    term_owner = installation_term_owner(selected)
    selected_origin, initial_until = term_owner.initial_installation(sys.modules[__name__], selected, path)
    need(selected_origin == origin, "S18_EXACT_INSTALLATION_FUNDING_ORIGIN")
    permit = read_json(NATIVE / "pndr-local-authorization.json")
    require_setup_context = b"".join(bytes.fromhex(permit[name]) for name in
        ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex"))
    original = owner_file(ROOT / "w/q/original", 160)
    setup_pin = bytes.fromhex(digest(path))
    q = permit["pndr_binding"]["owners"][1]
    need(len(setup) == 160 and setup[:32] == setup_pin and len(original) == 160
         and setup[32:64] not in [bytes.fromhex(owner["owner_key_hex"]) for owner in permit["pndr_binding"]["owners"]]
         and setup[64:96] == hashlib.sha256(original).digest() and original[:128] == require_setup_context
         and any(setup[96:128]) and any(setup[128:160]) and setup[96:128] != setup[128:160]
         and q["owner_root"] == str(ROOT / "desktop/source/account")
         and q["endpoint_root"] == str(ROOT / "q"), "S18_EXACT_ORIGINAL_ENROLLMENT")
    q["owner_key_hex"] = setup[32:64].hex()
    local_permit = canonical(permit)
    stable_publish(admit / "live-authorization.json", local_permit)
    profile = read_json(ROOT / "public-retained/profile/initialization-trust.json")
    retained = canonical({
        "schema": s25.HISTORY_SCHEMA if s25.is_selected(selected) else "cec-pndr-original-dpos-s06-history-source-v3",
        "history": {
            "schema": "cec-pndr-original-current-history-source-v2",
            "profile": s25.PROFILE if s25.is_selected(selected) else "dpos-s06-local-v3",
            "source": {"schema": "cec-pndr-original-history-source-v1",
                       "engine_genesis_sha256_hex": permit["engine_genesis_sha256_hex"],
                       "address": permit["nodes"][0]["api_address"]},
            "genesis_artifact_hex": permit["genesis_artifact_hex"],
            "proof_hex": profile["proof"], "policy_hex": profile["policy"],
            "descriptor_hex": profile["descriptor"],
            "local_authorization_b64": base64.b64encode(local_permit).decode(),
        },
        "history_helper_path": selected["history_helper"]["path"],
        "history_helper_sha256_hex": selected["history_helper"]["sha256_hex"],
        "binding": permit["pndr_binding"],
    })
    project_provider()
    runtime = canonical(install_runtime(selected, permit, setup, initial_until))
    message = HELD_TAG + setup[:96] + hashlib.sha256(retained).digest() + hashlib.sha256(runtime).digest()
    stable_publish(admit / "runtime.json", runtime)
    stable_publish(admit / "history-trust", retained)
    if read_json(path)["schema"] == INITIAL_INSTALLATION_SCHEMA:
        publish_initial_discovery(selected["initial_receiver_worker"], setup, issuer, message,
                                  hashlib.sha256(runtime).digest(), confirmation.parent, tick,
                                  s25.is_selected(selected))
    # Setup starts by looking for this last file. All its companion bytes
    # and scoped service mounts must already be visible by that point.
    signature = admit / "signature"
    if os.path.lexists(signature):
        verify_signature(issuer, message, signature)
    else:
        stable_publish(signature, sign(issuer, message))
    facts = {
        "setup_sha256": hashlib.sha256(setup).hexdigest(), "original_sha256": setup[64:96].hex(),
        "history_sha256": hashlib.sha256(retained).hexdigest(),
        "runtime_sha256": hashlib.sha256(runtime).hexdigest(),
        "permit_sha256": hashlib.sha256(local_permit).hexdigest(),
        "selection_sha256": setup_pin.hex(), "owner": setup[32:64].hex(),
    }
    if initial_until - origin != WINDOW:
        facts.update(initial_action_seconds=initial_until - origin, initial_valid_until=initial_until)
    if os.path.lexists(confirmation):
        old = json.loads(owner_file(confirmation, 16384))
        height = old.pop("authenticated_history_height")
        need(old == facts and type(height) is int and 11 <= height <= history.last,
             "S18_RETAINED_AUTHENTICATED_Q_ADMISSION")
    else:
        publish(confirmation, {**facts, "authenticated_history_height": history.last})


def header_pin(history, issuer, installation, successor=None, *, publish_current=True):
    height = history.last
    if not history.fresh_successor(height):
        return
    history.save_pin(height)
    if not publish_current:
        # The isolated S23 issuer can withhold q's envelope while the payer
        # still selects the independently verified signed history.
        write_json(ROOT / "peer-anchor.json", height, replace=True)
        return
    raw = owner_file(NATIVE / f"independent-pin-{height}.json", 16384)
    sha = hashlib.sha256(raw).digest()
    destination = ROOT / "admission" / f"pin-{sha.hex()}.json"
    envelope = ROOT / "admission/current-pin.json"
    message = PIN_TAG + bytes.fromhex(digest(installation)) + sha
    if successor is not None:
        envelope = ROOT / "admission/successor-01-current-pin.json"
        message = TERM_PIN_TAG + bytes.fromhex(digest(installation)) + successor + sha
    if destination.exists() and envelope.exists() and read_json(envelope)["pin_b64"] == base64.b64encode(raw).decode():
        return
    signature = sign(issuer, message)
    if not destination.exists():
        publish(destination, raw, mode=0o400)
    need(owner_file(destination, 16384) == raw, "S18_EXACT_IMMUTABLE_SIGNED_PIN_INPUT")
    write_json(envelope,
               {"pin_b64": base64.b64encode(raw).decode(), "signature_hex": signature.hex()}, replace=True)
    write_json(ROOT / "peer-anchor.json", height, replace=True)


def publish_initial_discovery(observer, setup, issuer, predecessor, runtime_pin, record, tick, recovery=False):
    admit = ROOT / "admission"
    executable = Path(observer["path"])
    need(digest(executable) == observer["sha256_hex"] and not executable.stat().st_mode & 0o222,
         "S18_EXACT_IMMUTABLE_INITIAL_DISCOVERY_EXECUTABLE")
    source = ROOT / "q/receiver-endpoint-evidence-v1"
    sidecar = admit / "receiver-discovery-initial-v1.json"
    retained = sidecar.is_file()
    if not retained:
        command = "--project-gui-s25-receiver" if recovery else "--project-gui-s18-receiver"
        process = isolated_child([executable, command, source], "initial-receiver-projection", record=record)
        try:
            wait_join(process, "initial-receiver-projection", tick)
        finally:
            if process.poll() is None:
                s13_setup.shut_down(process, executable)
    evidence = owner_file(source, 131072)
    need(evidence.startswith(b"PNDRW09EV1"), "S18_EXACT_INITIAL_READ_ONLY_RECEIVING_PROJECTION")
    evidence_pin = hashlib.sha256(evidence).digest()
    worker_pin = bytes.fromhex(observer["sha256_hex"])
    selected_path = hashlib.sha256(observer["path"].encode()).digest()
    message = (INITIAL_DISCOVERY_TAG + setup[:96] + hashlib.sha256(predecessor).digest()
               + runtime_pin + evidence_pin + worker_pin + selected_path)
    facts = {
        "schema": "cec-gui-s18-receiver-discovery-initial-v1", "evidence_sha256": evidence_pin.hex(),
        "worker": observer,
    }
    if retained:
        checked = read_json(sidecar)
        signature = bytes.fromhex(checked.pop("signature_hex"))
        need(checked == facts and owner_file(admit / "receiver-endpoint-evidence-initial-v1", 131072) == evidence,
             "S18_RETAINED_SAME_INITIAL_DISCOVERY")
        verify_signature_bytes(issuer, message, signature)
    else:
        stable_publish(admit / "receiver-endpoint-evidence-initial-v1", evidence)
        stable_publish(sidecar, canonical({**facts, "signature_hex": sign(issuer, message).hex()}))


def publish_paid_continuation(retained, record, key, setup, tick):
    admit = ROOT / "admission"
    observer = retained["receiver_worker"]
    plan = retained["term_proposal"]
    history_pin = bytes.fromhex(digest(admit / "history-trust"))
    runtime_pin = bytes.fromhex(digest(admit / "runtime.json"))
    predecessor = HELD_TAG + setup[:96] + history_pin + runtime_pin
    verify_signature(key, predecessor, admit / "signature")
    need(plan["predecessor_admission_sha256"] == hashlib.sha256(predecessor).hexdigest()
         and digest(Path(observer["path"])) == observer["sha256_hex"], "S18_EXACT_RENEWAL_INPUT")
    path = ROOT / "q/receiver-endpoint-evidence-v1"
    process = isolated_child([observer["path"], "--project-gui-s18-receiver", path],
                             "receiver-projection", record=record)
    try:
        wait_join(process, "receiver-projection", tick)
    finally:
        if process.poll() is None:
            s13_setup.shut_down(process, Path(observer["path"]))
    evidence = owner_file(path, 131072)
    evidence_pin = hashlib.sha256(evidence).digest()
    need(evidence.startswith(b"PNDRW09EV1") and evidence_pin.hex() == retained["receiver_evidence_sha256"],
         "S18_EXACT_READ_ONLY_RECEIVING_PROJECTION")
    worker_pin = bytes.fromhex(observer["sha256_hex"])
    selected_path = hashlib.sha256(observer["path"].encode()).digest()
    receiver_message = DISCOVERY_TAG + setup[:96] + runtime_pin + evidence_pin + worker_pin + selected_path
    stable_publish(admit / "receiver-endpoint-evidence-v1", evidence)
    discovery = canonical({
        "schema": "cec-gui-s18-receiver-discovery-v1", "evidence_sha256": evidence_pin.hex(),
        "worker": observer, "signature_hex": sign(key, receiver_message).hex(),
    })
    stable_publish(admit / "receiver-discovery-v1.json", discovery)
    proposal = canonical({**plan, "receiver_discovery_sha256": hashlib.sha256(discovery).hexdigest()})
    pin = hashlib.sha256(proposal).digest()
    stable_publish(record / "term_proposal.json", proposal)
    stable_publish(admit / "managed-successor-01.json", proposal)
    stable_publish(admit / "managed-successor-01.sig", sign(key, TERM_TAG + pin))
    return pin


def retained_paid_term(retained, key, setup):
    admit = ROOT / "admission"
    ready = retained["paid_ready"]
    observer = retained["receiver_worker"]
    history_pin = bytes.fromhex(digest(admit / "history-trust"))
    runtime_pin = bytes.fromhex(digest(admit / "runtime.json"))
    predecessor = HELD_TAG + setup[:96] + history_pin + runtime_pin
    verify_signature(key, predecessor, admit / "signature")
    proposal = owner_file(admit / "managed-successor-01.json", 16384)
    policy = json.loads(proposal)
    pin = hashlib.sha256(proposal).digest()
    discovery = owner_file(admit / "receiver-discovery-v1.json", 16384)
    choice = json.loads(discovery)
    evidence_pin = bytes.fromhex(digest(admit / "receiver-endpoint-evidence-v1"))
    need(policy == {**retained["term_proposal"], "receiver_discovery_sha256": ready["receiver_discovery_sha256"]}
         and policy["predecessor_admission_sha256"] == hashlib.sha256(predecessor).hexdigest()
         and pin.hex() == ready["term_proposal_sha256"]
         and hashlib.sha256(discovery).hexdigest() == ready["receiver_discovery_sha256"]
         and choice["worker"] == observer and evidence_pin.hex() == choice["evidence_sha256"]
         and evidence_pin.hex() == ready["receiver_evidence_sha256"]
         and digest(Path(observer["path"])) == observer["sha256_hex"]
         and not Path(observer["path"]).stat().st_mode & 0o222,
         "S18_EXACT_RETAINED_PAID_TERM_AND_READ_PROJECTION")
    signature = admit / "managed-successor-01.sig"
    need(digest(signature) == ready["term_signature_sha256"], "S18_EXACT_RETAINED_TERM_SIGNATURE")
    verify_signature(key, TERM_TAG + pin, signature)
    selected_path = hashlib.sha256(observer["path"].encode()).digest()
    message = (DISCOVERY_TAG + setup[:96] + runtime_pin + evidence_pin
               + bytes.fromhex(observer["sha256_hex"]) + selected_path)
    signature_pin = bytes.fromhex(choice["signature_hex"])
    verify_signature_bytes(key, message, signature_pin)
    for name, expected in retained["original_funding_files_sha256"].items():
        need(digest(ROOT / name) == expected, "S18_EXACT_RETAINED_PAID_HANDOFF")
    return pin


def publish_unchanged_funding(retained, successor, exchange):
    term = retained["term_proposal"]
    signed = retained["funding_signed_facts"]
    original = read_json(ROOT / "peer-receiving.json")
    need(successor["proposal_sha256"] == digest(ROOT / "admission/managed-successor-01.json")
         and successor["valid_until"] == term["valid_until"] and successor["policy_generation"] > 1
         and all(successor[name] == original[name] for name in
                 ("contact_root", "destination", "delivery_generation", "policy_commitment"))
         and successor["bundle_id"] != original["bundle_id"]
         and successor["destination"] == term["owner_p"], "S18_SAME_PROTECTED_PEER_POLICY_SUCCESSION")
    publish_funding(exchange, signed, successor, term["funding_audit_sha256"])


def publish_funding(exchange, signed, peer_receiving, audit_sha256):
    publish(ROOT / "peer-incoming-settlement.json", signed)
    publish(exchange / "funded.json", {
        "schema": "cec-wallet-gui-s18-funded-v1", "candidate": signed["candidate"],
        "height": signed["height"], "output_index": signed["output_index"],
        "principal": "50", "fee": "1", "installed_initial_atoms": "0", "onward_principal": "10", "onward_fee": "1",
        "audit_sha256": audit_sha256, "peer_receiving": peer_receiving,
    })


def provider_plan(archive):
    def blob(path):
        raw = os.fsencode(path)
        return len(raw).to_bytes(4, "big") + raw
    return (b"PNDRCURRENTD\x01\x01" + blob(ROOT) + blob(ROOT / "clock")
            + blob(archive["path"]) + bytes.fromhex(archive["sha256_hex"])
            + b"".join(blob(ROOT / "w" / role / name) for role in ROLES for name in STAGING))


def isolated_child(argv, name, *, custody=None, record=ROOT, renewal_approval=None):
    # A wallet/peer actor has access only to its own protected owner. The
    # controller alone has the installer key and the outer private run.
    command = ["/usr/bin/bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--bind", str(ROOT), str(ROOT),
               "--proc", "/proc", "--dev", "/dev", "--tmpfs", str(ROOT / "issuer"), "--tmpfs", str(PROJECTION)]
    if custody != "installed":
        command += ["--perms", "0700", "--tmpfs", str(ROOT / "desktop"),
                    "--ro-bind", "/dev/null", str(ROOT / "audit-password")]
    if ROOT == s25.ROOT:
        command += ["--perms", "0700", "--tmpfs", str(ROOT / "recovered-backing")]
    if custody not in ("peer", "peer-renewal", "peer-intake"):
        command += ["--tmpfs", str(ROOT / "custody"), "--ro-bind", "/dev/null", str(ROOT / "password")]
    if custody in ("peer-renewal", "peer-intake"):
        command += ["--ro-bind", str(ROOT / "public-view/q"), str(ROOT / "q"),
                    "--perms", "0700", "--tmpfs", str(ROOT / "w/q")]
        if custody == "peer-intake":
            route_cipher = str(ROOT / "w/q/receive-key.cipher")
            command += ["--ro-bind", route_cipher, route_cipher]
    if renewal_approval is not None:
        need(custody == "peer-renewal" and renewal_approval == ROOT / s20.RENEWAL / "peer-renewal-approved.json"
             and renewal_approval.is_file(), "S20_EXACT_PEER_APPROVAL_MOUNT")
        command += ["--ro-bind", str(renewal_approval), str(renewal_approval)]
    if custody == "installed":
        for role in ("p", "r"):
            command += ["--ro-bind", str(ROOT / f"public-view/w/{role}"), str(ROOT / f"w/{role}")]
        command += ["--tmpfs", str(ROOT / "w/q")]
    out = record / f"{name}.log"
    with out.open("xb") as log:
        return subprocess.Popen([*command, "--", *map(str, argv)], stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True, stdin=subprocess.DEVNULL, env=os.environ.copy())


def wait_join(process, name, tick):
    while process.poll() is None:
        tick()
        time.sleep(0.25)
    need(process.returncode == 0, f"S18_{name.upper().replace('-', '_')}_FAILED")


def included_height(history, candidate):
    try:
        value = history.run.public_request(history.address, {"operation": "get_payment_status",
                                                             "tx_id_hex": candidate}, timeout=10)
    except history.lab.LabError:
        return None
    if value.get("status") in ("CHECKPOINTED", "FINAL_NOT_YET_SPENDABLE"):
        return value.get("checkpoint_height")
    return None


def paid_review_stage(path, pause, term_hex, funded):
    raw = owner_file(path, 8192)
    staged = json.loads(raw)
    need(set(staged) == {"schema", "proposal_sha256", "amount_atoms", "fee_atoms", "incoming_transaction_id",
                         "native_review_sha256", "original_id", "verified_height", "review_valid_until"}
         and staged["schema"] == REVIEW_STAGED and staged["proposal_sha256"] == term_hex
         and staged["amount_atoms"] == funded["onward_principal"] == "10"
         and staged["fee_atoms"] == funded["onward_fee"] == "1"
         and staged["incoming_transaction_id"] == funded["candidate"]
         and re.fullmatch(r"[0-9a-f]{64}", staged["native_review_sha256"])
         and re.fullmatch(r"[0-9a-f]{32}", staged["original_id"])
         and type(staged["verified_height"]) is int
         and funded["height"] < staged["verified_height"] <= pause["signed_through"]
         and type(staged["review_valid_until"]) is int and int(time.time()) < staged["review_valid_until"],
         "S18_GENUINE_Q_EXACT_REVIEW_STAGED_BEFORE_NATIVE_APPROVAL")
    return staged, hashlib.sha256(raw).hexdigest()


def paid_financial_cut(handover):
    rows = handover.sample()
    if rows is None or not all(row["ready"] for row in rows):
        return None
    facts = {(row["height"], row["financial"]["completed_handovers"], row["financial"]["remaining_handovers"])
             for row in rows}
    if len(facts) != 1:
        return None
    height, used, remaining = facts.pop()
    need(used + remaining == 50 and 0 <= remaining <= 3, "S18_ORIGINAL_FINITE_HANDOVER_BUDGET")
    return height, used, remaining


def paid_native_pause(history, cut, valid_until):
    native_height, consumed, remaining = cut
    history.advance(255 if native_height == 255 else native_height - 1)
    need(history.last >= native_height - 1 and history.fresh_successor(history.last), "S18_FRESH_SIGNED_PAUSE_CUT")
    plan = NATIVE / "normalized-plan.json"
    need(digest(plan) == history.run.manifest["immutable_files_sha256"][plan.name], "S18_SELECTED_PAUSE_TRUST_LIMIT")
    trust_seconds = read_json(plan)["dpos_s06"]["trust_seconds"]
    block = read_json(HISTORY / f"block-{history.last}.json")
    timestamp = block.get("result", block)["block"]["header"]["time"]
    trust_end = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp() + trust_seconds
    node_pause = history.run.pause_native()
    need(node_pause["status"] == "NATIVE_PAUSED" and node_pause["history_preserved"]
         and node_pause["original_signing_stores_required_on_resume"], "S18_EXACT_NATIVE_SIGNERS_PAUSED")
    return {**node_pause, "observed_native_height": native_height, "signed_through": history.last,
            "signed_hash": history.checkpoint_hash(history.last), "ownership_observation_until": min(int(trust_end), valid_until),
            "completed_handovers": consumed, "remaining_handovers": remaining,
            "process_registry_sha256": digest(NATIVE / "processes.json")}


def advance_ready_paid_tip(history, height):
    try:
        history.advance(height)
    except HTTPError as error:
        if error.code not in (404, 409, 503):
            raise


def fresh_ready_review_cut(history, handover, exchange, tick):
    while not (exchange / "stop").exists():
        cut = paid_financial_cut(handover)
        if cut is not None:
            # The selected native API serves a bound, committed block and its
            # actual commit at the current ready head. Only its timestamp can
            # distinguish a newly mirrored old block from genuinely fresh data.
            advance_ready_paid_tip(history, cut[0])
            if history.fresh_successor(history.last):
                return cut
        tick()
        time.sleep(0.25)
    return None


def paid_approval_boundary(history, handover, ctl, lab, runner, record, provider,
                           term_pin, origin, valid_until, tick):
    exchange = ROOT / "exchange"
    stage = exchange / "onward-review-staged.json"
    enabled = exchange / "onward-approval-enabled.json"
    held = exchange / "held-acknowledgement.json"
    need(not any(os.path.lexists(path) for path in (stage, enabled, held)), "S18_NO_PREEXISTING_ONWARD_AUTHORITY")
    cut = fresh_ready_review_cut(history, handover, exchange, tick)
    if cut is None:
        return False
    native_height, consumed, _ = cut
    need(native_height + 2 <= 255, "S18_PAUSED_REVIEW_CUT_WITH_SETTLEMENT_HEADROOM")
    pause = {**paid_native_pause(history, cut, valid_until), "schema": "cec-wallet-gui-s18-paid-approval-pause-v1"}
    at = pause["signed_through"] - 1
    replay_path = ctl.invoke(lab, [history.run.binary("generator"), "__replay", NATIVE, HISTORY, at],
                             "authenticate-paused-review", 300)
    replay = read_json(replay_path)
    checked = replay["signed_state_checkpoint"]
    candidate = read_json(exchange / "funded.json")["candidate"]
    need(replay["status"] == "VERIFIED_SIGNED_FULL_REPLAY" and replay["height"] == checked["height"] == at
         and checked["signed_follow_on_height"] == pause["signed_through"]
         and checked["signed_follow_on_block_hash_hex"] == pause["signed_hash"]
         and replay["operation_count"] == 1 and replay["monetary_records_complete"]
         and len(replay["monetary_records"]) == 1 and replay["monetary_records"][0]["transaction"] == candidate,
         "S18_INDEPENDENTLY_AUTHENTICATED_PAUSED_REVIEW_CUT")
    pause["independent_replay_sha256"] = digest(replay_path)
    need(history.fresh_successor(history.last), "S18_INDEPENDENT_PAUSED_CUT_REMAINS_CURRENT")
    header_pin(history, ROOT / "issuer/key.pem", ROOT / "public-retained/installation.json", term_pin)
    write_json(record / "approval-pause.json", pause)
    while not stage.is_file():
        if (exchange / "stop").exists():
            return False
        need(provider.poll() is None and time.time() < pause["ownership_observation_until"]
             and not os.path.lexists(held), "S18_PAUSED_EXACT_REVIEW_AUTHORITY")
        clock_update(origin, valid_until)
        time.sleep(0.2)
    need(not os.path.lexists(held) and time.time() < pause["ownership_observation_until"]
         and digest(NATIVE / "processes.json") == pause["process_registry_sha256"], "S18_SIGNERS_REMAIN_PAUSED_BEFORE_Q_REVIEW")
    staged, staged_sha = paid_review_stage(stage, pause, term_pin.hex(), read_json(exchange / "funded.json"))
    resumed = record / "approval-resume"
    resumed.mkdir(mode=0o700)
    ctl.RECORD = resumed
    try:
        ctl.start_retained(lab, [sys.executable, "-B", runner, "start", "--run", NATIVE], handover)
    finally:
        ctl.RECORD = record
    startup = read_json(resumed / "native-start.log")
    need(startup["run_id"] == pause["run_id"] and digest(stage) == staged_sha,
         "S18_EXACT_GUARDED_REVIEW_RESTARTED_ORIGINAL_NATIVE")
    registry = read_json(NATIVE / "processes.json")["processes"]
    running = [row for row in registry if row["kind"] == "node" and history.run.check_process(row)]
    need({row["pid"] for row in running} == set(pause["node_pids"]), "S18_EXACT_SAME_NATIVE_NODE_PROCESSES")
    while True:
        if (exchange / "stop").exists():
            return False
        need(time.time() < staged["review_valid_until"] and provider.poll() is None
             and not os.path.lexists(held), "S18_EXACT_REVIEW_STILL_CURRENT_BEFORE_APPROVAL")
        tick()
        cut = paid_financial_cut(handover)
        if cut is not None and history.last > staged["verified_height"] and history.fresh_successor(history.last):
            break
        time.sleep(0.2)
    native_height, used, remaining = cut
    need(used >= consumed and native_height >= pause["observed_native_height"] and native_height + 2 <= 255,
         "S18_CHECKED_ORDINARY_APPROVAL_WITH_SIGNED_SUCCESSOR_HEADROOM")
    header_pin(history, ROOT / "issuer/key.pem", ROOT / "public-retained/installation.json", term_pin)
    output = {"schema": APPROVAL_ENABLED, "review_sha256": staged_sha,
              "namespace_sha256": digest(record / "namespace.json"), "signed_height": history.last,
              "original_id": staged["original_id"], "verified_height": history.last - 1}
    write_json(record / "approval-enabled-readback.json", {**output,
        "native_start_sha256": digest(resumed / "native-start.log"), "completed_handovers": used,
        "remaining_handovers": remaining, "observed_native_height": native_height,
        "signed_hash": history.checkpoint_hash(history.last),
    })
    publish(enabled, output)
    return True


def run_inside(selection, expected, retained=None, continuation=None):
    need(os.getpid() <= 3 and SOURCE == CEC and digest(selection) == expected, "S18_OWNED_NAMESPACE")
    need(Path("/proc/net/dev").read_text().count(":") == 1, "S18_LOOPBACK_ONLY")
    resources = s13.load("gui_s18_resource_policy", SOURCE / "scripts/cec_resource_policy.py")
    policy = resources.load_policy()
    envelope = resources.cpu_envelope(policy)
    need(policy["config_sha256"] == RESOURCE_SHA, "S18_RESOURCE_POLICY_PIN")
    selected = read_json(selection)
    fresh_s25 = s25.is_selected(selected)
    setup_reattach = fresh_s25 and s25.is_reattach(continuation)
    fresh_s23 = s23.is_selected(selected)
    if fresh_s25 or fresh_s23:
        resources.apply_cpu_envelope(envelope, policy)
    need((retained is None) == (continuation is None), "S18_EXACT_CONTINUATION_RECORD")
    record = ROOT if continuation is None else ROOT / continuation
    paid = continuation in PAID_RUNS
    initial_paid = continuation in INITIAL_PAID_RUNS
    settled_observation = continuation == SETTLED_OBSERVATION
    paid_restart = continuation in PAID_RESTARTS
    term_pin = None
    write_json(record / "namespace-resources.json", {
        "config_sha256": policy["config_sha256"], "effective_cpu_threads": envelope["effective_cpu_threads"],
        "online_logical_cpus": len(envelope["root_cpus"]),
        **({"applied_affinity": sorted(os.sched_getaffinity(0))} if fresh_s25 or fresh_s23 else {}),
    })
    qualification = selected.get("qualification", {}).get("schema")
    fresh_s20 = qualification == s20.SELECTION
    fresh_s21 = s21.is_selected(selected)
    fresh_s22 = s22.is_selected(selected)
    if fresh_s22 and continuation in s22.RECONCILIATIONS:
        return s22.reconcile_inside(sys.modules[__name__], selected, expected, retained, record)
    if fresh_s23 and s23.is_cold_continuation(continuation):
        return s23.resume_inside(sys.modules[__name__], selected, expected, retained, record)
    fresh_s19 = qualification in S19_SELECTIONS
    fresh_qualification = fresh_s20 or fresh_s21 or fresh_s22 or fresh_s23 or fresh_s25
    need(not (fresh_s19 or fresh_qualification) or retained is None or setup_reattach,
         "GUI_FRESH_INSTALLATION_ONLY")
    lab = s13.load("gui_s18_inner_lab", SOURCE / "scripts/cec-lab")
    ctl = s07.load_controller()
    ctl.ROOT, ctl.NATIVE, ctl.HISTORY, ctl.RECORD, ctl.PRIOR_REPLAY = ROOT, NATIVE, HISTORY, record, None
    ctl.FUNDED_SECONDS = WINDOW
    key = ROOT / "issuer/key.pem"
    issuer = public_key(key)
    primary = sys.modules[__name__]
    peer_image = selected["executable"] if fresh_s21 or fresh_s22 or fresh_s23 or fresh_s25 else s20.peer_pin(primary, selected)
    term_owner = installation_term_owner(selected)
    peer = Path(peer_image["path"])
    final_plan = ROOT / "installed-plan.json"
    if retained is None:
        ctl.invoke(lab, [peer, selection, "--phase", "identity"], "protected-peer-identities", 180)
        bare = ctl.make_plan(lab, selected, wallet=Path(selected["wallet"]["path"]),
                             binding_schema=BINDING, runtime_roles=ROLES)
        plan = read_json(bare)
        provisional = plan["dpos_s06_binding"]["owners"][1]
        provisional["owner_root"] = str(ROOT / "desktop/source/account")
        provisional["owner_key_hex"] = issuer.hex()
        if fresh_s25:
            s25.bind_recovery(plan["dpos_s06_binding"], selected)
        ctl.save(lab, final_plan, plan)
        ctl.invoke(
            lab, [sys.executable, "-B", SOURCE / "scripts/cec-lab", "init", "--run", NATIVE,
                  "--input", final_plan, "--artifact-store", ROOT / "artifact-store",
                  "--artifact-build", selected["artifact_build"], "--engine-guard-candidate",
                  selected["guard_candidate"]], "native-init", 2400,
        )
    else:
        need(digest(record / "selection.json") == retained, "S18_CONTINUATION_SELECTION_DIGEST")
        retained = read_json(record / "selection.json")
        plan = read_json(final_plan)
        installation = ROOT / "public-retained/installation.json"
        origin, initial_until = term_owner.initial_installation(primary, selected, installation)
        valid_until = retained["term_proposal"]["valid_until"] if paid else initial_until
        need(retained["installation_sha256"] == digest(installation)
             and retained["setup_selection_sha256"] == expected
             and retained["original_setup_handoff_sha256"] == setup_snapshot(ROOT)
             and retained["provider_plan_sha256"] == digest(ROOT / "provider-setup-plan")
             and (ROOT / "provider-setup-plan").stat().st_mode & 0o777 == 0o600,
             "S18_CONTINUATION_ORIGINAL_INPUTS")
        if continuation in CONTINUATIONS[1:]:
            need(retained["original_service_sha256"] == provider_snapshot(ROOT, ROOT),
                 "S18_EXACT_RETAINED_PROVIDER_BEFORE_START")
        if continuation in CONTINUATIONS[2:]:
            prior_admission = ROOT / "installed-admission.json" if continuation == CONTINUATIONS[2] else None
            need(retained["original_q_admission_sha256"] == admission_snapshot(ROOT, ROOT, prior_admission),
                 "S18_EXACT_ORIGINAL_Q_SIGNED_ADMISSION")
            successor = retained["peer_executable"]
            peer = Path(successor["path"])
            need(peer.is_file() and digest(peer) == successor["sha256_hex"], "S18_EXACT_PEER_SUCCESSOR_IMAGE")
        if setup_reattach:
            peer = s25.verify_reattach(primary, retained, expected, record.name)
        clock_update(origin, valid_until)
    runner = NATIVE / "bin/cec-lab-driver.py"
    lab = ctl.load("gui_s18_frozen_lab", runner)
    native = lab.Run(NATIVE)
    history = ctl.History(lab, native)
    need(history.manifest["schema_version"] == AUTHORIZATION
         and history.manifest["pndr_binding"] == plan["dpos_s06_binding"]
         and history.manifest["local_profile_hex"] == ctl.LOCAL_PROFILE
         and native.manifest["resources"]["checkpoint_interval_ms"] == ctl.BLOCK_INTERVAL_MS,
         "S18_AUTHENTICATED_PROFILE_AND_MANAGED_ROUTING")
    handover = ctl.FinancialAuthority(lab, native, history.manifest)
    ready = s13.LiveReadiness("S18")
    provider = None
    active = None
    settlement_pause = None
    approval_ready = False
    exchange = ROOT / "exchange"
    driver = Path(selected["workers"]["coordinator"]["path"])
    signals = [ROOT / role / "c.sock" for role in ROLES] + [ROOT / "q" / name for name in SOCKETS[1:]]
    setup_path = ROOT / "w/q/setup-admission"
    try:
        if paid_restart:
            setup = owner_file(setup_path, 160)
            need(len(setup) == 160 and setup[:32].hex() == digest(installation)
                 and read_json(installation)["admission_public_key"] == issuer.hex(),
                 "S18_RESTART_EXACT_PREDECESSOR_INSTALLATION_AND_OWNER")
            term_pin = retained_paid_term(retained, key, setup)
            provider = isolated_child([driver, "--local-current", ROOT / "provider-setup-plan"],
                                      "provider", record=record)
            while not all(path.exists() for path in signals):
                if (exchange / "stop").exists():
                    return
                need(provider.poll() is None, "S18_PROVIDER_PRE_ADMISSION_EXIT")
                clock_update(origin, valid_until)
                time.sleep(0.25)
            need(retained["original_service_sha256"] == provider_snapshot(ROOT, ROOT),
                 "S18_RESTART_EXACT_PROJECTED_PROVIDER")
            project_provider()
            staged = record / "provider-staged-before-native.json"
            write_json(staged, {"schema": "cec-wallet-gui-s18-paid-provider-staged-v1",
                "selection_sha256": digest(record / "selection.json"),
                "term_proposal_sha256": term_pin.hex(), "retained_signed_height": history.last,
                "retained_signed_hash": history.checkpoint_hash(history.last),
                "native_process_registry_sha256": digest(NATIVE / "processes.json"),
            })
            gate = record / "start-native.json"
            while not gate.is_file():
                if (exchange / "stop").exists():
                    return
                need(provider.poll() is None, "S18_STAGED_PROVIDER_EXIT")
                clock_update(origin, valid_until)
                time.sleep(0.25)
            need(read_json(gate) == paid_start_request(record), "S18_EXACT_RESTART_NATIVE_APPROVAL")
        ctl.start_retained(lab, [sys.executable, "-B", runner, "start", "--run", NATIVE], handover)
        if retained is None:
            history.progress(handover, readiness=ready if fresh_qualification else None)
        else:
            need(native.manifest["run_id"] == retained["native_run_id"]
                 and history.last == retained["prior_signed_height"]
                 and history.checkpoint_hash(history.last) == retained["prior_signed_hash"],
                 "S18_CONTINUATION_ORIGINAL_NATIVE_RUN")
            required_height = retained["prior_signed_height"] + (1 if paid_restart else 2)
            while history.last < required_height:
                clock_update(origin, valid_until)
                handover.tick()
                height = ready(history)
                if height is not None:
                    if paid_restart:
                        advance_ready_paid_tip(history, min(height, required_height))
                    else:
                        history.advance(height - 1)
                time.sleep(0.25)
            height = history.last - 1
            replay_log = ctl.invoke(lab, [native.binary("generator"), "__replay", NATIVE, HISTORY, height],
                                    "authenticate-continuation", 300)
            replay = read_json(replay_log)
            need(replay["height"] == height and replay["native_tip_hex"] == history.checkpoint_hash(height)
                 and replay["state_hash_hex"] == history.checkpoint_state(height), "S18_SIGNED_CONTINUATION")
            if setup_reattach:
                funded_source = "funded_source_inputs" in retained
                need(replay["operation_count"] == int(funded_source) and replay["monetary_records_complete"],
                     "S25_REATTACH_SAME_SIGNED_HISTORY_AND_EFFECTS")
                if funded_source:
                    settled = read_json(ROOT / "peer-incoming-settlement.json")
                    need([(row["transaction"], row["height"]) for row in replay["monetary_records"]]
                         == [(settled["candidate"], settled["height"])], "S25_REATTACH_SAME_SIGNED_PAYER_ORIGINAL")
            if settled_observation:
                need(replay["operation_count"] == 2 and replay["monetary_records_complete"]
                     and replay["monetary_records"] == retained["settled_monetary_records"],
                     "S18_SAME_TWO_SIGNED_SETTLED_PAYMENTS_PRESERVED")
            if paid or initial_paid:
                signed = retained["funding_signed_facts"]
                need(replay["operation_count"] == 1 and replay["monetary_records_complete"]
                     and len(replay["monetary_records"]) == 1
                     and replay["monetary_records"][0]["transaction"] == signed["candidate"]
                     and replay["monetary_records"][0]["height"] == signed["height"]
                     and history.checkpoint_hash(signed["height"] + 1) == signed["signed_successor_hash"],
                     "S18_ONE_SIGNED_PAID_ORIGINAL_PRESERVED")
            ctl.save(lab, record / "signed-resume.json", {
                "height": height, "hash": history.checkpoint_hash(height),
                "successor_height": height + 1, "successor_hash": history.checkpoint_hash(height + 1),
                "replay_sha256": digest(replay_log),
            })
        while not handover.tick():
            time.sleep(0.5)
        before = history.monetary_counts()
        if setup_reattach and "funded_source_inputs" in retained:
            need(before == s07.expected_counters(1), "S25_EXACT_RETAINED_PAYER_ADMISSION")
        else:
            need(before == s07.expected_counters(0) or (paid and before == s07.expected_counters(1)),
                 "S18_CONTINUATION_INITIAL_ADMISSIONS")
        ctl.save(lab, record / "monetary-counters-before.json", before)
        if retained is None:
            need(not os.path.lexists(ROOT / "desktop/source"), "S18_INITIAL_INSTALLATION_EMPTY")
            installation, origin = bootstrap_selection(history, selected, issuer)
            _, valid_until = term_owner.initial_installation(primary, selected, installation)
        else:
            setup = owner_file(ROOT / "w/q/setup-admission", 160)
            need(setup[:32].hex() == digest(installation)
                 and read_json(installation)["admission_public_key"] == issuer.hex(),
                 "S18_CONTINUATION_ORIGINAL_ISSUER_AND_OWNER")
        if not paid:
            header_pin(history, key, installation)
        if retained is None:
            term = {} if valid_until - origin == WINDOW else {
                "initial_action_seconds": valid_until - origin, "initial_valid_until": valid_until,
                "initial_peer_executable_sha256": peer_image["sha256_hex"],
            }
            write_json(ROOT / "bringup.json", {
                "schema": "cec-wallet-gui-s18-progressive-bringup-v1",
                "selection_sha256": digest(installation), "signed_through": history.last,
                "source": selected["source"], "validator_counters_sha256": digest(ROOT / "monetary-counters-before.json"),
                "signed_bootstrap_replay_sha256": digest(ROOT / "authenticate-bringup.log"),
                **term,
            })
            print("S18 selected H1, H5, H10 and H11 signed history; ordinary install is empty", flush=True)
        else:
            print("S18 resumed original signed successor and retained q enrollment", flush=True)

        def tick():
            clock_update(origin, origin + WINDOW if fresh_s25 else valid_until)
            if paid_restart and history.last == 255:
                return
            handover.tick()
            height = ready(history)
            if height is not None:
                # The finite original signing guard makes H255 the last
                # successor usable for this paid continuation. At that cut,
                # get the already committed raw H255 instead of waiting for H256.
                target = 255 if paid_restart and height == 255 else height - 1
                history.advance(target)
                if not paid or term_pin is not None and (not paid_restart or approval_ready):
                    header_pin(history, key, installation, term_pin,
                               publish_current=not fresh_s23 or not (ROOT / s23.WITHHOLD).exists())

        def peer_job(name, *arguments, custody="peer", output=ROOT, renewal_approval=None):
            if fresh_s25:
                series = "s25"
            elif fresh_s23 and name in (s23.AUDIT_PHASE, s23.PREFLIGHT_PHASE):
                series = "s23"
            elif (fresh_s22 or fresh_s23) and name in s22.PEER_PHASES:
                series = "s22"
            elif fresh_s21 and name == "installed-expiry-audit":
                series = "s21"
            elif qualification in (S19_OBSERVE_FIRST, s20.SELECTION, s21.SELECTION) and name == "fund-installed":
                series = "s19"
            else:
                series = "s18"
            return isolated_child([peer, selection, "--phase", f"gui-{series}-{name}", *arguments],
                                  f"peer-{name}", custody=custody, record=output, renewal_approval=renewal_approval)

        if retained is None:
            active = peer_job("stage")
            wait_join(active, "stage", tick)
            active = None
        while not setup_path.exists() and not (exchange / "stop").exists():
            tick()
            time.sleep(0.25)
        if (exchange / "stop").exists():
            return
        setup = owner_file(setup_path, 160)
        need(len(setup) == 160 and setup[:32].hex() == digest(installation), "S18_SETUP_HANDOFF_SELECTION")
        if provider is None:
            provider = isolated_child([driver, "--local-current", ROOT / "provider-setup-plan"], "provider", record=record)
        while not all(path.exists() for path in signals):
            need(provider.poll() is None, "S18_PROVIDER_PRE_ADMISSION_EXIT")
            tick()
            time.sleep(0.25)
        if setup_reattach:
            need(retained["original_service_sha256"] == provider_snapshot(ROOT, ROOT)
                 and retained["original_q_admission_sha256"] == admission_snapshot(ROOT, ROOT),
                 "S25_EXACT_REOPENED_PROVIDER_AND_Q_ADMISSION")
        if continuation in CONTINUATIONS[1:]:
            need(retained["original_service_sha256"] == provider_snapshot(ROOT, ROOT),
                 "S18_EXACT_RETAINED_PROVIDER_AFTER_REOPEN")
            write_json(record / "provider-reopened.json", {
                "provider_setup_inputs_sha256": retained["original_service_sha256"]["provider-setup-inputs"],
                "selection_sha256": digest(record / "selection.json"),
            })
        admitted = (record / "current-admission.json" if continuation in CONTINUATIONS[3:]
                    else ROOT / "installed-admission.json")
        publish_admission(history, selected, installation, key, origin, setup, admitted, tick=tick)
        if continuation in CONTINUATIONS[2:]:
            prior_admission = admitted if continuation == CONTINUATIONS[2] else None
            need(retained["original_q_admission_sha256"] == admission_snapshot(ROOT, ROOT, prior_admission),
                 "S18_NO_REISSUE_OF_Q_SIGNED_ADMISSION")
        if paid:
            if paid_restart:
                term_path = ROOT / "admission/managed-successor-01.json"
                stable_publish(record / "term_proposal.json", owner_file(term_path, 16384))
            else:
                term_pin = publish_paid_continuation(retained, record, key, setup, tick)
            if not paid_restart:
                header_pin(history, key, installation, term_pin)
            proposal = retained["term_proposal"]
            admit = ROOT / "admission"
            need((admit / "successor-01-current-pin.json").is_file(), "S18_FRESH_PAID_SUCCESSOR_HEADER_PIN")
            write_json(record / "paid-renewal-ready.json", {
                "schema": "cec-wallet-gui-s18-paid-renewal-ready-v1", "term_proposal_sha256": term_pin.hex(),
                "term_signature_sha256": digest(admit / "managed-successor-01.sig"),
                "receiver_discovery_sha256": digest(admit / "receiver-discovery-v1.json"),
                "receiver_evidence_sha256": digest(admit / "receiver-endpoint-evidence-v1"),
                **{name: proposal[name] for name in ("funding_audit_sha256", "funding_observation_sha256",
                    "not_before", "valid_until", "settled_height", "settled_candidate", "successor_hash")},
            })
        write_json(record / "managed-admission-ready.json", {
            "installed_admission_sha256": digest(admitted),
            "continuation_sha256": digest(record / "selection.json"),
        })
        if fresh_s25:
            return s25.run_journey(primary, selected, expected, ctl, lab, runner, history,
                                   handover, provider, peer_job, installation, key, setup, tick, record, peer, retained)
        if fresh_s20:
            return s20.run_journey(sys.modules[__name__], selected, expected, ctl, lab, runner, history,
                                   handover, provider, peer, peer_job, installation, key, setup, tick)
        if fresh_s21:
            return s21.run_journey(sys.modules[__name__], selected, expected, ctl, lab, runner, history,
                                   handover, provider, peer, peer_job, installation, key, setup, tick)
        if fresh_s22:
            return s22.run_journey(sys.modules[__name__], selected, expected, ctl, lab, runner, history,
                                   handover, provider, peer, peer_job, installation, key, setup, tick)
        if fresh_s23:
            return s23.run_journey(sys.modules[__name__], selected, expected, ctl, lab, runner, history,
                                   handover, provider, peer, peer_job, installation, key, setup, tick)
        if settled_observation:
            request = record / "peer-intake-request.json"
            log = record / "peer-intake.log"
            while not (exchange / "stop").exists():
                need(provider.poll() is None, "S18_SETTLED_OBSERVATION_PROVIDER_EXIT")
                tick()
                if active is not None and active.poll() is not None:
                    exit_code = active.returncode
                    active = None
                    claim = ROOT / "peer-onward-intake.json"
                    joined = ROOT / "peer-intake-joined.json"
                    passed = exit_code == 0 and claim.is_file() and joined.is_file()
                    write_json(record / "peer-intake-result.json", {
                        "status": "PASS" if passed else "FAIL", "exit": exit_code,
                        "request_sha256": digest(request), "actor_log_sha256": digest(log),
                        "result_sha256": digest(claim) if claim.is_file() else None,
                        "writer_join_sha256": digest(joined) if joined.is_file() else None,
                    })
                if request.is_file() and not os.path.lexists(log):
                    need(read_json(request) == settled_intake_request(record, retained, peer)
                         and not any((ROOT / name).exists() for name in
                                     ("peer-onward-intake.json", "peer-intake-joined.json")),
                         "S18_EXACT_FRESH_SETTLED_PEER_INTAKE")
                    onward = retained["settled_monetary_records"][1]
                    active = peer_job("intake", onward["transaction"], onward["height"],
                                      custody="peer-intake", output=record)
                time.sleep(0.25)
            return
        if initial_paid:
            peer_receiving = ROOT / "peer-receiving.json"
            need(digest(peer_receiving) == retained["original_peer_receiving_sha256"]
                 and digest(ROOT / "exchange/receiving-share.bin") == retained["initial_installed_share_sha256"],
                 "S18_SAME_P_AND_Q_AUTHENTICATED_PACKAGES")
            publish_funding(exchange, retained["funding_signed_facts"], read_json(peer_receiving), retained["funding_audit_sha256"])
        if paid_restart and not paid_approval_boundary(history, handover, ctl, lab, runner, record, provider,
                                                       term_pin, origin, valid_until, tick):
            return
        approval_ready = True
        protect_request = record / "peer-protect-request.json"
        protect_log = record / "peer-protect-peer.log"
        protect_join = record / "peer-protect-result.json"
        renewal_request = record / "peer-renewal-approved.json"
        renewal_log = record / "peer-renew-peer.log"

        while not (exchange / "stop").exists():
            need(provider.poll() is None, "S18_PROVIDER_EXIT")
            if settlement_pause is None:
                tick()
            else:
                need(time.time() < settlement_pause["ownership_observation_until"], "S18_PAUSED_SETTLEMENT_TRUST_TERM")
                clock_update(origin, valid_until)
            if active and active.poll() is not None:
                result = active.returncode
                active = None
                if phase == "protect-peer":
                    ready_package = ROOT / "peer-receiving.json"
                    ok = result == 0 and ready_package.is_file()
                    write_json(protect_join, {
                        "result": "PASS" if ok else "FAIL", "exit": result,
                        "request_sha256": digest(protect_request), "owner_log_sha256": digest(protect_log),
                        "package_sha256": digest(ready_package) if ok else None,
                    })
                elif phase == "renew-peer":
                    package = ROOT / "peer-receiving-successor.json"
                    ok = result == 0 and package.is_file()
                    write_json(record / "peer-renewal-result.json", {
                        "result": "PASS" if ok else "FAIL", "exit": result,
                        "approval_sha256": digest(renewal_request), "owner_log_sha256": digest(renewal_log),
                        "package_sha256": digest(package) if ok else None,
                    })
                    if ok:
                        publish_unchanged_funding(retained, read_json(package), exchange)
                elif fresh_s19 and phase == "fund-installed":
                    need(result == 0, "S19_ORIGINAL_FUNDING_ACTOR_FAILED")
                    funding = ROOT / "peer-incoming-settlement.json"
                    observed = read_json(funding)
                    account = ROOT / "custody/p/account"
                    # The ordinary installed wallet does not see the funding
                    # handoff until the separate payer has released custody.
                    with (account / "keyring/writer.lock").open("rb") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    need(not (account / "actor.sock").exists()
                         and observed["principal"] == 50 and observed["fee"] == 1
                         and observed["signed_successor"] == observed["height"] + 1
                         and history.monetary_counts() == s07.expected_counters(1),
                         "S19_ONE_SIGNED_SETUP_PAYMENT")
                    write_json(ROOT / "s19-funding-joined.json", {
                        "funding_sha256": digest(funding), "proofs": 1, "principal_atoms": 50,
                        "fee_atoms": 1, "payer_writer_released": True,
                    })
                else:
                    need(result == 0, f"S18_{phase.upper()}_FAILED")
                if phase == "audit":
                    audit = ROOT / "s18-signed-accounting.json"
                    observed = read_json(audit)
                    onward = observed["payments"][1]
                    need(onward["candidate"] == binding["transaction_id"]
                         and observed["payments"][0]["candidate"] == incoming["candidate"],
                         "S18_WITHHELD_ORIGINAL_SIGNED_BINDING")
                    if paid_restart:
                        cut = paid_financial_cut(handover)
                        while cut is None:
                            if (exchange / "stop").exists():
                                return
                            tick()
                            cut = paid_financial_cut(handover)
                            time.sleep(0.2)
                        need(onward["signed_successor_height"] == onward["height"] + 1 <= history.last <= 255
                             and cut[0] <= 255, "S18_EXACT_SETTLED_SUCCESSOR_BEFORE_NATIVE_PAUSE")
                        counters = history.monetary_counts()
                        need(counters == s07.expected_counters(1), "S18_ONLY_ONE_ONWARD_ADMISSION_BEFORE_NATIVE_PAUSE")
                        census = record / "monetary-counters-before-settlement-pause.json"
                        ctl.save(lab, census, counters)
                        settlement_pause = {**paid_native_pause(history, cut, valid_until),
                            "schema": "cec-wallet-gui-s18-post-settlement-pause-v1",
                            "candidate": onward["candidate"], "inclusion_height": onward["height"],
                            "inclusion_successor_height": onward["signed_successor_height"],
                            "signed_audit_sha256": digest(audit), "monetary_counters_sha256": digest(census),
                        }
                        header_pin(history, key, installation, term_pin)
                        write_json(record / "post-settlement-pause.json", settlement_pause)
                    publish(exchange / "onward-observed.json", {
                        "schema": "cec-wallet-gui-s18-onward-observed-v1",
                        "original_id": binding["original_id"], "request_sha256": binding["request_sha256"],
                        "transaction_id": onward["candidate"], "height": onward["height"],
                        "successor_height": onward["signed_successor_height"], "audit_sha256": digest(audit),
                    })
                    reduced_intake = paid or initial_paid or selected.get("installation_schema") == INITIAL_INSTALLATION_SCHEMA
                    active = peer_job("intake", onward["candidate"], onward["height"],
                                      custody="peer-intake" if reduced_intake else "peer")
                    phase = "intake"
            if not active:
                if fresh_s19:
                    need(not any((exchange / name).exists() for name in
                                 ("onward-review-staged.json", "held-acknowledgement.json", "installed-audit.json")),
                         "S19_NO_INSTALLED_FINANCIAL_REQUEST")
                if paid and not paid_restart and renewal_request.exists() and not os.path.lexists(renewal_log):
                    approval = read_json(renewal_request)
                    need(approval == peer_renewal_request(record, peer, term_pin.hex()),
                         "S18_EXACT_CURRENT_PEER_RENEWAL_APPROVAL")
                    active, phase = peer_job("renew-peer", term_pin.hex(), digest(renewal_request),
                                             custody="peer-renewal", output=record), "renew-peer"
                elif not paid and not initial_paid and protect_request.exists() and not os.path.lexists(protect_log):
                    need(read_json(protect_request) == peer_protect_request(record, admitted, peer)
                         and not (ROOT / "peer-receiving.json").exists(), "S18_EXACT_PEER_PROTECT_REQUEST")
                    active, phase = peer_job("protect-peer", output=record), "protect-peer"
                elif (not paid and not initial_paid and (exchange / "receiving-share.bin").exists() and protect_join.exists()
                      and read_json(protect_join)["result"] == "PASS"
                      and not (ROOT / "peer-fund-installed.log").exists()):
                    need(not (ROOT / "peer-incoming-original.json").exists(), "S18_PEER_ORIGINAL_ALREADY_RETAINED")
                    active, phase = peer_job("fund-installed"), "fund-installed"
                elif (exchange / "held-acknowledgement.json").exists() and not (ROOT / "peer-audit.log").exists():
                    witness = read_json(exchange / "held-acknowledgement.json")
                    binding = witness["submission"]
                    need(all(re.fullmatch(r"[0-9a-f]{64}", binding[name]) for name in
                             ("transaction_id", "request_sha256"))
                         and re.fullmatch(r"[0-9a-f]{32}", binding["original_id"]),
                         "S18_HELD_ACK_EXACT_ORIGINAL")
                    if paid_restart:
                        permitted = read_json(exchange / "onward-approval-enabled.json")
                        need(permitted["original_id"] == binding["original_id"], "S18_SAME_GATED_ONWARD_ORIGINAL")
                    incoming = read_json(exchange / "funded.json")
                    height = included_height(history, binding["transaction_id"])
                    if type(height) is int and history.last > height:
                        active, phase = peer_job("audit", incoming["candidate"], binding["transaction_id"],
                                                 custody=None), "audit"
                elif (exchange / "installed-audit.json").exists() and not (ROOT / "peer-installed-audit.log").exists():
                    request = read_json(exchange / "installed-audit.json")
                    need((ROOT / "peer-onward-intake.json").exists(), "S18_PEER_MUST_JOIN_BEFORE_Q_COLD_AUDIT")
                    active, phase = peer_job("installed-audit", request["original_id"], request["request_sha256"],
                                             custody="installed"), "installed-audit"
            time.sleep(0.25)
    finally:
        if active:
            s13_setup.shut_down(active, peer)
        if provider:
            stopped = s13_setup.shut_down(provider, driver)
        else:
            stopped = None
        projected = ROOT / "public-view/q"
        for name in SOCKETS:
            alias = projected / name
            if alias.exists():
                need(stat.S_ISSOCK(alias.lstat().st_mode), "S18_SELECTED_SOCKET_TYPE")
                alias.unlink()
        if native:
            try:
                if (record / "native-start.log").exists():
                    try:
                        counters = history.monetary_counts()
                    except (OSError, lab.LabError) as error:
                        if (((fresh_s20 or fresh_s22) and (record / s20.NATIVE_STOPPED).is_file())
                                or (fresh_s21 and (record / s21.NATIVE_STOPPED).is_file())
                                or (fresh_s23 and (record / s23.NATIVE_STOPPED).is_file())):
                            pass  # The controller records its counters before the guarded stop.
                        elif settlement_pause is None:
                            raise
                        else:
                            write_json(record / "monetary-counters-after-unavailable.json", {
                                "result": "UNAVAILABLE_AFTER_MAINTAINED_NATIVE_PAUSE", "kind": type(error).__name__,
                                "retained_before_pause_sha256": settlement_pause["monetary_counters_sha256"],
                                "signed_audit_sha256": settlement_pause["signed_audit_sha256"],
                            })
                    else:
                        ctl.save(lab, record / "monetary-counters-after.json", counters)
            finally:
                try:
                    handover.stop()
                finally:
                    ctl.invoke(lab, [sys.executable, "-B", runner, "stop", "--run", NATIVE], "native-stop", 90)
            if fresh_s25 and (ROOT / "s25-native-qualified.json").is_file():
                s25.finish_stopped(primary, ctl, lab, native, history)
        retained_sockets = [str(path.relative_to(ROOT)) for role in ROLES
                            for path in (ROOT / role).rglob("*") if stat.S_ISSOCK(path.lstat().st_mode)]
        write_json(record / "joined.json", {"provider_exit": stopped, "sockets_remaining": retained_sockets,
                                           "native_stop_sha256": digest(record / "native-stop.log")})
        need(stopped in (None, 0) and not retained_sockets, "S18_PROVIDER_AND_SOCKET_CLEANUP")


def select_build(selection, expected, *, retained=False):
    need(digest(selection) == expected, "S18_SELECTION_DIGEST")
    selected = read_json(selection)
    need(selected["schema"] == SCHEMA and selected["fixture"] == str(ROOT)
         and not git("status", "--porcelain", "--untracked-files=no"), "S18_EXACT_SEALED_SOURCE")
    if retained:
        head = selected["source"]["head"]
        need(git("merge-base", head, "HEAD") == head and git("rev-parse", head + "^{tree}") == selected["source"]["tree"],
             "S18_RETAINED_SEALED_SOURCE_ANCESTOR")
    else:
        need(selected["source"]["head"] == git("rev-parse", "HEAD")
             and selected["source"]["tree"] == git("rev-parse", "HEAD^{tree}")
             and selected["script_sha256"] == digest(Path(__file__)), "S18_FRESH_SELECTION_SOURCE")
    store = Store(selected["artifact_export"], create=False)
    _, build = store.select(selected["artifact_build"])
    qualification = selected.get("qualification")
    workers = selected["workers"]
    if s25.is_selected(selected):
        need(not retained, "S25_FRESH_CONTROLLER_SELECTION")
        s25.check_selection(sys.modules[__name__], selected, build)
    elif s23.is_selected(selected) or s22.is_selected(selected) or s21.is_selected(selected):
        need(not retained, "S21_FRESH_PHASE_CONTROL_ONLY")
        installation_term_owner(selected).check_selection(sys.modules[__name__], selected, build)
        workers = {role: pin for role, pin in workers.items() if role != "verifier"}
    elif qualification and qualification["schema"] == s20.SELECTION:
        need(not retained, "S20_OWN_PHASE_CONTROL_ONLY")
        s20.check_selection(sys.modules[__name__], selected, build)
        if "archive_verifier" in qualification:
            # The S20 amendment was verified in its own immutable store.
            # The base catalog and all its other roles retain their pins.
            workers = {role: pin for role, pin in workers.items() if role != "verifier"}
    elif qualification:
        need(not retained and qualification["schema"] in S19_SELECTIONS
             and selected["artifact_build"] == qualification["role_catalog"] == S19_BASE_BUILD
             and qualification["historical_selection_sha256"] == S19_BASE_SELECTION
             and build["provenance"]["source"] == qualification["catalog_source"]
             and qualification["setup_store"] == str(SOURCE / ".local/s19-role-store"),
             "S19_EXACT_FRESH_ROLE_SELECTION")
        setup = selected["executable"]
        local = Store(qualification["setup_store"], create=False)
        need(setup["sha256_hex"] == qualification["setup_role"]["binary_sha256"]
             and str(local.verify(setup["sha256_hex"])) == setup["path"], "S19_EXACT_SETUP_EXECUTABLE_PIN")
        if qualification["schema"] == S19_OBSERVE_FIRST:
            head, tree = (qualification["setup_source"][name] for name in ("head", "tree"))
            inputs = qualification["setup_role"]["inputs"]
            need(git("merge-base", head, "HEAD") == head and git("rev-parse", head + "^{tree}") == tree
                 and not git("diff", "--name-only", head, "HEAD", "--", *sorted(inputs)),
                 "S19_EXACT_OBSERVE_FIRST_SOURCE")
        else:
            need(setup["sha256_hex"] == S19_SETUP_PINS["send_financial"], "S19_EXACT_RETAINED_SETUP_PIN")
    else:
        need(build["provenance"]["source"] == selected["source"], "S18_BUILD_SOURCE")
        setup = selected["executable"]
        need(str(store.verify(setup["sha256_hex"])) == setup["path"], "S18_EXACT_SETUP_EXECUTABLE_PIN")
    for row in (selected["wallet"], selected["history_helper"], *workers.values()):
        need(str(store.verify(row["sha256_hex"])) == row["path"], "S18_EXACT_EXECUTABLE_PIN")
    receiver = selected.get("initial_receiver_worker")
    if receiver:
        path = store.verify(receiver["sha256_hex"])
        need(str(path) == receiver["path"] and not path.stat().st_mode & 0o222
             and selected["installation_schema"] == INITIAL_INSTALLATION_SCHEMA
             and build["provenance"]["frozen_roles"]["initial_receiver"]["binary_sha256"] == receiver["sha256_hex"],
             "S18_EXACT_INITIAL_DISCOVERY_BUILD_PIN")
    return selected, build, store


def launch(args):
    selection = args.selection.resolve(strict=True)
    selected, build, artifact_source = select_build(selection, args.sha256)
    root = args.backing
    qualification = selected.get("qualification", {})
    fresh_s19 = qualification.get("schema") in S19_SELECTIONS
    fresh_s20 = qualification.get("schema") == s20.SELECTION
    fresh_s21 = s21.is_selected(selected)
    fresh_s22 = s22.is_selected(selected)
    fresh_s23 = s23.is_selected(selected)
    fresh_s25 = s25.is_selected(selected)
    backing_name = (s25.BACKING if fresh_s25 else s23.BACKING if fresh_s23 else s22.BACKING if fresh_s22 else s21.BACKING if fresh_s21 else s20.BACKING if fresh_s20 else S19_BACKING
                    if fresh_s19 else re.compile(r"gui-s18-r1-[a-z0-9-]+"))
    need(root.is_absolute() and str(root) == str(root.resolve()) and root.parent == SOURCE / ".local"
         and backing_name.fullmatch(root.name) and not os.path.lexists(root),
         "S18_FRESH_DISK_BACKING")
    if fresh_s20 or fresh_s21 or fresh_s22 or fresh_s23 or fresh_s25:
        need(root == Path(qualification["backing"]), "GUI_EXACT_SEALED_BACKING")
    virgin_v2 = (fresh_s19 or fresh_s20 or fresh_s21 or fresh_s22 or fresh_s23 or fresh_s25
                 or root.name in ("gui-s18-r1-05", "gui-s18-r1-06"))
    need(virgin_v2 == (selected.get("installation_schema") == INITIAL_INSTALLATION_SCHEMA),
         "S18_NEW_V2_INSTALLATION_HAS_DISTINCT_VIRGIN_CUSTODY")
    # tmpfs is required only for protected service inputs and original wallet.
    # Node databases and the artifact stage need the disk's emergency reserve.
    memory = Path("/dev/shm") / f"cec-{root.name}"
    need(not os.path.lexists(memory), "S18_FRESH_TMPFS_BACKING")
    root.parent.mkdir(mode=0o700, exist_ok=True)
    root.mkdir(mode=0o700)
    memory.mkdir(mode=0o700)
    main = root / "main"
    main.mkdir(mode=0o700)
    for name in ("history", "exchange"):
        (main / name).mkdir(mode=0o700)
    for name in (*TMP_DIRS, "admission", "desktop", "issuer"):
        (memory / name).mkdir(mode=0o700)
    if fresh_s25:
        for name in s25.PRIVATE_DIRECTORY_MOUNTS:
            (memory / name).mkdir(mode=0o700)
        (memory / "destination-desktop").mkdir(mode=0o700)
    for role in ROLES:
        (memory / "w" / role).mkdir(mode=0o700)
    for role in ("p", "r"):
        (memory / "public-view/w" / role).mkdir(mode=0o700, parents=True)
    (memory / "public-view/q").mkdir(mode=0o700)
    shutil.copyfile(selection, main / "selection.json")
    (main / "selection.json").chmod(0o400)
    publish(main / "audit-password", secrets.token_hex(32).encode())
    issuer = memory / "issuer/key.pem"
    subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", issuer],
                   stdout=subprocess.DEVNULL, check=True)
    publish(memory / "clock", bytes(8))
    publish(main / "provider-setup-plan", provider_plan(selected["workers"]["archive"]))
    artifact_stage = Store(main / "artifact-store")
    for row in build["roles"].values():
        object_source = artifact_source.object(row["sha256"])
        os.link(object_source, artifact_stage.object(row["sha256"]), follow_symlinks=False)
    build_id = selected["artifact_build"]
    write_json(artifact_stage.root / "builds" / (build_id + ".json"), build)
    write_json(root / "backing.json", {"memory": str(memory), "main": str(main), "selection_sha256": args.sha256})
    return launch_namespace(root, main, memory, selected, args.sha256)


def retired_namespace(receipt):
    prior = read_json(receipt)
    try:
        actual = s13_setup.proc_identity(prior["pid"])
    except FileNotFoundError:
        actual = None
    need(actual is None or (actual["boot_id"], actual["start_ticks"]) != (prior["boot_id"], prior["start_ticks"]),
         "S18_CONTINUATION_PRIOR_NAMESPACE_JOINED")


def setup_snapshot(memory):
    return {name: hashlib.sha256(owner_file(memory / "w/q" / name, 65536)).hexdigest()
            for name in ("setup-admission", *STAGING)}


def provider_snapshot(main, memory):
    pins = {name: hashlib.sha256(owner_file(main / name, 32)).hexdigest() for name in
            ("provider-setup-inputs", "service-a", "service-b", "domain-a", "domain-b", "session-a", "session-b", "session-c")}
    for role in ROLES:
        for name in (*SERVICES, "original", "ra/config", "rb/config"):
            path = Path(role) / name
            pins[str(path)] = hashlib.sha256(owner_file(memory / path, 32768)).hexdigest()
    for path, expected in provider_projection(memory).items():
        name = path.relative_to(memory)
        need(owner_file(path, len(expected)) == expected and stat.S_IMODE(path.stat().st_mode) == 0o600,
             "S18_ORIGINAL_PARTIAL_PROJECTION_MATCH")
        pins[str(name)] = hashlib.sha256(expected).hexdigest()
    pins["admission/live-authorization.json"] = hashlib.sha256(
        owner_file(memory / "admission/live-authorization.json", 65536)).hexdigest()
    return pins


def admission_snapshot(main, memory, receipt=True):
    pins = {name: hashlib.sha256(owner_file(memory / "admission" / name, 65536)).hexdigest()
            for name in ADMISSION_FILES}
    need(len(owner_file(memory / "admission/signature", 64)) == 64, "S18_EXACT_ED25519_SIGNATURE")
    if receipt is None:
        return pins
    if receipt is True:
        receipt = main / "installed-admission.json"
    pins[receipt.name] = hashlib.sha256(owner_file(receipt, 16384)).hexdigest()
    data = read_json(receipt)
    need(data["history_sha256"] == pins["history-trust"] and data["runtime_sha256"] == pins["runtime.json"]
         and data["permit_sha256"] == pins["live-authorization.json"]
         and data["setup_sha256"] == setup_snapshot(memory)["setup-admission"]
         and len(owner_file(memory / "admission/signature", 64)) == 64,
         "S18_RETIRE_OR_REOPEN_EXACT_Q_ADMISSION")
    return pins


def peer_protect_request(record, admission, peer):
    return {"schema": "cec-wallet-gui-s18-peer-protect-request-v1",
            "continuation_sha256": digest(record / "selection.json"),
            "peer_executable_sha256": digest(peer),
            "installed_admission_sha256": digest(admission)}


def peer_renewal_request(record, peer, term_pin):
    term = read_json(record / "term_proposal.json")
    ready = record / "paid-renewal-ready.json"
    need(digest(record / "term_proposal.json") == term_pin
         and read_json(ready)["term_proposal_sha256"] == term_pin
         and term["not_before"] <= int(time.time()) < term["valid_until"], "S18_EXACT_CURRENT_PEER_TERM")
    return {"schema": "cec-wallet-gui-s18-peer-renewal-approved-v1", "term_proposal_sha256": term_pin,
            "valid_until": term["valid_until"], "settled_candidate": term["settled_candidate"],
            "peer_executable_sha256": digest(peer), "ready_receipt_sha256": digest(ready)}


def resume(args):
    root = args.backing.resolve(strict=True)
    need(root.parent == SOURCE / ".local" and root.name == "gui-s18-r1-04", "S18_CONTINUATION_EXACT_OWNED_ROOT")
    maps = read_json(root / "backing.json")
    main, memory = Path(maps["main"]), Path(maps["memory"])
    need(main == root / "main" and memory == Path("/dev/shm/cec-gui-s18-r1-04"), "S18_CONTINUATION_BACKINGS")
    count = 3 if args.after_peer_probe else 2 if args.after_peer_history else int(args.after_projection)
    need((args.peer_image is not None) == (args.peer_sha256 is not None) == (count >= 2),
         "S18_EXPLICIT_PEER_SUCCESSOR_SELECTION")
    record = main / CONTINUATIONS[count]
    need(not os.path.lexists(record), "S18_FRESH_CONTINUATION_RECORD")
    warm = args.warm.resolve(strict=True)
    need(warm == root / "desktop-warm-02/journey.json" and digest(warm) == args.warm_sha256,
         "S18_CONTINUATION_ORIGINAL_PROTECT_ATTEMPT")
    warm_data = read_json(warm)
    cleanup = read_json(warm.parent / "cleanup.json")
    need(warm_data["result"] == "FAIL" and "original_protection_waited" in warm_data["checks"]
         and warm_data["closed"] == [entry["local"] for entry in warm_data["processes"]]
         and cleanup["forced"] is False and cleanup["relay_socket_removed"]
         and not (memory / "desktop/desktop.sock").exists(), "S18_CONTINUATION_PRIOR_APP_JOINED")
    prior_receipt = root / "namespace-confirmed.json"
    retired_namespace(prior_receipt)
    previous = (main / CONTINUATIONS[count - 1]) if count else main
    if count:
        retired_namespace(previous / "namespace.json")
    stop_input = previous / "native-stop.log"
    stop = read_json(stop_input)
    joined = read_json(previous / "joined.json")
    manifest = read_json(main / "native/manifest.json")
    processes_path = main / "native/processes.json"
    processes = read_json(processes_path)
    terminal_rows = processes["processes"]
    if count:
        retained_rows = read_json(previous / "prior-processes.json")["processes"]
        need(len(retained_rows) == count * 8 and terminal_rows[:count * 8] == retained_rows,
             "S18_RETAINED_PROCESS_HISTORY")
    need(stop["status"] == "STOPPED" and stop["history_preserved"] and stop["run_id"] == manifest["run_id"]
         and joined["provider_exit"] == (1 if count in (0, 3) else 0) and not joined["sockets_remaining"]
         and joined["native_stop_sha256"] == digest(stop_input)
         and processes["run_id"] == stop["run_id"]
         and len(terminal_rows) == stop["process_records"] == (count + 1) * 8
         and processes["manifest_sha256"] == digest(main / "native/manifest.json")
         and all(process["terminal"] == "STOPPED_PIDFD_EXIT_OBSERVED" for process in terminal_rows)
         and read_json(previous / "monetary-counters-before.json") == read_json(previous / "monetary-counters-after.json")
         == s07.expected_counters(0), "S18_CONTINUATION_STOPPED_ZERO_EFFECTS")
    need(not any((main / "exchange").iterdir())
         and not any(stat.S_ISSOCK(path.lstat().st_mode) for name in (*ROLES, "public-view")
                     for path in (memory / name).rglob("*")), "S18_CONTINUATION_PROVED_NO_DISPATCH")
    if count < 2:
        need(not (main / "installed-admission.json").exists()
             and all(not os.path.lexists(memory / "admission" / name) for name in
                     ("signature", "history-trust", "runtime.json")), "S18_CONTINUATION_BEFORE_Q_ADMISSION")
    selected, _, _ = select_build(main / "selection.json", maps["selection_sha256"], retained=True)
    install = main / "public-retained/installation.json"
    install_pin = digest(install)
    setup = owner_file(memory / "w/q/setup-admission", 160)
    q_original = owner_file(memory / "w/q/original", 160)
    need(len(setup) == 160 and len(q_original) == 160 and setup[:32].hex() == install_pin
         and hashlib.sha256(q_original).digest() == setup[64:96]
         and warm_data["bindings"]["selection_sha256"] == install_pin
         and warm_data["bindings"]["namespace_sha256"] == digest(prior_receipt)
         and int(time.time()) < read_json(install)["funded_until"], "S18_CONTINUATION_ORIGINAL_Q_AND_TERM")
    plan = main / "provider-setup-plan"
    metadata = plan.lstat()
    content = owner_file(plan, 16384)
    plan_pin = hashlib.sha256(content).hexdigest()
    handoff = setup_snapshot(memory)
    need(content == provider_plan(selected["workers"]["archive"]), "S18_EXACT_PROVIDER_PLAN_BYTES")
    recovery = {"old_provider_plan_mode": "0400", "new_provider_plan_mode": "0600"}
    if count:
        first = read_json(previous / "selection.json")
        signed = read_json(previous / "signed-resume.json")
        signed_block = read_json(main / f"history/block-{signed['successor_height']}.json")
        need(stat.S_IMODE(metadata.st_mode) == 0o600
             and first["native_run_id"] == manifest["run_id"] and first["provider_plan_sha256"] == plan_pin
             and first["original_setup_handoff_sha256"] == handoff
             and first["prior_namespace_sha256"] == digest(prior_receipt)
             and first["prior_warm_sha256"] == args.warm_sha256 and first["installation_sha256"] == install_pin
             and signed["replay_sha256"] == digest(previous / "authenticate-continuation.log")
             and signed["height"] > first["prior_signed_height"] and signed["successor_height"] == signed["height"] + 1
             and signed_block.get("result", signed_block)["block_id"]["hash"].lower() == signed["successor_hash"],
             "S18_EXACT_CONTINUATION_AND_RETAINED_PROVIDER")
        recovery = {
            "prior_continuation_sha256": digest(previous / "selection.json"),
            "prior_continuation_namespace_sha256": digest(previous / "namespace.json"),
            "prior_continuation_signed_sha256": digest(previous / "signed-resume.json"),
            "prior_continuation_joined_sha256": digest(previous / "joined.json"),
            "original_service_sha256": provider_snapshot(main, memory),
        }
        controller_output = (previous / "controller.log").read_bytes()
        provider_output = (previous / "provider.log").read_bytes()
        need((b"S17_MAILBOX_DRIVER FAIL 7" in provider_output if count == 3 else
              b"S17_MAILBOX_DRIVER PASS" in provider_output), "S18_EXPECTED_PROVIDER_TERMINAL")
        if count == 1:
            need(b"Invalid cross-device link" in controller_output, "S18_EXACT_PROJECTION_FAILURE")
        else:
            peer_file = args.peer_image.resolve(strict=True)
            gui_builds = SOURCE.parent / "cec-tauri/.local/s18-build"
            need(peer_file == args.peer_image and peer_file.parent.parent == gui_builds
                 and peer_file.name == "send_financial" and peer_file.stat().st_mode & 0o100
                 and digest(peer_file) == args.peer_sha256
                 and args.peer_sha256 != selected["executable"]["sha256_hex"], "S18_EXACT_PEER_SUCCESSOR_IMAGE")
            peer_failure = (main / "peer-protect-peer.log" if count == 2 else previous / "peer-protect-peer.log")
            peer_output = owner_file(peer_failure, 8192)
            need(not (main / "peer-receiving.json").exists()
                 and not (main / "custody/p/account/protection-context").exists(), "S18_PEER_NO_PROTECTED_PACKAGE")
            recovery.update({
                "prior_peer_failure_sha256": hashlib.sha256(peer_output).hexdigest(),
                "peer_executable": file_pin(peer_file),
            })
            if count == 2:
                need(b"S18_PROTECT_PEER_FAILED" in controller_output
                     and b"gui_s18_installed.rs:142:" in peer_output and b"value: Network" in peer_output
                     and not (main / "custody/p/account/history-trust").exists(), "S18_PEER_HISTORY_FAILURE")
                recovery["original_q_admission_sha256"] = admission_snapshot(main, memory)
            else:
                joined_warm = args.joined_warm.resolve(strict=True)
                warm3 = read_json(joined_warm)
                cleanup3 = read_json(joined_warm.parent / "cleanup.json")
                correction = previous / "admission-correction-v1/desktop-continuation.json"
                corrected = read_json(correction)
                current = admission_snapshot(main, memory, None)
                checks = warm3["checks"]
                need(joined_warm == root / "desktop-warm-03/journey.json" and digest(joined_warm) == args.joined_warm_sha256
                     and warm3["result"] == "FAIL" and warm3["closed"] == [p["local"] for p in warm3["processes"]]
                     and not cleanup3["forced"] and cleanup3["relay_socket_removed"]
                     and all(name in checks for name in ("setup_complete", "managed_start", "original_recovery_files"))
                     and warm3["bindings"]["selection_sha256"] == install_pin
                     and warm3["bindings"]["namespace_sha256"] == digest(previous / "namespace.json")
                     and corrected["namespace_sha256"] == digest(previous / "namespace.json")
                     and corrected["installation_sha256"] == install_pin and corrected["original_setup_admission_sha256"] == handoff["setup-admission"]
                     and corrected["corrected_runtime_sha256"] == current["runtime.json"]
                     and corrected["corrected_signature_sha256"] == current["signature"]
                     and all(first["original_q_admission_sha256"][name] == current[name]
                             for name in ("history-trust", "live-authorization.json"))
                     and (main / "custody/p/account/history-trust").is_file()
                     and b"S18_PROVIDER_EXIT" in controller_output
                     and b"gui_s18_installed.rs:153:" in peer_output and b"value: RecoveryGuarded" in peer_output
                     and not (joined_warm.parent / "receiving-share.bin").exists()
                     and (memory / "desktop/source/account/protection-ready").is_file()
                     and (memory / "desktop/source/account/change-bundle").is_file(),
                     "S18_SAME_PROTECTED_AND_JOINED_INSTALLED_OWNER")
                recovery.update({"original_q_admission_sha256": current, "prior_correction_sha256": digest(correction),
                                 "prior_namespace_sha256": digest(previous / "namespace.json"),
                                 "prior_warm_sha256": args.joined_warm_sha256})
    else:
        diagnostics = root / "provider-plan-mode-diagnostic"
        need(stat.S_IMODE(metadata.st_mode) == 0o400 and not (main / "provider-setup-inputs").exists()
             and not (memory / "admission/live-authorization.json").exists()
             and all(not any((memory / role).iterdir()) for role in ROLES)
             and owner_file(diagnostics / "exact-provider-setup-plan", 16384) == content
             and b"FAIL 1" in (diagnostics / "original-mode.log").read_bytes()
             and b"ReadOnlyFilesystem" in (diagnostics / "corrected-mode.log").read_bytes(), "S18_CAUSAL_PROVIDER_MODE_PROBE")
    height = max(int(path.stem.split("-")[1]) for path in (main / "history").glob("commit-*.json"))
    last = read_json(main / f"history/block-{height}.json")
    anchor = last.get("result", last)["block_id"]["hash"].lower()
    record.mkdir(mode=0o700)
    publish(record / "prior-processes.json", processes_path.read_bytes(), mode=0o400)
    write_json(record / "selection.json", {
        "schema": "cec-wallet-gui-s18-provider-continuation-selection-v1",
        "prior_namespace_sha256": digest(prior_receipt), "prior_warm_sha256": args.warm_sha256,
        "prior_stop_sha256": digest(stop_input), "prior_signed_height": height, "prior_signed_hash": anchor,
        "installation_sha256": install_pin, "setup_selection_sha256": maps["selection_sha256"],
        "original_setup_admission_sha256": handoff["setup-admission"],
        "original_setup_handoff_sha256": handoff,
        "native_run_id": manifest["run_id"], "provider_plan_sha256": plan_pin,
        "controller_source_sha256": digest(Path(__file__)), "controller_source": git("rev-parse", "HEAD"),
        **recovery,
    })
    if not count:
        plan.chmod(0o600)
    corrected = plan.lstat()
    need((corrected.st_dev, corrected.st_ino) == (metadata.st_dev, metadata.st_ino)
         and owner_file(plan, 16384) == content, "S18_PROVIDER_PLAN_BYTES_AND_INODE_RETAINED")
    return launch_namespace(root, main, memory, selected, maps["selection_sha256"], record=record)


def paid_continuation_inputs(main, memory, previous, warm):
    retired_namespace(previous / "namespace.json")
    stopped = read_json(previous / "native-stop.log")
    joined = read_json(previous / "joined.json")
    processes_path = main / "native/processes.json"
    processes = read_json(processes_path)
    terminal = processes["processes"]
    old = read_json(previous / "prior-processes.json")["processes"]
    receipt = read_json(warm)
    cleanup = read_json(warm.parent / "cleanup.json")
    need(joined["provider_exit"] == 0 and joined["sockets_remaining"] == []
         and joined["native_stop_sha256"] == digest(previous / "native-stop.log")
         and stopped["status"] == "STOPPED" and stopped["history_preserved"]
         and processes["run_id"] == stopped["run_id"] == read_json(main / "native/manifest.json")["run_id"]
         and processes["manifest_sha256"] == digest(main / "native/manifest.json")
         and len(terminal) == stopped["process_records"] == len(old) + 8 and terminal[:len(old)] == old
         and all(row["terminal"] == "STOPPED_PIDFD_EXIT_OBSERVED" for row in terminal)
         and read_json(previous / "monetary-counters-after.json") == s07.expected_counters(1),
         "S18_PAID_ORIGINAL_CHAIN_AND_WRITERS_JOINED")
    for app in receipt["processes"]:
        identity = app["host"]
        try:
            current = s13_setup.proc_identity(identity["pid"])
        except FileNotFoundError:
            continue
        need((current["boot_id"], current["start_ticks"]) != (identity["boot"], identity["start_ticks"]),
             "S18_PRIOR_PAID_DESKTOP_PROCESS_JOINED")
    installed = memory / "desktop/source/account"
    need(not cleanup["forced"] and cleanup["relay_socket_removed"]
         and not any(os.path.lexists(path) for path in (installed / "actor.sock", memory / "desktop/desktop.sock",
                                                       main / "custody/p/account/actor.sock"))
         and any(row["state"] == "pending" for row in receipt["checks"]["incoming_acquisitions"])
         and set(path.name for path in (main / "exchange").iterdir()) == {"receiving-share.bin"},
         "S18_JOINED_PRIOR_DISCOVERY_AND_RETAINED_RECEIVING_EXPORT")
    return processes_path


def resume_paid(args):
    root = args.backing.resolve(strict=True)
    need(root == SOURCE / ".local/gui-s18-r1-04", "S18_OWNED_PAID_ORIGINAL_ROOT")
    maps = read_json(root / "backing.json")
    main, memory = Path(maps["main"]), Path(maps["memory"])
    need(main == root / "main" and memory == Path("/dev/shm/cec-gui-s18-r1-04"), "S18_CONTINUATION_BACKINGS")
    previous, record = main / CONTINUATIONS[3], main / PAID_CONTINUATION
    need(not os.path.lexists(record), "S18_NEW_PAID_CONTINUATION")
    warm = args.warm.resolve(strict=True)
    need(warm == root / "desktop-warm-05-incoming/journey.json" and digest(warm) == args.warm_sha256,
         "S18_EXACT_PRIOR_PAID_DESKTOP")
    processes = paid_continuation_inputs(main, memory, previous, warm)
    selected, _, _ = select_build(main / "selection.json", maps["selection_sha256"], retained=True)
    prior = read_json(previous / "selection.json")
    install = main / "public-retained/installation.json"
    old_until = read_json(install)["funded_until"]
    now = int(time.time())
    horizon_path = root / "provider-horizon-v1.json"
    horizon = read_json(horizon_path)
    need(digest(horizon_path) == args.horizon_proof_sha256
         and horizon["schema"] == "cec-wallet-gui-s18-original-provider-horizon-v1"
         and set(horizon["checked"]) == {"p", "q"}
         and all(row["origin"] == read_json(install)["clock_seconds"]
                 and row["verified_through"] >= args.valid_until
                 and row["inputs_sha256"] == {name: digest(memory / role / name) for name in
                     ("original", "enrollment", "original-recovery-kit", "sa/config", "sb/config")}
                 for role, row in horizon["checked"].items())
         and old_until <= now < args.valid_until, "S18_EXACT_REQUESTED_SUCCESSOR_TERM_AND_AUTHENTICATED_HORIZON")
    setup = setup_snapshot(memory)
    current = admission_snapshot(main, memory, None)
    service_snapshot = provider_snapshot(main, memory)
    need(current == prior["original_q_admission_sha256"] and setup == prior["original_setup_handoff_sha256"]
         and service_snapshot == prior["original_service_sha256"] and digest(install) == prior["installation_sha256"]
         and read_json(warm)["bindings"]["selection_sha256"] == digest(install)
         and read_json(warm)["bindings"]["namespace_sha256"] == digest(previous / "namespace.json")
         and file_pin(main / "provider-setup-plan")["sha256_hex"] == prior["provider_plan_sha256"],
         "S18_IMMUTABLE_PAID_ACCOUNT_AND_PROVIDER_SELECTION")
    def selected_image(path, digest_hex, name):
        expected_directory = SOURCE.parent / "cec-tauri/.local/s18-build"
        need(path.resolve(strict=True) == path and path.parent.parent == expected_directory and path.name == name
             and digest(path) == digest_hex and path.stat().st_mode & 0o100, "S18_PAID_SUCCESSOR_COMPILER_IMAGE")
        return file_pin(path)
    peer = selected_image(args.peer_image, args.peer_sha256, "send_financial")
    receiver = selected_image(args.receiver_worker, args.receiver_sha256, "s17-coordinator")
    need(receiver["sha256_hex"] != selected["workers"]["provider"]["sha256_hex"], "S18_SEPARATE_DISCOVERY_ONLY_WORKER")
    projection_path = root / "offline-receiver-projection-probe-v1/projection-readback.json"
    projection = read_json(projection_path)
    need(digest(projection_path) == args.receiver_probe_sha256
         and projection["worker_sha256"] == receiver["sha256_hex"] and projection["provider_processes_started"] == 0,
         "S18_EXACT_ORIGINAL_RECEIVING_PROJECTION_PROBE")
    stopped_peer = root / "detached-peer-original-v1"
    audit_path = stopped_peer / "verified-original.json"
    obs_path = stopped_peer / "peer-incoming-stopped-observation.json"
    funding = read_json(audit_path)
    observation = read_json(obs_path)
    p_request = read_json(main / "peer-incoming-original.json")
    replay_path = previous / "independent-funding-h126-r2.log"
    replay = read_json(replay_path)
    [effect] = replay["monetary_records"]
    signed = replay["signed_state_checkpoint"]
    initial_package = digest(main / "exchange/receiving-share.bin")
    need(digest(audit_path) == args.funding_audit_sha256 and digest(obs_path) == funding["observed_sha256"]
         and digest(replay_path) == funding["replay_sha256"]
         and funding["schema"] == "cec-wallet-gui-s18-peer-original-signed-cut-v1"
         and funding["amounts"] == {"principal": 50, "fee": 1}
         and funding["ordinary_submissions"] == 1 and replay["operation_count"] == 1 and effect["fee"] == 1
         and p_request["original"] == observation["original"] and p_request["request_sha256"] == observation["request_sha256"]
         and p_request["recipient_package_sha256"] == observation["recipient_package_sha256"] == initial_package
         and observation["proof_dispatched"] and observation["initial_protection"] == "established"
         and effect["transaction"] == funding["candidate"] == observation["candidate"]
         and effect["height"] == funding["height"] == signed["height"]
         and funding["signed_successor"] == signed["signed_follow_on_height"] == effect["height"] + 1,
         "S18_EXACT_PAID_ORIGINAL_BEFORE_RUNTIME_RENEWAL")
    permit = read_json(memory / "admission/live-authorization.json")
    original_q = owner_file(memory / "w/q/setup-admission", 160)
    peer_key = permit["pndr_binding"]["owners"][0]["owner_key_hex"]
    need(permit["pndr_binding"]["owners"][1]["owner_key_hex"] == original_q[32:64].hex()
         and read_json(main / "peer-receiving.json")["destination"] == peer_key, "S18_EXACT_P_AND_Q_RENEWAL_ROLES")
    parent = HELD_TAG + original_q[:96] + bytes.fromhex(current["history-trust"] + current["runtime.json"])
    proposal = {
        "schema": "cec-isolated-linux-managed-term-successor-v1", "version": 1,
        "installation_sha256": digest(install), "predecessor_admission_sha256": hashlib.sha256(parent).hexdigest(),
        "owner_q": original_q[32:64].hex(), "original_q_sha256": original_q[64:96].hex(), "owner_p": peer_key,
        "original_p_sha256": horizon["checked"]["p"]["inputs_sha256"]["original"],
        "funding_original_id": observation["original"], "funding_request_sha256": observation["request_sha256"],
        "funding_recipient_package_sha256": initial_package, "funding_observation_sha256": digest(obs_path),
        "funding_audit_sha256": digest(audit_path), "settled_candidate": effect["transaction"],
        "settled_height": effect["height"], "settled_index": effect["index"], "settled_fee": effect["fee"],
        "successor_hash": signed["signed_follow_on_block_hash_hex"], "not_before": now, "valid_until": args.valid_until,
    }
    signed_facts = {
        "original": observation["original"], "request_sha256": observation["request_sha256"],
        "candidate": effect["transaction"], "height": effect["height"], "output_index": 0,
        "recipient_commitment": effect["outputs"][0], "change_commitment": effect["outputs"][1],
        "nullifier": effect["nullifiers"][0], "principal": observation["principal"], "fee": effect["fee"],
        "change": 1000 - observation["principal"] - effect["fee"], "initial_protection": observation["initial_protection"],
        "signed_successor": signed["signed_follow_on_height"], "signed_successor_hash": proposal["successor_hash"],
        "stopped_owner_observation_sha256": proposal["funding_observation_sha256"],
        "independent_replay_sha256": funding["replay_sha256"],
    }
    latest = max(int(path.stem.split("-")[1]) for path in (main / "history").glob("commit-*.json"))
    last = read_json(main / f"history/block-{latest}.json")
    anchor = last.get("result", last)["block_id"]["hash"].lower()
    need(latest > signed["signed_follow_on_height"], "S18_PAID_ORIGINAL_FRESHER_RETAINED_CUT")
    record.mkdir(mode=0o700)
    publish(record / "prior-processes.json", processes.read_bytes(), mode=0o400)
    write_json(record / "selection.json", {
        "schema": "cec-wallet-gui-s18-paid-continuation-selection-v1", "term_proposal": proposal,
        "funding_signed_facts": signed_facts,
        "prior_namespace_sha256": digest(previous / "namespace.json"), "prior_warm_sha256": args.warm_sha256,
        "prior_stop_sha256": digest(previous / "native-stop.log"), "prior_signed_height": latest, "prior_signed_hash": anchor,
        "native_run_id": prior["native_run_id"], "provider_plan_sha256": prior["provider_plan_sha256"],
        "installation_sha256": prior["installation_sha256"], "setup_selection_sha256": maps["selection_sha256"],
        "original_setup_admission_sha256": setup["setup-admission"], "original_setup_handoff_sha256": setup,
        "original_q_admission_sha256": current, "original_service_sha256": service_snapshot,
        "peer_executable": peer, "receiver_worker": receiver, "prior_correction_sha256": prior["prior_correction_sha256"],
        "receiver_evidence_sha256": projection["output_sha256"],
        "original_provider_horizon_sha256": args.horizon_proof_sha256,
        "controller_source_sha256": digest(Path(__file__)), "controller_source": git("rev-parse", "HEAD"),
    })
    return launch_namespace(root, main, memory, selected, maps["selection_sha256"], record=record)


def paid_restart_inputs(args, main, memory, previous, warm):
    retired_namespace(previous / "namespace.json")
    stale_retry = args.after_stale_cut
    review_retry = args.after_paused_review
    peer_previous = main / PAID_CONTINUATION
    desktop_previous = previous if review_retry else peer_previous
    retired_namespace(desktop_previous / "namespace.json")
    stop_path = previous / "native-stop.log"
    stopped = read_json(stop_path)
    joined = read_json(previous / "joined.json")
    processes = main / "native/processes.json"
    registry = read_json(processes)
    before = read_json(previous / "prior-processes.json")
    rows = registry["processes"]
    previous_rows = before["processes"]
    native = main / "native/manifest.json"
    install = main / "public-retained/installation.json"
    selection = read_json(previous / "selection.json")
    term = selection["term_proposal"]
    desktop_ready = desktop_previous / "paid-renewal-ready.json"
    ready = read_json(desktop_ready)
    need(joined == {"provider_exit": 0, "sockets_remaining": [], "native_stop_sha256": digest(stop_path)}
         and stopped["status"] == "STOPPED" and stopped["history_preserved"]
         and registry["run_id"] == stopped["run_id"] == selection["native_run_id"] == read_json(native)["run_id"]
         and registry["manifest_sha256"] == digest(native) == before["manifest_sha256"]
         and len(rows) == stopped["process_records"] == len(previous_rows) + 8 and rows[:len(previous_rows)] == previous_rows
         and all(row["terminal"] == "STOPPED_PIDFD_EXIT_OBSERVED" for row in rows)
         and all(read_json(previous / f"monetary-counters-{moment}.json") == s07.expected_counters(0)
                 for moment in ("before", "after")), "S18_PAID_RESTART_JOINED_WITHOUT_NEW_MONEY")
    receipt = read_json(warm)
    cleanup = read_json(warm.parent / "cleanup.json")
    billing = receipt["checks"]
    if review_retry:
        incoming = billing["incoming"]
        warm_import = billing["incoming_acquisitions"]
        need(receipt["failure_type"] == "AssertionError" and receipt.get("native_refusal") is None
             and {"managed_start", "historical_funding_policy", "incoming", "recipient_first_use", "owner_resources_joined"} <= billing.keys()
             and not {"onward_review_staged", "onward_approval_enabled", "approval_intent", "held_approval", "submitted_original"} & billing.keys()
             and incoming["row"]["transaction_id"] == term["settled_candidate"]
             and int(incoming["row"]["height"]) == term["settled_height"]
             and incoming["row"]["status"] == "available_at_cut" and incoming["total_available_atoms"] == 50
             and warm_import[-1]["state"] == "current" and not billing["historical_funding_policy"]["funding_copy_issued"]
             and billing["owner_resources_joined"] == {"actor_socket_absent": True, "writer_lock_released": True},
             "S18_EXACT_PRIOR_INSTALLED_ACQUISITION_AND_NO_ONWARD_APPROVAL")
    else:
        need(receipt["native_refusal"] == "stale"
             and not {"held_approval", "incoming_acquisitions", "review", "settlement"} & billing.keys(),
             "S18_PRIOR_PAID_DESKTOP_START_REFUSED")
    need(receipt["lane"] == "s18-warm" and receipt["result"] == "FAIL"
         and len(receipt["processes"]) == len(receipt["closed"]) == 2
         and not cleanup["forced"] and cleanup["relay_socket_removed"]
         and receipt["bindings"]["selection_sha256"] == digest(install) == selection["installation_sha256"]
         and receipt["bindings"]["namespace_sha256"] == digest(desktop_previous / "namespace.json")
         and receipt["bindings"]["renewal"]["ready_sha256"] == digest(desktop_ready)
         and receipt["bindings"]["renewal"]["authorization"]["proposal_sha256"] == ready["term_proposal_sha256"],
         "S18_PAID_RESTART_EXACT_JOINED_INSTALLED_CONTROL")
    for app in receipt["processes"]:
        identity = app["host"]
        try:
            current = s13_setup.proc_identity(identity["pid"])
        except FileNotFoundError:
            continue
        need((current["boot_id"], current["start_ticks"]) != (identity["boot"], identity["start_ticks"]),
             "S18_PRIOR_PAID_DESKTOP_PROCESS_JOINED")
    installed = memory / "desktop/source/account"
    exchange = main / "exchange"
    renew_join = peer_previous / "peer-renewal-result.json"
    renewed = read_json(renew_join)
    funded = read_json(exchange / "funded.json")
    original_files = {name: digest(main / name) for name in (
        "exchange/receiving-share.bin", "exchange/funded.json", "peer-receiving.json",
        "peer-receiving-successor.json", "peer-incoming-settlement.json", "peer-incoming-original.json")}
    exchange_names = {"receiving-share.bin", "funded.json"}
    if stale_retry or review_retry:
        refusal = previous / "controller.log"
        if review_retry:
            pause_path = previous / "approval-pause.json"
            pause = read_json(pause_path)
            native_tail = [row for row in rows[len(previous_rows):] if row["kind"] == "engine"]
            need(refusal.read_text().splitlines()[-1].endswith("S18_PAUSED_EXACT_REVIEW_AUTHORITY")
                 and int(time.time()) >= pause["ownership_observation_until"]
                 and pause["status"] == "NATIVE_PAUSED" and pause["history_preserved"]
                 and pause["signed_through"] == 244 and pause["completed_handovers"] == 48
                 and len(native_tail) == 4 and all(row["native_signing_state_after_stop"]["height"] == pause["signed_through"]
                                                   for row in native_tail)
                 and not any(os.path.lexists(path) for path in (previous / "approval-resume", previous / "approval-enabled-readback.json",
                                                                warm.parent / "onward-review-staged.json")),
                 "S18_ORIGINAL_PAUSE_EXPIRED_WITHOUT_APPROVAL_AND_EXACT_NATIVE_TAIL")
        else:
            need(refusal.read_text().splitlines()[-1].endswith("S18_FRESH_SIGNED_PAUSE_CUT")
                 and not any(os.path.lexists(path) for path in (previous / "approval-pause.json", previous / "launch-create.json",
                                                                warm.parent.parent / "desktop-warm-08-renewed")),
                 "S18_EXACT_STALE_MIRROR_REFUSAL_BEFORE_DESKTOP")
    else:
        exchange_names.add("stop")
        need(owner_file(exchange / "stop", 5) == b"join\n", "S18_EXACT_PRIOR_PAID_PAUSE_REQUEST")
    need(set(path.name for path in exchange.iterdir()) == exchange_names
         and not any(os.path.lexists(path) for path in (installed / "actor.sock", memory / "desktop/desktop.sock",
                                                       main / "custody/p/account/actor.sock"))
         and all(not path.is_socket() for path in memory.rglob("*"))
         and renewed == {"result": "PASS", "exit": 0, "approval_sha256": digest(peer_previous / "peer-renewal-approved.json"),
                       "owner_log_sha256": digest(peer_previous / "peer-renew-peer.log"),
                       "package_sha256": original_files["peer-receiving-successor.json"]}
         and funded["candidate"] == term["settled_candidate"] and funded["height"] == term["settled_height"]
         and funded["audit_sha256"] == term["funding_audit_sha256"]
         and funded["peer_receiving"] == read_json(main / "peer-receiving-successor.json")
         and funded["peer_receiving"]["proposal_sha256"] == ready["term_proposal_sha256"]
         and original_files["exchange/receiving-share.bin"] == term["funding_recipient_package_sha256"],
         "S18_PAID_RESTART_SAME_FUNDING_AND_JOINED_PEER_POLICY")
    if review_retry:
        report = previous / "independent-expired-reviewed-cut-v1.log"
    else:
        report = previous / ("independent-stale-pause-cut-v1.log" if stale_retry else "independent-pause-h238-h239-v1.log")
    replay = read_json(report)
    cut = replay["signed_state_checkpoint"]
    latest = max(int(path.stem.split("-")[1]) for path in (main / "history").glob("commit-*.json"))
    block = read_json(main / f"history/block-{latest}.json")
    anchor = block.get("result", block)["block_id"]["hash"].lower()
    need(digest(report) == args.pause_replay_sha256 and replay["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
         and replay["height"] == cut["height"] == latest - 1 and cut["signed_follow_on_height"] == latest
         and cut["signed_follow_on_block_hash_hex"] == anchor
         and replay["operation_count"] == 1 and replay["monetary_records_complete"]
         and len(replay["monetary_records"]) == 1 and replay["monetary_records"][0]["transaction"] == term["settled_candidate"]
         and replay["monetary_records"][0]["height"] == term["settled_height"]
         and replay["monetary_records"][0]["fee"] == term["settled_fee"], "S18_PAID_RESTART_NATIVE_SIGNED_STOPPED_CUT")
    handovers = {int(path.stem.split("-")[-1]): read_json(path)
                 for path in (main / "results").glob("handover-[0-9]*.json")}
    expected_last_handover, expected_mirror = (48, 244) if review_retry else ((48, 241) if stale_retry else (47, 239))
    need(set(handovers) == set(range(1, expected_last_handover + 1)) and latest == expected_mirror
         and all(row["target_epoch"] == epoch and row["target_members"] == 4
                 and row["pinned_release_success"] is True and row["current_ready"] is True
                 for epoch, row in handovers.items()),
         "S18_PAID_RESTART_RETAINED_HANDOVER_CUT")
    return selection, {
        "prior_namespace_sha256": digest(desktop_previous / "namespace.json"), "prior_stop_sha256": digest(stop_path),
        "prior_warm_sha256": args.warm_sha256, "prior_signed_height": latest, "prior_signed_hash": anchor,
        "prior_signed_replay_sha256": digest(report),
        **({"prior_restart_namespace_sha256": digest(previous / "namespace.json"),
            "prior_restart_refusal_sha256": digest(refusal), "prior_stop_request_sha256": None} if stale_retry or review_retry
           else {"prior_stop_request_sha256": digest(exchange / "stop")}),
        **({"prior_review_pause_sha256": digest(pause_path), "prior_warm_cleanup_sha256": digest(warm.parent / "cleanup.json"),
            "prior_q_incoming_sha256": hashlib.sha256(canonical(incoming)).hexdigest()} if review_retry else {}),
        "prior_completed_handovers": len(handovers), "paid_ready": ready,
        "original_funding_files_sha256": original_files, "original_peer_renewal_sha256": digest(renew_join),
    }, processes


def restart_paid(args):
    root = args.backing.resolve(strict=True)
    need(root == SOURCE / ".local/gui-s18-r1-04", "S18_OWNED_PAID_ORIGINAL_ROOT")
    maps = read_json(root / "backing.json")
    main, memory = Path(maps["main"]), Path(maps["memory"])
    need(main == root / "main" and memory == Path("/dev/shm/cec-gui-s18-r1-04"), "S18_CONTINUATION_BACKINGS")
    if args.after_paused_review:
        previous, record = main / PAID_FRESH_RESTART, main / PAID_REVIEW_RESTART
        warm_name = "desktop-warm-09-renewed"
    else:
        previous, record = ((main / PAID_RESTART, main / PAID_FRESH_RESTART) if args.after_stale_cut
                            else (main / PAID_CONTINUATION, main / PAID_RESTART))
        warm_name = "desktop-warm-07-renewed"
    need(not os.path.lexists(record), "S18_NEXT_PAID_CONTINUATION")
    warm = args.warm.resolve(strict=True)
    need(warm == root / warm_name / "journey.json" and digest(warm) == args.warm_sha256,
         "S18_EXACT_PRIOR_PAID_DESKTOP")
    prior, resumed, processes = paid_restart_inputs(args, main, memory, previous, warm)
    selected, _, _ = select_build(main / "selection.json", maps["selection_sha256"], retained=True)
    old_until = read_json(main / "public-retained/installation.json")["funded_until"]
    term = prior["term_proposal"]
    peer = args.peer_image.resolve(strict=True)
    need(peer == args.peer_image and peer.parent.parent == SOURCE.parent / "cec-tauri/.local/s18-build"
         and peer.name == "send_financial" and peer.stat().st_mode & 0o100 and digest(peer) == args.peer_sha256
         and old_until <= term["not_before"] <= int(time.time()) < term["valid_until"]
         and setup_snapshot(memory) == prior["original_setup_handoff_sha256"]
         and admission_snapshot(main, memory, None) == prior["original_q_admission_sha256"]
         and provider_snapshot(main, memory) == prior["original_service_sha256"], "S18_EXACT_PAID_RESTART_SELECTIONS")
    record.mkdir(mode=0o700)
    publish(record / "prior-processes.json", processes.read_bytes(), mode=0o400)
    write_json(record / "selection.json", {**prior, **resumed,
        "schema": "cec-wallet-gui-s18-same-paid-restart-selection-v1", "peer_executable": file_pin(peer),
        "controller_source_sha256": digest(Path(__file__)), "controller_source": git("rev-parse", "HEAD"),
    })
    if resumed["prior_stop_request_sha256"] is not None:
        retired = record / "prior-stop-request"
        (main / "exchange/stop").rename(retired)
        need(digest(retired) == resumed["prior_stop_request_sha256"], "S18_EXACT_RETIRED_STOP_REQUEST")
    return launch_namespace(root, main, memory, selected, maps["selection_sha256"], record=record)


def paid_start_request(record):
    ready = record / "provider-staged-before-native.json"
    return {"schema": "cec-wallet-gui-s18-start-staged-native-v1", "provider_staged_sha256": digest(ready),
            "paid_selection_sha256": digest(record / "selection.json"), "namespace_sha256": digest(record / "namespace.json")}


def start_paid_native(args):
    root = args.backing.resolve(strict=True)
    need(root == SOURCE / ".local/gui-s18-r1-04", "S18_OWNED_PAID_ORIGINAL_ROOT")
    record = root / "main" / args.continuation
    request = paid_start_request(record)
    namespace = read_json(record / "namespace.json")
    staged = read_json(record / "provider-staged-before-native.json")
    planned = read_json(record / "selection.json")
    need(request["provider_staged_sha256"] == args.staged_sha256
         and staged["selection_sha256"] == request["paid_selection_sha256"]
         and s13_setup.proc_identity(namespace["pid"]) == namespace
         and staged["native_process_registry_sha256"] == digest(root / "main/native/processes.json")
         and not (record / "native-start.log").exists()
         and staged["retained_signed_height"] == planned["prior_signed_height"]
         and staged["retained_signed_hash"] == planned["prior_signed_hash"], "S18_START_STAGED_EXACT_NATIVE_SELECTION")
    write_json(record / "start-native.json", request)
    print(digest(record / "start-native.json"), flush=True)


def resume_initial_paid(args):
    root = args.backing.resolve(strict=True)
    need(root.parent == SOURCE / ".local" and root.name in INITIAL_PAID_SCOPES,
         "S18_DISTINCT_SELECTED_VIRGIN_INITIAL_TERM")
    continuation, inclusion_height, replay_relative = INITIAL_PAID_SCOPES[root.name]
    maps = read_json(root / "backing.json")
    main, memory = Path(maps["main"]), Path(maps["memory"])
    record = main / continuation
    need(main == root / "main" and memory == Path("/dev/shm") / f"cec-{root.name}"
         and not os.path.lexists(record), "S18_EXACT_VIRGIN_RETAINED_BACKING")
    retired_namespace(root / "namespace.json")
    stop = main / "native-stop.log"
    stopped = read_json(stop)
    registry = main / "native/processes.json"
    processes = read_json(registry)
    rows = processes["processes"]
    manifest = main / "native/manifest.json"
    need(read_json(main / "joined.json") == {"provider_exit": 0, "sockets_remaining": [], "native_stop_sha256": digest(stop)}
         and stopped["status"] == "STOPPED" and stopped["history_preserved"]
         and stopped["run_id"] == processes["run_id"] == read_json(manifest)["run_id"]
         and processes["manifest_sha256"] == digest(manifest) and stopped["process_records"] == len(rows) == 8
         and all(row["terminal"] == "STOPPED_PIDFD_EXIT_OBSERVED" for row in rows)
         and read_json(main / "monetary-counters-after.json") == s07.expected_counters(1),
         "S18_EXACT_STOPPED_VIRGIN_RUN_WITH_ONE_ADMISSION")
    warm = root / "desktop-warm-01/journey.json"
    warm_owner = warm.parent / "host-stopped-owner-readback-v1.json"
    host = read_json(warm_owner)
    original = read_json(warm)
    install = main / "public-retained/installation.json"
    installation = read_json(install)
    package = main / "exchange/receiving-share.bin"
    package_sha = digest(package)
    need(digest(warm) == args.warm_sha256 and digest(warm_owner) == args.warm_stopped_sha256
         and original["result"] == "FAIL" and original["lane"] == "s18-warm"
         and original["bindings"]["selection_sha256"] == digest(install)
         and original["bindings"]["namespace_sha256"] == digest(root / "namespace.json")
         and original["checks"]["managed_start"]["one_deliberate_start"]
         and original["checks"]["checked_receiving"]["public_share_sha256"] == package_sha
         and not {"funding_handoff", "approval_intent", "held_approval", "submitted_original"} & original["checks"].keys()
         and host["journey_sha256"] == args.warm_sha256 and host["checked_receiving_package_sha256"] == package_sha
         and host["close_sha256"] == digest(warm.parent / "external-wm-close-request.json")
         and host["cleanup_sha256"] == digest(warm.parent / "cleanup.json")
         and host["actor_socket_absent"] and host["relay_socket_absent"] and host["writer_lock_released"]
         and not any((warm.parent / name).exists() for name in ("funded.json", "held-acknowledgement.json"))
         and not (memory / "desktop/source/account/actor.sock").exists()
         and not (memory / "desktop/desktop.sock").exists(), "S18_EXACT_ORDINARY_INSTALLED_AND_PRIOR_CAPTURE_JOINED")
    for app in original["processes"]:
        identity = app["host"]
        try:
            actual = s13_setup.proc_identity(identity["pid"])
        except FileNotFoundError:
            continue
        need((actual["boot_id"], actual["start_ticks"]) != (identity["boot"], identity["start_ticks"]),
             "S18_WARM01_PROCESS_JOINED")
    audit = root / "detached-peer-original-v1/verified-original.json"
    observed = audit.with_name("peer-incoming-stopped-observation.json")
    payment = read_json(audit)
    obs = read_json(observed)
    original_p = read_json(main / "peer-incoming-original.json")
    replay_path = root / replay_relative
    replay = read_json(replay_path)
    stop_replay_path = main / "independent-stopped-initial-paid-cut-v1.log"
    stopped_replay = read_json(stop_replay_path)
    latest = max(int(path.stem.split("-")[1]) for path in (main / "history").glob("commit-*.json"))
    last = read_json(main / f"history/block-{latest}.json")
    anchor = last.get("result", last)["block_id"]["hash"].lower()
    [effect] = replay["monetary_records"]
    [recipient, change] = effect["outputs"]
    [nullifier] = effect["nullifiers"]
    signed = replay["signed_state_checkpoint"]
    need(digest(audit) == args.funding_audit_sha256 and digest(observed) == payment["observed_sha256"]
         and digest(replay_path) == payment["replay_sha256"]
         and payment["amounts"] == {"principal": 50, "fee": 1} and payment["ordinary_submissions"] == 1
         and obs["original"] == original_p["original"] and obs["request_sha256"] == original_p["request_sha256"]
         and obs["proof_dispatched"] and obs["initial_protection"] == "established"
         and obs["recipient_package_sha256"] == package_sha == original_p["recipient_package_sha256"]
         and obs["candidate"] == payment["candidate"] == effect["transaction"]
         and obs["principal"] == 50 and obs["fee"] == effect["fee"] == 1
         and effect["height"] == payment["height"] == signed["height"] == inclusion_height
         and effect["index"] == 0 and signed["signed_follow_on_height"] == payment["signed_successor"] == inclusion_height + 1
         and digest(stop_replay_path) == args.stopped_replay_sha256
         and stopped_replay["status"] == "VERIFIED_SIGNED_FULL_REPLAY" and stopped_replay["operation_count"] == 1
         and stopped_replay["monetary_records"] == [effect]
         and stopped_replay["signed_state_checkpoint"]["signed_follow_on_height"] == latest
         and stopped_replay["signed_state_checkpoint"]["signed_follow_on_block_hash_hex"] == anchor,
         "S18_NATIVE_PEER_APPROVAL_AND_BOTH_INDEPENDENT_SIGNED_CUTS")
    exchange = main / "exchange"
    need(set(path.name for path in exchange.iterdir()) == {"stop", "receiving-share.bin"}
         and owner_file(exchange / "stop", 5) == b"join\n", "S18_NO_PREVIOUS_FUNDING_HANDOFF_OR_Q_APPROVAL")
    selected, _, _ = select_build(main / "selection.json", maps["selection_sha256"], retained=True)
    plan_path = main / "provider-setup-plan"
    peer = args.peer_image.resolve(strict=True)
    peer_receiving = main / "peer-receiving.json"
    peer_protect = read_json(main / "peer-protect-result.json")
    setup = setup_snapshot(memory)
    checked = admission_snapshot(main, memory, None)
    restored_service = provider_snapshot(main, memory)
    initial_evidence = memory / "admission/receiver-endpoint-evidence-initial-v1"
    initial_discovery = memory / "admission/receiver-discovery-initial-v1.json"
    need(peer == args.peer_image and peer.parent.parent == SOURCE.parent / "cec-tauri/.local/s18-build"
         and peer.name == "send_financial" and peer.stat().st_mode & 0o100 and digest(peer) == args.peer_sha256
         and peer_protect["result"] == "PASS" and peer_protect["exit"] == 0
         and peer_protect["package_sha256"] == digest(peer_receiving)
         and read_json(peer_receiving)["delivery_generation"] == 1
         and selected["installation_schema"] == installation["schema"] == INITIAL_INSTALLATION_SCHEMA
         and installation["clock_seconds"] <= int(time.time()) < installation["funded_until"]
         and installation["funded_until"] == installation["clock_seconds"] + WINDOW
         and read_json(initial_discovery)["worker"] == selected["initial_receiver_worker"]
         and read_json(initial_discovery)["evidence_sha256"] == digest(initial_evidence)
         and read_json(main / "installed-admission.json")["setup_sha256"] == setup["setup-admission"],
         "S18_CURRENT_UNCHANGED_ORIGINAL_TERM_PROTECTION_AND_PEER_PACKAGE")
    if root.name == "gui-s18-r1-06":
        independent = root / "independent-initial-admission-v1.json"
        facts = read_json(independent)
        need(facts["schema"] == "cec-wallet-gui-s18-independent-initial-admission-v1"
             and facts["installed_selection_sha256"] == digest(install)
             and facts["setup_sha256"] == setup["setup-admission"]
             and facts["runtime_sha256"] == checked["runtime.json"]
             and facts["history_sha256"] == checked["history-trust"]
             and facts["live_permit_sha256"] == checked["live-authorization.json"]
             and facts["admission_signature_sha256"] == checked["signature"]
             and facts["discovery_sidecar_sha256"] == digest(initial_discovery)
             and facts["private_read_evidence_sha256"] == digest(initial_evidence)
             and facts["initial_authority_until"] == installation["funded_until"],
             "S18_RUN06_EXACT_INDEPENDENT_ORIGINAL_ADMISSION_AND_DISCOVERY")
    funding = {"candidate": effect["transaction"], "height": effect["height"], "output_index": 0,
        "original": obs["original"], "request_sha256": obs["request_sha256"],
        "principal": 50, "fee": 1, "change": 949, "recipient_commitment": recipient,
        "change_commitment": change, "nullifier": nullifier, "initial_protection": obs["initial_protection"],
        "signed_successor": inclusion_height + 1, "signed_successor_hash": signed["signed_follow_on_block_hash_hex"],
        "stopped_owner_observation_sha256": digest(observed), "independent_replay_sha256": digest(replay_path)}
    paid = {"schema": "cec-wallet-gui-s18-paid-original-initial-term-continuation-v1",
        "prior_namespace_sha256": digest(root / "namespace.json"), "prior_warm_sha256": args.warm_sha256,
        "prior_stop_sha256": digest(stop), "prior_signed_height": latest, "prior_signed_hash": anchor,
        "stopped_replay_sha256": args.stopped_replay_sha256, "prior_warm_stopped_sha256": args.warm_stopped_sha256,
        "installation_sha256": digest(install), "setup_selection_sha256": maps["selection_sha256"],
        "original_setup_admission_sha256": setup["setup-admission"], "original_setup_handoff_sha256": setup,
        "original_q_admission_sha256": checked, "original_service_sha256": restored_service,
        "native_run_id": stopped["run_id"], "provider_plan_sha256": digest(plan_path),
        "funding_signed_facts": funding, "funding_audit_sha256": args.funding_audit_sha256,
        "initial_installed_share_sha256": package_sha, "original_peer_receiving_sha256": digest(peer_receiving),
        "peer_executable": file_pin(peer), "controller_source_sha256": digest(Path(__file__)),
        "controller_source": git("rev-parse", "HEAD")}
    if args.check_only:
        print(hashlib.sha256(canonical(paid)).hexdigest(), flush=True)
        return
    record.mkdir(mode=0o700)
    publish(record / "prior-processes.json", registry.read_bytes(), mode=0o400)
    write_json(record / "selection.json", paid)
    (exchange / "stop").rename(record / "prior-stop-request")
    need(owner_file(record / "prior-stop-request", 5) == b"join\n", "S18_EXACT_RETIRED_STOP_SENTINEL")
    return launch_namespace(root, main, memory, selected, maps["selection_sha256"], record=record)


def resume_settled_observation(args):
    root = args.backing.resolve(strict=True)
    need(root == SOURCE / ".local/gui-s18-r1-06", "S18_EXACT_SETTLED_OBSERVATION_ROOT")
    maps = read_json(root / "backing.json")
    main, memory = Path(maps["main"]), Path(maps["memory"])
    prior = main / INITIAL_PAID_SCOPES[root.name][0]
    record = main / SETTLED_OBSERVATION
    need(main == root / "main" and memory == Path("/dev/shm/cec-gui-s18-r1-06")
         and not os.path.lexists(record), "S18_EXACT_SETTLED_BACKINGS")
    retired_namespace(prior / "namespace.json")
    stop = prior / "native-stop.log"
    stopped = read_json(stop)
    registry = main / "native/processes.json"
    processes = read_json(registry)
    manifest = main / "native/manifest.json"
    counters = prior / "monetary-counters-after.json"
    need(read_json(prior / "joined.json") == {"provider_exit": 0, "sockets_remaining": [], "native_stop_sha256": digest(stop)}
         and stopped["status"] == "STOPPED" and stopped["history_preserved"]
         and stopped["run_id"] == processes["run_id"] == read_json(manifest)["run_id"]
         and processes["manifest_sha256"] == digest(manifest)
         and stopped["process_records"] == len(processes["processes"]) == 16
         and all(row["terminal"] == "STOPPED_PIDFD_EXIT_OBSERVED" for row in processes["processes"])
         and read_json(counters) == s07.expected_counters(1), "S18_SETTLED_PROCESSES_AND_ONE_NEW_ADMISSION_JOINED")
    old_case = read_json(prior / "selection.json")
    install = main / "public-retained/installation.json"
    descriptor = read_json(install)
    need(old_case["schema"] == "cec-wallet-gui-s18-paid-original-initial-term-continuation-v1"
         and old_case["installation_sha256"] == digest(install)
         and descriptor["schema"] == INITIAL_INSTALLATION_SCHEMA
         and descriptor["clock_seconds"] <= int(time.time()) < descriptor["funded_until"]
         and descriptor["funded_until"] == descriptor["clock_seconds"] + WINDOW
         and old_case["setup_selection_sha256"] == maps["selection_sha256"]
         and old_case["native_run_id"] == processes["run_id"]
         and setup_snapshot(memory) == old_case["original_setup_handoff_sha256"]
         and admission_snapshot(main, memory, None) == old_case["original_q_admission_sha256"]
         and provider_snapshot(main, memory) == old_case["original_service_sha256"], "S18_UNCHANGED_ORIGINAL_V2_TERM_AND_PROVIDER")
    app = root / "desktop-warm-02"
    warm = app / "journey.json"
    cleanup = app / "cleanup.json"
    stopped_owner = app / "host-stopped-owner-readback-v1.json"
    journey, clean, owner = map(read_json, (warm, cleanup, stopped_owner))
    exchange = main / "exchange"
    held = app / "held-acknowledgement.json"
    observed = app / "onward-observed.json"
    binding = read_json(held)["submission"]
    effect = read_json(observed)
    need(digest(warm) == args.warm_sha256 and digest(stopped_owner) == args.warm_stopped_sha256
         and journey["result"] == "PASS" and journey["lane"] == "s18-warm"
         and journey["closed"] == [row["local"] for row in journey["processes"]]
         and journey["bindings"]["selection_sha256"] == digest(install)
         and journey["bindings"]["namespace_sha256"] == digest(prior / "namespace.json")
         and journey["checks"]["submitted_original"] == binding
         and clean["forced"] is False and clean["relay_socket_removed"]
         and owner["journey_sha256"] == digest(warm) and owner["cleanup_sha256"] == digest(cleanup)
         and owner["held_native_response_sha256"] == digest(app / "held-ipc-response.json")
         and owner["ordinary_close_result"] == "PASS" and not owner["forced_desktop_launch_cleanup"]
         and all(owner[k] for k in ("actor_socket_absent", "relay_socket_absent", "writer_lock_released"))
         and digest(held) == digest(exchange / held.name)
         and digest(observed) == digest(exchange / observed.name)
         and set(path.name for path in exchange.iterdir())
             == {"receiving-share.bin", "funded.json", held.name, observed.name},
         "S18_ACTUAL_HELD_PROTECTED_ORIGINAL_AND_ORDINARY_WARM_JOIN")
    for app_row in journey["processes"]:
        identity = app_row["host"]
        try:
            live = s13_setup.proc_identity(identity["pid"])
        except FileNotFoundError:
            continue
        need((live["boot_id"], live["start_ticks"]) != (identity["boot"], identity["start_ticks"]),
             "S18_EXACT_ORIGINAL_WARM_PROCESS_EXIT")
    accounts = (memory / "desktop/source/account", main / "custody/p/account")
    need(not (memory / "desktop/desktop.sock").exists(), "S18_ORIGINAL_RELAY_JOINED")
    for account in accounts:
        need(not any((account / name).exists() for name in ("actor.sock", "actor.sock.control")),
             "S18_NO_PRIOR_OWNER_ACTOR_SOCKET")
        with (account / "keyring/writer.lock").open("rb") as lease:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    audit = main / "s18-signed-accounting.json"
    replay = root / "q-public-only-h125-h126-replay.json"
    terminal = prior / "independent-stopped-final-cut-v1.log"
    outcome = read_json(replay)
    done = read_json(terminal)
    [incoming, onward] = outcome["monetary_records"]
    signed = done["signed_state_checkpoint"]
    latest = max(int(path.stem.split("-")[1]) for path in (main / "history").glob("commit-*.json"))
    last = read_json(main / f"history/block-{latest}.json")
    anchor = last.get("result", last)["block_id"]["hash"].lower()
    need(digest(replay) == args.onward_replay_sha256 and digest(terminal) == args.stopped_replay_sha256
         and all(result["status"] == "VERIFIED_SIGNED_FULL_REPLAY" and result["operation_count"] == 2
                 and result["monetary_records_complete"] for result in (outcome, done))
         and outcome["monetary_records"] == done["monetary_records"]
         and outcome["signed_state_checkpoint"]["signed_follow_on_height"] == effect["successor_height"] == 126
         and incoming["transaction"] == old_case["funding_signed_facts"]["candidate"] and incoming["height"] == 44
         and binding["initial_protection"] == "established" and onward["height"] == effect["height"] == 125
         and all(binding[name] == effect[name] for name in ("original_id", "request_sha256", "transaction_id"))
         and onward["transaction"] == effect["transaction_id"]
         and all(payment["fee"] == 1 and payment["index"] == 0 for payment in (incoming, onward))
         and effect["audit_sha256"] == digest(audit) and read_json(audit)["payments"][1]["candidate"] == onward["transaction"]
         and signed["signed_follow_on_height"] == latest and signed["signed_follow_on_block_hash_hex"] == anchor
         and b"RUNTIME_CLIENT_INVALID_DATA" in owner_file(main / "peer-intake.log", 131072)
         and not any((main / name).exists() for name in ("peer-onward-intake.json", "peer-intake-joined.json")),
         "S18_EXACT_SETTLED_ORIGINALS_AND_PRIOR_PEER_PRE_DISCOVERY_REFUSAL")
    selected, _, _ = select_build(main / "selection.json", maps["selection_sha256"], retained=True)
    peer = args.peer_image.resolve(strict=True)
    need(peer == args.peer_image and peer.parent.parent == SOURCE.parent / "cec-tauri/.local/s18-build"
         and peer.name == "send_financial" and peer.stat().st_mode & 0o100
         and args.peer_sha256 != old_case["peer_executable"]["sha256_hex"] and digest(peer) == args.peer_sha256,
         "S18_SCOPED_PEER_OBSERVATION_SUCCESSOR")
    case = {**old_case, "schema": "cec-wallet-gui-s18-same-settled-observation-selection-v1",
            "prior_namespace_sha256": digest(prior / "namespace.json"), "prior_stop_sha256": digest(stop),
            "prior_signed_height": latest, "prior_signed_hash": anchor, "prior_warm_sha256": digest(warm),
            "prior_warm_stopped_sha256": digest(stopped_owner), "prior_cleanup_sha256": digest(cleanup),
            "prior_held_sha256": digest(held), "prior_intake_refusal_sha256": digest(main / "peer-intake.log"),
            "stopped_replay_sha256": digest(terminal), "onward_replay_sha256": digest(replay),
            "signed_accounting_sha256": digest(audit), "settled_monetary_records": [incoming, onward],
            "settled_original_id": binding["original_id"], "settled_request_sha256": binding["request_sha256"],
            "prior_monetary_counters_sha256": digest(counters), "peer_executable": file_pin(peer),
            "controller_source_sha256": digest(Path(__file__)), "controller_source": git("rev-parse", "HEAD")}
    if args.check_only:
        print(hashlib.sha256(canonical(case)).hexdigest(), flush=True)
        return
    record.mkdir(mode=0o700)
    publish(record / "prior-processes.json", registry.read_bytes(), mode=0o400)
    write_json(record / "selection.json", case)
    return launch_namespace(root, main, memory, selected, maps["selection_sha256"], record=record)


def settled_intake_request(record, selected, peer):
    return {"schema": "cec-wallet-gui-s18-settled-peer-intake-request-v1",
            "continuation_sha256": digest(record / "selection.json"),
            "signed_ready_sha256": digest(record / "signed-resume.json"),
            "peer_image_sha256": digest(peer), "transaction_id": selected["settled_monetary_records"][1]["transaction"]}


def authorize_settled_intake(args):
    root = args.backing.resolve(strict=True)
    need(root == SOURCE / ".local/gui-s18-r1-06", "S18_EXACT_SETTLED_INTAKE_ROOT")
    record = root / "main" / SETTLED_OBSERVATION
    selection = read_json(record / "selection.json")
    observed = read_json(record / "namespace.json")
    peer = Path(selection["peer_executable"]["path"])
    request = settled_intake_request(record, selection, peer)
    need(read_json(record / "managed-admission-ready.json")["continuation_sha256"] == request["continuation_sha256"]
         and request["peer_image_sha256"] == selection["peer_executable"]["sha256_hex"]
         and s13_setup.proc_identity(observed["pid"]) == observed
         and not (record / "peer-intake.log").exists(), "S18_CURRENT_EXACT_SETTLED_READ_AUTHORITY")
    write_json(record / "peer-intake-request.json", request)
    print(digest(record / "peer-intake-request.json"), flush=True)


def launch_namespace(root, main, memory, selected, expected, *, record=None):
    info_read, info_write = os.pipe()
    # Retain the host cgroup namespace so resource admission can inspect every
    # real parent quota through the read-only cgroup-v2 mount.
    cmd = ["/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc",
           "--unshare-uts", "--die-with-parent", "--clearenv", "--new-session",
           "--info-fd", str(info_write), "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
           "--ro-bind", "/usr", "/usr", "--ro-bind", "/sys", "/sys", "--tmpfs", "/sys/firmware",
           "--tmpfs", "/sys/kernel", "--tmpfs", "/dev/shm",
           "--setenv", "PATH", "/usr/sbin:/usr/bin", "--setenv", "HOME", "/tmp",
           "--setenv", "PYTHONNOUSERSITE", "1", "--setenv", "RAYON_NUM_THREADS", "4",
           "--setenv", "CEC_LAB_REPOSITORY", str(CEC), "--setenv",
           "CEC_LAB_GUI_S25_NATIVE" if s25.is_selected(selected) else "CEC_LAB_GUI_S18_NATIVE", str(NATIVE),
           "--setenv", "CEC_RESOURCE_CONFIG", str(RESOURCE)]
    for directory in ("/bin", "/sbin", "/lib", "/lib64"):
        cmd += ["--symlink", os.readlink(directory), directory]
    for exact in ("/etc/ld.so.cache", "/etc/passwd", "/etc/group", "/etc/localtime"):
        cmd += ["--ro-bind", exact, exact]
    for relative in ("scripts", "artifacts/abci-engine-lock.json", "artifacts/abci-observer-s06-subset-lock.json",
                     "crates/cec-lab/examples/local-plan.json", "Cargo.lock"):
        cmd += ["--ro-bind", str(SOURCE / relative), str(CEC / relative)]
    for exact in [GUARD, RESOURCE, *sorted({Path(row["path"]) for row in
                  (selected["executable"], selected["wallet"], selected["history_helper"], *selected["workers"].values())})]:
        cmd += ["--ro-bind", str(exact), str(exact)]
    if "initial_receiver_worker" in selected:
        worker = selected["initial_receiver_worker"]["path"]
        cmd += ["--ro-bind", worker, worker]
    if s25.is_selected(selected):
        opener = selected["qualification"]["receiver_archive_opener"]["path"]
        cmd += ["--ro-bind", opener, opener]
        if record is not None and s25.is_reattach(record.name):
            helper = read_json(record / "selection.json")["peer_executable"]["path"]
            cmd += ["--ro-bind", helper, helper]
    if selected.get("qualification", {}).get("schema") == s20.SELECTION:
        helper = selected["qualification"]["native_helper"]["path"]
        cmd += ["--ro-bind", helper, helper]
    if record is not None and record.name in CONTINUATIONS[2:]:
        selection = read_json(record / "selection.json")
        peer = selection["peer_executable"]["path"]
        cmd += ["--ro-bind", peer, peer]
        if record.name in PAID_RUNS:
            worker = selection["receiver_worker"]["path"]
            cmd += ["--ro-bind", worker, worker]
    cmd += ["--bind", str(main), str(ROOT)]
    if record is not None and (record.name in s22.RECONCILIATIONS or s23.is_cold_continuation(record.name)):
        cmd += ["--bind", str(record / "exchange"), str(ROOT / "exchange")]
        if record.name == s22.reconcile_path.RECEIPT_NAME:
            helper = read_json(record / "selection.json")["receipt_helper"]["path"]
            cmd += ["--ro-bind", helper, helper]
    for name in (*TMP_DIRS, "admission", "desktop", "issuer", "clock"):
        cmd += ["--bind", str(memory / name), str(ROOT / name)]
    if s25.is_selected(selected):
        for name in s25.PRIVATE_DIRECTORY_MOUNTS:
            cmd += ["--bind", str(memory / name), str(ROOT / name)]
        cmd += ["--bind", str(memory / "destination-desktop"), str(ROOT / "recovered-backing")]
    # linkat requires a single mount for both socket paths. Keep this common
    # tmpfs view in the controller and mask it in every child actor namespace.
    cmd += ["--bind", str(memory), str(PROJECTION)]
    cmd += ["--remount-ro", "/", "--chdir", str(CEC), "--", sys.executable, "-B",
            str(CEC / "scripts" / Path(__file__).name), "inside", str(ROOT / "selection.json"), expected]
    if record is not None:
        cmd += ["--retained", digest(record / "selection.json"), "--continuation", record.name]
    logs = root if record is None else record
    resources = (main if record is None else record) / "namespace-resources.json"
    with (logs / "controller.log").open("xb") as log:
        process = subprocess.Popen(cmd, pass_fds=(info_write,), stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        os.close(info_write)
        try:
            with os.fdopen(info_read) as pipe:
                pid = json.load(pipe)["child-pid"]
            started = s13_setup.proc_identity(pid)
            # bwrap's information pipe may precede its final user namespace.
            # The inner preflight runs only after the final loopback boundary.
            while not resources.exists():
                if process.poll() is not None:
                    return process.returncode
                time.sleep(0.05)
            identity = s13_setup.proc_identity(pid)
            need(all(identity[field] == started[field] for field in ("pid", "start_ticks", "boot_id", "net_namespace"))
                 and all(identity[f"{name}_namespace"] != (Path("/proc/self/ns") / name).stat().st_ino
                         for name in ("net", "user")), "S18_FINALIZED_LOOPBACK_NAMESPACE")
            proc = Path("/proc") / str(pid)
            devices = [line.split(":", 1)[0].strip() for line in (proc / "net/dev").read_text().splitlines()
                       if ":" in line]
            need(os.readlink(proc / "exe") == "/usr/bin/bwrap" and devices == ["lo"],
                 "S18_SELECTED_LOOPBACK_HOLDER")
            write_json(logs / "namespace.json", identity)
            return process.wait()
        finally:
            # The owner stops by durable request. A host-control failure
            # still terminates only this run's private namespace.
            if process.poll() is None:
                process.terminate()
                process.wait()


def plans(args, *, output=None, namespace_receipt=None, recovery_exchange=False, exchange_path=None):
    root = args.backing
    maps = read_json(root / "backing.json")
    main, memory = Path(maps["main"]), Path(maps["memory"])
    install = main / "public-retained/installation.json"
    selected = read_json(main / "selection.json")
    ready = read_json(main / "bringup.json")
    need(ready["selection_sha256"] == digest(install), "S18_INSTALLED_SELECTION_CHANGED")
    factor = main / "audit-password"
    need(factor.is_file(), "S18_PRIVATE_FACTOR_LOCATOR")
    def item(source, target, kind, writable=False, sha=None):
        row = {"path": str(source), "target": str(target), "kind": kind, "writable": writable}
        if sha is not None:
            row["sha256"] = sha
        return row
    mounts = {
        "installation": item(memory / "desktop", ROOT / "desktop", "directory", True),
        "selection": item(install, ROOT / "public-retained/installation.json", "file", sha=digest(install)),
        "public": item(main / "public-retained", ROOT / "public-retained", "directory"),
        "admission": item(memory / "admission", ROOT / "admission", "directory"),
        "current_history": item(main / "history", ROOT / "history", "directory"),
        "clock": item(memory / "clock", ROOT / "clock", "file"),
        "origin": item(main / "funding-origin", ROOT / "funding-origin", "file", sha=digest(main / "funding-origin")),
        "provider_plan": item(main / "provider-setup-plan", ROOT / "provider-setup-plan", "file",
                              sha=digest(main / "provider-setup-plan")),
        "provider_q": item(memory / "public-view/q", ROOT / "q", "directory", True),
        "peer_key_p": item(memory / "public-view/w/p", ROOT / "w/p", "directory"),
        "peer_key_r": item(memory / "public-view/w/r", ROOT / "w/r", "directory"),
    }
    if recovery_exchange:
        need(s23.is_selected(selected), "S23_EXACT_RECOVERY_EXCHANGE_SELECTION")
        mounts["exchange"] = item(exchange_path or main / "exchange", ROOT / "exchange", "directory", True)
    for field in (selected["history_helper"], *selected["workers"].values()):
        path = Path(field["path"])
        mounts[path.name] = item(path, path, "executable", sha=field["sha256_hex"])
    if "initial_receiver_worker" in selected:
        observer = selected["initial_receiver_worker"]
        path = Path(observer["path"])
        need(read_json(install)["schema"] == INITIAL_INSTALLATION_SCHEMA
             and path.stat().st_mode & 0o100 and not path.stat().st_mode & 0o222
             and digest(path) == observer["sha256_hex"], "S18_FRESH_IMMUTABLE_INITIAL_DISCOVERY_MOUNT")
        mounts["receiver_discovery_worker"] = item(path, path, "executable", sha=observer["sha256_hex"])
    permit = read_json(main / "public-retained/pndr-local-authorization.json")
    for index, node in enumerate(permit["nodes"]):
        path = Path(node["engine_config_path"])
        relative = path.relative_to(ROOT)
        mounts[f"engineconfig_{index}"] = item(main / relative, path, "file", sha=node["engine_config_sha256_hex"])
        genesis = path.with_name("genesis.json")
        mounts[f"enginegenesis_{index}"] = item(main / genesis.relative_to(ROOT), genesis, "file",
                                                sha=permit["engine_genesis_sha256_hex"])
    forbid = {
        "issuer": {"path": str(memory / "issuer"), "target": str(ROOT / "issuer")},
        "peer": {"path": str(main / "custody"), "target": str(ROOT / "custody")},
        "prepared_peer_factor": {"path": str(main / "password"), "target": str(ROOT / "password")},
        "desktop_factor": str(factor),
    }
    continuation = main / args.retained if args.retained else None
    settled_cold = args.retained == SETTLED_OBSERVATION
    if args.retained:
        receipt = continuation / "namespace.json"
        selection = read_json(continuation / "selection.json")
        signed = read_json(continuation / "signed-resume.json")
        admitted = (continuation / "current-admission.json" if args.retained in CONTINUATIONS[3:]
                    else main / "installed-admission.json")
        admission = read_json(admitted)
        ready_admission = read_json(continuation / "managed-admission-ready.json")
        resumed_height = (signed["height"] == selection["prior_signed_height"]
                          and signed["successor_height"] == signed["height"] + 1
                          if args.retained in PAID_RESTARTS else signed["height"] > selection["prior_signed_height"])
        need(selection["installation_sha256"] == digest(install) and resumed_height
             and admission["setup_sha256"] == selection["original_setup_admission_sha256"]
             and admission["runtime_sha256"] == digest(memory / "admission/runtime.json")
             and ready_admission["installed_admission_sha256"] == digest(admitted)
             and ready_admission["continuation_sha256"] == digest(continuation / "selection.json")
             and len(owner_file(memory / "admission/signature", 64)) == 64,
             "S18_CONTINUATION_WITH_CURRENT_SIGNED_SUCCESSOR")
        if args.retained in PAID_RUNS:
            lease = read_json(continuation / "paid-renewal-ready.json")
            worker = selection["receiver_worker"]
            path = Path(worker["path"])
            need(lease["term_proposal_sha256"] == digest(memory / "admission/managed-successor-01.json")
                 and lease["term_signature_sha256"] == digest(memory / "admission/managed-successor-01.sig")
                 and lease["receiver_discovery_sha256"] == digest(memory / "admission/receiver-discovery-v1.json")
                 and lease["receiver_evidence_sha256"] == digest(memory / "admission/receiver-endpoint-evidence-v1")
                 and lease["not_before"] <= int(time.time()) < lease["valid_until"]
                 and path.stat().st_mode & 0o100 and not path.stat().st_mode & 0o222
                 and digest(path) == worker["sha256_hex"], "S18_READY_PAID_LEASE_AND_DISCOVERY_WORKER")
            mounts["receiver_discovery_worker"] = item(path, path, "executable", sha=worker["sha256_hex"])
        if args.retained in PAID_RESTARTS and args.lane == "create":
            approval_pause = continuation / "approval-pause.json"
            pause = read_json(approval_pause)
            need(pause["schema"] == "cec-wallet-gui-s18-paid-approval-pause-v1"
                 and pause["run_id"] == selection["native_run_id"] and pause["status"] == "NATIVE_PAUSED"
                 and pause["process_registry_sha256"] == digest(main / "native/processes.json")
                 and pause["signed_through"] >= signed["successor_height"]
                 and pause["independent_replay_sha256"] == digest(continuation / "authenticate-paused-review.log")
                 and time.time() < pause["ownership_observation_until"], "S18_EXACT_CURRENT_PAUSED_REVIEW_CUT")
        if args.retained in PAID_RESTARTS and args.lane == "cold":
            post_pause = read_json(continuation / "post-settlement-pause.json")
            need(post_pause["schema"] == "cec-wallet-gui-s18-post-settlement-pause-v1"
                 and post_pause["run_id"] == selection["native_run_id"] and post_pause["status"] == "NATIVE_PAUSED"
                 and post_pause["signed_audit_sha256"] == digest(main / "s18-signed-accounting.json")
                 and post_pause["process_registry_sha256"] == digest(main / "native/processes.json")
                 and time.time() < post_pause["ownership_observation_until"], "S18_EXACT_CURRENT_PAUSED_COLD_CUT")
        if settled_cold:
            warm = root / "desktop-warm-02"
            pin_path = memory / "admission/current-pin.json"
            envelope_raw = owner_file(pin_path, 32768)
            envelope = json.loads(envelope_raw)
            raw = base64.b64decode(envelope["pin_b64"], validate=True)
            pin_sha = hashlib.sha256(raw).digest()
            pin = json.loads(raw)
            height = pin["header_height"]
            block = read_json(main / f"history/block-{height}.json")
            state = block.get("result", block)
            stamp = datetime.fromisoformat(state["block"]["header"]["time"].replace("Z", "+00:00")).timestamp()
            descriptor = read_json(install)
            policy = main / "native/normalized-plan.json"
            need(args.lane == "cold" and args.warm == warm
                 and digest(warm / "journey.json") == selection["prior_warm_sha256"]
                 and digest(warm / "cleanup.json") == selection["prior_cleanup_sha256"]
                 and digest(warm / "held-acknowledgement.json") == selection["prior_held_sha256"]
                 and digest(policy) == read_json(main / "native/manifest.json")["immutable_files_sha256"][policy.name]
                 and height >= signed["successor_height"] and pin["header_hash"] == state["block_id"]["hash"].lower()
                 and owner_file(memory / "admission" / f"pin-{pin_sha.hex()}.json", 16384) == raw,
                 "S18_SETTLED_COLD_REQUIRES_FRESH_ORIGINAL_NATIVE_PIN")
            verify_signature_bytes(memory / "issuer/key.pem", PIN_TAG + bytes.fromhex(digest(install)) + pin_sha,
                                   bytes.fromhex(envelope["signature_hex"]))
            until = min(int(stamp) + read_json(policy)["dpos_s06"]["trust_seconds"], descriptor["funded_until"])
            need(time.time() < until, "S18_SETTLED_COLD_SIGNED_OBSERVATION_WINDOW")
    elif namespace_receipt is not None:
        receipt = namespace_receipt
    else:
        receipt = root / "namespace-confirmed.json"
        if not receipt.exists():
            receipt = root / "namespace.json"
    observed = read_json(receipt)
    need(s13_setup.proc_identity(observed["pid"]) == observed, "S18_EXACT_CURRENT_NAMESPACE")
    namespace = {"path": str(receipt), "sha256": digest(receipt)}
    if args.retained and not settled_cold and not (continuation / "desktop-continuation.json").exists():
        write_json(continuation / "desktop-continuation.json", {
            "schema": "cec-wallet-gui-s18-provider-continuation-v1", "same_original": True,
            "namespace_sha256": namespace["sha256"], "resumed_signed_anchor": signed,
            "admission_sha256": digest(admitted),
            **({"prior_correction_sha256": selection["prior_correction_sha256"]}
               if "prior_correction_sha256" in selection else {}),
            **({name: selection[name] for name in ("prior_warm_stopped_sha256", "funding_audit_sha256", "initial_installed_share_sha256")}
               if args.retained in INITIAL_PAID_RUNS else {}),
            **({"approval_enabled_protocol": APPROVAL_ENABLED, "approval_pause_sha256": digest(approval_pause)}
               if args.retained in PAID_RESTARTS and args.lane == "create" else {}),
            **{name: selection[name] for name in ("prior_namespace_sha256", "installation_sha256",
                "original_setup_admission_sha256", "prior_stop_sha256", "prior_warm_sha256", "provider_plan_sha256")},
        })
    for lane in (args.lane,):
        plan = mounts.copy()
        forbidden = forbid.copy()
        if lane == "create":
            plan["enrollment_staging"] = item(memory / "w/q", ROOT / "w/q", "directory", True)
        else:
            forbidden["warm_staging"] = {"path": str(memory / "w/q"), "target": str(ROOT / "w/q")}
            need(args.warm is not None, "S18_EXACT_WARM_EVIDENCE_EXCLUSION")
            forbidden["warm_evidence"] = str(args.warm.resolve(strict=True))
        spec = output or (continuation if args.retained else root) / f"launch-{lane}.json"
        write_json(spec, {
            "schema": "peerlync-s13-desktop-launch-v1", "lane": lane, "mounts": plan,
            "forbidden": forbidden, "relay": "installation", "namespace": namespace,
        })
        if settled_cold:
            onward = selection["settled_monetary_records"][1]
            write_json(continuation / "settled-cold-continuation.json", {
                "schema": "cec-wallet-gui-s18-settled-cold-continuation-v1", "same_original": True,
                "financial_continuation": False, "launch_sha256": digest(spec),
                "namespace_sha256": namespace["sha256"], "fresh_signed_header_height": height,
                "fresh_signed_header_sha256": hashlib.sha256(envelope_raw).hexdigest(),
                "fresh_signed_immutable_pin_sha256": pin_sha.hex(), "ownership_observation_until": until,
                "resumed_signed_anchor": signed, "original_id": selection["settled_original_id"],
                "request_sha256": selection["settled_request_sha256"],
                "transaction_id": onward["transaction"], "height": onward["height"], "successor_height": onward["height"] + 1,
                **{name: selection[name] for name in ("installation_sha256", "prior_namespace_sha256",
                    "prior_warm_sha256", "prior_warm_stopped_sha256", "prior_cleanup_sha256",
                    "prior_held_sha256", "signed_accounting_sha256", "onward_replay_sha256",
                    "stopped_replay_sha256", "prior_monetary_counters_sha256")},
            })
        print(f"{lane} {digest(spec)}", flush=True)


def authorize_peer_protection(args):
    root = args.backing
    need(args.continuation not in (*PAID_RUNS, *INITIAL_PAID_RUNS, SETTLED_OBSERVATION),
         "S18_PAID_PEER_PROTECTION_ALREADY_ESTABLISHED")
    maps = read_json(root / "backing.json")
    main = Path(maps["main"])
    record = main / args.continuation if args.continuation else main
    receipt = record / "namespace.json" if args.continuation else root / "namespace.json"
    observed = read_json(receipt)
    ready = read_json(record / "managed-admission-ready.json")
    selected = read_json(record / "selection.json")
    pin = (selected["peer_executable"] if args.continuation in CONTINUATIONS[2:]
           else s20.peer_pin(sys.modules[__name__], read_json(main / "selection.json")))
    peer = Path(pin["path"])
    admission = (record / "current-admission.json" if args.continuation == CONTINUATIONS[3]
                 else main / "installed-admission.json")
    request = peer_protect_request(record, admission, peer)
    need(ready["installed_admission_sha256"] == request["installed_admission_sha256"]
         and ready["continuation_sha256"] == request["continuation_sha256"]
         and request["peer_executable_sha256"] == pin["sha256_hex"]
         and s13_setup.proc_identity(observed["pid"]) == observed
         and not os.path.lexists(record / "peer-protect-peer.log"), "S18_CURRENT_INDEPENDENT_PEER_PROTECTION")
    output = record / "peer-protect-request.json"
    write_json(output, request)
    print(digest(output), flush=True)


def authorize_peer_renewal(args):
    root = args.backing.resolve(strict=True)
    need(root == SOURCE / ".local/gui-s18-r1-04", "S18_EXACT_OWNED_PAID_PEER")
    main = root / "main"
    record = main / PAID_CONTINUATION
    observed = read_json(record / "namespace.json")
    selection = read_json(record / "selection.json")
    peer = Path(selection["peer_executable"]["path"])
    approval = peer_renewal_request(record, peer, args.term_proposal_sha256)
    need(approval["peer_executable_sha256"] == selection["peer_executable"]["sha256_hex"]
         and s13_setup.proc_identity(observed["pid"]) == observed
         and not os.path.lexists(record / "peer-renew-peer.log")
         and not os.path.lexists(main / "peer-receiving-successor.json")
         and not os.path.lexists(main / "exchange/funded.json"), "S18_CURRENT_SELECTED_PEER_POLICY_CONSENT")
    output = record / "peer-renewal-approved.json"
    write_json(output, approval)
    print(digest(output), flush=True)


def exchange(args):
    inbox = args.backing / "main/exchange"
    lane = args.evidence
    need(inbox.is_dir() and lane.is_dir(), "S18_EXISTING_HANDOFF_DIRECTORIES")
    need(not s20.BACKING.fullmatch(args.backing.name), "S20_USE_SELECTED_PHASE_EXCHANGE")
    fresh_s19 = S19_BACKING.fullmatch(args.backing.name)
    pairs = [(lane, inbox, "receiving-share.bin", 32768)]
    if not fresh_s19:
        pairs += [
            (inbox, lane, "funded.json", 65536),
            (lane, inbox, "onward-review-staged.json", 8192), (inbox, lane, "onward-approval-enabled.json", 8192),
            (lane, inbox, "held-acknowledgement.json", 65536), (inbox, lane, "onward-observed.json", 65536),
        ]
    while True:
        for source, destination, name, maximum in pairs:
            if (source / name).exists() and not (destination / name).exists():
                publish(destination / name, owner_file(source / name, maximum))
        if fresh_s19 and (inbox.parent / "s19-funding-joined.json").is_file():
            funded = lane / "funded.json"
            if not funded.exists():
                publish(funded, owner_file(inbox / "funded.json", 65536))
            return
        if (lane / "onward-observed.json").exists() or (inbox / "stop").exists():
            return
        time.sleep(0.2)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    seal_parser = commands.add_parser("seal")
    for flag in ("native", "native-receipt", "helpers", "setup", "setup-receipt", "output"):
        seal_parser.add_argument("--" + flag, type=Path, required=True)
    seal_parser.add_argument("--initial-receiver", type=Path)
    seal_parser.add_argument("--retained-provider", type=Path)
    seal_parser.add_argument("--retained-provider-sha256")
    s19_seal = commands.add_parser("seal-s19")
    for flag in ("retained-selection", "peer-build", "output"):
        s19_seal.add_argument("--" + flag, type=Path, required=True)
    s19_seal.add_argument("--observe-first", action="store_true")
    for name in ("launch", "inside"):
        group = commands.add_parser(name)
        group.add_argument("selection", type=Path)
        group.add_argument("sha256")
        if name == "launch":
            group.add_argument("backing", type=Path)
        else:
            group.add_argument("--retained")
            def continuation_name(name):
                if name in (*CONTINUATIONS, *s22.RECONCILIATIONS) or s23.is_cold_continuation(name) or s25.is_reattach(name):
                    return name
                raise argparse.ArgumentTypeError("unknown retained continuation")
            group.add_argument("--continuation", type=continuation_name)
    resumed = commands.add_parser("resume")
    resumed.add_argument("backing", type=Path)
    resumed.add_argument("--warm", type=Path, required=True)
    resumed.add_argument("--warm-sha256", required=True)
    continuation = resumed.add_mutually_exclusive_group()
    continuation.add_argument("--after-projection", action="store_true")
    continuation.add_argument("--after-peer-history", action="store_true")
    continuation.add_argument("--after-peer-probe", action="store_true")
    resumed.add_argument("--peer-image", type=Path)
    resumed.add_argument("--peer-sha256")
    resumed.add_argument("--joined-warm", type=Path)
    resumed.add_argument("--joined-warm-sha256")
    paid = commands.add_parser("resume-paid")
    paid.add_argument("backing", type=Path)
    for name in ("warm", "peer-image", "receiver-worker"):
        paid.add_argument("--" + name, type=Path, required=True)
    for name in ("warm-sha256", "peer-sha256", "receiver-sha256", "funding-audit-sha256",
                 "horizon-proof-sha256", "receiver-probe-sha256"):
        paid.add_argument("--" + name, required=True)
    paid.add_argument("--valid-until", type=int, required=True)
    restart = commands.add_parser("restart-paid")
    restart.add_argument("backing", type=Path)
    restart.add_argument("--warm", type=Path, required=True)
    restart.add_argument("--peer-image", type=Path, required=True)
    paid_retry = restart.add_mutually_exclusive_group()
    paid_retry.add_argument("--after-stale-cut", action="store_true")
    paid_retry.add_argument("--after-paused-review", action="store_true")
    for name in ("warm-sha256", "peer-sha256", "pause-replay-sha256"):
        restart.add_argument("--" + name, required=True)
    start = commands.add_parser("start-paid-native")
    start.add_argument("backing", type=Path)
    start.add_argument("--continuation", choices=PAID_RESTARTS, required=True)
    start.add_argument("--staged-sha256", required=True)
    initial_paid = commands.add_parser("resume-initial-paid")
    initial_paid.add_argument("backing", type=Path)
    initial_paid.add_argument("--peer-image", type=Path, required=True)
    initial_paid.add_argument("--check-only", action="store_true")
    for name in ("warm-sha256", "warm-stopped-sha256", "funding-audit-sha256", "stopped-replay-sha256", "peer-sha256"):
        initial_paid.add_argument("--" + name, required=True)
    settled = commands.add_parser("resume-settled-observation")
    settled.add_argument("backing", type=Path)
    settled.add_argument("--peer-image", type=Path, required=True)
    settled.add_argument("--check-only", action="store_true")
    for name in ("warm-sha256", "warm-stopped-sha256", "onward-replay-sha256", "stopped-replay-sha256", "peer-sha256"):
        settled.add_argument("--" + name, required=True)
    intake = commands.add_parser("settled-peer-intake")
    intake.add_argument("backing", type=Path)
    plan_parser = commands.add_parser("plans")
    plan_parser.add_argument("backing", type=Path)
    plan_parser.add_argument("--lane", choices=("create", "cold"), required=True)
    plan_parser.add_argument("--warm", type=Path)
    plan_parser.add_argument("--retained", nargs="?", const="continuation-01",
                             choices=CONTINUATIONS)
    protect = commands.add_parser("peer-protect")
    protect.add_argument("backing", type=Path)
    protect.add_argument("--continuation", choices=CONTINUATIONS)
    renew = commands.add_parser("peer-renewal")
    renew.add_argument("backing", type=Path)
    renew.add_argument("--term-proposal-sha256", required=True)
    handoff = commands.add_parser("exchange")
    handoff.add_argument("backing", type=Path)
    handoff.add_argument("evidence", type=Path)
    stop = commands.add_parser("stop")
    stop.add_argument("backing", type=Path)
    s20.add_commands(commands)
    s21.add_commands(commands)
    s22.add_commands(commands)
    s23.add_commands(commands)
    s25.add_commands(commands)
    args = parser.parse_args()
    primary = sys.modules[__name__]
    if args.action in ("inside", "launch") and s25.is_selected(read_json(args.selection)):
        s25.activate(primary)
    if args.action in s25.COMMANDS:
        s25.activate(primary)
        return s25.COMMANDS[args.action](primary, args)
    if args.action == "inside":
        return run_inside(args.selection, args.sha256, args.retained, args.continuation)
    if args.action == "stop":
        return publish(args.backing / "main/exchange/stop", b"join\n")
    if args.action in s20.COMMANDS:
        return s20.COMMANDS[args.action](sys.modules[__name__], args)
    if args.action in s21.COMMANDS:
        return s21.COMMANDS[args.action](sys.modules[__name__], args)
    if args.action in s22.COMMANDS:
        return s22.COMMANDS[args.action](sys.modules[__name__], args)
    if args.action in s23.COMMANDS:
        return s23.COMMANDS[args.action](sys.modules[__name__], args)
    return {"seal": seal, "seal-s19": seal_s19, "launch": launch, "plans": plans,
            "exchange": exchange, "resume": resume, "resume-paid": resume_paid,
            "restart-paid": restart_paid, "start-paid-native": start_paid_native,
            "resume-initial-paid": resume_initial_paid, "resume-settled-observation": resume_settled_observation,
            "settled-peer-intake": authorize_settled_intake, "peer-protect": authorize_peer_protection,
            "peer-renewal": authorize_peer_renewal}[args.action](args)


if __name__ == "__main__":
    sys.exit(main())
