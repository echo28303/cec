"""Owner-side controller for a fresh S20 installed renewal journey."""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from cec_artifacts import Store, need, read_json, write_json


SELECTION = "cec-wallet-gui-s20-renewal-selection-v1"
ARCHIVE_VERIFIER_SELECTION = "cec-wallet-gui-s20-fresh-archive-verifier-selection-v1"
ARCHIVE_VERIFIER = "pndr-archive-verifier"
ARCHIVE_VERIFIER_FEATURES = {
    "pndr-ledger-candidate", "pndr-local-network-candidate", "pndr-note-import-candidate",
    "pndr-recovery-candidate", "pndr-send-candidate",
}
BACKING = re.compile(r"gui-s20-r1-[0-9]{2}")
OBSERVE_SELECTION = "a3627925466309a59a9067d1709b3c2e455a548f3b55c269d73107504baa101d"
RENEWAL = "s20-renewed-01"
NATIVE_STOPPED = "s20-initial-native-stop.json"
HORIZON_INPUTS = ("original", "enrollment", "original-recovery-kit", "sa/config", "sb/config")
BLOCK_SECONDS = 12
EPOCH_BLOCKS = 5
SIGNER_MAX_HEIGHT = 255
PROVIDER_ISSUANCE_RESERVE_SECONDS = 86_400
S19_ENTRY = "e76c34a2918c4f92abf33b1f0aa29bda7be326a2"
R3_WALLET_HEAD = "57575dcd6d4197dcefad6bb2a3cdc750d2908ac8"
R3_WALLET_TREE = "e30e90676742ddbab46b20028c1211a2d6e1fd21"
RUN04_ENTRY = "2cf14099b90baf92b5fd39ff44a550d6007e112d"
RUN04_ENTRY_TREE = "ace02cfd7d3c6abe2decaf49d07959cfe132e47d"
RUN03_VERIFIER_SHA256 = "bb4ac3567184dbb97ecc9fb550825a5c1e04e904b96a4454601bbd768854cbc1"
RUN03_PEER_SHA256 = "cd731ff4740a3f29efdd7270f7b100e51f9cb30e2a49e2dcf4af1035aecc5945"
RUN05_ENTRY = "ba4e343699f73cd293620248315a9cd9e7892bb0"
RUN05_ENTRY_TREE = "4a64a57e2f7094838e8b1b20b7909f07c3a6c99b"
RUN04_VERIFIER_SHA256 = "07700b61760ebd7d3e5d7b64882b1e5b1b6a2a279cb308b332705f7154829b94"
RUN04_PEER_SHA256 = "9342251c4c1d7f5c4e198f3815fe5a0e5ec74ff5030f2b2b9521229cf686d87b"
LINKED_ARCHIVE_INPUTS = {
    "crates/cec-wallet/src/pndr_recovery.rs",
    "crates/cec-wallet/src/pndr_send_contact.rs",
}
REVIEWED_CHANGE_VERIFIER_INPUTS = {
    "crates/cec-abci/src/pndr_archive.rs",
    *(f"crates/cec-wallet/src/{name}.rs" for name in (
        "pndr_archive_verifier", "pndr_owner_services", "pndr_owner_runtime", "pndr_owner_backend",
        "send_planning", "send_review")),
}
REVIEWED_CHANGE_INPUTS = REVIEWED_CHANGE_VERIFIER_INPUTS | {
    f"crates/cec-wallet/src/{name}.rs" for name in (
        "installed_setup", "installed_setup_successor", "native_recipient_trust")
}
REVIEWED_CHANGE_PROBE_MODE = "--supports-reviewed-change"
REVIEWED_CHANGE_PROBE_REPLY = b"PNDR-NATIVE-ARCHIVE-REVIEWED-CHANGE-v1\n"
SHORT_INITIAL_ACTION_SECONDS = 1800
SHORT_INITIAL_NATIVE_INPUTS = {
    "crates/cec-wallet/src/installed_setup.rs",
    "crates/cec-wallet/examples/send_financial.rs",
    "crates/cec-wallet/examples/send_financial/gui_s18_installed.rs",
}
PEER_HELPER = "send_financial"
PEER_HELPER_FEATURES = ARCHIVE_VERIFIER_FEATURES | {"wallet-accounts-candidate"}
HEX256 = re.compile(r"[a-f0-9]{64}")
SOCKET_WAIT = 0.25
# The preserved observe-first image owns both sides of its original native IPC.
# These S20 call sites add a separate helper, expiry projection and exact q Review.
OBSERVE_DELTA = {
    "crates/cec-wallet/examples/send_financial.rs",
    "crates/cec-wallet/examples/send_financial/gui_s18_installed.rs",
    "crates/cec-wallet/src/installed_setup.rs",
    "crates/cec-wallet/src/installed_setup_successor.rs",
    "crates/cec-wallet/src/send_input_plan.rs",
    "crates/cec-wallet/src/send_planning.rs",
    "crates/cec-wallet/src/send_review.rs",
}


def initial_action_seconds(owner, selected):
    purpose = selected.get("qualification", {})
    if "initial_action_seconds" not in purpose:
        return owner.WINDOW
    seconds = purpose["initial_action_seconds"]
    need(purpose["schema"] == SELECTION
         and type(seconds) is int and seconds == SHORT_INITIAL_ACTION_SECONDS
         and selected["installation_schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and selected["funded_seconds"] == owner.WINDOW
         and BACKING.fullmatch(Path(purpose["backing"]).name)
         and int(Path(purpose["backing"]).name[-2:]) >= 3
         and purpose.get("archive_verifier", {}).get("schema") == ARCHIVE_VERIFIER_SELECTION,
         "S20_EXACT_FRESH_30_MINUTE_INITIAL_ACTION_SELECTION")
    return seconds


def initial_installation(owner, selected, path):
    installation = read_json(path)
    seconds = initial_action_seconds(owner, selected)
    origin, until = (installation[name] for name in ("clock_seconds", "funded_until"))
    marker = installation.get("initial_action_seconds")
    need(type(origin) is int and type(until) is int and until == origin + seconds
         and ((installation["schema"] == owner.INITIAL_INSTALLATION_SCHEMA
               and type(marker) is int and marker == seconds) if seconds != owner.WINDOW
              else "initial_action_seconds" not in installation), "S20_EXACT_ISSUER_INITIAL_ACTION_TERM")
    return origin, until


def peer_pin(owner, selected):
    if initial_action_seconds(owner, selected) != owner.WINDOW:
        return selected["qualification"]["native_helper"]
    return selected["executable"]


def linked_archive_backing(backing):
    return int(Path(backing).name[-2:]) >= 4


def reviewed_change_backing(backing):
    return int(Path(backing).name[-2:]) >= 5


def exact_source_changes(owner, entry, tree, head, allowed, refusal):
    paths = set(owner.git("diff", "--name-only", entry, head, "--",
                          "Cargo.lock", "Cargo.toml", "crates", "experiments", "tools").splitlines())
    need(owner.git("rev-parse", entry + "^{tree}") == tree
         and owner.git("merge-base", entry, head) == entry
         and paths == allowed, refusal)
    return {path: {"previous_sha256": owner.git_file_digest(entry, path),
                   "current_sha256": owner.git_file_digest(head, path)} for path in sorted(paths)}


def linked_archive_change(owner, head):
    return exact_source_changes(owner, RUN04_ENTRY, RUN04_ENTRY_TREE, head, LINKED_ARCHIVE_INPUTS,
                                "S20_EXACT_LINKED_ARCHIVE_REVIEW_SLICE")


def reviewed_change_source(owner, head):
    return exact_source_changes(owner, RUN05_ENTRY, RUN05_ENTRY_TREE, head, REVIEWED_CHANGE_INPUTS,
                                "S20_EXACT_REVIEWED_CHANGE_SLICE")


def changed_observe_inputs(owner, setup, setup_source, *, renewed_verifier, short_initial=False,
                           linked_archive=False, reviewed_change=False):
    source = setup_source["head"]
    paths = sorted(setup["inputs"])
    s19_delta = set(owner.git("diff", "--name-only", source, S19_ENTRY, "--", *paths).splitlines())
    s20_delta = set(owner.git("diff", "--name-only", S19_ENTRY, "HEAD", "--", *paths).splitlines())
    need(owner.git("merge-base", source, "HEAD") == source
         and owner.git("rev-parse", source + "^{tree}") == setup_source["tree"]
         and s19_delta == {f"crates/cec-wallet/src/{name}.rs"
                          for name in ("native_assets", "native_chain_trust", "native_presentation")}
         and len(paths) == 626 and int(setup["artifact"]["profile"]["opt_level"]) > 0,
         "S20_EXACT_OBSERVE_FIRST_COMPILER_INPUTS")
    if renewed_verifier:
        # Keep the precise input differences of the retained observe-first
        # image. Short-term runs execute the separately verified peer helper.
        term_delta = set(owner.git("diff", "--name-only", R3_WALLET_HEAD, "HEAD", "--", *paths).splitlines())
        expected_term_delta = SHORT_INITIAL_NATIVE_INPUTS if short_initial else set()
        if linked_archive:
            expected_term_delta = expected_term_delta | LINKED_ARCHIVE_INPUTS
        if reviewed_change:
            expected_term_delta = expected_term_delta | REVIEWED_CHANGE_INPUTS
        need(owner.git("rev-parse", R3_WALLET_HEAD + "^{tree}") == R3_WALLET_TREE
             and owner.git("merge-base", R3_WALLET_HEAD, "HEAD") == R3_WALLET_HEAD
             and term_delta == expected_term_delta,
             "S20_EXACT_R3_VS_LEGACY_OBSERVE_INPUT_CLOSURE")
    else:
        need(s20_delta <= OBSERVE_DELTA, "S20_EXACT_OBSERVE_FIRST_COMPILER_INPUTS")
    evidence = {}
    for path in sorted(s19_delta | s20_delta):
        legacy = setup["inputs"][path]
        current = owner.digest(owner.SOURCE / path)
        need(owner.git_file_digest(source, path) == legacy and owner.git_file_digest("HEAD", path) == current,
             "S20_OBSERVE_FIRST_EXACT_LEGACY_AND_CURRENT_INPUT")
        evidence[path] = {"legacy_sha256": legacy, "current_sha256": current}
    return evidence


def check_archive_verifier_artifact(owner, artifact):
    source = owner.SOURCE / "crates/cec-wallet"
    need(artifact["target"]["name"] == ARCHIVE_VERIFIER
         and artifact["target"]["kind"] == artifact["target"]["crate_types"] == ["bin"]
         and Path(artifact["target"]["src_path"]) == source / "src/bin/pndr-archive-verifier.rs"
         and Path(artifact["manifest_path"]) == source / "Cargo.toml"
         and not artifact["profile"]["test"] and str(artifact["profile"]["opt_level"]) == "3"
         and len(artifact["features"]) == len(ARCHIVE_VERIFIER_FEATURES)
         and set(artifact["features"]) == ARCHIVE_VERIFIER_FEATURES,
         "S20_EXACT_OPTIMIZED_ARCHIVE_VERIFIER_ROLE")


def check_peer_helper_artifact(owner, artifact):
    source = owner.SOURCE / "crates/cec-wallet"
    need(artifact["target"]["name"] == PEER_HELPER
         and artifact["target"]["kind"] == ["example"] and artifact["target"]["crate_types"] == ["bin"]
         and Path(artifact["target"]["src_path"]) == source / "examples/send_financial.rs"
         and Path(artifact["manifest_path"]) == source / "Cargo.toml"
         and not artifact["profile"]["test"] and str(artifact["profile"]["opt_level"]) == "3"
         and len(artifact["features"]) == len(PEER_HELPER_FEATURES)
         and set(artifact["features"]) == PEER_HELPER_FEATURES, "S20_EXACT_OPTIMIZED_PEER_HELPER_ROLE")


def compiler_build(owner, directory, name, expected):
    need(directory.resolve(strict=True) == directory and directory.is_dir()
         and directory.stat().st_uid == os.getuid() and not directory.stat().st_mode & 0o022
         and HEX256.fullmatch(expected), "S20_PRIVATE_COMPILER_ROLE_BUILD")
    revision = directory / "source.txt"
    head, tree = revision.read_text().splitlines()
    need(re.fullmatch(r"[a-f0-9]{40}", head) and re.fullmatch(r"[a-f0-9]{40}", tree)
         and owner.git("rev-parse", head + "^{tree}") == tree
         and owner.git("merge-base", head, "HEAD") == head, "S20_EXACT_COMPILER_ROLE_SOURCE")
    receipt = directory / "compiler.jsonl"
    artifacts = [row for row in map(json.loads, receipt.read_bytes().splitlines())
                 if row["reason"] == "compiler-artifact" and row.get("executable")
                 and row["target"]["name"] == name]
    need(len(artifacts) == 1, "S20_ONE_COMPILED_ROLE")
    [artifact] = artifacts
    actual = Path(artifact["executable"])
    image = directory / name
    depfile = image.with_suffix(".d")
    need(all(path.resolve(strict=True) == path and stat.S_ISREG(path.stat().st_mode)
             and path.stat().st_uid == os.getuid() for path in (actual, image, depfile))
         and owner.digest(actual) == owner.digest(image) == expected
         and owner.digest(actual.with_suffix(".d")) == owner.digest(depfile), "S20_EXACT_COMPILER_ROLE_BYTES")
    return head, tree, receipt, revision, artifact


def exact_compiler_inputs(owner, role, head, required, expected):
    need(role["binary_sha256"] == expected and required <= role["inputs"].keys()
         and not owner.git("diff", "--name-only", head, "HEAD", "--", *sorted(role["inputs"])),
         "S20_EXACT_COMPILER_ROLE_CLOSURE")
    for path, pin in role["inputs"].items():
        need(owner.git_file_digest(head, path) == pin, "S20_EXACT_COMPILER_ROLE_INPUT")


def reviewed_change_probe(pin):
    target = Path(pin["path"])
    with ExitStack() as owned:
        def readonly(path):
            return owned.enter_context(os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb"))

        image = readonly(target)
        info = os.fstat(image.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o500 and image.read(4) == b"\x7fELF",
             "S20_REVIEWED_CHANGE_PROBE_IMAGE")
        image.seek(0)
        need(hashlib.file_digest(image, "sha256").hexdigest() == pin["sha256_hex"],
             "S20_REVIEWED_CHANGE_PROBE_IMAGE_DIGEST")
        image.seek(0)
        runtime = subprocess.run(["/usr/bin/ldd", f"/proc/{os.getpid()}/fd/{image.fileno()}"],
                                 env={}, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
        need(runtime.returncode == 0 and len(runtime.stdout) <= 65536 and not runtime.stderr
             and b"not found" not in runtime.stdout, "S20_REVIEWED_CHANGE_PROBE_ELF_RUNTIME")
        libraries = sorted({Path(word) for word in os.fsdecode(runtime.stdout).split() if word.startswith("/")})
        need(0 < len(libraries) <= 64, "S20_REVIEWED_CHANGE_PROBE_LIBRARY_COUNT")
        command = ["/usr/bin/bwrap", "--die-with-parent", "--unshare-all", "--clearenv", "--tmpfs", "/",
                   "--proc", "/proc", "--dev", "/dev", "--perms", "0700", "--dir", "/work", "--chdir", "/work",
                   "--ro-bind-fd", str(image.fileno()), "/archive-verifier"]
        fds = [image.fileno()]
        dependency_pins = {}
        for library in libraries:
            held = readonly(library.resolve(strict=True))
            facts = os.fstat(held.fileno())
            need(stat.S_ISREG(facts.st_mode) and facts.st_uid == 0 and not facts.st_mode & 0o022,
                 "S20_REVIEWED_CHANGE_PROBE_PUBLIC_RUNTIME_LIBRARY")
            dependency_pins[str(library)] = hashlib.file_digest(held, "sha256").hexdigest()
            held.seek(0)
            fds.append(held.fileno())
            command += ["--ro-bind-fd", str(held.fileno()), str(library)]
        command += ["--setenv", "RAYON_NUM_THREADS", "4", "--remount-ro", "/",
                    "--", "/archive-verifier", REVIEWED_CHANGE_PROBE_MODE]
        result = subprocess.run(command, env={}, stdin=subprocess.DEVNULL, capture_output=True,
                                pass_fds=tuple(fds), timeout=30, check=False)
        after = os.fstat(image.fileno())
        need(result.returncode == 0 and result.stdout == REVIEWED_CHANGE_PROBE_REPLY and not result.stderr
             and (after.st_size, after.st_ctime_ns) == (info.st_size, info.st_ctime_ns),
             "S20_REVIEWED_CHANGE_PROBE_EXACT_RESPONSE")
        return {"mode": REVIEWED_CHANGE_PROBE_MODE, "verifier_sha256": pin["sha256_hex"],
                "reply_sha256": hashlib.sha256(result.stdout).hexdigest(), "runtime_libraries_sha256": dependency_pins}


def seal_archive_verifier(owner, args, old_pin):
    directory = args.archive_verifier_build
    linked = linked_archive_backing(args.backing)
    reviewed = reviewed_change_backing(args.backing)
    excluded = {old_pin["sha256_hex"]} | ({RUN03_VERIFIER_SHA256} if linked else set())
    if reviewed:
        excluded.add(RUN04_VERIFIER_SHA256)
    need(int(args.backing.name[-2:]) >= 2 and args.archive_verifier_sha256 not in excluded,
         "S20_FRESH_ARCHIVE_VERIFIER_BUILD")
    head, tree, receipt, revision, artifact = compiler_build(
        owner, directory, ARCHIVE_VERIFIER, args.archive_verifier_sha256)
    linked_inputs = linked_archive_change(owner, RUN05_ENTRY if reviewed else head) if linked else {}
    reviewed_inputs = reviewed_change_source(owner, head) if reviewed else {}
    if not linked:
        need(head == R3_WALLET_HEAD and tree == R3_WALLET_TREE, "S20_EXACT_ARCHIVE_VERIFIER_SOURCE")
    check_archive_verifier_artifact(owner, artifact)
    store = Store(owner.SOURCE / ".local/s20-role-store")
    role = owner.build_roles(store, receipt, directory, {ARCHIVE_VERIFIER: "verifier"})["verifier"]
    required = {f"crates/cec-wallet/src/{name}.rs" for name in (
        "bin/pndr-archive-verifier", "pndr_archive_verifier", "pndr_api", "pndr_recovery", "pndr_workflow_store")}
    required.update(linked_inputs)
    if reviewed:
        required.update(REVIEWED_CHANGE_VERIFIER_INPUTS)
    exact_compiler_inputs(owner, role, head, required, args.archive_verifier_sha256)
    pin = owner.file_pin(store.verify(role["binary_sha256"]))
    return pin, {"schema": ARCHIVE_VERIFIER_SELECTION, "previous": old_pin, "selected": pin,
                 "source": {"head": head, "tree": tree}, "store": str(store.root), "role": role,
                 "source_receipt_sha256": owner.digest(revision),
                 **({"linked_sender_inputs": linked_inputs,
                     "superseded_s20_verifier_sha256": RUN03_VERIFIER_SHA256} if linked else {}),
                 **({"reviewed_change_inputs": reviewed_inputs, "reviewed_change_probe": reviewed_change_probe(pin),
                     "superseded_run04_verifier_sha256": RUN04_VERIFIER_SHA256} if reviewed else {})}


def seal_peer_helper(owner, args):
    directory = args.native_helper_build
    linked = linked_archive_backing(args.backing)
    reviewed = reviewed_change_backing(args.backing)
    if linked:
        need(args.native_helper_sha256 != RUN03_PEER_SHA256, "S20_FRESH_LINKED_ARCHIVE_PEER_IMAGE")
    if reviewed:
        need(args.native_helper_sha256 != RUN04_PEER_SHA256, "S20_FRESH_REVIEWED_CHANGE_PEER_IMAGE")
    head, tree, receipt, revision, artifact = compiler_build(
        owner, directory, PEER_HELPER, args.native_helper_sha256)
    check_peer_helper_artifact(owner, artifact)
    role = owner.build_roles(None, receipt, directory, {PEER_HELPER: "setup"}, fixture=True)["setup"]
    required = SHORT_INITIAL_NATIVE_INPUTS
    if linked:
        required = required | LINKED_ARCHIVE_INPUTS
    if reviewed:
        required = required | REVIEWED_CHANGE_INPUTS
    exact_compiler_inputs(owner, role, head, required, args.native_helper_sha256)
    return {"source": {"head": head, "tree": tree}, "source_receipt_sha256": owner.digest(revision), "role": role}


def seal(owner, args):
    output = args.output
    need(output.resolve() == output and output.parent == owner.SOURCE / ".local/s20-selections"
         and output.name == f"s20-{args.backing.name[-2:]}.json"
         and not os.path.lexists(output) and not os.path.lexists(args.backing), "S20_NEW_SELECTION")
    backing_path(owner, args.backing)
    linked = linked_archive_backing(args.backing)
    reviewed = reviewed_change_backing(args.backing)
    alternate_verifier = args.archive_verifier_build is not None
    need(alternate_verifier == (args.archive_verifier_sha256 is not None), "S20_COMPLETE_ARCHIVE_VERIFIER_OPTIONS")
    short_initial = args.initial_action_seconds is not None
    need(not short_initial or (alternate_verifier and int(args.backing.name[-2:]) >= 3
                              and args.initial_action_seconds == SHORT_INITIAL_ACTION_SECONDS),
         "S20_NEW_30_MINUTE_INITIAL_ACTION_SCOPE")
    need(short_initial == (args.native_helper_build is not None), "S20_SHORT_INITIAL_HELPER_COMPILER_RECEIPT")
    need(not linked or short_initial, "S20_LINKED_ARCHIVE_REQUIRES_SHORT_INITIAL_SELECTION")
    need(not owner.git("status", "--porcelain", "--untracked-files=no"), "S20_FROZEN_CONTROLLER_SOURCE")
    if linked:
        linked_archive_change(owner, RUN05_ENTRY if reviewed else "HEAD")
    if reviewed:
        reviewed_change_source(owner, "HEAD")
    need(hashlib.sha256(owner.owner_file(args.observe_selection, 2**21)).hexdigest() == OBSERVE_SELECTION,
         "S20_KNOWN_OBSERVE_FIRST_BUILD_RECEIPT")
    observed = read_json(args.observe_selection)
    provenance = observed["qualification"]
    need(observed["schema"] == owner.SCHEMA and observed["fixture"] == str(owner.ROOT)
         and provenance["schema"] == owner.S19_OBSERVE_FIRST
         and observed["artifact_build"] == owner.S19_BASE_BUILD, "S20_OBSERVE_FIRST_ARTIFACT_ONLY")
    store = Store(observed["artifact_export"], create=False)
    _, build = store.select(observed["artifact_build"])
    frozen = build["provenance"]
    need(frozen["source"] == provenance["catalog_source"]
         and owner.digest(owner.GUARD) == frozen["guard_candidate_sha256"]
         and owner.digest(owner.RESOURCE) == owner.RESOURCE_SHA == frozen["resource_policy_sha256"],
         "S20_AUTHENTICATED_BASE_ROLES")
    daemon = frozen["frozen_roles"]["coordinator"]["retained_daemon_source"]
    baseline = owner.s13.PROVIDER_BASELINE
    need(owner.git("merge-base", baseline, daemon["head"]) == baseline
         and owner.git("rev-parse", daemon["head"] + "^{tree}") == daemon["tree"]
         and daemon["dirty_tree"] == [], "S20_OPTIMIZED_PROVIDER_PROVENANCE")
    provider = frozen["frozen_roles"]["coordinator"]
    paths = set(provider["inputs"])
    changed = set(provider["discovery_only_inputs"])
    successor = provider["discovery_only_source"]
    need(len(paths) == 49 and successor == owner.INITIAL_RECEIVER_ONLY_SOURCE
         and changed == {f"experiments/pndr-mailbox/src/bin/s17_coordinator/{name}"
                         for name in ("delivery.rs", "mod.rs")}
         and not provider["artifact"]["profile"]["test"]
         and int(provider["artifact"]["profile"]["opt_level"]) > 0
         and provider["binary_sha256"] == observed["workers"]["coordinator"]["sha256_hex"],
         "S20_AUTHENTICATED_49_PROVIDER_INPUTS")
    for path, expected in provider["inputs"].items():
        need(owner.git_file_digest(daemon["head"], path) == expected
             and owner.digest(owner.SOURCE / path) == (
                 owner.git_file_digest(successor, path) if path in changed else expected),
             "S20_EXACT_PROVIDER_COMPILER_INPUT")
    setup = provenance["setup_role"]
    delta = changed_observe_inputs(owner, setup, provenance["setup_source"], renewed_verifier=alternate_verifier,
                                  short_initial=short_initial, linked_archive=linked, reviewed_change=reviewed)
    for role, path in (("driver", "scripts/cec-lab"), ("artifact_helper", "scripts/cec_artifacts.py")):
        need(owner.digest(owner.SOURCE / path) == build["roles"][role]["sha256"],
             "S20_IMMUTABLE_EXECUTION_DRIVER")
    probe = args.native_helper
    need(probe.resolve(strict=True) == probe and probe.stat().st_uid == os.getuid()
         and probe.stat().st_mode & 0o100 and not probe.stat().st_mode & 0o222
         and owner.digest(probe) == args.native_helper_sha256, "S20_IMMUTABLE_NATIVE_HELPER")
    limits = {name: getattr(args, name) for name in
              ("initial_active_seconds", "renewed_active_seconds", "approval_active_seconds")}
    need(0 < limits["approval_active_seconds"] <= limits["renewed_active_seconds"]
         and limits["initial_active_seconds"] > 0
         and (not short_initial or limits["initial_active_seconds"] < SHORT_INITIAL_ACTION_SECONDS)
         and limits["initial_active_seconds"] + limits["renewed_active_seconds"]
         < (SIGNER_MAX_HEIGHT - 11) * BLOCK_SECONDS, "S20_DECLARED_ACTIVE_HEADROOM")
    workers = dict(observed["workers"])
    verifier = {}
    if alternate_verifier:
        workers["verifier"], amendment = seal_archive_verifier(owner, args, workers["verifier"])
        verifier = {"archive_verifier": amendment, "setup_compatible_input_proof": delta}
    initial = {"initial_action_seconds": args.initial_action_seconds,
               "native_helper_build": seal_peer_helper(owner, args)} if short_initial else {}
    selected = {
        **observed, "source": {"head": owner.git("rev-parse", "HEAD"),
                               "tree": owner.git("rev-parse", "HEAD^{tree}"), "dirty_tree": []},
        "script_sha256": owner.digest(Path(owner.__file__)), "workers": workers,
        "qualification": {
            "schema": SELECTION, "backing": str(args.backing), "observe_binary_receipt_sha256": OBSERVE_SELECTION,
            "controller_sha256": owner.digest(Path(__file__)), "role_catalog": observed["artifact_build"],
            "catalog_source": provenance["catalog_source"],
            "setup_source": provenance["setup_source"], "setup_store": provenance["setup_store"],
            "setup_role": setup, "setup_compatible_delta": sorted(delta),
            "native_helper": owner.file_pin(probe), **limits, **verifier, **initial,
        },
    }
    check_selection(owner, selected, build, checked_probe=amendment["reviewed_change_probe"] if reviewed else None)
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json(output, selected)
    print(owner.digest(output), flush=True)


def check_selection(owner, selected, build, *, checked_probe=None):
    purpose = selected["qualification"]
    backing_path(owner, Path(purpose["backing"]))
    linked = linked_archive_backing(purpose["backing"])
    reviewed = reviewed_change_backing(purpose["backing"])
    need(purpose["observe_binary_receipt_sha256"] == OBSERVE_SELECTION
         and purpose["controller_sha256"] == owner.digest(Path(__file__))
         and purpose["role_catalog"] == selected["artifact_build"] == owner.S19_BASE_BUILD
         and purpose["catalog_source"] == build["provenance"]["source"]
         and selected["installation_schema"] == owner.INITIAL_INSTALLATION_SCHEMA,
         "S20_EXACT_CONTROLLER_AND_INDEPENDENT_CATALOG")
    setup = selected["executable"]
    local = Store(purpose["setup_store"], create=False)
    need(setup["sha256_hex"] == purpose["setup_role"]["binary_sha256"]
         and str(local.verify(setup["sha256_hex"])) == setup["path"], "S20_PINNED_OBSERVE_FIRST_BINARY")
    probe = purpose["native_helper"]
    path = Path(probe["path"])
    need(path.resolve(strict=True) == path and path.stat().st_mode & 0o100 and not path.stat().st_mode & 0o222
         and owner.digest(path) == probe["sha256_hex"], "S20_EXACT_PROVIDER_HORIZON_PROBE")
    short_initial = initial_action_seconds(owner, selected) != owner.WINDOW
    need(not linked or short_initial, "S20_LINKED_ARCHIVE_REQUIRES_SHORT_INITIAL_SELECTION")
    if short_initial:
        peer = purpose["native_helper_build"]["role"]
        need(peer["binary_sha256"] == probe["sha256_hex"] and SHORT_INITIAL_NATIVE_INPUTS <= peer["inputs"].keys(),
             "S20_EXACT_SHORT_INITIAL_ROLE_BINDING")
        check_peer_helper_artifact(owner, peer["artifact"])
        # The frozen payer stays compatible with its historical inputs.
        # The fresh peer and exact q reader must parse the marked V2 term.
        with path.open("rb") as binary, mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as image:
            need(image.find(b"initial_action_seconds") >= 0, "S20_NATIVE_HELPER_SUPPORTS_30_MINUTE_SELECTION")
    amendment = purpose.get("archive_verifier")
    if amendment is not None:
        role = amendment["role"]
        pin = amendment["selected"]
        need(amendment["schema"] == ARCHIVE_VERIFIER_SELECTION
             and amendment["store"] == str(owner.SOURCE / ".local/s20-role-store")
             and pin == selected["workers"]["verifier"]
             and pin["sha256_hex"] == role["binary_sha256"] != amendment["previous"]["sha256_hex"]
             and amendment["previous"]["sha256_hex"] == build["provenance"]["frozen_roles"]["verifier"]["binary_sha256"],
             "S20_EXACT_FRESH_ARCHIVE_VERIFIER_AMENDMENT")
        if linked:
            source = amendment["source"]
            inputs = linked_archive_change(owner, RUN05_ENTRY if reviewed else source["head"])
            current = inputs if reviewed else linked_archive_change(owner, "HEAD")
            peer_build = purpose["native_helper_build"]
            need(source == peer_build["source"]
                 and owner.git("rev-parse", source["head"] + "^{tree}") == source["tree"]
                 and owner.git("merge-base", source["head"], "HEAD") == source["head"]
                 and inputs == current == amendment["linked_sender_inputs"]
                 and amendment["superseded_s20_verifier_sha256"] == RUN03_VERIFIER_SHA256
                 and pin["sha256_hex"] != RUN03_VERIFIER_SHA256 and probe["sha256_hex"] != RUN03_PEER_SHA256
                 and all(role["inputs"].get(path) == peer_build["role"]["inputs"].get(path) == record["current_sha256"]
                         and purpose["setup_compatible_input_proof"].get(path, {}).get("current_sha256")
                         == record["current_sha256"] for path, record in inputs.items()),
                 "S20_EXACT_SHARED_LINKED_ARCHIVE_COMPILER_SOURCE")
            if reviewed:
                reviewed_inputs = reviewed_change_source(owner, source["head"])
                need(reviewed_inputs == reviewed_change_source(owner, "HEAD") == amendment["reviewed_change_inputs"]
                     and amendment["superseded_run04_verifier_sha256"] == RUN04_VERIFIER_SHA256
                     and pin["sha256_hex"] != RUN04_VERIFIER_SHA256 and probe["sha256_hex"] != RUN04_PEER_SHA256
                     and all(peer_build["role"]["inputs"].get(path) == record["current_sha256"]
                             and purpose["setup_compatible_input_proof"].get(path, {}).get("current_sha256")
                             == record["current_sha256"] for path, record in reviewed_inputs.items())
                     and all(role["inputs"].get(path) == reviewed_inputs[path]["current_sha256"]
                             for path in REVIEWED_CHANGE_VERIFIER_INPUTS),
                     "S20_EXACT_SHARED_REVIEWED_CHANGE_COMPILER_SOURCE")
        else:
            need(amendment["source"] == {"head": R3_WALLET_HEAD, "tree": R3_WALLET_TREE},
                 "S20_EXACT_ARCHIVE_VERIFIER_SOURCE")
        check_archive_verifier_artifact(owner, role["artifact"])
        store = Store(amendment["store"], create=False)
        need(str(store.verify(role["binary_sha256"])) == pin["path"], "S20_IMMUTABLE_ARCHIVE_VERIFIER")
        if reviewed:
            verified = checked_probe if checked_probe is not None else reviewed_change_probe(pin)
            need(verified == amendment["reviewed_change_probe"], "S20_EXACT_REVIEWED_CHANGE_PROBE_RECHECK")


def backing_path(owner, root):
    need(root.resolve() == root and root.parent == owner.SOURCE / ".local" and BACKING.fullmatch(root.name),
         "S20_OWNED_BACKING_PATH")


def scope(owner, root):
    backing_path(owner, root)
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    maps = read_json(root / "backing.json")
    selected = read_json(main / "selection.json")
    need(Path(maps["main"]) == main and Path(maps["memory"]) == memory
         and all(path.is_dir() and path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077
                 for path in (root, main, memory))
         and selected["qualification"]["schema"] == SELECTION
         and selected["qualification"]["backing"] == str(root)
         and selected["script_sha256"] == owner.digest(Path(owner.__file__))
         and selected["qualification"]["controller_sha256"] == owner.digest(Path(__file__))
         and maps["selection_sha256"] == owner.digest(main / "selection.json"), "S20_EXACT_OWNED_BACKING")
    receipt = read_json(root / "namespace.json")
    need(owner.s13_setup.proc_identity(receipt["pid"]) == receipt, "S20_CURRENT_NAMESPACE")
    return main, memory, maps["selection_sha256"]


def record_digest(owner, path, maximum=2**20):
    return hashlib.sha256(owner.owner_file(path, maximum)).hexdigest()


def joined_wallet(owner, warm, expected, phase, installation, namespace):
    need(warm.resolve(strict=True) == warm and warm.name == "journey.json", "S20_EXACT_JOINED_REPORT_PATH")
    cleanup = warm.with_name("cleanup.json")
    joined = warm.with_name("native-owner-join.json")
    data, stop, writer = (read_json(path) for path in (warm, cleanup, joined))
    effects = writer["effect_totals"]
    positive = phase == "renewed"
    need(record_digest(owner, warm) == expected == writer["journey_sha256"]
         and data["lane"] == f"s20-{phase}" and data["result"] == "PASS"
         and data["bindings"]["selection_sha256"] == installation
         and data["bindings"]["namespace_sha256"] == namespace
         and data["closed"] == [app["local"] for app in data["processes"]]
         and data["processes"] and stop["sandbox_exit_code"] == 0
         and not stop["forced"] and stop["relay_socket_removed"]
         and writer["result"] == "PASS" and writer["writer"]["actor_socket_absent"]
         and writer["writer"]["writer_lock_released"]
         and (writer["native_stops"] > 0) == (phase != "expired")
         and effects["discovery_imported_payments"] == int(phase == "initial")
         and all(effects[key] == int(positive) for key in
                 ("dispatch_attempts", "dispatch_writes", "proof_jobs_started")), "S20_EXACT_ORDINARY_JOIN")
    for app in data["processes"]:
        identity = app["host"]
        try:
            live = owner.s13_setup.proc_identity(identity["pid"])
        except FileNotFoundError:
            continue
        need((live["boot_id"], live["start_ticks"]) != (identity["boot"], identity["start_ticks"]),
             "S20_PRIOR_DESKTOP_REALLY_JOINED")
    return {"journey_sha256": expected, "cleanup_sha256": record_digest(owner, cleanup),
            "owner_join_sha256": record_digest(owner, joined)}


def wallet_request(owner, args, phase):
    main, _, selection = scope(owner, args.backing)
    installation = owner.digest(main / "public-retained/installation.json")
    namespace = owner.digest(args.backing / "namespace.json")
    pins = joined_wallet(owner, args.warm, args.sha256, phase, installation, namespace)
    request = {"selection_sha256": selection, "installation_sha256": installation,
               "namespace_sha256": namespace, "report": str(args.warm), **pins}
    return main, request


def fund(owner, args):
    main, _, selection = scope(owner, args.backing)
    share = main / "exchange/receiving-share.bin"
    peer = main / "peer-protect-result.json"
    need(read_json(peer)["result"] == "PASS"
         and record_digest(owner, share, 32768) == args.share_sha256
         and not os.path.lexists(main / "peer-incoming-original.json"), "S20_EXACT_INITIAL_RECIPIENT")
    write_json(main / "funding-request.json", {"selection_sha256": selection, "share_sha256": args.share_sha256,
                                              "peer_protect_sha256": owner.digest(peer)})


def join_initial(owner, args):
    main, request = wallet_request(owner, args, "initial")
    need((main / "s20-funding-joined.json").is_file() and not (main / NATIVE_STOPPED).exists(),
         "S20_FUNDED_PREDECESSOR_READY_TO_JOIN")
    write_json(main / "initial-join-request.json", request)


def renew(owner, args):
    main, request = wallet_request(owner, args, "expired")
    memory = Path("/dev/shm") / f"cec-{args.backing.name}"
    horizon = read_json(main / "s20-provider-horizon.json")
    installation = read_json(main / "public-retained/installation.json")
    current = int(time.time())
    need((main / "initial-expired.json").is_file()
         and current >= installation["funded_until"]
         and args.valid_until > current
         and args.valid_until <= horizon["minimum_provider_ceiling"] - PROVIDER_ISSUANCE_RESERVE_SECONDS
         and not os.path.lexists(memory / "admission/managed-successor-01.json"),
         "S20_REAL_EXPIRY_AND_HALF_OPEN_PROVIDER_CEILING")
    write_json(main / "renewal-request.json", {**request, "valid_until": args.valid_until})


def peer_renew(owner, args):
    main, _, _ = scope(owner, args.backing)
    record = main / RENEWAL
    peer = Path(read_json(main / "selection.json")["qualification"]["native_helper"]["path"])
    approval = renewal_approval(owner, record, peer, args.term_proposal_sha256)
    need(not os.path.lexists(main / "peer-receiving-successor.json"), "S20_ONE_INDEPENDENT_PEER_RENEWAL")
    write_json(record / "peer-renewal-approved.json", approval)


def renewal_approval(owner, record, peer, term):
    request = owner.peer_renewal_request(record, peer, term)
    return {**request, "schema": "cec-wallet-gui-s20-peer-renewal-approved-v1"}


def peer_intake(owner, args):
    main, _, selection = scope(owner, args.backing)
    observed = main / "exchange/onward-observed.json"
    need(record_digest(owner, observed) == args.onward_observed_sha256
         and not os.path.lexists(main / "peer-onward-intake.json"), "S20_EXACT_SIGNED_ONWARD_INTAKE")
    write_json(main / RENEWAL / "peer-intake-request.json",
               {"selection_sha256": selection, "onward_observed_sha256": args.onward_observed_sha256})


def finish(owner, args):
    main, request = wallet_request(owner, args, "cold")
    need((main / RENEWAL / "peer-intake-result.json").is_file(), "S20_PEER_INTAKE_BEFORE_FINAL_AUDIT")
    write_json(main / RENEWAL / "cold-audit-request.json", request)


def plans(owner, args):
    main, memory, _ = scope(owner, args.backing)
    prior_phases = {"expired": "initial", "renewed": "expired", "cold": "renewed"}
    phase = args.lane
    if phase != "initial":
        installation = owner.digest(main / "public-retained/installation.json")
        namespace = owner.digest(args.backing / "namespace.json")
        need(args.prior is not None and args.prior_sha256 is not None, "S20_JOINED_PRIOR_DESKTOP")
        pins = joined_wallet(owner, args.prior, args.prior_sha256, prior_phases[phase], installation, namespace)
        if phase == "expired":
            need((main / "initial-expired.json").is_file()
                 and read_json(main / "initial-joined.json")["desktop"] == pins
                 and not os.path.lexists(memory / "admission/managed-successor-01.json"), "S20_EXPIRED_INERT_PLAN")
        else:
            ready = read_json(main / RENEWAL / "paid-renewal-ready.json")
            term = memory / "admission/managed-successor-01.json"
            need(ready["term_proposal_sha256"] == owner.digest(term)
                 and ready["not_before"] <= time.time() < ready["valid_until"], "S20_LIVE_RENEWED_PLAN")
            if phase == "renewed":
                previous = read_json(main / "renewal-request.json")
                need(all(previous[key] == value for key, value in pins.items()), "S20_EXACT_EXPIRED_REFUSAL")
            else:
                need((main / "exchange/onward-observed.json").is_file()
                     and (main / RENEWAL / "peer-intake-result.json").is_file(), "S20_SIGNED_SETTLED_COLD_PLAN")
    else:
        need(args.prior is None and args.prior_sha256 is None
             and not os.path.lexists(memory / "desktop/source"), "S20_VIRGIN_INSTALLATION_PLAN")
    original = argparse.Namespace(backing=args.backing, lane="create" if phase == "initial" else "cold",
                                  warm=None if args.prior is None else args.prior.parent, retained=None)
    owner.plans(original, output=args.backing / f"launch-s20-{phase}.json")


def exchange(owner, args):
    main, _, _ = scope(owner, args.backing)
    inbox = main / "exchange"
    lane = args.evidence
    need(lane.resolve(strict=True) == lane and lane.is_dir(), "S20_EXISTING_PRIVATE_EXCHANGE")
    pairs = {"initial": [(lane, inbox, "receiving-share.bin", 32768),
                         (main, lane, "funded-initial.json", 65536)],
             "renewed": [(inbox, lane, "funded.json", 65536),
                         (lane, inbox, "onward-review-staged.json", 8192),
                         (inbox, lane, "onward-approval-enabled.json", 8192),
                         (lane, inbox, "held-acknowledgement.json", 65536),
                         (inbox, lane, "onward-observed.json", 65536)],
             "cold": [(inbox, lane, "onward-observed.json", 65536)]}
    while not (inbox / "stop").exists():
        for source, destination, name, maximum in pairs[args.lane]:
            from_path = source / name
            output_name = "funded.json" if name == "funded-initial.json" else name
            to_path = destination / output_name
            if not from_path.is_file():
                continue
            if name == "receiving-share.bin":
                journey = source / "journey.json"
                checked = read_json(journey)["checks"].get("checked_receiving") if journey.is_file() else None
                if checked is None:
                    continue
                need(checked["filename"] == name, "S20_EXACT_DESKTOP_SHARE_NAME")
            raw = owner.owner_file(from_path, maximum)
            if name == "receiving-share.bin":
                need(hashlib.sha256(raw).hexdigest() == checked["public_share_sha256"],
                     "S20_COMPLETE_DESKTOP_SHARE")
            if os.path.lexists(to_path):
                need(owner.owner_file(to_path, maximum) == raw, "S20_IDENTICAL_EXCHANGE_COPY")
            else:
                owner.publish(to_path, raw)
        if (lane / ("funded.json" if args.lane == "initial" else "onward-observed.json")).is_file():
            return
        time.sleep(SOCKET_WAIT)


COMMANDS = {"seal-s20": seal, "fund-s20": fund, "join-s20": join_initial, "renew-s20": renew,
            "peer-renewal-s20": peer_renew, "peer-intake-s20": peer_intake, "finish-s20": finish,
            "plans-s20": plans, "exchange-s20": exchange}


def add_commands(commands):
    for name in COMMANDS:
        group = commands.add_parser(name)
        if name != "seal-s20":
            group.add_argument("backing", type=Path)
    parsers = commands.choices
    for key in ("observe-selection", "native-helper", "backing", "output"):
        parsers["seal-s20"].add_argument("--" + key, type=Path, required=True)
    parsers["seal-s20"].add_argument("--native-helper-sha256", required=True)
    parsers["seal-s20"].add_argument("--native-helper-build", type=Path)
    parsers["seal-s20"].add_argument("--archive-verifier-build", type=Path)
    parsers["seal-s20"].add_argument("--archive-verifier-sha256")
    parsers["seal-s20"].add_argument("--initial-action-seconds", type=int, choices=(SHORT_INITIAL_ACTION_SECONDS,))
    for key in ("initial-active-seconds", "renewed-active-seconds", "approval-active-seconds"):
        parsers["seal-s20"].add_argument("--" + key, type=int, required=True)
    parsers["fund-s20"].add_argument("--share-sha256", required=True)
    for name in ("join-s20", "renew-s20", "finish-s20"):
        parsers[name].add_argument("--warm", type=Path, required=True)
        parsers[name].add_argument("--sha256", required=True)
    parsers["renew-s20"].add_argument("--valid-until", type=int, required=True)
    parsers["peer-renewal-s20"].add_argument("--term-proposal-sha256", required=True)
    parsers["peer-intake-s20"].add_argument("--onward-observed-sha256", required=True)
    parsers["plans-s20"].add_argument("--lane", choices=("initial", "expired", "renewed", "cold"), required=True)
    parsers["plans-s20"].add_argument("--prior", type=Path)
    parsers["plans-s20"].add_argument("--prior-sha256")
    parsers["exchange-s20"].add_argument("evidence", type=Path)
    parsers["exchange-s20"].add_argument("--lane", choices=("initial", "renewed", "cold"), required=True)


class StopRequested(Exception):
    pass


class Journey:
    FUNDING_PREFIX = "s20"

    def __init__(self, owner, selected, expected, ctl, lab, runner, history, handover,
                 provider, peer, peer_job, installation, key, setup, initial_tick, *, installation_term=None):
        self.owner = owner
        self.selected = selected
        self.expected = expected
        self.ctl, self.lab, self.runner = ctl, lab, runner
        self.history, self.handover, self.provider = history, handover, provider
        self.peer, self.peer_job = peer, peer_job
        self.installation, self.key, self.setup = installation, key, setup
        self.initial_tick = initial_tick
        self.root = owner.ROOT
        self.exchange = self.root / "exchange"
        self.record = self.root / RENEWAL
        self.native = owner.NATIVE
        self.origin, self.initial_until = installation_term or initial_installation(owner, selected, installation)
        self.initial_seconds = self.initial_until - self.origin
        self.purpose = selected["qualification"]
        self.helper = Path(self.purpose["native_helper"]["path"])
        self.term_pin = None
        self.storage_ceiling = self.initial_until
        self.ready = owner.s13.LiveReadiness("S20")

    def check(self):
        if (self.exchange / "stop").is_file():
            raise StopRequested
        need(self.provider.poll() is None, "S20_ORIGINAL_PROVIDER_STILL_OWNED")

    def tick_initial(self):
        self.check()
        self.initial_tick()

    def tick_storage_only(self):
        self.check()
        self.owner.clock_update(self.origin, self.storage_ceiling)

    def tick_renewed(self):
        self.tick_storage_only()
        self.handover.tick()
        height = self.ready(self.history)
        if height is not None:
            self.history.advance(height - 1)
            if self.term_pin is not None:
                self.owner.header_pin(self.history, self.key, self.installation, self.term_pin)

    def expect(self, path, tick):
        while not path.is_file():
            tick()
            time.sleep(SOCKET_WAIT)
        self.check()
        return read_json(path)

    def join_actor(self, process, name, image, tick):
        try:
            self.owner.wait_join(process, name, tick)
        finally:
            if process.poll() is None:
                self.owner.s13_setup.shut_down(process, image)

    def cut(self, tick):
        while True:
            tick()
            rows = self.handover.sample()
            if rows and all(row["ready"] for row in rows):
                facts = {(row["height"], row["financial"]["completed_handovers"],
                          row["financial"]["remaining_handovers"]) for row in rows}
                if len(facts) == 1:
                    height, completed, remaining = facts.pop()
                    terminal = (completed + remaining + 1) * EPOCH_BLOCKS
                    need(terminal == SIGNER_MAX_HEIGHT and height < terminal, "S20_FINITE_NATIVE_SIGNER_BUDGET")
                    return {"native_height": height, "signed_through": self.history.last,
                            "completed_handovers": completed, "remaining_handovers": remaining,
                            "terminal_height": terminal, "maximum_consensus_seconds": (terminal - height - 1) * BLOCK_SECONDS}
            time.sleep(SOCKET_WAIT)

    def check_budget(self, target, seconds, action_until, cut, *, action_seconds=None):
        current = int(time.time())
        need(cut["maximum_consensus_seconds"] >= seconds
             and action_until - current >= (seconds if action_seconds is None else action_seconds),
            "S20_SIGNED_AND_WALL_TIME_HEADROOM")
        write_json(target, {**cut, "active_seconds_required": seconds, "observed_at": current,
                            "action_valid_until": action_until, "provider_ceiling": self.storage_ceiling})

    def verify_provider_horizon(self, record, tick):
        started = self.owner.isolated_child([self.helper, "--gui-s20-provider-horizon"],
                                            "provider-horizon-probe", record=record)
        self.join_actor(started, "provider-horizon-probe", self.helper, tick)
        output = record / "provider-horizon-probe.log"
        raw = read_json(output)
        current = int(time.time())
        proof = raw["min_max_funded_until"]
        need(raw["schema"] == "cec-wallet-gui-s20-provider-horizon-v1"
             and raw["capacity_id_hex"] == self.history.manifest["pndr_binding"]["capacity_id_hex"]
             and raw["origin"] == self.origin <= current < proof
             and proof == min(raw[role]["max_funded_until"] for role in ("p", "q"))
             and all(len(raw[role]["prepaid"]) == 2 and all(type(n) is int and n > 0 for n in raw[role]["prepaid"])
                     for role in ("p", "q")), "S20_AUTHENTICATED_BOTH_PROVIDER_FUNDING_TERMS")
        return {"probe": raw, "probe_log_sha256": self.owner.digest(output), "minimum_provider_ceiling": proof,
                "authenticated_at": current, "inputs_sha256": {role: {
                    name: record_digest(self.owner, self.root / role / name, 32768)
                    for name in HORIZON_INPUTS} for role in ("p", "q")}}

    def check_writer(self, account):
        with (account / "keyring/writer.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            need(not os.path.lexists(account / "actor.sock"), "S20_PROTECTED_OWNER_SOCKET_ABSENT")

    def verify_handshake(self, request):
        need(request["selection_sha256"] == self.expected
             and request["installation_sha256"] == self.owner.digest(self.installation)
             and all(HEX256.fullmatch(request[name]) for name in
                     ("journey_sha256", "cleanup_sha256", "owner_join_sha256", "namespace_sha256")),
             "S20_EXACT_DESKTOP_HANDSHAKE")
        self.check_writer(self.root / "desktop/source/account")
        return {key: request[key] for key in ("journey_sha256", "cleanup_sha256", "owner_join_sha256")}

    def replay(self, height, label, *, tick=None):
        path = self.root / f"{label}.log"
        if tick is None:
            self.ctl.invoke(self.lab, [self.history.run.binary("generator"), "__replay",
                            self.native, self.owner.HISTORY, height], label, 300)
        else:
            observer = self.owner.isolated_child([self.history.run.binary("generator"), "__replay",
                                                   self.native, self.owner.HISTORY, height], label, record=self.root)
            self.join_actor(observer, label, Path(self.history.run.binary("generator")), tick)
        checked = read_json(path)
        need(checked["height"] == height
             and checked["native_tip_hex"] == self.history.checkpoint_hash(height)
             and checked["state_hash_hex"] == self.history.checkpoint_state(height)
             and checked["monetary_records_complete"], "S20_INDEPENDENT_SIGNED_REPLAY")
        return path, checked

    def provider_headroom_until(self):
        return self.initial_until + self.purpose["renewed_active_seconds"]

    def funding_headroom(self):
        planned = self.purpose["initial_active_seconds"] + self.purpose["renewed_active_seconds"]
        self.check_budget(self.root / "s20-funding-headroom.json", planned, self.initial_until,
                          self.cut(self.tick_initial), action_seconds=self.purpose["initial_active_seconds"])

    def check_initial_peer_term(self, package):
        if self.initial_seconds == SHORT_INITIAL_ACTION_SECONDS:
            peer_until = package["valid_until"]
            need(type(peer_until) is int and peer_until == self.initial_until,
                 "S20_EXACT_PEER_INITIAL_ACTION_TERM")

    def start_initial_funding(self, share_pin):
        return self.peer_job("fund-installed")

    def initial_funding(self):
        label = self.FUNDING_PREFIX
        horizon = self.verify_provider_horizon(self.root, self.tick_initial)
        self.storage_ceiling = horizon["minimum_provider_ceiling"]
        need(self.storage_ceiling - PROVIDER_ISSUANCE_RESERVE_SECONDS > self.provider_headroom_until(),
             "S20_DISTINCT_ORIGINAL_AND_PROVIDER_TERMS")
        short_term = self.initial_seconds == SHORT_INITIAL_ACTION_SECONDS
        if short_term:
            runtime = self.root / "admission/runtime.json"
            signed_admission = read_json(self.root / "installed-admission.json")
            need(read_json(runtime)["services"]["required_until"] == self.initial_until
                 == signed_admission["initial_valid_until"]
                 and signed_admission["initial_action_seconds"] == SHORT_INITIAL_ACTION_SECONDS
                 and signed_admission["runtime_sha256"] == self.owner.digest(runtime),
                 "S20_EXACT_SIGNED_INITIAL_RUNTIME")
        write_json(self.root / f"{label}-provider-horizon.json", horizon)
        protect = self.root / "peer-protect-request.json"
        request = self.expect(protect, self.tick_initial)
        need(request == self.owner.peer_protect_request(self.root, self.root / "installed-admission.json", self.peer),
             "S20_EXACT_PEER_PROTECTION_REQUEST")
        self.join_actor(self.peer_job("protect-peer"), "protect-peer", self.peer, self.tick_initial)
        peer_package = self.root / "peer-receiving.json"
        self.check_initial_peer_term(read_json(peer_package))
        peer_protect = self.root / "peer-protect-result.json"
        write_json(peer_protect, {"result": "PASS", "exit": 0, "request_sha256": self.owner.digest(protect),
                                "owner_log_sha256": self.owner.digest(self.root / "peer-protect-peer.log"),
                                "package_sha256": record_digest(self.owner, peer_package, 65536)})
        request = self.expect(self.root / "funding-request.json", self.tick_initial)
        share = self.exchange / "receiving-share.bin"
        share_pin = record_digest(self.owner, share, 32768)
        need(request == {"selection_sha256": self.expected, "share_sha256": share_pin,
                         "peer_protect_sha256": self.owner.digest(peer_protect)}
             and not os.path.lexists(self.root / "peer-incoming-original.json")
             and self.history.monetary_counts() == self.owner.s07.expected_counters(0),
             "S20_ONE_EXACT_PAYER_REQUEST_FROM_ZERO")
        self.funding_headroom()
        self.join_actor(self.start_initial_funding(share_pin), "fund-installed", self.peer, self.tick_initial)
        peer_account = self.root / "custody/p/account"
        self.check_writer(peer_account)
        original = read_json(self.root / "peer-incoming-original.json")
        self.join_actor(self.peer_job("read-peer-original", original["original"], original["request_sha256"]),
                        "read-peer-original", self.peer, self.tick_initial)
        self.check_writer(peer_account)
        observation = self.root / "peer-incoming-stopped-observation.json"
        stopped = read_json(observation)
        signed = read_json(self.root / "peer-incoming-settlement.json")
        height = signed["height"]
        path, replay = self.replay(height, f"{label}-independent-funding-replay", tick=self.tick_initial)
        [effect] = replay["monetary_records"]
        follow_on = replay["signed_state_checkpoint"]
        need(all(stopped[name] == original[name] for name in original)
             and original["recipient_package_sha256"] == share_pin
             and stopped["proof_dispatched"] and stopped["initial_protection"] == "established"
             and (stopped["principal"], stopped["fee"]) == (signed["principal"], signed["fee"]) == (50, 1)
             and replay["operation_count"] == 1 and effect["fee"] == stopped["fee"]
             and effect["transaction"] == stopped["candidate"] == signed["candidate"]
             and effect["height"] == height == follow_on["height"]
             and follow_on["signed_follow_on_height"] == signed["signed_successor"] == height + 1
             and follow_on["signed_follow_on_block_hash_hex"] == signed["signed_successor_hash"]
             and effect["outputs"] == [signed["recipient_commitment"], signed["change_commitment"]]
             and effect["nullifiers"] == [signed["nullifier"]]
             and self.history.monetary_counts() == self.owner.s07.expected_counters(1),
             "S20_ONE_AUTHENTICATED_SIGNED_PAYER_ORIGINAL")
        audit = self.root / f"{label}-initial-audit.json"
        write_json(audit, {"schema": "cec-wallet-gui-s18-peer-original-signed-cut-v1",
                           "candidate": signed["candidate"], "height": height, "signed_successor": height + 1,
                           "amounts": {"principal": 50, "fee": 1}, "ordinary_submissions": 1,
                           "observed_sha256": self.owner.digest(observation), "replay_sha256": self.owner.digest(path)})
        native_handoff = self.exchange / "funded.json"
        funded = read_json(native_handoff)
        self.owner.publish(self.root / "funded-actor-original.json", self.owner.owner_file(native_handoff, 65536))
        need(funded["candidate"] == signed["candidate"] and funded["height"] == height
             and funded["output_index"] == signed["output_index"] == effect["index"],
             "S20_NATIVE_FUNDING_HANDOFF_MATCHES_SIGNED_ORIGINAL")
        need(self.owner.digest(native_handoff) == self.owner.digest(self.root / "funded-actor-original.json"),
             "S20_EXACT_RAW_NATIVE_HANDOFF_RETAINED")
        native_handoff.unlink()  # Retained above before S20 publishes its joined handoff.
        funded = {**funded, "audit_sha256": self.owner.digest(audit)}
        observed_at = int(time.time())
        if short_term:
            need(self.origin <= observed_at < self.initial_until, "S20_EXACT_FUNDING_BEFORE_REAL_EXPIRY")
        term = {} if not short_term else {"initial_action_seconds": self.initial_seconds,
            "initial_valid_until": self.initial_until, "observed_at": observed_at}
        write_json(self.root / f"{label}-funding-joined.json", {
            "funding_sha256": self.owner.digest(self.root / "peer-incoming-settlement.json"),
            "audit_sha256": self.owner.digest(audit),
            "payer_writer_released": True, "proofs": 1, "principal_atoms": 50, "fee_atoms": 1,
            **term,
        })
        write_json(self.root / "funded-initial.json", funded)
        return horizon, stopped, signed, effect, funded

    def expiry(self, horizon):
        request = self.expect(self.root / "initial-join-request.json", self.tick_initial)
        desktop = self.verify_handshake(request)
        cut = self.cut(self.tick_initial)
        self.check_budget(self.root / "s20-handover-before-expiry.json", self.purpose["renewed_active_seconds"],
                          self.storage_ceiling, cut)
        counters = self.history.monetary_counts()
        need(counters == self.owner.s07.expected_counters(1), "S20_ONLY_INITIAL_PAYMENT_BEFORE_EXPIRY")
        initial_ns = self.owner.admission_snapshot(self.root, self.root)
        original_sidecars = {name: record_digest(self.owner, self.root / "admission" / name, 131072)
                             for name in ("receiver-discovery-initial-v1.json", "receiver-endpoint-evidence-initial-v1")}
        provider = self.owner.provider_snapshot(self.root, self.root)
        signed_height = self.history.last
        signed_hash = self.history.checkpoint_hash(signed_height)
        stopped = self.history.run.stop()
        observed_at = int(time.time())
        need(stopped["status"] == "STOPPED" and stopped["history_preserved"]
             and stopped["run_id"] == self.history.run.manifest["run_id"]
             and observed_at < self.initial_until
             and all(not self.history.run.check_process(row) for row in self.history.run.processes()),
             "S20_NATIVE_ALL_SIGNERS_JOINED_BEFORE_EXPIRY")
        write_json(self.root / NATIVE_STOPPED, stopped)
        registry_sha = self.owner.digest(self.native / "processes.json")
        record = {"schema": "cec-wallet-gui-s20-initial-joined-v1", "desktop": desktop,
                  "installation_sha256": self.owner.digest(self.installation), "original_admission": initial_ns,
                  "original_receiver_sidecars": original_sidecars, "same_provider_inputs": provider,
                  "signed_through": signed_height, "signed_hash": signed_hash, "native_run_id": stopped["run_id"],
                  "native_stop_sha256": self.owner.digest(self.root / NATIVE_STOPPED),
                  "native_process_registry_sha256": registry_sha, "observed_at": observed_at,
                  "original_valid_until": self.initial_until, "remaining_handovers": cut["remaining_handovers"],
                  "completed_handovers": cut["completed_handovers"], "monetary_counters": counters}
        term = {} if self.initial_seconds == self.owner.WINDOW else {"initial_action_seconds": self.initial_seconds}
        record.update(term)
        write_json(self.root / "initial-joined.json", record)
        while int(time.time()) < self.initial_until:
            self.tick_storage_only()
            time.sleep(min(1, max(0, self.initial_until - time.time())))
        self.tick_storage_only()
        owner_time = int(time.time())
        need(int.from_bytes(self.owner.owner_file(self.root / "clock", 8), "big") >= self.initial_until
             and owner_time < horizon["minimum_provider_ceiling"], "S20_ACTUAL_WALL_AND_PROVIDER_EXPIRY_CLOCKS")
        write_json(self.root / "initial-expired.json", {"schema": "cec-wallet-gui-s20-real-expiry-v1",
            "initial_join_sha256": self.owner.digest(self.root / "initial-joined.json"),
            "observed_at": owner_time, "original_valid_until": self.initial_until,
            "provider_ceiling": horizon["minimum_provider_ceiling"], "waited_since_join_seconds": owner_time - observed_at,
            "signed_through": signed_height, "signed_hash": signed_hash, **term})
        return record

    def check_original_provider(self, cutoff):
        need(self.owner.admission_snapshot(self.root, self.root) == cutoff["original_admission"]
             and self.owner.provider_snapshot(self.root, self.root) == cutoff["same_provider_inputs"]
             and all(record_digest(self.owner, self.root / "admission" / name, 131072) == digest
                     for name, digest in cutoff["original_receiver_sidecars"].items()),
             "S20_ORIGINAL_ADMISSION_AND_PROVIDER_UNCHANGED")

    def start_renewal(self, horizon, cutoff, stopped, signed, effect, funded):
        request = self.expect(self.root / "renewal-request.json", self.tick_storage_only)
        self.verify_handshake(request)
        current = int(time.time())
        valid_until = request["valid_until"]
        need(self.initial_until <= current < valid_until <= self.storage_ceiling - PROVIDER_ISSUANCE_RESERVE_SECONDS
             and valid_until - current >= self.purpose["renewed_active_seconds"]
             and self.owner.digest(self.native / "processes.json") == cutoff["native_process_registry_sha256"]
             and self.history.last == cutoff["signed_through"]
             and self.history.checkpoint_hash(self.history.last) == cutoff["signed_hash"]
             and self.history.run.manifest["run_id"] == cutoff["native_run_id"],
             "S20_SAME_JOINED_VALIDATORS_AND_CURRENT_REAL_TERM")
        self.record.mkdir(mode=0o700)
        refreshed = self.verify_provider_horizon(self.record, self.tick_storage_only)
        need(refreshed["probe"] == horizon["probe"] and refreshed["inputs_sha256"] == horizon["inputs_sha256"],
             "S20_SAME_SIGNED_PROVIDER_AUTHORITY_AFTER_EXPIRY")
        write_json(self.record / "provider-horizon.json", refreshed)
        self.check_original_provider(cutoff)
        self.ctl.RECORD = self.record
        try:
            self.ctl.start_retained(self.lab, [sys.executable, "-B", self.runner, "start", "--run", self.native],
                                    self.handover)
        finally:
            self.ctl.RECORD = self.root
        need(read_json(self.record / "native-start.log")["run_id"] == cutoff["native_run_id"]
             and self.history.monetary_counts() == self.owner.s07.expected_counters(0),
             "S20_RESTARTED_SAME_NATIVE_RUN_WITH_ZERO_NEW_PROCESS_EFFECTS")
        anchor = max(cutoff["signed_through"], signed["signed_successor"])
        while self.history.last <= anchor or not self.history.fresh_successor(self.history.last):
            self.tick_renewed()
            need(time.time() < valid_until, "S20_RENEWED_TERM_DURING_FRESH_HISTORY")
            time.sleep(SOCKET_WAIT)
        path, replay = self.replay(self.history.last - 1, "s20-independent-renewed-history", tick=self.tick_renewed)
        need(replay["monetary_records"] == [effect] and replay["operation_count"] == 1
             and self.history.checkpoint_hash(10) == read_json(self.installation)["history_tip_hash"]
             and self.history.checkpoint_hash(signed["signed_successor"]) == signed["signed_successor_hash"],
             "S20_FROZEN_H10_AND_EXACT_FUNDING_ANCESTRY")
        cut = self.cut(self.tick_renewed)
        need(cut["completed_handovers"] >= cutoff["completed_handovers"]
             and cut["remaining_handovers"] <= cutoff["remaining_handovers"], "S20_NO_SIGNER_BUDGET_RESET")
        self.check_budget(self.record / "renewed-headroom.json", self.purpose["renewed_active_seconds"], valid_until, cut)
        before = read_json(self.root / "peer-receiving.json")
        permit = read_json(self.root / "admission/live-authorization.json")
        owner_p = permit["pndr_binding"]["owners"][0]["owner_key_hex"]
        owner_q = self.setup[32:64].hex()
        need(owner_q == permit["pndr_binding"]["owners"][1]["owner_key_hex"]
             and before["destination"] == owner_p and owner_p != owner_q, "S20_INDEPENDENT_LINKED_OWNERS")
        initial_admission = cutoff["original_admission"]
        predecessor = self.owner.HELD_TAG + self.setup[:96] + bytes.fromhex(
            initial_admission["history-trust"] + initial_admission["runtime.json"])
        proposal = {
            "schema": "cec-isolated-linux-managed-term-successor-v1", "version": 1,
            "installation_sha256": self.owner.digest(self.installation),
            "predecessor_admission_sha256": hashlib.sha256(predecessor).hexdigest(),
            "owner_q": owner_q, "original_q_sha256": self.setup[64:96].hex(), "owner_p": owner_p,
            "original_p_sha256": horizon["inputs_sha256"]["p"]["original"],
            "funding_original_id": stopped["original"], "funding_request_sha256": stopped["request_sha256"],
            "funding_recipient_package_sha256": stopped["recipient_package_sha256"],
            "funding_observation_sha256": self.owner.digest(self.root / "peer-incoming-stopped-observation.json"),
            "funding_audit_sha256": funded["audit_sha256"], "settled_candidate": signed["candidate"],
            "settled_height": signed["height"], "settled_index": effect["index"], "settled_fee": signed["fee"],
            "successor_hash": signed["signed_successor_hash"], "not_before": int(time.time()), "valid_until": valid_until,
        }
        admit = self.root / "admission"
        reduced = admit / "receiver-endpoint-evidence-initial-v1"
        renewal = {"term_proposal": proposal, "receiver_worker": self.selected["initial_receiver_worker"],
                   "receiver_evidence_sha256": record_digest(self.owner, reduced, 131072)}
        need(renewal["receiver_evidence_sha256"] ==
             cutoff["original_receiver_sidecars"][reduced.name], "S20_EXACT_REDUCED_RECEIVER_SCOPE")
        self.term_pin = self.owner.publish_paid_continuation(renewal, self.record, self.key, self.setup, self.tick_renewed)
        while not self.history.fresh_successor(self.history.last):
            self.tick_renewed()
            time.sleep(SOCKET_WAIT)
        self.owner.header_pin(self.history, self.key, self.installation, self.term_pin)
        envelope = admit / "successor-01-current-pin.json"
        raw = base64.b64decode(read_json(envelope)["pin_b64"], validate=True)
        pin_digest = hashlib.sha256(raw).hexdigest()
        immutable = admit / f"pin-{pin_digest}.json"
        height = json.loads(raw)["header_height"]
        need(record_digest(self.owner, immutable, 16384) == pin_digest
             and height > anchor and self.history.fresh_successor(height)
             and time.time() + self.purpose["renewed_active_seconds"] < valid_until,
             "S20_FRESH_EXACT_SIGNED_SUCCESSOR_PIN")
        output = {"schema": "cec-wallet-gui-s18-paid-renewal-ready-v1", "term_proposal_sha256": self.term_pin.hex(),
                  "term_signature_sha256": self.owner.digest(admit / "managed-successor-01.sig"),
                  "receiver_discovery_sha256": self.owner.digest(admit / "receiver-discovery-v1.json"),
                  "receiver_evidence_sha256": self.owner.digest(admit / "receiver-endpoint-evidence-v1"),
                  "current_pin_sha256": self.owner.digest(envelope), "current_pin_immutable_sha256": pin_digest,
                  "current_pin_height": height, "independent_resumed_replay_sha256": self.owner.digest(path),
                  **{key: proposal[key] for key in ("funding_audit_sha256", "funding_observation_sha256",
                          "not_before", "valid_until", "settled_height", "settled_candidate", "successor_hash")}}
        write_json(self.record / "paid-renewal-ready.json", output)
        return proposal, request

    def renewed_tick(self, term):
        def tick():
            need(time.time() < term["valid_until"], "S20_REAL_RENEWED_TERM_ENDED")
            self.tick_renewed()
        return tick

    def renew_peer(self, term, signed, funded, tick):
        approval = self.record / "peer-renewal-approved.json"
        request = self.expect(approval, tick)
        need(request == renewal_approval(self.owner, self.record, self.helper, self.term_pin.hex()),
             "S20_EXACT_INDEPENDENT_PEER_CONSENT")
        successor = self.root / "peer-receiving-successor.json"
        need(not os.path.lexists(successor), "S20_SINGLE_PEER_POLICY_SUCCESSOR")
        actor = self.owner.isolated_child(
            [self.helper, self.root / "selection.json", "--phase", "gui-s20-renew-peer",
             self.term_pin.hex(), approval, record_digest(self.owner, approval)],
            "peer-renew-peer", custody="peer-renewal", record=self.record, renewal_approval=approval)
        self.join_actor(actor, "renew-peer", self.helper, tick)
        self.check_writer(self.root / "custody/p/account")
        package = read_json(successor)
        original = funded["peer_receiving"]
        need(package["proposal_sha256"] == self.term_pin.hex()
             and package["valid_until"] == term["valid_until"] and package["policy_generation"] > 1
             and package["bundle_id"] != original["bundle_id"] and package["destination"] == term["owner_p"]
             and all(package[key] == original[key] for key in
                     ("contact_root", "destination", "delivery_generation", "policy_commitment"))
             and self.owner.digest(self.root / "peer-incoming-settlement.json") ==
             read_json(self.root / "s20-funding-joined.json")["funding_sha256"]
             and funded["candidate"] == signed["candidate"], "S20_EXACT_PROTECTED_PEER_POLICY_SUCCESSION")
        write_json(self.record / "peer-renewal-result.json", {"result": "PASS", "exit": 0,
            "approval_sha256": self.owner.digest(approval), "package_sha256": self.owner.digest(successor),
            "owner_log_sha256": self.owner.digest(self.record / "peer-renew-peer.log")})
        write_json(self.exchange / "funded.json", {**funded, "peer_receiving": package})

    def observe_onward(self, term, request, funded, tick):
        stage = self.exchange / "onward-review-staged.json"
        held = self.exchange / "held-acknowledgement.json"
        self.expect(stage, tick)
        staged, staged_sha = self.owner.paid_review_stage(
            stage, {"signed_through": self.history.last}, self.term_pin.hex(), funded)
        while True:
            need(time.time() < staged["review_valid_until"] and not os.path.lexists(held),
                 "S20_STAGED_REVIEW_CURRENT_BEFORE_APPROVAL")
            cut = self.cut(tick)
            if self.history.last > staged["verified_height"] and self.history.fresh_successor(self.history.last):
                break
            time.sleep(SOCKET_WAIT)
        need(not os.path.lexists(held) and time.time() < staged["review_valid_until"]
             and self.owner.digest(stage) == staged_sha
             and self.history.monetary_counts() == self.owner.s07.expected_counters(0),
             "S20_FRESH_SELECTION_BEFORE_NO_PRIOR_FINANCIAL_EFFECT")
        self.check_budget(self.record / "approval-headroom.json", self.purpose["approval_active_seconds"],
                          term["valid_until"], cut)
        enabled = {"schema": self.owner.APPROVAL_ENABLED, "review_sha256": staged_sha,
                   "namespace_sha256": request["namespace_sha256"], "signed_height": self.history.last,
                   "original_id": staged["original_id"], "verified_height": self.history.last - 1}
        write_json(self.exchange / "onward-approval-enabled.json", enabled)
        binding = self.expect(held, tick)["submission"]
        need(binding["original_id"] == staged["original_id"]
             and all(HEX256.fullmatch(binding[key]) for key in ("transaction_id", "request_sha256")),
             "S20_SAME_EXACT_ONWARD_ACKNOWLEDGEMENT")
        candidate = binding["transaction_id"]
        while True:
            tick()
            height = self.owner.included_height(self.history, candidate)
            if type(height) is int and height < self.history.last:
                break
            time.sleep(SOCKET_WAIT)
        self.join_actor(self.peer_job("audit", funded["candidate"], candidate, custody=None),
                        "audit", self.peer, tick)
        audit = self.root / "s18-signed-accounting.json"
        incoming, onward = read_json(audit)["payments"]
        need(incoming["candidate"] == funded["candidate"] and onward["candidate"] == candidate
             and onward["height"] == height and onward["signed_successor_height"] == height + 1
             and self.history.checkpoint_hash(height + 1) == onward["signed_successor_hash"]
             and self.history.monetary_counts() == self.owner.s07.expected_counters(1),
             "S20_ONE_NEW_AND_TWO_TOTAL_SIGNED_ORIGINALS")
        observed = {"schema": "cec-wallet-gui-s18-onward-observed-v1", "original_id": binding["original_id"],
                    "request_sha256": binding["request_sha256"], "transaction_id": candidate, "height": height,
                    "successor_height": height + 1, "audit_sha256": self.owner.digest(audit)}
        write_json(self.exchange / "onward-observed.json", observed)
        return onward, observed

    def intake_and_close(self, onward, observed, cutoff, tick):
        intake = self.expect(self.record / "peer-intake-request.json", tick)
        need(intake == {"selection_sha256": self.expected, "onward_observed_sha256":
                       self.owner.digest(self.exchange / "onward-observed.json")}
             and not os.path.lexists(self.root / "peer-onward-intake.json"), "S20_EXACT_ONE_PEER_INTAKE")
        self.join_actor(self.peer_job("intake", onward["candidate"], onward["height"],
                                     custody="peer-intake", output=self.record), "intake", self.peer, tick)
        self.check_writer(self.root / "custody/p/account")
        receipt = self.root / "peer-onward-intake.json"
        joined = self.root / "peer-intake-joined.json"
        write_json(self.record / "peer-intake-result.json", {"result": "PASS", "exit": 0,
            "receipt_sha256": record_digest(self.owner, receipt), "joined_sha256": record_digest(self.owner, joined),
            "candidate": onward["candidate"], "height": onward["height"]})
        request = self.expect(self.record / "cold-audit-request.json", tick)
        desktop = self.verify_handshake(request)
        actor = self.owner.isolated_child(
            [self.helper, self.root / "selection.json", "--phase", "gui-s18-installed-audit",
             observed["original_id"], observed["request_sha256"]],
            "peer-installed-audit", custody="installed")
        self.join_actor(actor, "installed-audit", self.helper, tick)
        self.check_writer(self.root / "desktop/source/account")
        self.check_original_provider(cutoff)
        counters = self.history.monetary_counts()
        need(counters == self.owner.s07.expected_counters(1), "S20_ONLY_ONE_POST_EXPIRY_MONETARY_ADMISSION")
        tick()
        terminal = self.history.last
        need(terminal > onward["height"], "S20_TERMINAL_SIGNED_ONWARD_ANCESTRY")
        stopped = self.history.run.stop()
        need(stopped["status"] == "STOPPED" and stopped["history_preserved"]
             and stopped["run_id"] == cutoff["native_run_id"]
             and all(not self.history.run.check_process(row) for row in self.history.run.processes()),
             "S20_FINAL_NATIVE_SIGNER_JOIN")
        write_json(self.record / "final-native-stop.json", stopped)
        path, final = self.replay(terminal - 1, "s20-independent-final-stopped-replay")
        records = final["monetary_records"]
        need(final["operation_count"] == 2 and len(records) == 2 and
             records[1]["transaction"] == onward["candidate"] and records[1]["height"] == onward["height"]
             and all(row["fee"] == 1 for row in records), "S20_FINAL_STOPPED_SIGNED_CONSERVATION")
        write_json(self.record / "final-journey.json", {"schema": "cec-wallet-gui-s20-controller-final-v1", "result": "PASS",
            "cold_desktop": desktop, "prior_process_counters": cutoff["monetary_counters"],
            "renewed_process_counters": counters, "original_id": observed["original_id"],
            "request_sha256": observed["request_sha256"], "candidate": observed["transaction_id"],
            "signed_through": terminal, "final_stopped_replay_sha256": self.owner.digest(path),
            "signed_accounting_sha256": observed["audit_sha256"], "peer_receipt_sha256": self.owner.digest(receipt),
            "final_process_registry_sha256": self.owner.digest(self.native / "processes.json")})

    def run(self):
        horizon, stopped, signed, effect, funded = self.initial_funding()
        cutoff = self.expiry(horizon)
        term, request = self.start_renewal(horizon, cutoff, stopped, signed, effect, funded)
        tick = self.renewed_tick(term)
        self.renew_peer(term, signed, funded, tick)
        onward, observed = self.observe_onward(term, request, funded, tick)
        self.intake_and_close(onward, observed, cutoff, tick)


def run_journey(*args):
    try:
        return Journey(*args).run()
    except StopRequested:
        return
