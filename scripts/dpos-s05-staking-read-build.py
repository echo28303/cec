#!/usr/bin/env python3
"""Freeze exact current Rust and retained pinned roles for the S05 seed."""

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re


SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("s05_build_s01", SOURCE / "scripts/dpos-s01-build.py")
s01 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s01)
need, sha, read = s01.need, s01.sha, s01.read_json
S01_ARCHIVE_BUILD = "67ced814d7a46c4db2e7fab6f37435326395fce72b0e4669570c0d9239d8ab7e"
OBSERVER_SOURCE = "d3a61031d2eb59d9ebf714d0bfae713d86399aa5"
OBSERVER_LOCK = "artifacts/abci-observer-dpos-s01-lock.json"


def checked_source(commit, paths):
    need(re.fullmatch(r"[0-9a-f]{40}", commit), "S05_HISTORICAL_COMMIT_FORMAT")
    need(s01.git("rev-parse", f"{commit}^{{commit}}").decode().strip() == commit,
         "S05_HISTORICAL_COMMIT")
    for path, expected in paths.items():
        raw = s01.git("show", f"{commit}:{path}")
        need(hashlib.sha256(raw).hexdigest() == expected, "S05_HISTORICAL_SOURCE_CHANGED: " + path)


def successful_build_commands(evidence, expected_names):
    commands = read(evidence / "commands.json")
    need(expected_names <= {row["name"] for row in commands}
         and all(row["exit_code"] == 0 for row in commands), "S05_GO_BUILD_RECEIPT")
    return sha(evidence / "commands.json")


def freeze(output, args):
    store = s01.Store(create=False)
    rust_path = output / "rust-receipt.json"
    rust = read(rust_path)
    need(rust["source"] == s01.rust_inputs() and set(rust["roles"]) == set(s01.RUST_ROLES),
         "S05_EXACT_CURRENT_RUST_BUILD")
    engine_lock_path = SOURCE / "artifacts/abci-engine-lock.json"
    engine_lock = read(engine_lock_path)
    engine_lock_sha = sha(engine_lock_path)
    roles, reused_engine = s01.reusable_roles(store, engine_lock_path, engine_lock, reuse_archive=False)
    roles.update({role: store.verify(receipt["binary_sha256"]) for role, receipt in rust["roles"].items()})

    # The seed enrolls an isolated protected owner with the same archive ABI
    # as S01. Authenticate the old source closure at its own revision.
    archive_build_path = store.root / "builds" / f"{S01_ARCHIVE_BUILD}.json"
    need(sha(archive_build_path) == S01_ARCHIVE_BUILD, "S05_S01_ARCHIVE_BUILD_ID")
    archive_build = read(archive_build_path)
    archive_provenance = archive_build["provenance"]
    need(archive_provenance["boundary"] == "DPOS-S01" and archive_provenance["profile"] == s01.PROFILE
         and archive_provenance["reused_a8"]["build_id"] == s01.A8_BUILD,
         "S05_ORIGINAL_S01_ARCHIVE_ABI")
    archive = archive_provenance["reused_a8"]["archive"]
    checked_source(archive["source_commit"], {
        **archive["checked_source_sha256"],
        "experiments/pndr-private/Cargo.lock": archive["private_cargo_lock_sha256"],
    })
    archive_row = archive_build["roles"]["archive"]
    roles["archive"] = store.verify(archive_row["sha256"], archive_row["bytes"])

    guard = read(args.guard_candidate)
    need(guard["status"] == "COMPONENT_TESTS_PASS" and guard["upstream_commit"] == engine_lock["engine"]["commit"]
         and guard["original_engine_lock_sha256"] == engine_lock_sha, "S05_GUARD_ENGINE_LOCK")
    guard_commands = successful_build_commands(args.guard_candidate.parent, {
        "build", "guard-tests", "upstream-native-semantics", "native-source-unchanged",
    })
    s01.verify_hashes({f"tools/engine-guard/{name}": checksum for name, checksum in guard["source_sha256"].items()})
    s01.verify_hashes(guard["test_dependency_sha256"])
    roles["guard"] = Path(guard["binary"])
    s01.observe(roles["guard"], guard["binary_sha256"], readonly=True)

    # Native S01 readers deliberately pin this observer image. Authenticate
    # its historical Go inputs using the maintained lock and source revision.
    observer = read(args.observer_evidence / "resolved-lock.json")
    need(observer == read(SOURCE / OBSERVER_LOCK) and observer["status"] == "VERIFIED_LOCAL_BUILD"
         and observer["capability"] == "cec-dpos-s01-candidate-v1"
         and observer["engine_commit"] == engine_lock["engine"]["commit"]
         and observer["engine_lock_sha256"] == engine_lock_sha, "S05_HISTORICAL_S01_OBSERVER_LOCK")
    checked_source(OBSERVER_SOURCE, observer["sources_sha256"])
    roles["helper"] = args.observer_evidence / "cec-engine-observer"
    s01.observe(roles["helper"], observer["binary_sha256"])
    observer_commands = successful_build_commands(args.observer_evidence, {"native-build", "native-tests"})

    selected_sources = {name: sha(SOURCE / name) for name in (
        "scripts/dpos-s01-build.py", "scripts/dpos-s01.py", "scripts/dpos-b10-a8.py",
        "scripts/dpos-b10-a7.py", "scripts/dpos-b10-a8-journey.py", "scripts/cec_artifacts.py",
        "scripts/dpos-s05-staking-read-build.py", "scripts/dpos-s05-staking-read-fixture.py",
        OBSERVER_LOCK,
    )}
    selected_sources.update({name: checksum for name, checksum in rust["source"]["files"].items()
                             if not Path(name).is_absolute()})
    provenance = {
        # Keep the existing S01 seed loader's exact admission/profile checks.
        "boundary": s01.BOUNDARY,
        "profile": s01.PROFILE,
        "purpose": "W21-W27.03 S05 protected staking read fixture",
        "source_commit": rust["source"]["head"],
        "selected_source_sha256": selected_sources,
        "rust": rust,
        "rust_receipt_sha256": sha(rust_path),
        "engine": reused_engine,
        "archive": {"s01_build": S01_ARCHIVE_BUILD, **archive},
        "guard": guard,
        "guard_receipt_sha256": sha(args.guard_candidate),
        "guard_commands_sha256": guard_commands,
        "observer": observer,
        "observer_source_commit": OBSERVER_SOURCE,
        "observer_commands_sha256": observer_commands,
    }
    build_id = store.publish_build(roles, provenance)
    _, selected = store.select(build_id)
    expected = {role: receipt["binary_sha256"] for role, receipt in rust["roles"].items()}
    expected.update(engine=roles["engine"].name, archive=archive_row["sha256"],
                    guard=guard["binary_sha256"], helper=observer["binary_sha256"])
    need(all(selected["roles"][role]["sha256"] == checksum for role, checksum in expected.items()),
         "S05_FROZEN_ROLE_IDENTITY")
    s01.verify_hashes(selected_sources)
    s01.write_json(output / "s05-selected.json", {"build_id": build_id, "roles": selected["roles"]})
    print(build_id)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="existing dpos-s01-build.py rust receipt name")
    parser.add_argument("--guard-candidate", type=Path, required=True)
    parser.add_argument("--observer-evidence", type=Path, required=True)
    args = parser.parse_args()
    need(s01.NAME.fullmatch(args.name), "S05_BUILD_NAME")
    freeze(s01.BUILDS / args.name, args)


if __name__ == "__main__":
    main()
