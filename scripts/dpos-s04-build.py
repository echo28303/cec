#!/usr/bin/env python3
"""Build and freeze the native S04 trial and its protected Deposit worker."""

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

CHECKOUT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("s02_build", CHECKOUT / "scripts/dpos-s02-build.py")
s02 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s02)
build = s02.build
BOUNDARY = "DPOS-S04"
BUILDS = CHECKOUT / ".local/dpos-s04-builds"
ARCHIVE_INPUTS = (*build.RUST_INPUTS, s02.PRIVATE)
ARCHIVE_BOUNDARY = "DPOS-S04-PROTECTED-DEPOSIT-ARCHIVE"
S03 = "10560ef683db145c20145b3ba2fef8ca86c6c84a"
OBSERVER_HISTORICAL_TESTS = {
    "tools/engine-observer/s07_evidence_test.go",
    "tools/engine-observer/w16_w20_s03_config_test.go",
}
RUNNER = (*s02.RUNNER, "scripts/dpos-s04-build.py", "scripts/dpos-s04.py",
          "scripts/dpos_s04_resources.py", "scripts/dpos_s04_protected.py",
          "scripts/dpos-b07.py", "scripts/dpos-s11-local-service-entry.py", "scripts/dpos-b01-native-lifecycle.py",
          "scripts/dpos-s11-retained-reopen.py", "scripts/dpos-s08-operational-entry.py",
          "scripts/dpos-s07-p3.py", "scripts/dpos-b03-f1.py", "scripts/dpos_b01_f1.py",
          "scripts/cec-lab")


def load_archive(store, selection):
    build.need(build.HEX.fullmatch(selection), "S04_EXACT_ARCHIVE_BUILD_ID")
    build_id, selected = store.select(selection)
    provenance = selected["provenance"]
    build.need(set(selected["roles"]) == {"archive"}
               and provenance["boundary"] == ARCHIVE_BOUNDARY
               and provenance["profile"] == s02.PROFILE
               and provenance["source"] == build.rust_inputs(ARCHIVE_INPUTS),
               "S04_ARCHIVE_BUILD_SOURCE")
    build.verify_hashes(provenance["locks"])
    return build_id, selected


def observer_source_check(hashes):
    """Reuse the locked main.go executable and bind test-only successor drift."""
    historical = {}
    for name, expected in hashes.items():
        current = build.sha(CHECKOUT / name)
        if current == expected:
            continue
        build.need(name in OBSERVER_HISTORICAL_TESTS, "S04_OBSERVER_COMPILED_SOURCE_CHANGED_" + name)
        original = hashlib.sha256(build.git("show", f"{S03}:{name}")).hexdigest()
        build.need(original == expected, "S04_OBSERVER_HISTORICAL_TEST_SOURCE_" + name)
        historical[name] = {"locked": expected, "current": current}
    return {"historical_source_commit": S03, "historical_test_inputs": historical}


def archive():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("--target-dir", required=True, type=Path)
    args = parser.parse_args(sys.argv[2:])
    build.need(build.NAME.fullmatch(args.name), "S04_BUILD_NAME")
    output = BUILDS / (args.name + "-archive")
    output.mkdir(mode=0o700, parents=True)
    store = build.Store(create=False)
    source = build.rust_inputs(ARCHIVE_INPUTS)
    lock = f"{s02.PRIVATE}/Cargo.lock"
    locks = {lock: build.sha(CHECKOUT / lock)}
    env = build.cargo_environment(args.target_dir)
    receipts = build.build_roles(
        output, "protected-deposit-archive", env, {"archive": ("s17-archive-owner", False)},
        ["build", "--offline", "--manifest-path", f"{s02.PRIVATE}/Cargo.toml",
         "--bin", "s17-archive-owner"], store,
    )
    build.need(source == build.rust_inputs(ARCHIVE_INPUTS), "S04_ARCHIVE_SOURCE_CHANGED_DURING_BUILD")
    build.verify_hashes(locks)
    manifest = {
        "boundary": ARCHIVE_BOUNDARY, "profile": s02.PROFILE, "source": source,
        "locks": locks, "roles": receipts,
        "rustc": subprocess.check_output(["rustc", "-vV"], cwd=CHECKOUT, env=env, text=True),
        "cargo": subprocess.check_output(["cargo", "--version"], cwd=CHECKOUT, env=env, text=True).strip(),
    }
    sha = receipts["archive"]["binary_sha256"]
    build_id = store.publish_build({"archive": store.verify(sha)}, manifest)
    _, selected = load_archive(store, build_id)
    build.write_json(output / "selected.json", {"build_id": build_id, "roles": selected["roles"]})
    print(build_id)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:2] == ["archive"]:
        archive()
    else:
        build.main(builds=BUILDS, boundary=BOUNDARY, profile=s02.PROFILE, capability=s02.CAPABILITY,
                   extra_runner=RUNNER, protected_worker_loader=load_archive,
                   extra_owner_features=("local-fault-tests",), observer_source_check=observer_source_check)
