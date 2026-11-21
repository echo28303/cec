#!/usr/bin/env python3
"""Build immutable managed roles for the inactive S02 profile and S03 recovery."""

import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

CHECKOUT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("s01_build", CHECKOUT / "scripts/dpos-s01-build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)

PROFILE = "cc84e4fa9855750ce4595327b35b96ad388183a94cb120fccc14502d6eb01ef4"
CAPABILITY = "cec-dpos-s02-candidate-v1"
OBSERVER_LOCK = "artifacts/abci-observer-dpos-s02-lock.json"
RUNNER = ("scripts/dpos-s02-build.py", "scripts/dpos-s02.py", "scripts/dpos_resource_sample.py",
          "scripts/abci-observer-build.py", OBSERVER_LOCK)
RECOVERY_RUNNER = ("scripts/wallet-w04-w05-s01b.py",)
WORKER_ABIS = {
    "provider": "pndr-s17-provider-request-file-v1",
    "archive": "pndr-s17-archive-request-file-v1",
    "envelope": "pndr-nd1-open-stdio-v1",
    "seal": "pndr-nd1-seal-stdio-v1",
    "contact": "pndr-contact-history-stdio-v1",
    "verifier": "pndr-native-archive-private-root-stdio-v1",
    "current_discovery": "pndr-current-discovery-request-file-v1",
}
PROTECTED_CAPACITY = "355016fdfc09e9f46c95edfc167ff0375e28a48204e1982f4724cc691a62c807"
BUILDS = CHECKOUT / ".local/dpos-s02-builds"
RECOVERY_BOUNDARY = "DPOS-S03"
PROVIDER = "experiments/pndr-mailbox"
PRIVATE = "experiments/pndr-private"
PROVIDER_BASELINE = "9c89aef34c1eeb4cd7424935f3481f694a6da9d6"
WORKER_INPUTS = (*build.RUST_INPUTS, PROVIDER, PRIVATE)


def load_workers(store, selection):
    build.need(build.HEX.fullmatch(selection), "S02_EXACT_PROTECTED_BUILD_ID")
    build_id, selected = store.select(selection)
    provenance = selected["provenance"]
    build.need(set(selected["roles"]) == set(WORKER_ABIS)
               and provenance["boundary"] == "DPOS-S02-PROTECTED-OWNER"
               and provenance["profile"] == PROFILE and provenance["abis"] == WORKER_ABIS
               and provenance["source"] == build.rust_inputs(WORKER_INPUTS), "S02_PROTECTED_BUILD_SOURCE")
    build.verify_hashes(provenance["locks"])
    return build_id, selected


def build_workers():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Build the selected S02 protected owner roles.")
    parser.add_argument("name")
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--provider-target-dir", type=Path, required=True)
    parser.add_argument("--private-target-dir", type=Path, required=True)
    args = parser.parse_args(sys.argv[2:])
    build.need(build.NAME.fullmatch(args.name), "S02_BUILD_NAME")
    source = build.rust_inputs(WORKER_INPUTS)
    build.git("merge-base", "--is-ancestor", PROVIDER_BASELINE, source["head"])
    store = build.Store(create=False)
    output = BUILDS / (args.name + "-workers")
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    output.mkdir(mode=0o700)
    build.write_json(output / "source-before.json", source)
    batches = (
        ("provider", args.provider_target_dir, PROVIDER, "s13-coordinator",
         {"provider": "s17-coordinator", "current_discovery": "s17-coordinator"}),
        ("private", args.private_target_dir, PRIVATE, None,
         {"archive": "s17-archive-owner", "envelope": "pndr-nd1-worker",
          "seal": "pndr-nd1-seal-worker", "contact": "pndr-contact-history-worker"}),
        ("verifier", args.target_dir, None, "pndr-local-network-candidate,wallet-accounts-candidate",
         {"verifier": "pndr-archive-verifier"}),
    )
    receipts, lock_hashes = {}, {}
    for label, target, crate, features, roles in batches:
        options = ["build", "--offline"]
        if crate is None:
            options += ["-p", "cec-wallet"]
        else:
            options += ["--manifest-path", f"{crate}/Cargo.toml"]
        if features:
            options += ["--features", features]
        for binary in sorted(set(roles.values())):
            options += ["--bin", binary]
        lock_path = (CHECKOUT / crate if crate else CHECKOUT) / "Cargo.lock"
        lock_hashes[str(lock_path.relative_to(CHECKOUT))] = build.sha(lock_path)
        env = build.cargo_environment(target)
        receipts.update(build.build_roles(output, label, env,
                                         {role: (binary, False) for role, binary in roles.items()}, options, store))
    build.need(build.rust_inputs(WORKER_INPUTS) == source, "S02_WORKER_SOURCE_CHANGED_DURING_BUILD")
    build.verify_hashes(lock_hashes)
    roles = {role: store.verify(row["binary_sha256"]) for role, row in receipts.items()}
    manifest = {
        "boundary": "DPOS-S02-PROTECTED-OWNER",
        "profile": PROFILE,
        "source": source,
        "locks": lock_hashes,
        "roles": receipts,
        "abis": WORKER_ABIS,
        "provider_read_reuse_baseline": PROVIDER_BASELINE,
        "rustc": subprocess.check_output(["rustc", "-vV"], text=True),
        "cargo": subprocess.check_output(["cargo", "--version"], text=True).strip(),
    }
    build_id = store.publish_build(roles, manifest)
    _, checked = store.select(build_id)
    build.need(all(checked["roles"][role]["sha256"] == row["binary_sha256"]
                   for role, row in receipts.items()), "S02_WORKER_BUILD_ROLE_CHANGED")
    build.write_json(output / "selected.json", {"build_id": build_id, "roles": checked["roles"]})
    print(build_id)


def revise_role(role):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=f"Build a compatible {role} for an owned original S02 selection.")
    parser.add_argument("name")
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--original-build", required=True)
    args = parser.parse_args(sys.argv[2:])
    build.need(build.NAME.fullmatch(args.name) and build.HEX.fullmatch(args.original_build),
               "S02_EXACT_ROLE_REVISION_INPUTS")
    store = build.Store(create=False)
    original_id, original = store.select(args.original_build)
    provenance = original["provenance"]
    build.need(provenance["boundary"] == "DPOS-S02" and provenance["profile"] == PROFILE
               and "original_build_id" not in provenance, "S02_NATIVE_ORIGINAL_BUILD")
    output = BUILDS / (args.name + f"-{role}-revision")
    output.mkdir(mode=0o700)
    sources = build.rust_inputs()
    settings = build.cargo_environment(args.target_dir)
    name, is_test, options = build.RUST_ROLES[role]
    features = "pndr-local-network-candidate"
    if role == "owner":
        features += ",wallet-accounts-candidate,local-fault-tests"
    receipts = build.build_roles(output, role, settings, {role: (name, is_test)},
                                [*options, "--offline", "--features", features], store)
    build.need(build.rust_inputs() == sources, "S02_ROLE_REVISION_SOURCE_CHANGED")
    roles = {role: store.verify(row["sha256"], row["bytes"]) for role, row in original["roles"].items()}
    revision = receipts[role]["binary_sha256"]
    build.need(revision != original["roles"][role]["sha256"], "S02_ROLE_REVISION_UNCHANGED")
    roles[role] = store.verify(revision)
    record = {
        "boundary": f"DPOS-S02-{role.upper()}-REVISION",
        "profile": PROFILE,
        "source_commit": sources["head"],
        "original_build_id": original_id,
        "source": sources,
        role: receipts[role],
        "rustc": subprocess.check_output(["rustc", "-vV"], text=True),
        "cargo": subprocess.check_output(["cargo", "--version"], text=True).strip(),
        "controllers": {name: build.sha(CHECKOUT / name) for name in
                        ("scripts/dpos-s02.py", "scripts/dpos-s02-build.py", "scripts/cec_artifacts.py")},
    }
    build_id = store.publish_build(roles, record)
    _, checked = store.select(build_id)
    build.need(checked["roles"][role]["sha256"] == revision, "S02_REVISED_ROLE_CHANGED")
    build.write_json(output / "selected.json", {"build_id": build_id, "roles": checked["roles"]})
    print(build_id)


if __name__ == "__main__":
    if sys.argv[1:2] == ["workers"]:
        build_workers()
    elif sys.argv[1:2] in (["revise-node"], ["revise-owner"]):
        revise_role(sys.argv[1].removeprefix("revise-"))
    else:
        boundary = "DPOS-S02"
        if sys.argv[1:2] == ["s03"]:
            del sys.argv[1]
            boundary = RECOVERY_BOUNDARY
        runner = RUNNER + RECOVERY_RUNNER if boundary == RECOVERY_BOUNDARY else RUNNER
        build.main(builds=BUILDS, boundary=boundary, profile=PROFILE, capability=CAPABILITY,
                   extra_runner=runner, protected_worker_loader=load_workers,
                   extra_owner_features=("local-fault-tests",))
