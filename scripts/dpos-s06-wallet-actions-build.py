#!/usr/bin/env python3
"""Build and freeze the native roles for a fresh W21–W27 S06 wallet fixture."""

import argparse
import importlib.util
import os
from pathlib import Path

from cec_artifacts import HEX, NAME, Store, need, read_json, write_json


SOURCE = Path(__file__).resolve().parents[1]
BUILDS = SOURCE / ".local/dpos-s06-wallet-actions-builds"
BOUNDARY = "W21-W27-S06-WALLET-ACTIONS"
FEATURES = "wallet-accounts-candidate,pndr-local-network-candidate"
ROLE_SOURCES = (
    "scripts/dpos-s06-wallet-actions-build.py",
    "scripts/dpos-s06-wallet-actions-fixture.py",
    "scripts/dpos-s01.py",
    "scripts/dpos-s01-build.py",
    "scripts/dpos-s05-staking-read-build.py",
    "scripts/dpos-b10-a8.py",
    "scripts/dpos-b10-a7.py",
    "scripts/dpos-b10-a8-journey.py",
    "scripts/dpos-b07.py",
    "scripts/dpos-b01-native-lifecycle.py",
    "scripts/dpos-s11-local-service-entry.py",
    "scripts/dpos-s11-retained-reopen.py",
    "scripts/dpos-s08-operational-entry.py",
    "scripts/dpos-s07-p3.py",
    "scripts/cec-lab",
    "scripts/cec_artifacts.py",
)


def load(name):
    spec = importlib.util.spec_from_file_location(name, SOURCE / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


s01 = load("dpos-s01-build.py")
s05 = load("dpos-s05-staking-read-build.py")


def freeze(output, inherited, selection_name):
    """Current Rust roles with the same individually checked non-Rust/ABI pins."""
    store = Store(create=False)
    need(HEX.fullmatch(inherited), "S06_EXACT_INHERITED_BUILD")
    inherited, base = store.select(inherited)
    provenance = base["provenance"]
    need(provenance["purpose"] == "W21-W27.03 S05 protected staking read fixture"
         and provenance["profile"] == s01.PROFILE, "S06_INHERITED_S01_PROFILE")
    guard, observer, archive = (provenance[key] for key in ("guard", "observer", "archive"))
    engine_lock_path = SOURCE / "artifacts/abci-engine-lock.json"
    engine_lock = read_json(engine_lock_path)
    need(base["roles"]["engine"]["sha256"] == engine_lock["engine"]["binary_sha256"]
         and guard["original_engine_lock_sha256"] == s01.sha(engine_lock_path)
         and base["roles"]["guard"]["sha256"] == guard["binary_sha256"],
         "S06_INHERITED_GUARD_AND_ENGINE")
    s01.verify_hashes({f"tools/engine-guard/{name}": checksum
                       for name, checksum in guard["source_sha256"].items()})
    s01.verify_hashes(guard["test_dependency_sha256"])
    need(observer == read_json(SOURCE / s05.OBSERVER_LOCK)
         and base["roles"]["helper"]["sha256"] == observer["binary_sha256"],
         "S06_INHERITED_OBSERVER")
    s05.checked_source(provenance["observer_source_commit"], observer["sources_sha256"])
    s05.checked_source(archive["source_commit"], {
        **archive["checked_source_sha256"],
        "experiments/pndr-private/Cargo.lock": archive["private_cargo_lock_sha256"],
    })
    archive_build = archive["s01_build"]
    archive_file = store.root / "builds" / f"{archive_build}.json"
    need(s01.sha(archive_file) == archive_build
         and read_json(archive_file)["roles"]["archive"] == base["roles"]["archive"],
         "S06_INHERITED_ARCHIVE_OBJECT")

    receipt_path = output / "rust-receipt.json"
    receipt = read_json(receipt_path)
    need(receipt["source"] == s01.rust_inputs() and set(receipt["roles"]) == set(s01.RUST_ROLES),
         "S06_EXACT_CURRENT_NATIVE_RUST_BUILD")
    roles = {key: store.object(base["roles"][key]["sha256"])
             for key in ("engine", "guard", "helper", "archive")}
    roles.update({key: store.verify(role["binary_sha256"]) for key, role in receipt["roles"].items()})
    sources = {key: s01.sha(SOURCE / key) for key in ROLE_SOURCES}
    sources.update({key: checksum for key, checksum in receipt["source"]["files"].items()
                    if not Path(key).is_absolute()})
    build_id = store.publish_build(roles, {
        "boundary": BOUNDARY,
        "profile": s01.PROFILE,
        "purpose": "W21-W27.03 S06 protected delegation and exit fixture",
        "source_commit": receipt["source"]["head"],
        "selected_source_sha256": sources,
        "inherited_roles": {"build_id": inherited, "roles": ["engine", "guard", "helper", "archive"]},
        "rust": receipt,
        "rust_receipt_sha256": s01.sha(receipt_path),
    })
    write_json(output / selection_name, {"build_id": build_id})
    print(build_id)


def host(output, target_dir):
    """Freeze the ordinary example separately from the already pinned native services."""
    output.mkdir(mode=0o700)
    store = Store(create=False)
    source = s01.rust_inputs()
    roles = s01.build_roles(output, "ordinary-host", s01.cargo_environment(target_dir),
                            {"host": ("staking_actions", False)},
                            ["build", "-p", "cec-wallet", "--example", "staking_actions",
                             "--features", FEATURES], store)
    need(s01.rust_inputs() == source, "S06_HOST_SOURCE_CHANGED_DURING_BUILD")
    role = roles["host"]
    need("local-fault-tests" not in role["artifact"]["features"], "S06_ORDINARY_HOST_FEATURES")
    build_id = store.publish_build({"host": store.object(role["binary_sha256"])}, {
        "boundary": BOUNDARY,
        "profile": s01.PROFILE,
        "purpose": "W21-W27.03 S06 ordinary non-fault native caller",
        "source": source,
        "role": role,
    })
    write_json(output / "host.json", {"build_id": build_id})
    print(build_id)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="phase", required=True)
    for phase in ("rust", "freeze", "host"):
        command = commands.add_parser(phase)
        command.add_argument("name")
        if phase == "freeze":
            command.add_argument("--inherited-build", required=True)
            command.add_argument("--selection-name", default="selected.json")
        else:
            command.add_argument("--target-dir", required=True, type=Path)
    args = parser.parse_args()
    need(NAME.fullmatch(args.name) and args.name.startswith("w21-s06-"), "S06_BUILD_NAME")
    output = BUILDS / args.name
    if args.phase == "rust":
        s01.rust_build(output, args.target_dir, boundary=BOUNDARY)
    elif args.phase == "freeze":
        need(NAME.fullmatch(args.selection_name) and args.selection_name.endswith(".json"),
             "S06_SELECTION_RECEIPT_NAME")
        freeze(output, args.inherited_build, args.selection_name)
    else:
        BUILDS.mkdir(mode=0o700, exist_ok=True)
        host(output, args.target_dir)


if __name__ == "__main__":
    main()
