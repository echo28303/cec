#!/usr/bin/env python3
"""Run fresh S16 managed Home and Assets under the ordinary signed local profile."""

import argparse
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys

from cec_artifacts import NAME, Store, need, write_json

# Both callers share signed-chain setup, isolated ownership and checked startup.
s13 = __import__("wallet-w21-w27-s13")
SOURCE = Path(__file__).resolve().parents[1]
ROOT = SOURCE / ".local/s16m3"
SCHEMA = "cec-wallet-w21-w27-s16-managed-balance-r2-selection-v1"
BINDING = "cec-wallet-w21-w27-s16-managed-balance-binding-v1"
SERVICE_SCOPE = b"CEC-W21-W27-S16-MANAGED-BALANCE-SERVICES-v1"
S13_BUILD = "2f4212570f515932fe24662d38f4dffb3bc677622c8c4d7c2c7c97e6269040bc"


def build():
    parser = argparse.ArgumentParser(description="Seal the S16 host and its required managed roles.")
    parser.add_argument("name")
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--rocksdb-lib-dir", type=Path, required=True)
    parser.add_argument("--host", type=Path, required=True)
    parser.add_argument("--host-compile-receipt", type=Path, required=True)
    args = parser.parse_args(sys.argv[2:])
    need(NAME.fullmatch(args.name), "S16_BUILD_NAME")
    os.umask(0o077)
    builder = s13.load("w21_s16_build_source", SOURCE / "scripts/dpos-s01-build.py")
    lab = s13.load("w21_s16_lab", SOURCE / "scripts/cec-lab")
    need(lab.dpos_s06_run_path(ROOT / "native"), "S16_EXACT_NATIVE_RUN_PATH")
    store = Store(create=False)
    inherited, prior = store.select(S13_BUILD)
    roles = {key: store.object(prior["roles"][key]["sha256"])
             for key in ("engine", "helper", "engine_guard")}
    lab.reviewed_guard_candidate(s13.GUARD, roles["engine_guard"],
                                 SOURCE / "artifacts/abci-engine-lock.json", dpos_s06=True)

    role_scope = (*builder.RUST_INPUTS, "experiments", "scripts/cec-lab", "scripts/cec_artifacts.py",
                  ":(exclude)crates/cec-wallet/examples")
    role_source = builder.rust_inputs(role_scope)
    provider = SOURCE / "experiments/pndr-mailbox/src"
    need(subprocess.run(["git", "merge-base", "--is-ancestor", s13.PROVIDER_BASELINE, "HEAD"],
                        cwd=SOURCE).returncode == 0
         and "pub fn get_batch(" in (provider / "store.rs").read_text()
         and "pub fn publication_get_batch(" in (provider / "publication.rs").read_text(),
         "S16_PROVIDER_READ_REUSE")
    provider_hashes = {f"experiments/pndr-mailbox/src/{role}.rs": builder.sha(provider / f"{role}.rs")
                       for role in ("admission", "publication", "store")}

    output = SOURCE / ".local/s16-managed-builds" / args.name
    output.parent.mkdir(mode=0o700, exist_ok=True)
    output.mkdir(mode=0o700)
    write_json(output / "role-source-before.json", role_source)
    env = builder.cargo_environment(args.target_dir)
    rocksdb = args.rocksdb_lib_dir.resolve(strict=True) / "librocksdb.a"
    env.update(ROCKSDB_LIB_DIR=str(rocksdb.parent), ROCKSDB_STATIC="1")
    compile_receipt = args.host_compile_receipt.resolve(strict=True)
    rows = list(map(json.loads, compile_receipt.read_text().splitlines()))
    compiler = [row for row in rows if row["reason"] == "compiler-artifact"]
    host_source = SOURCE / "crates/cec-wallet/examples/send_financial.rs"
    host = [row for row in compiler if row.get("executable")
            and Path(row["target"]["src_path"]).resolve() == host_source]
    need(len(host) == 1 and all(not row["profile"]["test"] and "local-fault-tests" not in row["features"]
                                for row in compiler), "S16_ORDINARY_HOST_RECEIPT")
    need(any(row["target"]["name"] == "cec_wallet"
             and {"wallet-accounts-candidate", "pndr-local-network-candidate"} <= set(row["features"])
             for row in compiler), "S16_HOST_WALLET_FEATURES")
    host_manifest = Path(host[0]["manifest_path"]).resolve(strict=True)
    host_lock = host_manifest.with_name("Cargo.lock")
    host_hash = builder.sha(args.host)
    cargo_executable = Path(host[0]["executable"])
    need(builder.sha(cargo_executable) == host_hash, "S16_HOST_RECEIPT_EXECUTABLE")
    dependency_file = cargo_executable.with_suffix(".d")
    dependency_time = dependency_file.stat().st_mtime_ns
    dependencies = [Path(path) for path in shlex.split(dependency_file.read_text().split(": ", 1)[1])]
    need(all(path.stat().st_mtime_ns <= dependency_time for path in dependencies
             if path.is_relative_to(SOURCE)), "S16_HOST_INPUT_CHANGED_AFTER_COMPILE")
    executable = store.import_file(args.host, expected=host_hash)

    receipts = {}
    for label, bins, options in [
        ("native", {"node": "cec-node", "wallet": "cec-wallet", "generator": "cec-lab",
                    "verifier": "pndr-archive-verifier"},
         ["-p", "cec-lab", "-p", "cec-node", "-p", "cec-wallet", "--features", s13.FEATURE]),
        ("private", {"archive": "s17-archive-owner"},
         ["--manifest-path", "experiments/pndr-private/Cargo.toml"]),
        ("mailbox", {"coordinator": "s17-coordinator"},
         ["--manifest-path", "experiments/pndr-mailbox/Cargo.toml", "--features", "s13-coordinator"]),
    ]:
        names = {role: (binary, False) for role, binary in bins.items()}
        targets = [item for binary in bins.values() for item in ("--bin", binary)]
        receipts.update(builder.build_roles(
            output, label, env, names, ["build", "--offline", *options, *targets], store,
        ))
        rows = map(json.loads, (output / f"{label}.jsonl").read_text().splitlines())
        need(all(not row["profile"]["test"] and "local-fault-tests" not in row["features"]
                 for row in rows if row["reason"] == "compiler-artifact"), "S16_NO_TEST_OR_FAULT_ROLE")
    need(role_source == builder.rust_inputs(role_scope), "S16_COMPILED_ROLE_SOURCE_CHANGED")
    need(all(path.stat().st_mtime_ns <= dependency_time for path in dependencies
             if path.is_relative_to(SOURCE)), "S16_HOST_INPUT_CHANGED_DURING_ROLE_BUILD")
    source = s13.source_identity(builder)

    def pin(digest):
        return {"path": str(store.object(digest)), "sha256_hex": digest}

    for role in ("node", "wallet", "generator"):
        roles[role] = store.object(receipts[role]["binary_sha256"])
    roles.update(driver=SOURCE / "scripts/cec-lab", artifact_helper=SOURCE / "scripts/cec_artifacts.py")
    # These workers do not consume the exact-root permit routing. Keep their
    # prior artifacts only with the same standalone source and lock.
    need(subprocess.run(
        ["git", "diff", "--quiet", prior["provenance"]["source"]["head"], "--", "experiments/pndr-private"],
        cwd=SOURCE,
    ).returncode == 0, "S16_INHERITED_PRIVATE_WORKER_SOURCE")
    inherited_workers = ("contact", "envelope", "seal")
    workers = {role: pin(prior["provenance"]["workers"][role]["sha256_hex"]) for role in inherited_workers}
    workers.update({role: pin(receipts[role]["binary_sha256"])
                    for role in ("archive", "coordinator", "verifier")})
    workers["provider"] = workers["coordinator"]
    provenance = {
        "purpose": "W21-W27.03 S16 managed ordinary balance and exact unapproved Send Review",
        "source": source,
        "role_source": role_source,
        "cargo": subprocess.check_output(["cargo", "--version"], cwd=SOURCE, env=env, text=True).strip(),
        "rustc": subprocess.check_output(["rustc", "-vV"], cwd=SOURCE, env=env, text=True),
        "build_environment": {key: env[key] for key in ("CARGO_BUILD_JOBS", "CARGO_TARGET_DIR",
                              "CLANG_PATH", "LIBCLANG_PATH", "ROCKSDB_LIB_DIR", "ROCKSDB_STATIC")},
        "lockfiles_sha256": {str(path): builder.sha(path) for path in (
            SOURCE / "Cargo.lock", SOURCE / "experiments/pndr-mailbox/Cargo.lock",
            SOURCE / "experiments/pndr-private/Cargo.lock")},
        "rocksdb_sha256": builder.sha(rocksdb),
        "role_receipts": receipts,
        "host": {
            "artifact": host[0], "log_sha256": builder.sha(compile_receipt), "sha256": executable,
            "manifest_sha256": builder.sha(host_manifest), "lock_sha256": builder.sha(host_lock),
            "depfile_sha256": builder.sha(dependency_file),
        },
        "workers": workers,
        "provider_baseline": s13.PROVIDER_BASELINE,
        "provider_sources": provider_hashes,
        "inherited_build": inherited,
        "inherited_roles": ["engine", "helper", "engine_guard", *inherited_workers],
        "guard_candidate_sha256": builder.sha(s13.GUARD),
    }
    build_id = store.publish_build(roles, provenance)
    selection = output / "selection.json"
    write_json(selection, {
        "schema": SCHEMA,
        "fixture": str(ROOT),
        "source_head": source["head"],
        "source_identity": source,
        "source_files": {name: digest for name, digest in source["files"].items()
                         if not Path(name).is_absolute()},
        "executable": pin(executable),
        "wallet": pin(receipts["wallet"]["binary_sha256"]),
        "workers": workers,
        "artifact_store": str(store.root),
        "artifact_build": build_id,
        "guard_candidate": str(s13.GUARD),
        "guard_candidate_sha256_hex": provenance["guard_candidate_sha256"],
    })
    print(selection)


def launch():
    controller = s13.load("w21_s16_managed_fixture", SOURCE / "scripts/wallet-w16-w20-s07.py")
    controller.launch(
        {SCHEMA: (ROOT, BINDING)},
        SERVICE_SCOPE,
        label="S16",
        phase="w21-managed-balance",
        startup_budget=None,
        predecessor_checks={},
        monetary_gate=True,
        live_height=s13.LiveReadiness("S16"),
        expected_ordinary_admissions=0,
    )


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        build()
    else:
        launch()
