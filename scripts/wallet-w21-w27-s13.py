#!/usr/bin/env python3
"""Run S13 Repeat under a fresh, signed, isolated DposS06Local selection."""

import argparse
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from cec_artifacts import NAME, Store, need, read_json, write_json


SOURCE = Path(__file__).resolve().parents[1]
ROOT = SOURCE / ".local/s13-r3"
SCHEMA = "cec-wallet-w21-w27-s13-repeat-r3-selection-v1"
BINDING_SCHEMA = "cec-wallet-w21-w27-s13-repeat-r3-binding-v1"
SERVICE_SCOPE = b"CEC-W21-W27-S13-REPEAT-R3-SERVICES-v1"
DPOS_S06_BUILD = "0d5eadefb88eb9357dfbef7d06745b5bd9c857ca3ea7e54ab211916a4a401ce8"
GUARD = (SOURCE.parents[1] / "dpos-source/.local/engine-guard-builds/s06-fast-v3-01"
         / "evidence/candidate-lock.json")
PROVIDER_BASELINE = "9c89aef34c1eeb4cd7424935f3481f694a6da9d6"
FEATURE = "pndr-local-network-candidate"


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def source_identity(builder):
    return {
        **builder.rust_inputs((*builder.RUST_INPUTS, "experiments", "scripts")),
        "tree": builder.git("rev-parse", "HEAD^{tree}").decode().strip(),
    }


class LiveReadiness:
    def __init__(self):
        self.waiting_since = None

    def __call__(self, history):
        health = history.run.public_request(history.address, {"operation": "get_health"})
        manifest = history.run.manifest
        need(health["config_hash_hex"] == manifest["config_hash_hex"]
             and health["profile_id_hex"] == manifest["profile_id_hex"], "S13_HEALTH_CONTEXT")
        need(health["signing_halted"] is False, "S13_NATIVE_SIGNING_HALTED")
        height = health["height"]
        need(type(height) is int and height >= history.last, "S13_HEALTH_HEIGHT")
        need(type(health["consensus_ready"]) is bool, "S13_HEALTH_READINESS")
        if not health["consensus_ready"]:
            if self.waiting_since is None:
                self.waiting_since = time.monotonic()
                state = health.get("operator_service", {}).get("native", {}).get("state", "UNKNOWN")
                print(f"S13 readiness wait at H{height}, native state {state}", flush=True)
            return None
        if self.waiting_since is not None:
            print(f"S13 readiness recovered at H{height} after "
                  f"{time.monotonic() - self.waiting_since:.3f} s", flush=True)
            self.waiting_since = None
        return height


def build():
    parser = argparse.ArgumentParser(description="Build and seal one inactive S13 selection.")
    parser.add_argument("name")
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--rocksdb-lib-dir", type=Path, required=True)
    args = parser.parse_args(sys.argv[2:])
    need(NAME.fullmatch(args.name), "S13_BUILD_NAME")
    os.umask(0o077)
    build_source = load("w21_s13_build_source", SOURCE / "scripts/dpos-s01-build.py")
    lab = load("w21_s13_lab", SOURCE / "scripts/cec-lab")
    store = Store(create=False)
    inherited, base = store.select(DPOS_S06_BUILD)
    roles = {key: store.object(base["roles"][key]["sha256"])
             for key in ("engine", "helper", "engine_guard")}
    lab.reviewed_guard_candidate(GUARD, roles["engine_guard"],
                                 SOURCE / "artifacts/abci-engine-lock.json", dpos_s06=True)
    need(base["provenance"]["block_interval_ms"] == 12000
         and base["provenance"]["epoch_blocks"] == 5, "S13_DPOS_CADENCE")

    before = source_identity(build_source)
    provider_sources = ("admission", "publication", "store")
    need(subprocess.run(["git", "merge-base", "--is-ancestor", PROVIDER_BASELINE, "HEAD"],
                        cwd=SOURCE).returncode == 0, "S13_PROVIDER_ANCESTRY")
    provider = SOURCE / "experiments/pndr-mailbox/src"
    need("pub fn get_batch(" in (provider / "store.rs").read_text()
         and "pub fn publication_get_batch(" in (provider / "publication.rs").read_text(),
         "S13_PROVIDER_READ_REUSE")
    provider_hashes = {f"experiments/pndr-mailbox/src/{name}.rs":
                       build_source.sha(provider / f"{name}.rs") for name in provider_sources}

    output = SOURCE / ".local/s13-builds" / args.name
    output.parent.mkdir(mode=0o700, exist_ok=True)
    output.mkdir(mode=0o700)
    env = build_source.cargo_environment(args.target_dir)
    rocksdb = args.rocksdb_lib_dir.resolve(strict=True) / "librocksdb.a"
    env.update(ROCKSDB_LIB_DIR=str(rocksdb.parent), ROCKSDB_STATIC="1")
    build_env = {key: env[key] for key in (
        "CARGO_BUILD_JOBS", "CARGO_TARGET_DIR", "CLANG_PATH", "LIBCLANG_PATH",
        "ROCKSDB_LIB_DIR", "ROCKSDB_STATIC")}
    rocksdb_sha256 = build_source.sha(rocksdb)
    write_json(output / "source-before.json", before)

    manifest = output / "Cargo.toml"
    local = ["abci", "api", "core", "crypto", "ledger", "nam", "store", "wallet-catalog"]
    dependencies = "\n".join(f'cec-{name} = {{ path = "../../../crates/cec-{name}" }}'
                             for name in local)
    manifest.write_text(f'''[package]
name = "cec-s13-native-repeat"
version = "0.0.0"
edition = "2024"
publish = false
[workspace]
[dependencies]
{dependencies}
cec-wallet = {{ path = "../../../crates/cec-wallet", features = ["wallet-accounts-candidate", "{FEATURE}"] }}
ed25519-dalek = {{ version = "=3.0.0", default-features = false, features = ["fast", "zeroize"] }}
hex = "=0.4.3"
libc = "=0.2.189"
libp2p-identity = {{ version = "=0.3.0", default-features = false, features = ["ed25519", "peerid", "rand"] }}
serde = {{ version = "=1.0.228", features = ["derive"] }}
serde_json = "=1.0.145"
sha2 = "=0.10.9"
tokio = {{ version = "=1.53.1", features = ["rt-multi-thread", "time", "sync"] }}
zeroize = "=1.9.0"
[[bin]]
name = "cec-s13-native-repeat"
path = "../../../crates/cec-wallet/examples/send_financial.rs"
[profile.release]
debug = 0
strip = "debuginfo"
''')
    shutil.copyfile(SOURCE / "Cargo.lock", output / "Cargo.lock")
    with (output / "consumer-metadata.json").open("xb") as metadata:
        subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1",
                        "--manifest-path", str(manifest)], cwd=SOURCE, env=env,
                       check=True, stdout=metadata)

    native = {"node": "cec-node", "wallet": "cec-wallet", "generator": "cec-lab",
              "verifier": "pndr-archive-verifier"}
    private = {"archive": "s17-archive-owner", "contact": "pndr-contact-history-worker",
               "envelope": "pndr-nd1-worker", "seal": "pndr-nd1-seal-worker"}
    receipts = {}
    for label, bins, options in [
        ("native", native, ["-p", "cec-lab", "-p", "cec-node", "-p", "cec-wallet", "--features", FEATURE]),
        ("private", private, ["--manifest-path", "experiments/pndr-private/Cargo.toml"]),
        ("mailbox", {"coordinator": "s17-coordinator"},
         ["--manifest-path", "experiments/pndr-mailbox/Cargo.toml", "--features", "s13-coordinator"]),
        ("consumer", {"executable": "cec-s13-native-repeat"}, ["--manifest-path", str(manifest)]),
    ]:
        names = {role: (binary, False) for role, binary in bins.items()}
        targets = [item for binary in bins.values() for item in ("--bin", binary)]
        receipts.update(build_source.build_roles(
            output, label, env, names, ["build", "--offline", *options, *targets], store,
        ))
        rows = (json.loads(line) for line in (output / f"{label}.jsonl").read_text().splitlines())
        need(all(not row["profile"]["test"] and "local-fault-tests" not in row["features"]
                 for row in rows if row["reason"] == "compiler-artifact"), "S13_NO_TEST_OR_FAULT_ROLE")
    need(before == source_identity(build_source),
         "S13_SOURCE_CHANGED_DURING_BUILD")

    for role in ("node", "wallet", "generator"):
        roles[role] = store.object(receipts[role]["binary_sha256"])
    roles.update(driver=SOURCE / "scripts/cec-lab", artifact_helper=SOURCE / "scripts/cec_artifacts.py")
    def pin(role):
        digest = receipts[role]["binary_sha256"]
        return {"path": str(store.object(digest)), "sha256_hex": digest}

    workers = {role: pin(role) for role in (*private, "verifier", "coordinator")}
    workers["provider"] = workers["coordinator"]
    provenance = {
        "purpose": "W21-W27.03 S13 fresh Repeat payment fixture",
        "source": before,
        "cargo": subprocess.check_output(["cargo", "--version"], cwd=SOURCE, env=env, text=True).strip(),
        "rustc": subprocess.check_output(["rustc", "-vV"], cwd=SOURCE, env=env, text=True),
        "build_environment": build_env,
        "rocksdb_sha256": rocksdb_sha256,
        "manifest_sha256": build_source.sha(manifest),
        "lockfiles_sha256": {str(path.relative_to(SOURCE)): build_source.sha(path) for path in (
            SOURCE / "Cargo.lock", output / "Cargo.lock",
            SOURCE / "experiments/pndr-mailbox/Cargo.lock", SOURCE / "experiments/pndr-private/Cargo.lock")},
        "role_receipts": receipts,
        "workers": workers,
        "provider_baseline": PROVIDER_BASELINE,
        "provider_sources": provider_hashes,
        "inherited_build": inherited,
        "inherited_roles": ["engine", "helper", "engine_guard"],
        "guard_candidate_sha256": build_source.sha(GUARD),
    }
    build_id = store.publish_build(roles, provenance)
    selected = output / "selection.json"
    write_json(selected, {
        "schema": SCHEMA,
        "fixture": str(ROOT),
        "source_head": before["head"],
        "source_identity": before,
        "source_files": {name: digest for name, digest in before["files"].items()
                         if not Path(name).is_absolute()},
        "executable": pin("executable"),
        "wallet": pin("wallet"),
        "workers": workers,
        "artifact_store": str(store.root),
        "artifact_build": build_id,
        "guard_candidate": str(GUARD),
        "guard_candidate_sha256_hex": provenance["guard_candidate_sha256"],
    })
    print(selected)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        return build()
    if len(sys.argv) > 1 and Path(sys.argv[1]).is_file() and "--inside" not in sys.argv:
        build_source = load("w21_s13_build_source", SOURCE / "scripts/dpos-s01-build.py")
        selected = read_json(Path(sys.argv[1]))
        need(selected.get("source_identity") == source_identity(build_source),
             "S13_EXECUTING_SOURCE_SELECTION")
    controller = load("w21_s13_managed_fixture", SOURCE / "scripts/wallet-w16-w20-s07.py")
    controller.launch(
        {SCHEMA: (ROOT, BINDING_SCHEMA)},
        SERVICE_SCOPE,
        label="S13",
        phase="direct-live",
        startup_budget=None,
        predecessor_checks={},
        monetary_gate=True,
        live_height=LiveReadiness(),
    )


if __name__ == "__main__":
    main()
