#!/usr/bin/env python3
"""Prepare and run the nine bounded CEC coverage-guided fuzz targets."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time

from cec_resource_policy import _default_support, build_settings, load_policy, cpu_envelope, apply_cpu_envelope


ROOT = Path(__file__).resolve().parents[1]
FUZZ = ROOT / "fuzz"
PUBLIC = FUZZ / "public-corpus"
# The original dated campaign remains immutable. Future invocation evidence is
# local to this checkout; tool installations are shared with the main checkout.
EVIDENCE = ROOT / ".local/fuzz-evidence"
MAIN_ROOT = _default_support().parent / "cec"
CARGO_FUZZ_BIN = MAIN_ROOT / ".local/tools/bin/cargo-fuzz"
CLANG = MAIN_ROOT / ".local/toolchains/clang18/usr/bin/clang-18"
TARGET_DIR = FUZZ / "target"
DISK_LIMIT = 2 * 1024**3
MEMORY_GIB = 16
CPUS = "12-15"
DURATION = 120
RSS_MIB = 12_288
PER_INPUT_TIMEOUT = 10

TARGETS = {
    "cec_frame_decoder": 65_540,
    "cj_cec_decoder": 1_048_576,
    "payment_decoder": 9_257,
    "certificate_decoder": 298,
    "receipt_decoder": 10_608,
    "native_field_adapter": 9_142,
    "genesis_input_validator": 67_108_864,
    "checkpoint_proposal_validator": 1_048_576,
    "wallet_artifact_decoder": 67_108_864,
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def wire_hash(tag: str, fields: list[bytes]) -> bytes:
    out = hashlib.sha256()
    encoded = tag.encode("ascii")
    out.update(b"CEC\0")
    out.update(struct.pack("<H", len(encoded)))
    out.update(encoded)
    out.update(struct.pack("<H", len(fields)))
    for field in fields:
        out.update(struct.pack("<Q", len(field)))
        out.update(field)
    return out.digest()


def length_value(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise RuntimeError("PUBLIC_VECTOR_TRUNCATED")
    length = struct.unpack_from("<I", data, offset)[0]
    start = offset + 4
    end = start + length
    if end > len(data):
        raise RuntimeError("PUBLIC_VECTOR_TRUNCATED")
    return data[start:end], end


def prepare(*, refresh: bool = False) -> None:
    artifacts = ROOT / "artifacts"
    ledger = artifacts / "ledger-vectors"
    descriptor_raw = (ledger / "network-descriptor.json").read_bytes()
    descriptor = json.loads(descriptor_raw)
    state = json.loads((ledger / "checkpoint-state.json").read_bytes())
    entry = (ledger / "checkpoint-entry.bin").read_bytes()
    receipt, end = length_value(entry, 0)
    if end != len(entry):
        raise RuntimeError("PUBLIC_ENTRY_TRAILING")
    payment, cursor = length_value(receipt, 0)
    reserve, cursor = length_value(receipt, cursor)
    publish, cursor = length_value(receipt, cursor)
    if cursor != len(receipt):
        raise RuntimeError("PUBLIC_RECEIPT_TRAILING")
    genesis_raw = (ledger / "genesis-bundles.bin").read_bytes()
    count = struct.unpack_from("<I", genesis_raw, 0)[0]
    if count == 0:
        raise RuntimeError("PUBLIC_GENESIS_EMPTY")
    genesis, _ = length_value(genesis_raw, 4)

    nonce = bytes.fromhex(descriptor["network_nonce_hex"])
    network = wire_hash("NETWORK", [nonce])
    config = bytes.fromhex(state["config_hash_hex"])
    payload = struct.pack("<H", 0) + b"\x01" + network + config + bytes(16)
    frame = struct.pack("<I", len(payload)) + payload

    profile = (artifacts / "crypto-profile.json").read_bytes()
    app_state = json.dumps(
        {
            "schema_version": "cec-engine-app-state-v0",
            "network_descriptor_hex": descriptor_raw.hex(),
            "crypto_profile_descriptor_hex": profile.hex(),
            "genesis_metadata_hex": (ledger / "genesis-metadata.json").read_bytes().hex(),
            "genesis_bundles_hex": genesis_raw.hex(),
            "config_hash_hex": state["config_hash_hex"],
        },
        separators=(",", ":"),
    ).encode()

    plan = json.dumps(
        {
            "schema": "cec-lab-plan-v0",
            "mode": "cec",
            "validator_count": 1,
            "wallets": [{"name": "alice", "allocations_atomic": ["100"]}],
            "fixed_fee_atomic": "1",
            "consensus_limits": {
                "max_transaction_bytes": 10000,
                "max_frame_bytes": 65536,
                "max_checkpoint_bytes": 1048576,
                "max_checkpoint_transactions": 64,
            },
            "local": {
                "checkpoint_interval_ms": 1000,
                "proof_workers": 1,
                "verification_workers": 1,
                "node_proof_threads": 1,
                "collector_workers": 1,
                "max_pending": 16,
                "max_per_peer": 4,
                "request_timeout_ms": 5000,
                "engine_workers": 1,
            },
        },
        separators=(",", ":"),
    ).encode()

    wallet = json.dumps(
        {
            "version": "cec-private-wallet-v1",
            "seed": [0] * 32,
            "network": list(network),
            "profile": list(bytes.fromhex(descriptor["profile_id_hex"])),
            "binding": None,
            "next_receiver": [0] * 11,
            "next_change": [0] * 11,
            "seed_only_guard": False,
            "observed": None,
            "operations": [],
            "receipts": [],
        },
        separators=(",", ":"),
    ).encode()

    seeds = {
        "cec_frame_decoder": frame,
        "cj_cec_decoder": descriptor_raw,
        "payment_decoder": payment,
        "certificate_decoder": reserve,
        "receipt_decoder": receipt,
        "native_field_adapter": genesis,
        "genesis_input_validator": app_state,
        "checkpoint_proposal_validator": b"\x01" + struct.pack("<I", len(entry)) + entry,
        "wallet_artifact_decoder": wallet,
    }
    sources = [
        ledger / "network-descriptor.json",
        ledger / "checkpoint-state.json",
        ledger / "checkpoint-entry.bin",
        ledger / "genesis-metadata.json",
        ledger / "genesis-bundles.bin",
        artifacts / "crypto-profile.json",
    ]
    for target, data in seeds.items():
        if len(data) > TARGETS[target]:
            raise RuntimeError(f"PUBLIC_SEED_EXCEEDS_BOUND:{target}")
    manifest = {
        "schema": "cec-public-fuzz-corpus-v1",
        "classification": "public synthetic CEC conformance vectors only",
        "sources": [
            {
                "path": str(path.relative_to(ROOT)),
                "bytes": path.stat().st_size,
                "sha256": sha(path.read_bytes()),
            }
            for path in sources
        ],
        "seeds": {
            target: {
                "path": str((PUBLIC / target / "public-seed").relative_to(ROOT)),
                "bytes": len(data),
                "sha256": sha(data),
                "max_len": TARGETS[target],
            }
            for target, data in seeds.items()
        },
    }
    manifest["seeds"]["genesis_input_validator_plan"] = {
        "path": "fuzz/public-corpus/genesis_input_validator/public-plan-seed",
        "bytes": len(plan),
        "sha256": sha(plan),
        "max_len": TARGETS["genesis_input_validator"],
    }
    encoded = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    outputs = {PUBLIC / target / "public-seed": data for target, data in seeds.items()}
    outputs[PUBLIC / "genesis_input_validator" / "public-plan-seed"] = plan
    outputs[PUBLIC / "manifest.json"] = encoded
    # Validate every output before touching the corpus. Refresh is explicit and
    # replaces only these generated files; extra regressions remain untouched.
    if not refresh:
        for path, data in outputs.items():
            if path.exists() and path.read_bytes() != data:
                raise RuntimeError(f"PUBLIC_SEED_CONFLICT:{path}")
    for path, data in outputs.items():
        if not path.exists() or path.read_bytes() != data:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)


def check_inputs() -> None:
    prepare()
    # cargo-fuzz 0.13.2 has no --locked flag. Resolve with its actual toolchain
    # first so stale locks fail instead of being silently updated by a build.
    result = subprocess.run(
        ["cargo", "+nightly", "metadata", "--manifest-path", str(FUZZ / "Cargo.toml"),
         "--locked", "--offline", "--format-version", "1"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("FUZZ_LOCKFILE_NOT_CURRENT")


def directory_bytes(path: Path) -> int:
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file()) if path.exists() else 0


def files(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    return [
        {
            "path": str(item.relative_to(path)),
            "bytes": item.stat().st_size,
            "sha256": sha(item.read_bytes()),
        }
        for item in sorted(path.rglob("*"))
        if item.is_file()
    ]


def final_progress(raw: str) -> dict[str, object]:
    matches = re.findall(
        r"^#([0-9]+)\s+DONE\s+cov:\s*([0-9]+)\s+ft:\s*([0-9]+)\s+corp:\s*([0-9]+)/([^\s]+)",
        raw,
        re.MULTILINE,
    )
    if not matches:
        return {}
    executions, coverage, features, corpus_files, corpus_bytes = matches[-1]
    return {
        "executions": int(executions),
        "coverage_edges": int(coverage),
        "features": int(features),
        "corpus_files": int(corpus_files),
        "corpus_size_display": corpus_bytes,
    }


def cleanup_wallet_scratch() -> None:
    scratch = FUZZ / ".scratch"
    if not scratch.exists():
        return
    for item in scratch.iterdir():
        if not item.is_dir() or not item.name.startswith("wallet-artifact-"):
            raise RuntimeError(f"UNEXPECTED_WALLET_SCRATCH:{item}")
        shutil.rmtree(item)
    scratch.rmdir()


def wrapper(label: str, timeout: int, command: list[str]) -> list[str]:
    return [
        sys.executable,
        str(ROOT / "scripts/cec-ram-only.py"),
        "--label",
        label,
        "--timeout",
        str(timeout),
        "--memory-gib",
        str(MEMORY_GIB),
        "--cpus",
        CPUS,
        "--",
        *command,
    ]


def with_clang(command: list[str]) -> list[str]:
    if not CLANG.is_file():
        raise RuntimeError("PINNED_CLANG_MISSING")
    return ["env", f"CLANG_PATH={CLANG}", *command]


def run_logged(command: list[str], log: Path, env: dict[str, str]) -> tuple[int, float]:
    log.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    with log.open("xb") as output:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        assert process.stdout is not None
        for line in process.stdout:
            output.write(line)
            output.flush()
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
        code = process.wait()
    return code, time.monotonic() - started


def environment(policy: dict | None = None) -> dict[str, str]:
    policy = load_policy() if policy is None else policy
    # This exact fuzz recipe remains scoped to CPUS 12-15, independently of
    # the workstation-wide planning ceiling. Targets still run serially.
    settings = build_settings(policy, scope_cpu_threads=4)
    env = os.environ.copy()
    env["PATH"] = str(CARGO_FUZZ_BIN.parent) + os.pathsep + env["PATH"]
    env["CARGO_BUILD_JOBS"] = str(settings["cargo_jobs"])
    env["RAYON_NUM_THREADS"] = str(settings["rayon_threads"])
    return env


def build() -> int:
    check_inputs()
    policy = load_policy()
    envelope = cpu_envelope(policy)
    if not set(range(12, 16)) <= set(envelope["canonical_cpus"]):
        raise RuntimeError("RESOURCE_ENVELOPE_FIXED_FUZZ_CPUS")
    apply_cpu_envelope(envelope, policy)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    attempts = sorted(EVIDENCE.glob("build-*.log"))
    log = EVIDENCE / f"build-{len(attempts) + 1:02d}.log"
    command = wrapper(
        "fuzz-build",
        7200,
        with_clang([
            "cargo",
            "+nightly",
            "fuzz",
            "build",
            "--fuzz-dir",
            str(FUZZ),
            "--target-dir",
            str(TARGET_DIR),
            "--sanitizer",
            "address",
            "--codegen-units",
            "1",
        ]),
    )
    code, elapsed = run_logged(command, log, environment(policy))
    record = {
        "schema": "cec-fuzz-build-v1",
        "resource_policy": policy,
        "cpu_envelope": envelope,
        "command": command,
        "exit_code": code,
        "elapsed_seconds": elapsed,
        "log": str(log),
        "log_sha256": sha(log.read_bytes()),
    }
    (log.with_suffix(".json")).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return code


def run_target(target: str) -> int:
    if target not in TARGETS:
        raise RuntimeError("UNKNOWN_TARGET")
    check_inputs()
    policy = load_policy()
    envelope = cpu_envelope(policy)
    if not set(range(12, 16)) <= set(envelope["canonical_cpus"]):
        raise RuntimeError("RESOURCE_ENVELOPE_FIXED_FUZZ_CPUS")
    apply_cpu_envelope(envelope, policy)
    if directory_bytes(EVIDENCE) > DISK_LIMIT:
        raise RuntimeError("FUZZ_EVIDENCE_DISK_BUDGET")
    runtime = EVIDENCE / "corpus" / target
    artifacts = EVIDENCE / "artifacts" / target
    runtime.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)
    attempts = sorted(EVIDENCE.glob(f"{target}-run-*.log"))
    number = len(attempts) + 1
    log = EVIDENCE / f"{target}-run-{number:02d}.log"
    fuzzer = [
        "cargo",
        "+nightly",
        "fuzz",
        "run",
        target,
        str(runtime),
        str(PUBLIC / target),
        "--fuzz-dir",
        str(FUZZ),
        "--target-dir",
        str(TARGET_DIR),
        "--sanitizer",
        "address",
        "-j",
        "1",
        "--",
        f"-max_total_time={DURATION}",
        f"-timeout={PER_INPUT_TIMEOUT}",
        f"-rss_limit_mb={RSS_MIB}",
        f"-max_len={TARGETS[target]}",
        "-print_final_stats=1",
        f"-artifact_prefix={artifacts}/",
    ]
    command = wrapper(
        f"fuzz-{target[:24].replace('_', '-')}", DURATION + 780, with_clang(fuzzer)
    )
    try:
        code, elapsed = run_logged(command, log, environment(policy))
    finally:
        if target == "wallet_artifact_decoder":
            cleanup_wallet_scratch()
    raw = log.read_text(errors="replace")
    stats = {
        key: int(value)
        for key, value in re.findall(r"stat::([a-zA-Z0-9_]+):\s*([0-9]+)", raw)
    }
    preserved_artifacts = files(artifacts)
    slow_unit_artifacts = [
        item for item in preserved_artifacts if str(item["path"]).startswith("slow-unit-")
    ]
    failure_artifacts = [item for item in preserved_artifacts if item not in slow_unit_artifacts]
    record = {
        "schema": "cec-fuzz-run-v1",
        "resource_policy": policy,
        "cpu_envelope": envelope,
        "target": target,
        "status": "BOUNDED_CRASH_FREE" if code == 0 else "FAIL",
        "command": command,
        "bounds": {
            "max_total_time_seconds": DURATION,
            "per_input_timeout_seconds": PER_INPUT_TIMEOUT,
            "max_len": TARGETS[target],
            "rss_limit_mib": RSS_MIB,
            "memory_max_gib": MEMORY_GIB,
            "cpus": CPUS,
            "evidence_disk_limit_bytes": DISK_LIMIT,
        },
        "exit_code": code,
        "elapsed_seconds": elapsed,
        "libfuzzer_final_stats": stats,
        "libfuzzer_final_progress": final_progress(raw),
        "log": str(log),
        "log_sha256": sha(log.read_bytes()),
        "public_corpus": files(PUBLIC / target),
        "generated_corpus": files(runtime),
        "preserved_artifacts": preserved_artifacts,
        "slow_unit_artifacts": slow_unit_artifacts,
        "failure_artifacts": failure_artifacts,
        "evidence_bytes_after": directory_bytes(EVIDENCE),
    }
    (log.with_suffix(".json")).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return code


def summarize() -> None:
    runs = []
    for target in TARGETS:
        records = sorted(EVIDENCE.glob(f"{target}-run-*.json"))
        if records:
            run = json.loads(records[-1].read_text())
            raw = Path(run["log"]).read_text(errors="replace")
            run["libfuzzer_final_progress"] = final_progress(raw)
            preserved = run.get("preserved_artifacts", run.get("failure_artifacts", []))
            run["preserved_artifacts"] = preserved
            run["slow_unit_artifacts"] = [
                item for item in preserved if str(item["path"]).startswith("slow-unit-")
            ]
            run["failure_artifacts"] = [
                item for item in preserved if not str(item["path"]).startswith("slow-unit-")
            ]
            runs.append(run)
    tool = subprocess.run(
        [str(CARGO_FUZZ_BIN), "--version"],
        check=True,
        text=True,
        capture_output=True,
    ).stdout.strip()
    rust = subprocess.run(
        ["rustup", "run", "nightly", "rustc", "-Vv"],
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    manifest = {
        "schema": "cec-fuzz-suite-v1",
        "source_commit": subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, text=True, capture_output=True
        ).stdout.strip(),
        "cargo_fuzz": tool,
        "cargo_fuzz_sha256": sha(CARGO_FUZZ_BIN.read_bytes()),
        "rustc_nightly_vv": rust,
        "instrumentation": "cargo-fuzz libFuzzer sanitizer coverage with AddressSanitizer",
        "bounds_frozen_before_execution": {
            "duration_seconds_per_target": DURATION,
            "per_input_timeout_seconds": PER_INPUT_TIMEOUT,
            "rss_limit_mib": RSS_MIB,
            "memory_max_gib": MEMORY_GIB,
            "cpus": CPUS,
            "target_max_len": TARGETS,
            "evidence_disk_limit_bytes": DISK_LIMIT,
        },
        "runs": runs,
        "complete_target_count": len(runs),
        "crash_free_target_count": sum(run["status"] == "BOUNDED_CRASH_FREE" for run in runs),
        "failure_target_count": sum(run["status"] == "FAIL" for run in runs),
    }
    out = EVIDENCE / "suite-manifest.json"
    out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--prepare", action="store_true")
    action.add_argument("--refresh-public-corpus", action="store_true",
                        help="replace generated public seeds and manifest from current artifacts")
    action.add_argument("--build", action="store_true")
    action.add_argument("--target", choices=list(TARGETS))
    action.add_argument("--summarize", action="store_true")
    args = parser.parse_args()
    if args.prepare:
        prepare()
        return 0
    if args.refresh_public_corpus:
        prepare(refresh=True)
        return 0
    if args.build:
        return build()
    if args.target:
        return run_target(args.target)
    summarize()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError) as error:
        print(f"CEC_FUZZ_SUITE_FAILED:{error}", file=sys.stderr)
        raise SystemExit(1)
