#!/usr/bin/env python3
"""Build/test a separate guarded-native candidate; never replace an engine pin.

Execution is intentionally separate from source review. Sources and test secrets
are frozen in a new ignored private directory, public command evidence in support.
The existing upstream checkout, module locks, engine binary and Cargo graph are
read-only inputs. All subprocesses are bounded and use the pinned local Go.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys

from cec_resource_policy import _default_support, load_policy, require_fixed_budget, cpu_envelope, apply_cpu_envelope

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = _default_support()
SOURCE_FILES = ["files.go", "journal.go", "guard.go", "provider.go", "main.go", "genesis_pop.go",
                "sync_protocol.go", "sync_control.go", "sync_socket.go",
                "sync_lifecycle.go", "sync_native.go", "native_storage.go", "native_storage_protocol.go", "dpos_p3.go", "terminal.go",
                "operational_entry.go", "lifecycle_entry.go", "rotation_custody.go", "authority_continuity.go", "nam3_candidate.go", "a7_local.go", "a7_controls.go"]
TEST_FILES = ["guard_test.go", "genesis_pop_test.go", "sync_protocol_test.go", "sync_control_test.go",
              "sync_socket_test.go", "sync_lifecycle_test.go", "sync_native_test.go", "native_storage_test.go",
              "sync_native_logging_test.go", "dpos_p3_test.go", "terminal_test.go",
              "operational_entry_test.go", "lifecycle_entry_test.go", "rotation_custody_test.go", "authority_continuity_test.go", "b08_native_test.go", "nam3_candidate_test.go", "a7_controls_test.go"]


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(64 * 1024):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True, help="new finite build/evidence name")
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--shared-build-root", type=Path,
                        help="reuse the reviewed checkout's pinned toolchain and caches")
    parser.add_argument("--isolated", action="store_true",
                        help="retain build evidence locally without support writes")
    parser.add_argument("--test-filter", default=".", help="focused Go test selection")
    parser.add_argument("--b03-f1-stopped-history", action="store_true", help="include only the F1 public stopped-history capture adapter")
    parser.add_argument("--b01-native-lifecycle", action="store_true",
                        help="include the finite B01 stopped-history test adapter")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", args.name) or not 30 <= args.timeout_seconds <= 600:
        raise ValueError("invalid bounded build name/timeout")
    policy = load_policy()
    require_fixed_budget(policy, go_package_jobs=2, go_cpu_threads=2)
    envelope = cpu_envelope(policy)
    apply_cpu_envelope(envelope, policy)
    os.umask(0o077)
    lock_path = ROOT / "artifacts/abci-engine-lock.json"
    lock = json.loads(lock_path.read_text())
    engine = lock["engine"]
    source = SUPPORT / "upstream/cometbft-v0.38.26-cec-reference"
    build_root = args.shared_build_root.resolve(strict=True) if args.shared_build_root else ROOT
    go = build_root / ".local/toolchains" / lock["go_toolchain"]["version"] / "go/bin/go"
    if sha(go) != lock["go_toolchain"]["bin_go_sha256"]:
        raise RuntimeError("pinned Go executable mismatch")
    for filename, field in [("go.mod", "go_mod_sha256"), ("go.sum", "go_sum_sha256")]:
        if sha(source / filename) != engine[field]:
            raise RuntimeError("native dependency lock mismatch")
    environment = os.environ.copy()
    environment.update(GOTOOLCHAIN="local", GOMAXPROCS="2", GOWORK="off", GOENV="off", GOFLAGS="",
                       GOPATH=str(build_root / ".local/go-mod"), GOMODCACHE=str(build_root / ".local/go-mod/pkg/mod"),
                       GOCACHE=str(build_root / ".local/go-cache"), GOPROXY="off", GOSUMDB="sum.golang.org",
                       GOPRIVATE="", GONOSUMDB="", GONOPROXY="", GOINSECURE="")
    # These read-only commands run before creating any build destination.
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=source, capture_output=True, check=True,
                          timeout=10).stdout.decode().strip()
    status = subprocess.run(["git", "status", "--porcelain"], cwd=source, capture_output=True,
                            check=True, timeout=10).stdout.decode().splitlines()
    if head != engine["commit"] or sorted(line[3:] for line in status) != ["go.mod", "go.sum"]:
        raise RuntimeError("native source identity/dirty set mismatch")
    native_diff = subprocess.run(["git", "diff", "--exit-code", "--", ".", ":(exclude)go.mod", ":(exclude)go.sum"],
                                 cwd=source, capture_output=True, check=False, timeout=10)
    if native_diff.returncode:
        raise RuntimeError("native source was changed")
    run = ROOT / ".local/engine-guard-builds" / args.name
    evidence = run / "evidence" if args.isolated else SUPPORT / "evidence/native-guard" / args.name
    run.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    run.mkdir(mode=0o700)
    evidence.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence.mkdir(mode=0o700)
    (evidence / "cpu-envelope.json").write_text(json.dumps(envelope, indent=2) + "\n")
    write_json(evidence / "resource-policy.json", policy)
    for name in ["src", "bin", "private-tests", "tmp"]:
        (run / name).mkdir(mode=0o700)
    sentinel = {"schema": "cec-native-guard-build-run-v0", "name": args.name,
                "created_utc": datetime.now(timezone.utc).isoformat(), "run": str(run),
                "upstream_commit": head, "original_engine_lock_sha256": sha(lock_path)}
    write_json(run / "RUN-SENTINEL.json", sentinel)
    test_files = list(TEST_FILES)
    test_helpers = {}
    if args.b03_f1_stopped_history and args.b01_native_lifecycle:
        raise ValueError("select one scoped stopped-history adapter")
    if args.b03_f1_stopped_history:
        # The shared stopped reader also owns the later exact B05 export domain.
        # Include its definitions when compiling this adapter, without selecting
        # or executing that historical fixture.
        test_files += ["b03_f1_stopped_history_capture_test.go", "b05_export_test.go"]
        test_helpers = {"capture_reader_test.go": ROOT / "tools/stopped-native-history/reader.go",
                        "capture_encoding_test.go": ROOT / "tools/stopped-native-history/encoding.go"}
    if args.b01_native_lifecycle:
        test_files += ["s11_stopped_history_capture_test.go", "b01_stopped_history_capture_test.go"]
        test_helpers = {"capture_reader_test.go": ROOT / "tools/stopped-native-history/reader.go",
                        "capture_encoding_test.go": ROOT / "tools/stopped-native-history/encoding.go"}
    hashes = {}
    helper_hashes = {}
    for filename in SOURCE_FILES + test_files + list(test_helpers):
        origin = test_helpers.get(filename, ROOT / "tools/engine-guard" / filename)
        destination = run / "src" / filename
        shutil.copyfile(origin, destination)
        destination.chmod(0o400)
        actual = sha(destination)
        if filename in test_helpers:
            helper_hashes[str(origin.relative_to(ROOT))] = actual
        else:
            hashes[filename] = actual
        if actual != sha(origin):
            raise RuntimeError("guard source changed while freezing")
    write_json(evidence / "source-freeze.json", {**sentinel, "sources": hashes, "test_helpers": helper_hashes,
               "upstream_dirty": status, "go_executable_sha256": sha(go),
               "source_review_boundary": "separate candidate, original native logic unchanged"})
    environment.update(TMPDIR=str(run / "tmp"), CEC_ENGINE_GUARD_TEST_ROOT=str(run / "private-tests"))
    records = []

    def command(name: str, argv: list[str]) -> None:
        start = datetime.now(timezone.utc)
        process = subprocess.Popen(argv, cwd=source, env=environment, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        stat_text = Path(f"/proc/{process.pid}/stat").read_text()
        start_ticks = stat_text[stat_text.rfind(")") + 1:].split()[19]
        record = {"name": name, "argv": argv, "cwd": str(source), "started_utc": start.isoformat(),
                  "pid": process.pid, "process_group": process.pid, "start_ticks": start_ticks,
                  "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  "executable_expected": str(Path(argv[0]).resolve()) if Path(argv[0]).is_absolute() else shutil.which(argv[0]),
                  "timeout_seconds": args.timeout_seconds, "goprocs": 2, "status": "RUNNING"}
        records.append(record)
        (evidence / "commands.json").write_text(json.dumps(records, indent=2) + "\n")
        try:
            stdout, stderr = process.communicate(timeout=args.timeout_seconds)
            code = process.returncode
        except subprocess.TimeoutExpired:
            # This is the isolated session/group created for this exact command,
            # never the caller's process group or a name-based process search.
            live_stat = Path(f"/proc/{process.pid}/stat").read_text()
            if live_stat[live_stat.rfind(")") + 1:].split()[19] != start_ticks or os.getpgid(process.pid) != process.pid:
                raise RuntimeError("owned command identity changed at timeout; no unrelated process signaled")
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate(timeout=10)
            code = 124
            record["termination_signal"] = "SIGKILL"
        (evidence / f"{name}.stdout").write_bytes(stdout)
        (evidence / f"{name}.stderr").write_bytes(stderr)
        record.update(finished_utc=datetime.now(timezone.utc).isoformat(), exit_code=code, status="TERMINAL")
        (evidence / "commands.json").write_text(json.dumps(records, indent=2) + "\n")
        if code:
            raise RuntimeError(f"{name} failed ({code}); evidence retained at {evidence}")

    command("module-verify", [str(go), "mod", "verify"])
    files = [str(run / "src" / name) for name in SOURCE_FILES]
    tests = [str(run / "src" / name) for name in test_files + list(test_helpers)]
    binary, test_binary = run / "bin/cec-engine-guard", run / "bin/engine-guard.test"
    command("build", [str(go), "build", "-mod=readonly", "-p", "2", "-trimpath", "-buildvcs=false", "-o", str(binary), *files])
    binary.chmod(0o500)
    command("vet", [str(go), "vet", "-mod=readonly", "-p", "2", *files, *tests])
    command("compile-tests", [str(go), "test", "-c", "-mod=readonly", "-p", "2", "-trimpath", "-o", str(test_binary), *files, *tests])
    test_binary.chmod(0o500)
    command("guard-tests", [str(test_binary), "-test.v", "-test.count=1", "-test.parallel=1", "-test.timeout=120s", "-test.run=" + args.test_filter])
    command("upstream-native-semantics", [str(go), "test", "-mod=readonly", "-p", "2", "./privval", "-count=1", "-parallel=1",
                                         "-timeout=60s", "-run=^Test(SignVote|SignProposal|DifferByTimestamp|VoteExtensionsAreAlwaysSigned)$"])
    for filename, field in [("go.mod", "go_mod_sha256"), ("go.sum", "go_sum_sha256")]:
        if sha(source / filename) != engine[field]:
            raise RuntimeError("native lock changed during candidate build")
    command("native-source-unchanged", ["git", "diff", "--exit-code", "--", ".", ":(exclude)go.mod", ":(exclude)go.sum"])
    candidate = {"schema": "cec-native-engine-guard-candidate-v0", "status": "COMPONENT_TESTS_PASS",
                 "scope": "guard and sync-control components only; native daemon/same-image-exec integration NOT_RUN; no physical power-loss claim",
                 "native_sync_control": {"schema": "cec-native-sync-control-v0", "socket_name": "sync-control.sock",
                                         "status_epoch_barrier": True, "lifecycle": "guarded-same-inode-self-exec-v0"},
                 "native_storage_observation": {"request_schema": "cec-native-storage-request-v1",
                                                "response_schema": "cec-native-storage-response-v1",
                                                "snapshot_schema": "cec-native-storage-snapshot-v1",
                                                "socket_name": "sync-control.sock", "read_only": True},
                 "upstream_commit": head, "original_engine_lock_sha256": sha(lock_path),
                 "go_mod_sha256": engine["go_mod_sha256"], "go_sum_sha256": engine["go_sum_sha256"],
                 "go_toolchain": lock["go_toolchain"], "source_sha256": hashes,
                 "test_dependency_sha256": helper_hashes,
                 "binary": str(binary), "binary_sha256": sha(binary), "test_binary_sha256": sha(test_binary),
                 "private_tests": str(run / "private-tests"), "evidence": str(evidence)}
    write_json(evidence / "candidate-lock.json", candidate)
    print(json.dumps({"status": "COMPONENT_TESTS_PASS", "candidate_lock": str(evidence / "candidate-lock.json")}))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
