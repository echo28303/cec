#!/usr/bin/env python3
"""Build only the stopped-history exporter and its focused disposable DATA tests.

Use --support /absolute/cec-support --shared-build-root /reviewed/cec to reuse
its pinned Go/toolchain caches. Each --name creates a fresh private ignored run;
only the actual exporter is published to the canonical immutable artifact store.
This never rebuilds the signing guard/observer or opens a retained native home.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

from cec_artifacts import Store
from cec_resource_policy import (apply_cpu_envelope, cpu_envelope, load_policy,
                                 require_fixed_budget)

ROOT = Path(__file__).resolve().parents[1]
GUARD_FILES = (
    "files.go", "journal.go", "guard.go", "provider.go", "genesis_pop.go",
    "sync_protocol.go", "sync_control.go", "sync_socket.go", "sync_lifecycle.go",
    "sync_native.go", "native_storage.go", "native_storage_protocol.go",
    "dpos_p3.go", "terminal.go", "operational_entry.go", "rotation_custody.go",
    "authority_continuity.go", "lifecycle_entry.go", "a7_local.go", "a7_controls.go",
    "nam3_candidate.go",
)
EXPORTER_FILES = ("main.go", "reader.go", "encoding.go", "s09_handshake.go", "a7_live.go", "a8_live.go")
SOURCE_FILES = tuple("tools/engine-guard/" + name for name in GUARD_FILES) + tuple(
    "tools/stopped-native-history/" + name for name in EXPORTER_FILES)
LEGACY_FILES = tuple("tools/engine-guard/" + name for name in (
    "main.go", "nsr_stopped_history_capture_test.go", "s11_stopped_history_capture_test.go"))
SCRIPT = "scripts/stopped-native-history-build.py"
LOCK = "artifacts/abci-engine-lock.json"
NATIVE_COMMIT = "94d77f9f51a72e2b7d832798859f6222f08028f8"


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def git(cwd: Path, *arguments: str) -> bytes:
    return subprocess.run(["git", *arguments], cwd=cwd, capture_output=True,
                          check=True, timeout=15).stdout


def native_identity(source: Path, engine: dict) -> dict:
    head = git(source, "rev-parse", "HEAD").decode().strip()
    status = git(source, "status", "--porcelain", "--untracked-files=all").decode().splitlines()
    if head != NATIVE_COMMIT or engine["commit"] != NATIVE_COMMIT:
        raise RuntimeError("native commit mismatch")
    if sorted(line[3:] for line in status) != ["go.mod", "go.sum"]:
        raise RuntimeError("native source dirty set mismatch")
    diff = git(source, "diff", "HEAD", "--binary", "--", ".", ":(exclude)go.mod", ":(exclude)go.sum")
    if diff:
        raise RuntimeError("native source changed outside dependency patch")
    modules = {name: sha(source / name) for name in ("go.mod", "go.sum")}
    if modules != {"go.mod": engine["go_mod_sha256"], "go.sum": engine["go_sum_sha256"]}:
        raise RuntimeError("native dependency lock mismatch")
    return {"commit": head, "status": status, "modules_sha256": modules,
            "dependency_diff_sha256": digest(git(source, "diff", "HEAD", "--binary", "--", "go.mod", "go.sum"))}


def freeze(run: Path, paths: tuple[str, ...], head: str) -> dict:
    hashes, base_hashes, changed = {}, {}, []
    patches = []
    for relative in paths:
        origin = ROOT / relative
        raw = origin.read_bytes()
        target = run / "inputs" / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o400)
        hashes[relative] = digest(raw)
        if sha(origin) != hashes[relative]:
            raise RuntimeError("source changed while freezing: " + relative)
        existed = bool(git(ROOT, "ls-tree", "--name-only", head, "--", relative))
        base = git(ROOT, "show", head + ":" + relative) if existed else b""
        base_hashes[relative] = digest(base) if existed else None
        if not existed or base != raw:
            changed.append(relative)
            patches.extend(difflib.unified_diff(base.decode().splitlines(keepends=True),
                           raw.decode().splitlines(keepends=True),
                           fromfile="a/" + relative, tofile="b/" + relative))
    patch = "".join(patches).encode()
    (run / "evidence/scoped-inputs.patch").write_bytes(patch)
    return {"sha256": hashes, "base_sha256": base_hashes, "changed_inputs": changed,
            "scoped_diff_sha256": digest(patch)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True, help="fresh finite build name")
    parser.add_argument("--support", required=True, type=Path, help="explicit reviewed support checkout")
    parser.add_argument("--shared-build-root", required=True, type=Path,
                        help="reviewed checkout containing .local/toolchains and Go caches")
    parser.add_argument("--test-filter", default="^TestS12", help="focused exporter DATA tests")
    parser.add_argument("--timeout-seconds", type=int, default=600,
                        help="total command bound including owned cleanup (30..600)")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", args.name) or not 30 <= args.timeout_seconds <= 600:
        raise ValueError("invalid bounded build name/timeout")
    if not args.test_filter:
        raise ValueError("focused test filter must not be empty")
    os.umask(0o077)
    support = args.support.resolve(strict=True)
    build_root = args.shared_build_root.resolve(strict=True)
    policy = load_policy(support=support)
    require_fixed_budget(policy, go_package_jobs=2, go_cpu_threads=2)
    envelope = cpu_envelope(policy)
    apply_cpu_envelope(envelope, policy)
    lock_path = ROOT / LOCK
    lock = json.loads(lock_path.read_text())
    if lock["go_toolchain"]["version"] != "go1.27.1":
        raise RuntimeError("required Go 1.27.1 lock mismatch")
    engine = lock["engine"]
    patch_path = ROOT / engine["dependency_patch"]
    if sha(patch_path) != engine["dependency_patch_sha256"]:
        raise RuntimeError("native dependency patch mismatch")
    source = support / "upstream/cometbft-v0.38.26-cec-reference"
    go = build_root / ".local/toolchains/go1.27.1/go/bin/go"
    if sha(go) != lock["go_toolchain"]["bin_go_sha256"]:
        raise RuntimeError("pinned Go executable mismatch")
    native = native_identity(source, engine)
    head = git(ROOT, "rev-parse", "HEAD").decode().strip()
    tests = tuple(str(path.relative_to(ROOT)) for path in sorted(
        (ROOT / "tools/stopped-native-history").glob("*_test.go")))
    if not tests:
        raise RuntimeError("focused exporter tests are missing")
    helpers = ("scripts/cec_resource_policy.py", "scripts/cec_artifacts.py")
    inputs = (SCRIPT, *SOURCE_FILES, *tests, *LEGACY_FILES, LOCK, engine["dependency_patch"], *helpers)
    run = ROOT / ".local/stopped-native-history-builds" / args.name
    # Guard private output against an accidental tracked/exported destination.
    git(ROOT, "check-ignore", "--", str(run))
    run.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    run.mkdir(mode=0o700)
    for directory in ("evidence", "src", "legacy-src", "bin", "tmp", "private-tests"):
        (run / directory).mkdir(mode=0o700)
    evidence = run / "evidence"
    frozen = freeze(run, inputs, head)
    for relative in (*SOURCE_FILES, *tests):
        target = run / "src" / Path(relative).name
        shutil.copyfile(run / "inputs" / relative, target)
        target.chmod(0o400)
    # Historical stopped readers share core files, excluding the exporter main.
    legacy = (*("tools/engine-guard/" + name for name in GUARD_FILES), *LEGACY_FILES,
              "tools/stopped-native-history/reader.go", "tools/stopped-native-history/encoding.go")
    for relative in legacy:
        target = run / "legacy-src" / Path(relative).name
        shutil.copyfile(run / "inputs" / relative, target)
        target.chmod(0o400)
    environment = os.environ.copy()
    environment.update(GOTOOLCHAIN="local", GOMAXPROCS="2", GOWORK="off", GOENV="off", GOFLAGS="",
                       GOROOT=str(go.parent.parent), GOOS="linux", GOARCH="amd64", GOAMD64="v1",
                       GOEXPERIMENT="", GODEBUG="", CGO_ENABLED="0", GO111MODULE="on", GOCACHEPROG="",
                       GOPATH=str(build_root / ".local/go-mod"),
                       GOMODCACHE=str(build_root / ".local/go-mod/pkg/mod"),
                       GOCACHE=str(build_root / ".local/go-cache"), GOPROXY="off", GOSUMDB="off",
                       GOPRIVATE="", GONOSUMDB="", GONOPROXY="", GOINSECURE="",
                       TMPDIR=str(run / "tmp"), GOTMPDIR=str(run / "tmp"),
                       CEC_ENGINE_GUARD_TEST_ROOT=str(run / "private-tests"))
    provenance = {"schema": "cec-stopped-native-history-build-v1", "name": args.name,
                  "created_utc": datetime.now(timezone.utc).isoformat(), "base_head": head,
                  "inputs": frozen, "production_source_files": list(SOURCE_FILES),
                  "test_source_files": list(tests), "build_script": SCRIPT,
                  "native": native, "engine_lock_sha256": sha(lock_path),
                  "dependency_patch_sha256": sha(patch_path), "go_toolchain": lock["go_toolchain"],
                  "go_executable": str(go), "resource_policy": policy, "cpu_envelope": envelope,
                  "build_environment": {key: environment[key] for key in (
                      "GOTOOLCHAIN", "GOMAXPROCS", "GOWORK", "GOENV", "GOFLAGS", "GOPATH",
                      "GOROOT", "GOOS", "GOARCH", "GOAMD64", "GOEXPERIMENT", "GODEBUG", "CGO_ENABLED",
                      "GO111MODULE", "GOCACHEPROG",
                      "GOMODCACHE", "GOCACHE", "GOPROXY", "GOSUMDB", "GOPRIVATE", "GONOSUMDB",
                      "GONOPROXY", "GOINSECURE")}, "test_filter": args.test_filter,
                  "scope": "explicit exporter build and disposable focused DATA tests only"}
    write_json(evidence / "source-freeze.json", provenance)
    records = []

    def command(name: str, argv: list[str]) -> None:
        start = time.monotonic()
        record = {"name": name, "argv": argv, "cwd": str(source),
                  "started_utc": datetime.now(timezone.utc).isoformat(),
                  "timeout_seconds_including_cleanup": args.timeout_seconds, "status": "RUNNING"}
        records.append(record)
        # Direct files avoid a surviving descendant holding a pipe past the bound.
        with (evidence / (name + ".stdout")).open("xb") as stdout, (evidence / (name + ".stderr")).open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=source, env=environment, stdout=stdout,
                                       stderr=stderr, start_new_session=True)
            try:
                record.update(pid=process.pid, process_group=process.pid)
                (evidence / "commands.json").write_text(json.dumps(records, indent=2) + "\n")
                cutoff = start + args.timeout_seconds - 10
                # WNOWAIT leaves the exact session leader unreaped, preventing
                # its PID/process-group identity from being recycled at cleanup.
                while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                    if time.monotonic() >= cutoff:
                        break
                    time.sleep(min(0.05, max(0, cutoff - time.monotonic())))
                timed_out = time.monotonic() >= cutoff
            finally:
                # The unreaped process/session leader prevents PGID reuse. Reap
                # and stop every owned descendant, including on launcher signals.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=max(0.1, args.timeout_seconds - (time.monotonic() - start)))
            code = 124 if timed_out else process.returncode
            stdout.flush()
            stderr.flush()
        record.update(status="TERMINAL", exit_code=code, elapsed_seconds=time.monotonic() - start,
                      finished_utc=datetime.now(timezone.utc).isoformat())
        (evidence / "commands.json").write_text(json.dumps(records, indent=2) + "\n")
        if code:
            raise RuntimeError(f"{name} failed ({code}); private evidence retained at {evidence}")

    def interrupted(signum, _frame):
        raise KeyboardInterrupt(f"build launcher signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    command("module-verify", [str(go), "mod", "verify"])
    flags = ["-mod=readonly", "-p", "2", "-trimpath", "-buildvcs=false"]
    files = [str(run / "src" / Path(relative).name) for relative in SOURCE_FILES]
    test_files = [str(run / "src" / Path(relative).name) for relative in tests]
    binary = run / "bin/cec-dpos-export-native-history"
    command("exporter-build", [str(go), "build", *flags, "-o", str(binary), *files])
    binary.chmod(0o500)
    # This one test command compiles and runs the selected target; no redundant
    # test compile, guard build, unrelated vet or upstream campaign.
    command("exporter-tests", [str(go), "test", *flags, "-vet=off", "-count=1", "-parallel=1",
                              "-timeout=" + str(args.timeout_seconds - 15) + "s",
                              "-run=" + args.test_filter, "-v", *files, *test_files])
    command("historical-reader-data", [str(go), "test", *flags, "-vet=off", "-count=1", "-parallel=1",
            "-timeout=60s", "-run=^TestS11StoppedReaderSyntheticDATA$", "-v",
            *[str(run / "legacy-src" / Path(relative).name) for relative in legacy]])
    if b"=== RUN   " not in (evidence / "exporter-tests.stdout").read_bytes():
        raise RuntimeError("focused filter selected no tests; evidence retained")
    if git(ROOT, "rev-parse", "HEAD").decode().strip() != head:
        raise RuntimeError("source HEAD changed during build")
    if native_identity(source, engine) != native or sha(go) != lock["go_toolchain"]["bin_go_sha256"]:
        raise RuntimeError("native dependencies/toolchain changed during build")
    if tuple(str(path.relative_to(ROOT)) for path in sorted(
            (ROOT / "tools/stopped-native-history").glob("*_test.go"))) != tests:
        raise RuntimeError("test input set changed during build")
    for relative, expected in frozen["sha256"].items():
        if sha(ROOT / relative) != expected or sha(run / "inputs" / relative) != expected:
            raise RuntimeError("build input changed: " + relative)
    for relative in (*SOURCE_FILES, *tests):
        if sha(run / "src" / Path(relative).name) != frozen["sha256"][relative]:
            raise RuntimeError("staged build input changed: " + relative)
    for relative in legacy:
        if sha(run / "legacy-src" / Path(relative).name) != frozen["sha256"][relative]:
            raise RuntimeError("legacy staged input changed: " + relative)
    provenance.update(commands=records, status="FOCUSED_DATA_TESTS_PASS", binary_sha256=sha(binary),
                      binary_bytes=binary.stat().st_size,
                      qualification="bounded exporter build only; genuine retained-home export NOT_RUN")
    store = Store()
    build_id = store.publish_build({"stopped_native_history_exporter": binary}, provenance)
    _, published = store.select(build_id)
    if published["roles"]["stopped_native_history_exporter"]["sha256"] != provenance["binary_sha256"]:
        raise RuntimeError("exporter changed during artifact publication")
    object_path = store.verify(provenance["binary_sha256"], provenance["binary_bytes"])
    receipt = {"schema": "cec-stopped-native-history-build-receipt-v1", "status": "FOCUSED_DATA_TESTS_PASS",
               "build_id": build_id, "store": str(store.root), "object": str(object_path),
               "binary_sha256": provenance["binary_sha256"], "evidence": str(evidence)}
    write_json(evidence / "exporter-receipt.json", receipt)
    print(json.dumps(receipt))


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
