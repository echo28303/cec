#!/usr/bin/env python3
"""Bounded development checks and the existing W07/W08 qualification path.

No wallet status command is used for preflight. Development evidence is local
regression evidence; qualification and native smoke evidence have separate gates.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import tomllib

SCRIPT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPT_ROOT / "scripts"))
from cec_resource_policy import ResourcePolicyError, load_policy, select_threads, cpu_envelope, apply_cpu_envelope

LIFECYCLE = (
    "reference::concurrent_driver::workers::snapshot_tests::"
    "w07_after_warmup_checks_replace_stale_snapshot_and_allow_monotonic_replay"
)
PYTHON_CHECKS = {
    "w07": (
        "w07_barrier_peer.py", "w07_coordinator_contract.py",
        "namespace_outage_cleanup.py", "w07_concurrent_contract.py",
        "w07_preparation_contract.py", "w07_pinned_bootstrap.py",
    ),
    "w08": (
        "w08_manifest_identity.py", "w08_release_contract.py",
        "w08_namespace_contract.py", "namespace_plan_version.py",
    ),
}


class Refused(Exception):
    pass


def need(value, code):
    if not value:
        raise Refused(code)


def capture(argv, cwd=None, timeout=15, code="COMMAND_PREREQUISITE", failure_pattern=None):
    process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.monotonic() + timeout
    output = io.BytesIO()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                need(time.monotonic() < deadline, code + "_TIMEOUT")
                if not selector.select(0.1):
                    continue
                raw = os.read(process.stdout.fileno(), 65536)
                if not raw:
                    break
                need(output.tell() + len(raw) <= 65536, code + "_OUTPUT_LIMIT")
                output.write(raw)
        result = process.wait(timeout=max(0.1, deadline-time.monotonic()))
        text = output.getvalue().decode(errors="replace").strip()
        if result != 0:
            # Propagate only a single fixed, allowlisted class, never an
            # unrestricted diagnostic from a prerequisite subprocess.
            if failure_pattern and re.fullmatch(failure_pattern, text):
                raise Refused(text)
            raise Refused(code)
        return text
    finally:
        process.stdout.close()
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=15)


def checkout(value):
    root = Path(value).resolve(strict=True)
    need(root == SCRIPT_ROOT, "WRONG_CHECKOUT_SCRIPT")
    actual = Path(capture(["git", "rev-parse", "--show-toplevel"], root)).resolve()
    need(actual == root and (root / "crates/cec-wallet").is_dir(), "WRONG_CHECKOUT")
    return root


def support_checkout(root, value):
    if value:
        support = Path(value).resolve(strict=True)
    else:
        common = Path(capture(["git", "rev-parse", "--path-format=absolute",
                               "--git-common-dir"], root)).resolve()
        support = common.parent.parent / "cec-support"
    need((support / "reports/IMPLEMENTATION_STATUS.md").is_file(), "SUPPORT_MISSING")
    actual = Path(capture(["git", "rev-parse", "--show-toplevel"], support)).resolve()
    need(actual == support, "SUPPORT_CHECKOUT")
    return support


def identity(root):
    return {
        "checkout": str(root),
        "commit": capture(["git", "rev-parse", "HEAD"], root),
        "branch": capture(["git", "branch", "--show-current"], root),
        "status": capture(["git", "status", "--porcelain=v1"], root).splitlines(),
    }


def resource_snapshot(root):
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            memory[key + "_bytes"] = int(value.split()[0]) * 1024
    relative = next(line.split(":", 2)[2] for line in
                    Path("/proc/self/cgroup").read_text().splitlines()
                    if line.startswith("0::"))
    cgroup_root = Path("/sys/fs/cgroup")
    current = cgroup_root / relative.lstrip("/")
    hierarchy = []
    while current.is_relative_to(cgroup_root):
        row = {"path": str(current)}
        for name in ("cpu.max", "cpuset.cpus.effective", "memory.max",
                     "memory.high", "memory.swap.max", "pids.max"):
            path = current / name
            if path.is_file():
                row[name] = path.read_text().strip()
        hierarchy.append(row)
        if current == cgroup_root:
            break
        current = current.parent
    disk = shutil.disk_usage(root)
    return {
        "affinity": sorted(os.sched_getaffinity(0)), "memory": memory,
        "cgroups": hierarchy,
        "disk": {"path": str(root), "free_bytes": disk.free, "total_bytes": disk.total},
        "pressure": {name: Path("/proc/pressure", name).read_text().strip()
                     for name in ("cpu", "memory", "io")},
        "policy": "direct development; no zero-swap claim; native service guards separate",
    }


def python_for(root, supplied):
    # Keep the venv launcher path: resolving its symlink would drop venv identity.
    path = Path(supplied).absolute() if supplied else root / ".local/schema-venv/bin/python"
    need(path.is_file() and os.access(path, os.X_OK), "SCHEMA_PYTHON_MISSING")
    capture([str(path), "-B", "-c", "import jsonschema"], root,
            code="SCHEMA_JSONSCHEMA_MISSING")
    return path


def fixture_check(root, supplied):
    need(supplied, "W07_PUBLIC_SNAPSHOT_FIXTURE_MISSING")
    # Preserve the caller's path so the validator can reject symlink aliases.
    path = Path(supplied).absolute()
    module_path = root / "scripts/qualification/native-validation/fixtures.py"
    need(module_path.is_file(), "W07_FIXTURE_VALIDATOR_MISSING")
    capture([sys.executable, "-B", str(module_path), "validate", "--fixture", str(path)],
            root, timeout=60, code="W07_PUBLIC_SNAPSHOT_FIXTURE_INVALID",
            failure_pattern=r"W07_[A-Z0-9_]+")
    return str(path)


def doctor(root, support, args):
    problems = []
    facts = {"source": identity(root), "support": identity(support),
             "resources": resource_snapshot(root),
             "resource_policy": load_policy(getattr(args, "resource_config", None), support)}
    for label, fn in (
        ("schema_python", lambda: str(python_for(root, args.schema_python))),
        ("rustc", lambda: capture(["rustc", "--version"], root)),
        ("cargo", lambda: capture(["cargo", "--version"], root)),
    ):
        try:
            facts[label] = fn()
        except (OSError, Refused, subprocess.TimeoutExpired) as error:
            problems.append(str(error) if isinstance(error, Refused) else label.upper() + "_MISSING")
    channel = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if not facts.get("rustc", "").startswith("rustc " + channel + " "):
        problems.append("RUST_TOOLCHAIN_MISMATCH")
    clang = root / ".local/toolchains/clang18/usr/bin/clang-18"
    if not (clang.is_file() and os.access(clang, os.X_OK)):
        problems.append("CLANG_TOOLCHAIN_MISSING")
    for relative in ("artifacts/crypto-profile.json", "artifacts/crypto-lock.json",
                     "artifacts/verification-key.bin", "Cargo.lock"):
        if not (root / relative).is_file():
            problems.append("PROFILE_INPUT_MISSING:" + relative)
    if args.scope in ("w07", "all"):
        try:
            facts["snapshot_fixture"] = fixture_check(root, args.fixture)
        except (OSError, Refused, subprocess.TimeoutExpired) as error:
            problems.append(str(error) if isinstance(error, Refused) else "W07_PUBLIC_SNAPSHOT_FIXTURE_MISSING")
    try:
        capture(["unshare", "--user", "--net", "--map-current-user", "--keep-caps", "true"], root)
        facts["isolated_namespace"] = "PASS"
    except (OSError, Refused, subprocess.TimeoutExpired):
        problems.append("ISOLATED_NAMESPACE_UNAVAILABLE")
    facts.update({"schema": "cec-development-doctor-v1", "scope": args.scope,
                  "result": "FAIL" if problems else "PASS", "problems": problems,
                  "native_descriptor_preflight": "NOT_RUN; use smoke --preflight-only with a qualified candidate"})
    return facts


def output_path(root, supplied):
    output = Path(supplied).absolute()
    need(output.resolve() == output and output.is_relative_to(root / ".local"), "OUTPUT_PRIVATE_SCOPE")
    need(not output.exists(), "OUTPUT_ALREADY_CONSUMED")
    need(not output.is_relative_to(root / ".local/runs"), "OUTPUT_RUN_SCOPE")
    return output


def target_path(root, supplied, output):
    target = Path(supplied).absolute()
    need(target.resolve() == target and target.is_relative_to(root / ".local")
         and target.name == "target" and not target.is_relative_to(root / ".local/runs")
         and not target.is_relative_to(output) and not output.is_relative_to(target), "TARGET_PRIVATE_SCOPE")
    # Existing caches carry Cargo's standard tag. New caches have one dedicated
    # namespace, so a typo cannot create compiler outputs in retained run state.
    tag = target / "CACHEDIR.TAG"
    existing_cache = False
    try:
        fd = os.open(tag, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            existing_cache = stat.S_ISREG(os.fstat(fd).st_mode) and os.read(fd, 43) == b"Signature: 8a477f597d28d172789f06886806bc55"
        finally:
            os.close(fd)
    except OSError:
        pass
    need(existing_cache or (not target.exists() and target.is_relative_to(root / ".local/cargo-caches")),
         "TARGET_CARGO_CACHE_REQUIRED")
    return target


def private_output(root, supplied):
    output = output_path(root, supplied)
    output.mkdir(parents=True, mode=0o700)
    output.chmod(0o700)
    return output


def write_result(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def formal_operation(root, support, modules, operation, arguments):
    """Dispatch the producer's canonical command through its existing recorder."""
    spec = importlib.util.spec_from_file_location("cec_qualified_build", modules / "build.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    parser = argparse.ArgumentParser(prog="cec-dev.py qualify " + operation)
    build.add_common_arguments(parser)
    if operation == "freeze":
        parser.add_argument("--qualification", type=Path, required=True)
        parser.add_argument("--qualification-sha256", required=True)
    selected = parser.parse_args(["--checkout", str(root), "--support", str(support), *arguments])
    build.configure_arguments(selected)
    build.source_check(build.load_route())
    command = build.operation_argv(operation, getattr(selected, "qualification", None),
                                   getattr(selected, "qualification_sha256", None))
    label = str((build.EVIDENCE / operation).relative_to(support / "evidence"))
    return [sys.executable, "-B", str(root / "scripts/evidence.py"), "--label", label,
            "--timeout", "360" if operation == "qualify" else "660", "--", *command]


def bounded_command(argv, root, output, label, timeout, env):
    start = time.monotonic()
    timed_out = False
    output_limit = False
    # Adopt orphaned compiler/fixture children so timeout teardown can reap the
    # owned process group instead of leaving zombies to an unrelated init.
    libc = ctypes.CDLL(None, use_errno=True)
    original = ctypes.c_int()
    need(libc.prctl(37, ctypes.byref(original), 0, 0, 0) == 0, "CHILD_OWNERSHIP_QUERY")
    need(libc.prctl(36, 1, 0, 0, 0) == 0, "CHILD_OWNERSHIP_SET")
    log = output / (label + ".log")
    with log.open("xb") as stream:
        process = subprocess.Popen(argv, cwd=root, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        try:
            size = 0
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    if time.monotonic() - start >= timeout:
                        timed_out = True
                        break
                    if not selector.select(0.1):
                        continue
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    if size + len(chunk) > 64 * 1024**2:
                        output_limit = True
                        break
                    stream.write(chunk)
                    size += len(chunk)
            if not timed_out and not output_limit:
                process.wait(timeout=max(0.1, timeout - (time.monotonic() - start)))
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            timed_out = True
        finally:
            process.stdout.close()
            # Even an early successful parent exit must not leave owned children.
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                code = process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                code = process.wait(timeout=15)
            deadline = time.monotonic() + 5
            while True:
                try:
                    child, _ = os.waitpid(-process.pid, os.WNOHANG)
                except ChildProcessError:
                    break
                if not child:
                    if time.monotonic() >= deadline:
                        os.killpg(process.pid, signal.SIGKILL)
                    time.sleep(0.01)
                need(time.monotonic() < deadline + 5, "CHILD_CLEANUP_TIMEOUT")
            need(libc.prctl(36, original.value, 0, 0, 0) == 0, "CHILD_OWNERSHIP_RESTORE")
    row = {"command": argv, "cwd": str(root), "exit_code": code,
           "timed_out_or_interrupted": timed_out, "elapsed_seconds": round(time.monotonic()-start, 3),
           "output_limit_exceeded": output_limit, "output_limit_bytes": 64 * 1024**2,
           "log": str(log), "timeout_seconds": timeout,
           "result": "PASS" if code == 0 and not timed_out and not output_limit else "FAIL"}
    write_result(output / (label + ".json"), row)
    print(json.dumps({key: row[key] for key in ("result", "elapsed_seconds", "log")}), flush=True)
    return row


def peer_process_command(argv, envelope):
    """The user service manager does not inherit this launcher's affinity."""
    need(isinstance(argv, list) and argv and Path(argv[0]).name == "systemd-run"
         and "--user" in argv and "--" in argv, "PEER_PROCESS_SERVICE_BOUNDARY")
    separator = argv.index("--")
    need(not any("CPUAffinity=" in item or "AllowedCPUs=" in item for item in argv[:separator]),
         "PEER_PROCESS_CPU_PROPERTY_CONFLICT")
    selected = envelope["selected_cpus"]
    # Property failure stops systemd-run. Actual affinity is checked before
    # exec of the unchanged isolated payload; no shell or mutable helper import.
    guard = ("import json,os,sys; expected=set(json.loads(sys.argv[1])); "
             "sys.exit('RESOURCE_ENVELOPE_SERVICE_READBACK') if set(os.sched_getaffinity(0)) != expected else None; "
             "os.execv(sys.argv[2],sys.argv[2:])")
    return [*argv[:separator], "--property=CPUAffinity=" + " ".join(map(str,selected)), "--",
            sys.executable, "-B", "-c", guard, json.dumps(selected), *argv[separator+1:]]


def thread_settings(policy, jobs=None, rayon=None, test_threads=None):
    jobs = select_threads(policy, "cargo_jobs", jobs)
    rayon = select_threads(policy, "rayon_threads", rayon if rayon is not None else
                           min(policy["ceilings"]["rayon_threads"], jobs,
                               max(1, policy["effective_cpu_threads"] - 2)))
    need(rayon <= jobs, "THREAD_BUDGET")
    # Separate native helper processes may overlap Rayon activity. Reserve both
    # opportunities rather than assume that their CPU phases never overlap.
    per_test = rayon + 2
    if test_threads is None:
        test_threads = min(policy["ceilings"]["test_workers"], jobs,
                           policy["effective_cpu_threads"] // per_test)
    test_threads = select_threads(policy, "test_workers", test_threads)
    need(test_threads <= jobs and test_threads * per_test <= policy["effective_cpu_threads"],
         "NESTED_THREAD_BUDGET")
    return dict(cargo_jobs=jobs, rayon_threads=rayon, test_threads=test_threads,
                native_go_workers=2, aggregate_test_cpu_threads=test_threads * per_test,
                aggregate_budget_rule="test_threads * (rayon_threads + native_go_workers)")


def checks(root, support, args):
    # Refuse an invalid destination before probing tools or compiling anything.
    output = output_path(root, args.output)
    target = target_path(root, args.target_dir, output)
    args.scope = args.case
    report = doctor(root, support, args)
    need(report["result"] == "PASS", "PREFLIGHT:" + ",".join(report["problems"]))
    settings = thread_settings(report["resource_policy"], args.jobs, args.rayon, args.test_threads)
    args.jobs, args.rayon, args.test_threads = (settings[key] for key in
        ("cargo_jobs", "rayon_threads", "test_threads"))
    envelope = cpu_envelope(report["resource_policy"])
    apply_cpu_envelope(envelope, report["resource_policy"])
    report["cpu_envelope"] = envelope
    output = private_output(root, output)
    env = os.environ.copy()
    env.update(CARGO_BUILD_JOBS=str(args.jobs), RAYON_NUM_THREADS=str(args.rayon),
               GOMAXPROCS="2", CARGO_TARGET_DIR=str(target), PYTHONDONTWRITEBYTECODE="1")
    fixture = report.get("snapshot_fixture")
    if fixture:
        env["CEC_W07_SNAPSHOT_FIXTURE"] = fixture
    common = ["--locked", "--offline", "--release", "--target-dir", str(target),
              "-p", "cec-wallet", "--example", "concurrent_load"]
    commands = [("check", ["cargo", "check", *common], 600)]
    if args.case == "w07":
        fixture_spec = importlib.util.spec_from_file_location("cec_public_fixtures",
            root / "scripts/qualification/native-validation/fixtures.py")
        fixture_module = importlib.util.module_from_spec(fixture_spec)
        fixture_spec.loader.exec_module(fixture_module)
        commands += [
            ("rust", ["cargo", "test", *common, "reference::concurrent_driver::", "--",
                      "--skip", "w08", "--test-threads=" + str(args.test_threads)], 900),
            ("signed-history", ["cargo", "test", *common, LIFECYCLE, "--", "--ignored",
                                 "--exact", "--test-threads=1"], 180),
            ("peer-process", peer_process_command(fixture_module.barrier_command(), envelope), 150),
        ]
    else:
        commands += [(label, ["cargo", "test", *common, "reference::concurrent_driver::" + part,
                                "--", "--test-threads=" + str(args.test_threads)], 900)
                     for label, part in (("rust-w08", "w08::"), ("rust-release", "release::"))]
    commands += [
        ("python", [str(python_for(root, args.schema_python)), "-B", "-m", "unittest",
                    *("crates/cec-lab/tests/" + name for name in PYTHON_CHECKS[args.case])], 300),
        ("format", ["cargo", "fmt", "--all", "--", "--check"], 120),
    ]
    report.update({"schema": "cec-development-check-v1", "case": args.case,
                   "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                   "settings": {**settings, "target_dir": str(target)},
                   "native_acceptance": "NOT_RUN", "commands": []})
    write_result(output / "START.json", report)
    for label, argv, limit in commands:
        row = bounded_command(argv, root, output, label, limit, env)
        report["commands"].append(row)
        if row["result"] != "PASS":
            break
    report["source_after"] = identity(root)
    report["result"] = "PASS" if len(report["commands"]) == len(commands) and all(
        row["result"] == "PASS" for row in report["commands"]) else "FAIL"
    write_result(output / "RESULT.json", report)
    return 0 if report["result"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, default=SCRIPT_ROOT)
    parser.add_argument("--support", type=Path)
    parser.add_argument("--resource-config", type=Path,
                        help="execution defaults for doctor/check; absent uses support config")
    sub = parser.add_subparsers(dest="command", required=True)
    doc = sub.add_parser("doctor", help="read-only development prerequisites; no wallet or network initialization")
    doc.add_argument("--scope", choices=("w07", "w08", "all"), default="all")
    doc.add_argument("--fixture", type=Path)
    doc.add_argument("--schema-python", type=Path)
    check = sub.add_parser("check", help="focused checks, including explicit ignored W07 signed-history regression")
    check.add_argument("case", choices=("w07", "w08"))
    check.add_argument("--fixture", type=Path)
    check.add_argument("--schema-python", type=Path)
    check.add_argument("--output", type=Path, required=True)
    check.add_argument("--target-dir", type=Path, required=True)
    check.add_argument("--jobs", type=int, help="lower override of configured Cargo ceiling")
    check.add_argument("--rayon", type=int, help="lower override of configured Rayon ceiling")
    check.add_argument("--test-threads", type=int, help="lower override within aggregate CPU ceiling")
    qualify = sub.add_parser("qualify", help="existing 19-stage producer, qualification and freeze")
    qualify.add_argument("operation", choices=("route", "stages", "qualify", "freeze", "publish"))
    qualify.add_argument("args", nargs=argparse.REMAINDER)
    smoke = sub.add_parser("smoke", help="fresh bounded native smoke or static --preflight-only")
    smoke.add_argument("case", choices=("w07", "w08"))
    smoke.add_argument("args", nargs=argparse.REMAINDER)
    fixtures = sub.add_parser("fixtures", help="public fixture validation and reproducible recipes")
    fixtures.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        root = checkout(args.checkout)
        support = support_checkout(root, args.support)
        if args.command == "doctor":
            result = doctor(root, support, args)
            print(json.dumps(result, sort_keys=True, indent=2))
            return 0 if result["result"] == "PASS" else 1
        if args.command == "check":
            return checks(root, support, args)
        modules = root / "scripts/qualification/native-validation"
        if args.command == "qualify":
            if args.operation in ("qualify", "freeze"):
                command = formal_operation(root, support, modules, args.operation, args.args)
                os.chdir(root)
                os.execv(sys.executable, command)
            if args.operation == "publish":
                publish_parser = argparse.ArgumentParser(prog="cec-dev.py qualify publish")
                for option in ("route", "route-sha256", "adoption", "adoption-sha256", "output"):
                    publish_parser.add_argument("--" + option, required=True)
                selected = publish_parser.parse_args(args.args)
                output = Path(selected.output).absolute()
                need(output.resolve() == output and output.is_relative_to(support / "evidence"), "PUBLISH_OUTPUT_SCOPE")
                label = str((output.parent / "descriptor-freeze").relative_to(support / "evidence"))
                command = [sys.executable, "-B", str(root / "scripts/evidence.py"), "--label", label,
                           "--timeout", "660", "--", "python3", "-B", "scripts/cec-ram-only.py",
                           "--label", "nv-descriptor-freeze", "--timeout", "600", "--memory-gib", "4",
                           "--cpus", "20-23", "--", "python3", "-I", "-B", str(modules / "publish.py"),
                           "--checkout", str(root), "--support", str(support),
                           "--route", selected.route, "--route-sha256", selected.route_sha256,
                           "--adoption", selected.adoption, "--adoption-sha256", selected.adoption_sha256,
                           "--output", selected.output]
                os.chdir(root)
                os.execv(sys.executable, command)
            name = {"route": "route.py", "stages": "run_stages.py",
                    "qualify": "build.py", "freeze": "build.py"}[args.operation]
            operation = {"route": ["create"], "stages": [],
                         "qualify": ["qualify"], "freeze": ["freeze"]}[args.operation]
            forwarded = [*operation, "--checkout", str(root), "--support", str(support), *args.args]
        elif args.command == "smoke":
            name = "smokes.py"
            forwarded = ["--checkout", str(root), "--support", str(support), "--case", args.case.upper(), *args.args]
        else:
            name = "fixtures.py"
            forwarded = args.args if args.args[:1] == ["validate"] else ["fixtures", *args.args]
        need((modules / name).is_file(), "WORKFLOW_MODULE_MISSING")
        os.chdir(root)
        os.execv(sys.executable, [sys.executable, "-B", str(modules / name), *forwarded])
    except (Refused, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print("CEC_DEV_REFUSED:" + (str(error) if isinstance(error, (Refused, ResourcePolicyError)) else type(error).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
