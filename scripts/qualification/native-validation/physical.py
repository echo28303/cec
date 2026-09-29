#!/usr/bin/env python3
"""Read-only physical closeout audit for a stopped native validation run.

The audit checks retained process/service evidence and current process identity.
It never launches, signals, kills, scans wallet files, or changes native state.
The result is a teardown report only; it is not W07/W08 acceptance.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Callable

SCHEMA = "cec-native-validation-physical-cleanup-v1"
MAX_JSON = 64 * 1024 * 1024
MAX_LOG = 16 * 1024 * 1024
MAX_ROWS = 50_000
RUN_NAME = re.compile(r"nv-w0([78])-[a-z0-9][a-z0-9-]{0,95}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
SERVICE = re.compile(r"cec-[a-z0-9][a-z0-9-]{0,95}\.service\Z")
SAFE_CODE = re.compile(r"[A-Z][A-Z0-9_]{1,79}\Z")
ZERO_SWAP = {
    "current_bytes": 0,
    "events": {"fail": 0, "high": 0, "max": 0},
    "max_bytes": 0,
    "peak_bytes": 0,
}


class AuditFailure(Exception):
    """A fixed, safe failure class; exception text is never copied to reports."""

    def __init__(self, code: str):
        if not SAFE_CODE.fullmatch(code):
            code = "PHYSICAL_AUDIT_INVALID"
        self.code = code
        super().__init__(code)


def need(condition: bool, code: str) -> None:
    if not condition:
        raise AuditFailure(code)


def uint(value, code: str, minimum: int = 0) -> int:
    if type(value) is int and value >= minimum:
        return value
    if type(value) is str and re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", value):
        number = int(value)
        if number >= minimum:
            return number
    raise AuditFailure(code)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical_root(value, code: str) -> Path:
    path = Path(value)
    need(path.is_absolute() and ".." not in path.parts, code)
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise AuditFailure(code) from error
    need(path == resolved and path.is_dir() and not path.is_symlink(), code)
    return path


def contained_path(root: Path, value: Path, code: str, *, must_exist: bool) -> Path:
    need(value.is_absolute() and ".." not in value.parts, code)
    try:
        resolved = value.resolve(strict=must_exist)
    except OSError as error:
        raise AuditFailure(code) from error
    need(resolved == value and value != root and value.is_relative_to(root), code)
    current = root
    for part in value.relative_to(root).parts:
        current /= part
        need(not current.is_symlink(), code)
    return value


def read_bytes(path: Path, root: Path, maximum: int, code: str) -> bytes:
    path = contained_path(root, path, code, must_exist=True)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise AuditFailure(code) from error
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and before.st_size <= maximum, code)
        data = bytearray()
        while len(data) <= maximum:
            chunk = os.read(fd, min(1024 * 1024, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        need(len(data) <= maximum and len(data) == before.st_size
             and before.st_ino == os.fstat(fd).st_ino
             and before.st_size == os.fstat(fd).st_size, code)
        return bytes(data)
    finally:
        os.close(fd)


def parse_object(raw: bytes, code: str) -> dict:
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_value):
        raise ValueError("non-finite JSON number")

    try:
        value = json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError) as error:
        raise AuditFailure(code) from error
    need(type(value) is dict, code)
    return value


def read_json(path: Path, root: Path, code: str, maximum: int = MAX_JSON) -> dict:
    return parse_object(read_bytes(path, root, maximum, code), code)


def file_ref(path: Path, root: Path, code: str, maximum: int = MAX_JSON) -> dict:
    return {"sha256": sha(read_bytes(path, root, maximum, code))}


def process_start_ticks(pid: int) -> int | None:
    """Read one current /proc identity; None means ENOENT, other uncertainty fails."""
    path = Path("/proc") / str(pid) / "stat"
    try:
        raw = path.read_text()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise AuditFailure("CURRENT_PROCESS_IDENTITY_UNKNOWN") from error
    try:
        tail = raw.rsplit(")", 1)[1].split()
        return uint(tail[19], "CURRENT_PROCESS_IDENTITY_UNKNOWN", 1)
    except (IndexError, AuditFailure) as error:
        raise AuditFailure("CURRENT_PROCESS_IDENTITY_UNKNOWN") from error


def current_boot_id() -> str:
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError as error:
        raise AuditFailure("CURRENT_BOOT_ID_UNKNOWN") from error
    need(BOOT_ID.fullmatch(value) is not None, "CURRENT_BOOT_ID_UNKNOWN")
    return value


def service_readback(unit: str) -> dict | None:
    need(SERVICE.fullmatch(unit) is not None, "SERVICE_UNIT_INVALID")
    command = ["systemctl", "--user", "show", unit,
        "--property=LoadState,ActiveState,MainPID,ControlGroup"]
    try:
        proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=10, check=False, text=True)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AuditFailure("SERVICE_READBACK_UNKNOWN") from error
    if proc.returncode != 0:
        raise AuditFailure("SERVICE_READBACK_UNKNOWN")
    values = {}
    for line in proc.stdout.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in values:
            raise AuditFailure("SERVICE_READBACK_UNKNOWN")
        values[key] = value
    need(set(values) == {"LoadState", "ActiveState", "MainPID", "ControlGroup"},
         "SERVICE_READBACK_UNKNOWN")
    return {"unit": unit, "readback_exit": proc.returncode, **values}


def _identity(row: dict, run_boot: str, code: str) -> tuple[int, int]:
    need(type(row) is dict, code)
    pid = uint(row.get("pid"), code, 1)
    ticks = uint(row.get("start_ticks"), code, 1)
    boot = row.get("boot_id", run_boot)
    need(type(boot) is str and BOOT_ID.fullmatch(boot) is not None and boot == run_boot, code)
    return pid, ticks


def _unique_rows(rows, run_boot: str, code: str) -> dict[tuple[int, int], dict]:
    need(type(rows) is list and 0 < len(rows) <= MAX_ROWS, code)
    result = {}
    for row in rows:
        key = _identity(row, run_boot, code)
        need(key not in result, code)
        result[key] = row
    return result


def _checked_rows(rows, run_boot: str, code: str) -> tuple[dict[tuple[int, int], dict], bool]:
    try:
        return _unique_rows(rows, run_boot, code), True
    except AuditFailure:
        return {}, False


def _absent(pid: int, ticks: int, expected_boot: str, now_boot: str,
            read_start: Callable[[int], int | None]) -> tuple[bool, str | None]:
    if expected_boot != now_boot:
        # A process cannot survive a reboot; the boot ID disambiguates PID reuse.
        return True, None
    try:
        observed = read_start(pid)
    except AuditFailure:
        return False, "CURRENT_PROCESS_IDENTITY_UNKNOWN"
    except OSError:
        return False, "CURRENT_PROCESS_IDENTITY_UNKNOWN"
    if observed is None or observed != ticks:
        return True, None
    return False, "OWNED_PROCESS_STILL_PRESENT"


def _service_units(initializer_log: Path, support_evidence: Path, preparation_log: Path,
                   local_root: Path, run_unit: str) -> list[str]:
    units = set()
    for path, root in ((initializer_log, support_evidence), (preparation_log, local_root)):
        raw = read_bytes(path, root, MAX_LOG, "SERVICE_EVIDENCE_MISSING")
        for line in raw.splitlines():
            try:
                row = parse_object(line, "SERVICE_EVIDENCE_INVALID")
            except AuditFailure:
                continue
            if (row.get("schema") == "cec-zero-swap-command-v1"
                    and "unit" in row):
                unit = row["unit"]
                need(type(unit) is str and SERVICE.fullmatch(unit) is not None,
                     "SERVICE_UNIT_INVALID")
                units.add(unit)
    need(SERVICE.fullmatch(run_unit) is not None, "SERVICE_UNIT_INVALID")
    units.add(run_unit)
    need(len(units) == 3, "SERVICE_CENSUS_INCOMPLETE")
    return sorted(units)


def _zero_swap(value) -> bool:
    return type(value) is dict and value == ZERO_SWAP


def _w08_gate_check(result: dict, run_path: Path, read_file: Callable[[Path], tuple[dict, str]],
                    failures: list[str]) -> bool:
    closeout = result.get("w08_node_closeout")
    if type(closeout) is not dict or closeout.get("schema") != "cec-w08-node-closeout-observation-v1":
        failures.append("W08_GATE_CLOSEOUT_MISSING")
        return False
    if closeout.get("process_closure_authority") != "OWNED_PID_WAIT4_CENSUS":
        failures.append("W08_GATE_CLOSEOUT_AUTHORITY")
        return False
    context_hash = closeout.get("gate_context_sha256")
    events = closeout.get("events")
    node_return = closeout.get("node_return")
    gate_root = run_path / "w08-node-gate"
    if context_hash is None:
        ok = (events == [] and node_return is None and not os.path.lexists(gate_root))
        if not ok:
            failures.append("W08_GATE_ABSENCE_MISMATCH")
        return ok
    if type(context_hash) is not str or not SHA256.fullmatch(context_hash):
        failures.append("W08_GATE_CONTEXT_INVALID")
        return False
    try:
        context, context_file_hash = read_file(gate_root / "v000/context.json")
        cancel, _cancel_file_hash = read_file(gate_root / "v000/cancel-all.json")
        closed, closed_file_hash = read_file(gate_root / "v000/closed.json")
    except AuditFailure as error:
        failures.append(error.code)
        return False
    expected_cancel = {"schema": "cec-w08-node-cancel-all-v1", "context_sha256": context_hash,
                       "reason": "driver_cleanup"}
    closed_ok = (type(closed) is dict and set(closed) == {"schema", "context_sha256", "closed_mono_ns",
        "runtime_code", "cleanup_scope", "primary_error"}
        and closed.get("schema") == "cec-w08-node-closed-v1"
        and closed.get("context_sha256") == context_hash
        and type(closed.get("closed_mono_ns")) is int and closed["closed_mono_ns"] >= 0
        and closed.get("cleanup_scope") == "RUNTIME_RETURNED_EXTERNAL_CENSUS_REQUIRED")
    return_ok = (type(node_return) is dict and node_return.get("path") == "w08-node-gate/v000/closed.json"
        and type(node_return.get("sha256")) is str and SHA256.fullmatch(node_return["sha256"]) is not None
        and node_return.get("observation") == closed)
    event_ok = type(events) is list and len(events) <= 1024
    previous = []
    if event_ok:
        for index, item in enumerate(events):
            if (type(item) is not dict or item.get("path") != f"w08-node-gate/v000/event-{index:04}.json"
                    or type(item.get("sha256")) is not str or SHA256.fullmatch(item["sha256"]) is None):
                event_ok = False
                break
            try:
                event, event_file_hash = read_file(gate_root / "v000" / f"event-{index:04}.json")
            except AuditFailure as error:
                failures.append(error.code)
                event_ok = False
                break
            if (event.get("schema") != "cec-w08-node-event-v1"
                    or event.get("context_sha256") != context_hash or event.get("sequence") != index
                    or event_file_hash != item.get("sha256")):
                event_ok = False
                break
            previous.append(event)
    ok = (type(context) is dict and context.get("schema") == "cec-w08-node-gate-context-v1"
          and context_file_hash == context_hash and cancel == expected_cancel
          and closed_ok and return_ok and closed_file_hash == node_return.get("sha256")
          and event_ok)
    if not ok:
        failures.append("W08_GATE_TEARDOWN_INCOMPLETE")
    return ok


def evaluate_records(*, case: str, run_boot: str, current_boot: str,
                     namespace: dict, launch_rows: list, terminal_rows: list,
                     lifecycle: dict, daemons: list, cleanup: list,
                     forwarders: dict, stopped: dict, w07_cleanup: dict | None,
                     w08_gate_closeout: bool | None, resource_before: dict,
                     swap_after, services: list[dict | None], cgroup_absent: bool,
                     read_start: Callable[[int], int | None]) -> dict:
    """Evaluate sanitized evidence with injected read-only host observations."""
    failures: list[str] = []
    checks: dict[str, bool] = {}

    def check(name: str, condition: bool, code: str) -> None:
        checks[name] = bool(condition)
        if not condition:
            failures.append(code)

    check("case_and_boot_binding", case in ("W07", "W08")
          and BOOT_ID.fullmatch(run_boot or "") is not None
          and BOOT_ID.fullmatch(current_boot or "") is not None,
          "RUN_BOOT_ID_BINDING")
    need(case in ("W07", "W08") and BOOT_ID.fullmatch(run_boot or "") is not None
         and BOOT_ID.fullmatch(current_boot or "") is not None, "RUN_BOOT_ID_BINDING")

    census_rows = namespace.get("identities") if type(namespace) is dict else None
    census, census_unique = _checked_rows(census_rows, run_boot, "NAMESPACE_CENSUS_INVALID")
    launches, launch_unique = _checked_rows(launch_rows, run_boot, "LAUNCH_CENSUS_INVALID")
    terminals, terminal_unique = _checked_rows(terminal_rows, run_boot, "TERMINAL_CENSUS_INVALID")
    direct_rows = lifecycle.get("direct_children") if type(lifecycle) is dict else None
    direct, direct_unique = _checked_rows(direct_rows, run_boot, "WAIT4_CENSUS_INVALID")
    daemon_map, daemon_unique = _checked_rows(daemons, run_boot, "DAEMON_CENSUS_INVALID")
    cleanup_map, cleanup_unique = _checked_rows(cleanup, run_boot, "CLEANUP_CENSUS_INVALID")

    full_join = (census_unique and launch_unique and terminal_unique
        and census.keys() == launches.keys() == terminals.keys()
        and bool(census) and all(
            all(launches[key].get(field) == terminals[key].get(field) == census[key].get(field)
                for field in ("pid", "start_ticks", "boot_id", "label"))
            and launches[key].get("argv") == terminals[key].get("argv")
            and terminals[key].get("reaped") is True
            and terminals[key].get("identity_absent") is True
            and census[key].get("identity_absent") is True
            and type(terminals[key].get("exit_code")) is int
            and terminals[key]["exit_code"] == census[key].get("exit_code")
            for key in census))
    check("full_launch_terminal_census_join", full_join, "FULL_LAUNCH_TERMINAL_CENSUS_INCOMPLETE")
    check("original_census_closed", type(namespace) is dict
          and namespace.get("identities_absent") == len(census_rows or [])
          and namespace.get("only_outer_and_wrapper_ancestors_live") is True
          and all(row.get("identity_absent") is True for row in (census_rows or []) if type(row) is dict),
          "NAMESPACE_CENSUS_INCOMPLETE")

    cleanup_ok = cleanup_unique and all(
        key in terminals and row.get("reaped") is True and row.get("identity_absent") is True
        and row.get("exit_code") == terminals[key].get("exit_code") for key, row in cleanup_map.items())
    check("cleanup_rows_complete", cleanup_ok, "NAMESPACE_CLEANUP_INCOMPLETE")

    wait4_ok = (direct_unique and type(lifecycle) is dict and lifecycle.get("complete") is True
        and lifecycle.get("reason_codes") == [] and lifecycle.get("adopted_children") == []
        and lifecycle.get("remaining_direct_children") == []
        and type(direct_rows) is list and bool(direct_rows)
        and lifecycle.get("coverage", {}).get("known_child_wait4_census_complete") is True
        and all(row.get("terminal") == "WAIT4_REAPED" and type(row.get("exit_code")) is int
            and type(row.get("rusage")) is dict for row in (direct_rows or []) if type(row) is dict))
    check("wait4_census_complete", wait4_ok, "WAIT4_CENSUS_INCOMPLETE")
    check("waited_children_terminal", bool(direct_rows) and all(
        row.get("terminal") == "WAIT4_REAPED" and type(row.get("exit_code")) is int
        for row in (direct_rows or []) if type(row) is dict), "WAITED_CHILDREN_NOT_TERMINAL")
    check("remaining_direct_children_empty", type(lifecycle) is dict
        and lifecycle.get("remaining_direct_children") == [], "WAIT4_CHILDREN_REMAIN")
    check("no_unexpected_adopted_children", type(lifecycle) is dict
        and lifecycle.get("adopted_children") == [], "WAIT4_ADOPTED_CHILDREN")

    expected_daemons = 10 if case == "W07" else 8
    daemon_ok = daemon_unique and len(daemon_map) == expected_daemons and all(
        row.get("terminal") == "OWNED_CHILD_REAPED" and row.get("exit_code") == 0
        and key in terminals and terminals[key].get("exit_code") == 0
        for key, row in daemon_map.items())
    check("native_daemons_zero_exit_joined", daemon_ok, "NATIVE_DAEMON_CLOSEOUT_INCOMPLETE")
    peer = [row for row in (terminal_rows or []) if type(row) is dict and row.get("label") == "w07-barrier-peer"]
    check("barrier_peer_zero_exit_joined", (case != "W07" or len(peer) == 1 and peer[0].get("exit_code") == 0),
          "W07_BARRIER_PEER_CLOSEOUT_INCOMPLETE")

    forwarder_keys = {"client", "v000", "v001", "v002", "v003"}
    forwarder_ok = (type(forwarders) is dict and set(forwarders) == forwarder_keys and all(
        type(row) is dict and row.get("status") == "STOPPED" and row.get("error") is None
        and row.get("all_owned_sockets_closed") is True for row in forwarders.values()))
    check("forwarders_closed", forwarder_ok, "FORWARDER_CLOSEOUT_INCOMPLETE")
    # The namespace booleans are controller readbacks. Current PID/start/boot
    # observations below independently check every retained identity.
    check("namespace_fds_closed", namespace.get("namespace_fds_closed") is True
          if type(namespace) is dict else False, "NAMESPACE_HANDLE_CLOSEOUT_INCOMPLETE")
    check("namespace_lease_released", namespace.get("namespace_lease_released") is True
          if type(namespace) is dict else False, "NAMESPACE_HANDLE_CLOSEOUT_INCOMPLETE")
    check("native_stopped_history_preserved", type(stopped) is dict
          and stopped.get("status") == "STOPPED" and stopped.get("history_preserved") is True,
          "SIGNED_HISTORY_RETENTION_UNPROVEN")

    all_rows = []
    for rows in (census_rows or [], launch_rows or [], terminal_rows or [], direct_rows or [],
                 daemons or [], cleanup or []):
        if type(rows) is list:
            all_rows.extend(row for row in rows if type(row) is dict)
    identities = {}
    identity_valid = (census_unique and launch_unique and terminal_unique and direct_unique
                      and daemon_unique and cleanup_unique)
    unknown = 0
    for row in all_rows:
        try:
            key = _identity(row, run_boot, "PROCESS_IDENTITY_INVALID")
        except AuditFailure:
            identity_valid = False
            continue
        identities[key] = row
    process_absent = identity_valid
    for (pid, ticks), row in identities.items():
        absent, code = _absent(pid, ticks, run_boot, current_boot, read_start)
        if not absent:
            process_absent = False
            if code == "CURRENT_PROCESS_IDENTITY_UNKNOWN":
                unknown += 1
            if code:
                failures.append(code)
    if not identity_valid:
        failures.append("PROCESS_IDENTITY_CENSUS_INVALID")
    checks["current_identities_absent"] = process_absent
    if not process_absent and not any(code in failures for code in
            ("CURRENT_PROCESS_IDENTITY_UNKNOWN", "OWNED_PROCESS_STILL_PRESENT")):
        failures.append("OWNED_PROCESS_STILL_PRESENT")

    expected_services = 3
    service_names = [row.get("unit") for row in services if type(row) is dict] \
        if type(services) is list else []
    service_ok = (type(services) is list and len(services) == expected_services
        and len(service_names) == expected_services and len(set(service_names)) == expected_services
        and all(type(name) is str and SERVICE.fullmatch(name) is not None for name in service_names)
        and all(type(row) is dict and row.get("readback_exit") == 0
            and row.get("LoadState") == "not-found" and row.get("ActiveState") == "inactive"
            and row.get("MainPID") == "0" and row.get("ControlGroup") == "" for row in services))
    check("all_three_services_closed", service_ok, "SERVICE_CLOSEOUT_INCOMPLETE")

    relative = resource_before.get("relative_path") if type(resource_before) is dict else None
    cgroup_shape = (type(resource_before) is dict and type(relative) is str
        and relative.startswith("/user.slice/") and ".." not in Path(relative).parts
        and type(resource_before.get("unit")) is str
        and SERVICE.fullmatch(resource_before["unit"]) is not None
        and relative.endswith("/" + resource_before["unit"]))
    check("exact_cgroup_absent", bool(cgroup_shape and cgroup_absent), "CGROUP_CLOSEOUT_INCOMPLETE")
    swap_before = resource_before.get("swap") if type(resource_before) is dict else None
    check("zero_swap_before_after", _zero_swap(swap_before) and _zero_swap(swap_after),
          "MEASURED_SWAP_NOT_ZERO_OR_UNKNOWN")

    if case == "W07":
        specialized_ok = (type(w07_cleanup) is dict and w07_cleanup.get("status") == "COMPLETE"
            and w07_cleanup.get("errors") == []
            and type(w07_cleanup.get("retained_handles")) is int
            and w07_cleanup.get("retained_handles") == w07_cleanup.get("terminal_handles")
            and w07_cleanup.get("history_complete") is True
            and w07_cleanup.get("original_observations_preserved") is True)
    else:
        specialized_ok = w08_gate_closeout is True
    check("daemon_handles_terminal", case != "W07" or specialized_ok,
          "W07_GENERATION_CLEANUP_INCOMPLETE")
    check("case_specific_teardown_complete", specialized_ok,
          "W07_GENERATION_CLEANUP_INCOMPLETE" if case == "W07" else "W08_GATE_TEARDOWN_INCOMPLETE")

    coverage = lifecycle.get("coverage", {}) if type(lifecycle) is dict else {}
    io_reasons = sorted({row.get("io_at_exit_unavailable_reason") for row in (direct_rows or [])
        if type(row) is dict and type(row.get("io_at_exit_unavailable_reason")) is str
        and SAFE_CODE.fullmatch(row["io_at_exit_unavailable_reason"])})
    failures = sorted(set(code for code in failures if SAFE_CODE.fullmatch(code)))
    return {
        "schema": "cec-native-validation-physical-evaluation-v1",
        "status": "PASS" if all(checks.values()) else "FAIL_OR_INCOMPLETE",
        "checks": checks,
        "failure_codes": failures,
        "identity_count": len(identities),
        "identity_unknown_count": unknown,
        "launch_count": len(launch_rows or []),
        "terminal_count": len(terminal_rows or []),
        "cleanup_row_count": len(cleanup or []),
        "wait4_child_count": len(direct_rows or []),
        "daemon_handle_count": len(daemons or []),
        "barrier_peer_count": len(peer),
        "service_count": len(services or []),
        "lifecycle_accounting_complete": lifecycle.get("complete") is True if type(lifecycle) is dict else False,
        "lifecycle_accounting_reason_codes": [code for code in (lifecycle.get("reason_codes", [])
            if type(lifecycle) is dict else []) if type(code) is str and SAFE_CODE.fullmatch(code)],
        # Process-I/O completeness is disclosed as evidence but is not a cleanup
        # acceptance predicate; denied terminal reads remain an honest unknown.
        "terminal_process_io_complete": coverage.get("terminal_branch_proc_io_complete") is True,
        "terminal_process_io_unavailable_reasons": io_reasons,
        "signing_history_preserved": checks["native_stopped_history_preserved"],
        "requirements_promoted": [],
        "scope": "Physical teardown audit only; no W07/W08 functional acceptance or A4/A5 promotion.",
    }


def _load_run(checkout: Path, support: Path, run_name: str,
              read_start: Callable[[int], int | None], now_boot: str,
              service_probe: Callable[[str], dict | None], cgroup_root: Path) -> dict:
    match = RUN_NAME.fullmatch(run_name)
    need(match is not None, "RUN_NAME_INVALID")
    case = "W0" + match.group(1)
    local_root = canonical_root(checkout / ".local", "LOCAL_ROOT_INVALID")
    runs_root = canonical_root(local_root / "runs", "RUNS_ROOT_INVALID")
    run_path = contained_path(runs_root, runs_root / run_name,
        "RUN_PATH_INVALID", must_exist=True)
    support_evidence = canonical_root(support / "evidence", "SUPPORT_EVIDENCE_INVALID")
    runner_path = contained_path(support_evidence, support_evidence / run_name / "RESULT.json",
        "RUNNER_RESULT_MISSING", must_exist=True)
    runner = read_json(runner_path, support_evidence, "RUNNER_RESULT_INVALID")
    need(runner.get("schema") == "cec-current-source-native-smoke-result-v1"
         and runner.get("case") == case and runner.get("run_name") == run_name,
         "RUNNER_RESULT_IDENTITY")
    functional = runner.get("functional")
    native_ref = functional.get("native_result") if type(functional) is dict else None
    need(type(native_ref) is dict and type(native_ref.get("path")) is str
         and type(native_ref.get("sha256")) is str and SHA256.fullmatch(native_ref["sha256"]) is not None,
         "NATIVE_RESULT_REFERENCE_INVALID")
    evidence_dir = contained_path(run_path, run_path / "evidence" / ("concurrent-" + run_name),
        "NATIVE_EVIDENCE_PATH_INVALID", must_exist=True)
    native_path = contained_path(run_path, Path(native_ref["path"]), "NATIVE_RESULT_PATH_INVALID", must_exist=True)
    expected_native = evidence_dir / "result.json"
    need(native_path == expected_native, "NATIVE_RESULT_PATH_INVALID")
    native_raw = read_bytes(native_path, run_path, MAX_JSON, "NATIVE_RESULT_INVALID")
    need(sha(native_raw) == native_ref["sha256"], "NATIVE_RESULT_HASH_MISMATCH")
    try:
        result = parse_object(native_raw, "NATIVE_RESULT_INVALID")
    except AuditFailure:
        raise
    need(result.get("schema") == "cec-concurrent-supervisor-v1"
         and result.get("run_id") == runner.get("run_id")
         and result.get("manifest_sha256") == runner.get("manifest_sha256"),
         "NATIVE_RESULT_IDENTITY")
    process_path = evidence_dir / "process.json"
    process = read_json(process_path, run_path, "DRIVER_PROCESS_EVIDENCE_MISSING", 1024 * 1024)
    direct = result.get("lifecycle_task_io", {}).get("direct_children", [])
    drivers = [row for row in direct if type(row) is dict and row.get("role") == "driver"]
    need(len(drivers) == 1 and process.get("state") == "TERMINAL"
         and type(process.get("boot_id")) is str and BOOT_ID.fullmatch(process["boot_id"]) is not None
         and uint(process.get("pid"), "DRIVER_PROCESS_IDENTITY", 1) == uint(drivers[0].get("pid"), "DRIVER_PROCESS_IDENTITY", 1)
         and uint(process.get("start_ticks"), "DRIVER_PROCESS_IDENTITY", 1) == uint(drivers[0].get("start_ticks"), "DRIVER_PROCESS_IDENTITY", 1),
         "DRIVER_PROCESS_IDENTITY")
    namespace = result.get("namespace_census")
    need(type(namespace) is dict and type(namespace.get("identities")) is list
         and namespace["identities"], "NAMESPACE_CENSUS_MISSING")
    run_boots = {row.get("boot_id") for row in namespace["identities"] if type(row) is dict}
    need(len(run_boots) == 1 and process["boot_id"] in run_boots, "RUN_BOOT_ID_BINDING")
    run_boot = process["boot_id"]

    namespace_root = run_path / "evidence"
    need(namespace_root.is_dir() and not namespace_root.is_symlink(), "NATIVE_EVIDENCE_PATH_INVALID")
    namespace_dirs = [path for path in namespace_root.glob("ironwood-concurrent-namespace-*")
        if path.is_dir()]
    need(len(namespace_dirs) == 1, "NAMESPACE_EVIDENCE_DIRECTORY_INVALID")
    namespace_dir = contained_path(run_path, namespace_dirs[0], "NAMESPACE_EVIDENCE_DIRECTORY_INVALID", must_exist=True)

    def load_rows(pattern: str, code: str) -> list[dict]:
        paths = sorted(namespace_dir.glob(pattern))
        need(0 < len(paths) <= MAX_ROWS, code)
        return [read_json(contained_path(run_path, path, code, must_exist=True), run_path, code, 1024 * 1024)
                for path in paths]

    launch_rows = load_rows("process-*.json", "LAUNCH_CENSUS_MISSING")
    terminal_rows = load_rows("terminal-*.json", "TERMINAL_CENSUS_MISSING")
    lifecycle = result.get("lifecycle_task_io")
    need(type(lifecycle) is dict, "WAIT4_CENSUS_MISSING")
    daemons = result.get("owned_network_children")
    cleanup = result.get("namespace_cleanup")
    need(type(daemons) is list and type(cleanup) is list, "PHYSICAL_CLOSEOUT_EVIDENCE_MISSING")

    initializer_log = support_evidence / run_name / "initializer-command.log"
    raw_logs = runner.get("raw_logs_local")
    need(type(raw_logs) is str, "RAW_LOG_REFERENCE_MISSING")
    raw_root = contained_path(local_root, Path(raw_logs), "RAW_LOG_PATH_INVALID", must_exist=True)
    prep_log = raw_root / "preparation.raw.log"
    unit = result.get("resource_contract_before", {}).get("unit")
    need(type(unit) is str, "SERVICE_UNIT_INVALID")
    units = _service_units(initializer_log, support_evidence, prep_log, raw_root, unit)
    services = []
    for name in units:
        try:
            services.append(service_probe(name))
        except AuditFailure:
            services.append(None)

    resource_before = result.get("resource_contract_before")
    need(type(resource_before) is dict, "RESOURCE_CONTRACT_MISSING")
    relative = resource_before.get("relative_path")
    need(type(relative) is str and relative.startswith("/user.slice/")
         and ".." not in Path(relative).parts
         and SERVICE.fullmatch(resource_before.get("unit", "")) is not None
         and relative.endswith("/" + resource_before["unit"]), "CGROUP_PATH_INVALID")
    cg_root = canonical_root(cgroup_root, "CGROUP_ROOT_INVALID")
    cgroup = cg_root / relative.lstrip("/")
    need(cgroup.resolve(strict=False).is_relative_to(cg_root), "CGROUP_PATH_INVALID")
    current = cg_root
    for part in Path(relative).parts[1:]:
        current /= part
        need(not current.is_symlink(), "CGROUP_PATH_INVALID")
    cgroup_absent = cgroup.parent.is_dir() and not os.path.lexists(cgroup)

    w08_gate_ok = None
    gate_closeout = result.get("w08_node_closeout")
    if case == "W08":
        def read_gate(path: Path) -> tuple[dict, str]:
            canonical = contained_path(run_path, path, "W08_GATE_EVIDENCE_INVALID", must_exist=True)
            raw = read_bytes(canonical, run_path, 1024 * 1024, "W08_GATE_EVIDENCE_INVALID")
            value = parse_object(raw, "W08_GATE_EVIDENCE_INVALID")
            return value, sha(raw)
        local_failures: list[str] = []
        w08_gate_ok = _w08_gate_check(result, run_path, read_gate, local_failures)
        gate_fail_codes = local_failures
    else:
        gate_fail_codes = []

    physical_namespace = {**namespace,
        "namespace_fds_closed": result.get("namespace_fds_closed"),
        "namespace_lease_released": result.get("namespace_lease_released")}
    report = evaluate_records(case=case, run_boot=run_boot, current_boot=now_boot,
        namespace=physical_namespace, launch_rows=launch_rows, terminal_rows=terminal_rows,
        lifecycle=lifecycle, daemons=daemons, cleanup=cleanup,
        forwarders=result.get("forwarders"), stopped=result.get("stopped"),
        w07_cleanup=result.get("w07_cleanup"), w08_gate_closeout=w08_gate_ok,
        resource_before=resource_before, swap_after=result.get("swap_after"),
        services=services, cgroup_absent=cgroup_absent, read_start=read_start)
    report["failure_codes"] = sorted(set(report["failure_codes"] + gate_fail_codes))
    if gate_fail_codes:
        report["status"] = "FAIL_OR_INCOMPLETE"
        report["checks"]["case_specific_teardown_complete"] = False
    runner_hash = sha(read_bytes(runner_path, support_evidence, MAX_JSON, "RUNNER_RESULT_INVALID"))
    source = runner.get("source")
    source_commit = source.get("commit") if type(source) is dict else None
    need(type(source_commit) is str and re.fullmatch(r"[0-9a-f]{40,64}", source_commit) is not None,
         "RUNNER_SOURCE_IDENTITY")
    return {
        **report,
        "schema": SCHEMA,
        "case": case,
        "run_name": run_name,
        "source_commit": source_commit,
        "runner_result": {"path": str(runner_path), "sha256": runner_hash},
        "native_result": {"path": str(native_path), "sha256": sha(native_raw)},
        "readback_source": {"path": str(Path(__file__).resolve()), "sha256": sha(Path(__file__).read_bytes())},
        "owned_namespace_identity_count": len(namespace["identities"]),
        "historical_launch_terminal_count": len(launch_rows),
        "final_close_all_rows": len(cleanup),
        "waited_child_count": len(direct),
        "daemon_handle_count": len(daemons),
        "barrier_peer_terminal_count": report["barrier_peer_count"],
        "services": services,
        "exact_cgroup_path": str(cgroup),
        "namespace_census_scope": namespace.get("identity_census_scope"),
        "controller_status": result.get("status"),
        "controller_failure_code": result.get("failure_code") if type(result.get("failure_code")) is str
            and SAFE_CODE.fullmatch(result["failure_code"]) else None,
        "controller_cleanup_failure_codes": [code for code in result.get("cleanup_failure_codes", [])
            if type(code) is str and SAFE_CODE.fullmatch(code)],
        "lifecycle_accounting_complete": lifecycle.get("complete") is True,
        "lifecycle_accounting_reason_codes": [code for code in lifecycle.get("reason_codes", [])
            if type(code) is str and SAFE_CODE.fullmatch(code)],
        "terminal_process_io_complete": lifecycle.get("coverage", {}).get(
            "terminal_branch_proc_io_complete") is True,
        "terminal_process_io_unavailable_reasons": report["terminal_process_io_unavailable_reasons"],
        "signing_history_preserved": report["checks"]["native_stopped_history_preserved"],
        "recorded_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def write_output(path: Path, checkout: Path, support: Path, record: dict) -> None:
    allowed = (canonical_root(checkout / ".local", "OUTPUT_PATH_SCOPE"),
               canonical_root(support / "evidence", "OUTPUT_PATH_SCOPE"))
    need(path.is_absolute() and ".." not in path.parts and path.resolve(strict=False) == path
         and any(path.is_relative_to(root) for root in allowed),
         "OUTPUT_PATH_SCOPE")
    need(path.parent.is_dir() and path.parent.resolve(strict=True) == path.parent
         and not path.parent.is_symlink() and not path.exists() and not path.is_symlink(),
         "OUTPUT_CREATE_ONLY_REQUIRED")
    raw = (json.dumps(record, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as error:
        raise AuditFailure("OUTPUT_CREATE_FAILED") from error
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fchmod(fd, 0o400)
    except OSError as error:
        raise AuditFailure("OUTPUT_WRITE_FAILED") from error
    finally:
        os.close(fd)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", required=True, type=Path)
    parser.add_argument("--support", required=True, type=Path)
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        checkout = canonical_root(args.checkout, "CHECKOUT_INVALID")
        support = canonical_root(args.support, "SUPPORT_INVALID")
        output = args.output
        now_boot = current_boot_id()
        record = _load_run(checkout, support, args.run_name, process_start_ticks,
            now_boot, service_readback, Path("/sys/fs/cgroup"))
        write_output(output, checkout, support, record)
    except AuditFailure as error:
        print(json.dumps({"status": "FAIL_OR_INCOMPLETE", "failure_code": error.code}), file=sys.stderr)
        return 1
    except Exception:
        print(json.dumps({"status": "FAIL_OR_INCOMPLETE",
            "failure_code": "PHYSICAL_AUDIT_INPUT_INVALID"}), file=sys.stderr)
        return 1
    summary = {"status": record["status"], "run_name": record["run_name"],
        "failed_checks": [key for key, value in record["checks"].items() if not value],
        "failure_codes": record["failure_codes"], "identities": record["identity_count"],
        "wait4_children": record["wait4_child_count"], "daemon_handles": record["daemon_handle_count"]}
    print(json.dumps(summary, sort_keys=True))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
