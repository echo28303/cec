#!/usr/bin/env python3
"""Resolve adjustable execution ceilings once; never grant run authorization."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

SCRIPT_ROOT = Path(__file__).resolve().parents[1]
THREAD_KEYS = ("cargo_jobs", "initializer_proof_threads", "llwr_preparation_cpu_threads",
               "test_workers", "rayon_threads")
BUILTIN = dict(schema_version=1, max_cpu_threads=8, cargo_jobs=8,
               initializer_proof_threads=8, llwr_preparation_cpu_threads=8,
               test_workers=2, rayon_threads=2)


class ResourcePolicyError(ValueError):
    pass


def _need(value, code):
    if not value:
        raise ResourcePolicyError(code)


def _unescape(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def _parse_cpu_max(raw):
    _need(isinstance(raw, str), "RESOURCE_CGROUP_CPU_MAX_INVALID")
    fields = raw.split()
    _need(len(fields) == 2 and fields[1].isdigit() and int(fields[1]) > 0,
          "RESOURCE_CGROUP_CPU_MAX_INVALID")
    quota, period = fields[0], int(fields[1])
    if quota == "max":
        return None
    _need(quota.isdigit() and int(quota) > 0, "RESOURCE_CGROUP_CPU_MAX_INVALID")
    return int(quota) // period


def detect_cpu_limits(proc_root=Path("/proc")):
    """Affinity and every visible ancestor quota; incomplete visibility refuses."""
    try:
        affinity = sorted(os.sched_getaffinity(0))
        _need(affinity, "RESOURCE_CPU_AFFINITY_EMPTY")
        groups = [line[3:] for line in (proc_root / "self/cgroup").read_text().splitlines()
                  if line.startswith("0::")]
        _need(len(groups) == 1, "RESOURCE_CGROUP_V2_REQUIRED")
        group = Path(groups[0])
        _need(group.is_absolute() and ".." not in group.parts, "RESOURCE_CGROUP_PATH")
        mounts = []
        for line in (proc_root / "self/mountinfo").read_text().splitlines():
            before, after = line.split(" - ", 1)
            if after.split()[0] == "cgroup2":
                fields = before.split()
                mounts.append((Path(_unescape(fields[3])), Path(_unescape(fields[4]))))
        # A subtree mount cannot reveal a quota above its root.
        complete = [mount for mount in mounts if mount[0] == Path("/")]
        _need(len(complete) == 1, "RESOURCE_CGROUP_ANCESTORS_UNAVAILABLE")
        mount_root = complete[0][1]
        _need(mount_root.is_absolute(), "RESOURCE_CGROUP_MOUNT_PATH")
        _need("cpu" in (mount_root / "cgroup.controllers").read_text().split(),
              "RESOURCE_CGROUP_CPU_CONTROLLER_UNAVAILABLE")
        current = mount_root / group.relative_to("/")
        quotas, hierarchy = [], []
        while True:
            path = current / "cpu.max"
            try:
                raw = path.read_text().strip()
            except FileNotFoundError:
                # The true root cgroup is unconstrained and normally has no cpu.max.
                _need(current == mount_root, "RESOURCE_CGROUP_CPU_MAX_MISSING")
                hierarchy.append(dict(path=str(current), cpu_max=None, root_unconstrained=True))
            else:
                floor = _parse_cpu_max(raw)
                if floor is not None:
                    # One worker is the minimum for a fractional CPU quota.
                    quotas.append(max(1, floor))
                hierarchy.append(dict(path=str(current), cpu_max=raw,
                                      quota_cpu_floor=floor,
                                      fractional_quota_one_worker_minimum=floor == 0))
            if current == mount_root:
                break
            current = current.parent
        quota_threads = min(quotas) if quotas else None
        available = min(len(affinity), quota_threads) if quotas else len(affinity)
        return dict(affinity=affinity, affinity_count=len(affinity),
                    quota_cpu_threads=quota_threads, available_cpu_threads=available,
                    quota_rounding="positive quota floor; one runnable worker minimum below one CPU",
                    cgroups=hierarchy)
    except ResourcePolicyError:
        raise
    except (OSError, ValueError, IndexError) as error:
        raise ResourcePolicyError("RESOURCE_CPU_DETECTION_UNAVAILABLE") from error


def _default_support():
    try:
        result = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                cwd=SCRIPT_ROOT, check=True, text=True, capture_output=True, timeout=15)
        common = Path(result.stdout.strip()).resolve(strict=True)
        _need(common.name == ".git", "RESOURCE_GIT_COMMON_DIRECTORY")
        return common.parent.parent / "cec-support"
    except (OSError, subprocess.SubprocessError) as error:
        raise ResourcePolicyError("RESOURCE_SUPPORT_RESOLUTION_FAILED") from error


def _object(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "RESOURCE_CONFIG_DUPLICATE_FIELD")
        result[key] = value
    return result


def _validate_configured(configured):
    _need(isinstance(configured, dict) and set(configured) == set(BUILTIN),
          "RESOURCE_CONFIG_FIELDS")
    _need(type(configured["schema_version"]) is int and configured["schema_version"] == 1,
          "RESOURCE_CONFIG_VERSION")
    for key in ("max_cpu_threads", *THREAD_KEYS):
        _need(type(configured[key]) is int and 1 <= configured[key] <= 32,
              "RESOURCE_CONFIG_THREAD_RANGE")
    _need(all(configured[key] <= configured["max_cpu_threads"] for key in THREAD_KEYS),
          "RESOURCE_CONFIG_CEILING")


def validate_snapshot(snapshot):
    """Validate stored declaration values without any filesystem/config reread."""
    _need(isinstance(snapshot, dict) and set(snapshot) == {
        "schema", "config_path", "config_sha256", "source", "configured", "cpu_detection",
        "effective_cpu_threads", "ceilings"}, "RESOURCE_SNAPSHOT_FIELDS")
    _need(snapshot["schema"] == "cec-resource-policy-v1", "RESOURCE_SNAPSHOT_SCHEMA")
    _need(isinstance(snapshot["config_path"], str) and Path(snapshot["config_path"]).is_absolute(),
          "RESOURCE_SNAPSHOT_CONFIG_PATH")
    source, digest = snapshot["source"], snapshot["config_sha256"]
    _need((source == "config" and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest))
          or (source == "builtin_absent" and digest is None), "RESOURCE_SNAPSHOT_PROVENANCE")
    configured = snapshot["configured"]
    _validate_configured(configured)
    _need(source != "builtin_absent" or configured == BUILTIN, "RESOURCE_SNAPSHOT_BUILTIN")
    cpu = snapshot["cpu_detection"]
    _need(isinstance(cpu, dict), "RESOURCE_SNAPSHOT_CPU")
    affinity, available, quota = (cpu.get(key) for key in
        ("affinity_count", "available_cpu_threads", "quota_cpu_threads"))
    _need(type(affinity) is int and affinity >= 1 and type(available) is int and available >= 1
          and (quota is None or type(quota) is int and quota >= 1), "RESOURCE_SNAPSHOT_CPU")
    cpus = cpu.get("affinity")
    _need(isinstance(cpus, list) and len(cpus) == affinity
          and all(type(number) is int and number >= 0 for number in cpus)
          and cpus == sorted(set(cpus)), "RESOURCE_SNAPSHOT_AFFINITY")
    hierarchy = cpu.get("cgroups")
    _need(isinstance(hierarchy, list) and hierarchy, "RESOURCE_SNAPSHOT_CGROUPS")
    recorded_quotas, previous = [], None
    for index, row in enumerate(hierarchy):
        _need(isinstance(row, dict) and isinstance(row.get("path"), str), "RESOURCE_SNAPSHOT_CGROUPS")
        path = Path(row["path"])
        _need(path.is_absolute() and ".." not in path.parts
              and (previous is None or previous.parent == path), "RESOURCE_SNAPSHOT_CGROUPS")
        previous = path
        raw = row.get("cpu_max")
        if raw is None:
            _need(set(row) == {"path", "cpu_max", "root_unconstrained"}
                  and index == len(hierarchy) - 1 and row["root_unconstrained"] is True,
                  "RESOURCE_SNAPSHOT_CGROUPS")
        else:
            floor = _parse_cpu_max(raw)
            _need(set(row) == {"path", "cpu_max", "quota_cpu_floor", "fractional_quota_one_worker_minimum"}
                  and ((floor is None and row["quota_cpu_floor"] is None)
                       or type(row["quota_cpu_floor"]) is int and row["quota_cpu_floor"] == floor)
                  and row["fractional_quota_one_worker_minimum"] is (floor == 0),
                  "RESOURCE_SNAPSHOT_CGROUPS")
            if floor is not None:
                recorded_quotas.append(max(1, floor))
    _need(quota == (min(recorded_quotas) if recorded_quotas else None), "RESOURCE_SNAPSHOT_CPU_QUOTA")
    _need(available == (min(affinity, quota) if quota is not None else affinity),
          "RESOURCE_SNAPSHOT_CPU")
    effective = min(configured["max_cpu_threads"], available, 32)
    _need(type(snapshot["effective_cpu_threads"]) is int and snapshot["effective_cpu_threads"] == effective,
          "RESOURCE_SNAPSHOT_EFFECTIVE_CPU")
    ceilings = snapshot["ceilings"]
    _need(isinstance(ceilings, dict) and set(ceilings) == set(THREAD_KEYS), "RESOURCE_SNAPSHOT_CEILINGS")
    _need(all(type(ceilings[key]) is int and ceilings[key] == min(configured[key], effective)
              for key in THREAD_KEYS), "RESOURCE_SNAPSHOT_CEILINGS")
    return snapshot


def load_policy(config_path=None, support=None):
    """Return a JSON-safe immutable-input snapshot; callers pin it in new runs."""
    selected = config_path if config_path is not None else os.environ.get("CEC_RESOURCE_CONFIG")
    explicit = selected is not None
    _need(not explicit or bool(str(selected)), "RESOURCE_CONFIG_PATH_EMPTY")
    path = (Path(selected) if explicit else
            (Path(support) if support is not None else _default_support()) / "config/resource-policy.json")
    path = path.resolve()
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            _need(stat.S_ISREG(os.fstat(descriptor).st_mode), "RESOURCE_CONFIG_REGULAR_FILE_REQUIRED")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read(16385)
        finally:
            os.close(descriptor)
        _need(len(raw) <= 16384, "RESOURCE_CONFIG_TOO_LARGE")
    except FileNotFoundError as error:
        _need(not explicit, "RESOURCE_CONFIG_MISSING")
        configured, digest, source = dict(BUILTIN), None, "builtin_absent"
    except OSError as error:
        raise ResourcePolicyError("RESOURCE_CONFIG_UNREADABLE") from error
    else:
        try:
            configured = json.loads(raw, object_pairs_hook=_object)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise ResourcePolicyError("RESOURCE_CONFIG_INVALID_JSON") from error
        _validate_configured(configured)
        digest, source = hashlib.sha256(raw).hexdigest(), "config"
    cpu = detect_cpu_limits()
    effective = min(configured["max_cpu_threads"], cpu["available_cpu_threads"], 32)
    return dict(schema="cec-resource-policy-v1", config_path=str(path), config_sha256=digest,
                source=source, configured=configured, cpu_detection=cpu,
                effective_cpu_threads=effective,
                ceilings={key: min(configured[key], effective) for key in THREAD_KEYS})


def select_threads(policy, key, requested=None):
    _need(key in THREAD_KEYS, "RESOURCE_THREAD_KEY")
    ceiling = policy["ceilings"][key]
    value = ceiling if requested is None else requested
    _need(type(value) is int and 1 <= value <= ceiling, "RESOURCE_THREAD_BUDGET:" + key)
    return value


def build_settings(policy, scope_cpu_threads=None):
    """Select adjustable build defaults within an optional fixed scenario scope."""
    scope = policy["effective_cpu_threads"]
    if scope_cpu_threads is not None:
        _need(type(scope_cpu_threads) is int and scope_cpu_threads > 0,
              "RESOURCE_BUILD_SCOPE")
        scope = min(scope, scope_cpu_threads)
    return dict(cargo_jobs=min(select_threads(policy, "cargo_jobs"), scope),
                rayon_threads=min(select_threads(policy, "rayon_threads"), scope))


def require_fixed_budget(policy, *, cargo_jobs=1, rayon_threads=1,
                         go_package_jobs=1, go_cpu_threads=1, cpu_threads=1):
    """Admit pinned recipes without rewriting their flags or scenario semantics.

    Go package compilation can overlap multiple compiler processes, each using
    GOMAXPROCS. Account for their product instead of assigning the full budget
    independently to both dimensions. Cargo and runtime phases are sequential.
    """
    select_threads(policy, "cargo_jobs", cargo_jobs)
    select_threads(policy, "rayon_threads", rayon_threads)
    _need(all(type(value) is int and value > 0 for value in
              (go_package_jobs, go_cpu_threads, cpu_threads)), "RESOURCE_FIXED_BUDGET")
    _need(go_package_jobs <= policy["ceilings"]["cargo_jobs"] and
          max(cargo_jobs, rayon_threads, go_package_jobs * go_cpu_threads, cpu_threads)
          <= policy["effective_cpu_threads"], "RESOURCE_FIXED_BUDGET")


# These validation/enforcement functions are also frozen in cec-lab. They never
# load current policy: a retained run authenticates its immutable stored inputs.
def _cpu_ids(raw):
    _need(isinstance(raw, str) and bool(raw.strip()), "RESOURCE_CPUSET_EMPTY")
    numbers = []
    for part in raw.strip().split(","):
        _need(re.fullmatch(r"[0-9]+(?:-[0-9]+)?", part), "RESOURCE_CPUSET_INVALID")
        bounds = [int(value) for value in part.split("-")]
        first, last = bounds[0], bounds[-1]
        _need(first <= last < 1048576, "RESOURCE_CPUSET_INVALID")
        numbers.extend(range(first, last + 1))
    _need(numbers == sorted(set(numbers)), "RESOURCE_CPUSET_INVALID")
    return numbers


def validate_cpu_envelope(envelope, policy):
    """Pure validation against a recorded, authenticated policy snapshot."""
    _need(isinstance(envelope, dict) and set(envelope) == {
        "schema", "profile", "policy_sha256", "root_cpuset_path", "root_cpus",
        "canonical_cpus", "selected_cpus", "observed_affinity", "effective_cpu_threads",
        "host_headroom_logical_cpus"}, "RESOURCE_ENVELOPE_FIELDS")
    _need(envelope["schema"] == "cec-cpu-envelope-v1" and
          envelope["profile"] == "inherited-linux-affinity-v1", "RESOURCE_ENVELOPE_PROFILE")
    encoded_policy = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    _need(envelope["policy_sha256"] == hashlib.sha256(encoded_policy).hexdigest(),
          "RESOURCE_ENVELOPE_POLICY_BINDING")
    for key in ("root_cpus", "canonical_cpus", "selected_cpus", "observed_affinity"):
        values = envelope[key]
        _need(isinstance(values, list) and bool(values) and
              all(type(cpu) is int and 0 <= cpu < 1048576 for cpu in values) and
              values == sorted(set(values)), "RESOURCE_ENVELOPE_CPUS")
    root = envelope["root_cpus"]
    canonical = root[:policy["configured"]["max_cpu_threads"]]
    observed = policy["cpu_detection"]["affinity"]
    selected = sorted(set(canonical).intersection(observed))
    _need(envelope["canonical_cpus"] == canonical and envelope["observed_affinity"] == observed
          and envelope["selected_cpus"] == selected and
          len(selected) >= policy["effective_cpu_threads"], "RESOURCE_ENVELOPE_MASK_INCOMPATIBLE")
    _need(type(envelope["effective_cpu_threads"]) is int and
          envelope["effective_cpu_threads"] == policy["effective_cpu_threads"] and
          type(envelope["host_headroom_logical_cpus"]) is int and
          envelope["host_headroom_logical_cpus"] == len(root) - len(canonical),
          "RESOURCE_ENVELOPE_CAPACITY")
    path = Path(envelope["root_cpuset_path"])
    _need(path.is_absolute() and ".." not in path.parts and
          path == Path(policy["cpu_detection"]["cgroups"][-1]["path"]) / "cpuset.cpus.effective",
          "RESOURCE_ENVELOPE_ROOT")
    return envelope


def _complete_root_cpus(path):
    """Prove one kernel CPU pool; namespace IDs alone do not establish that pool.

    Complete genuine covering mounts and equality with kernel online IDs prevent
    shifted/subtree pools. This proves CPU identity, not hidden quota ancestry;
    existing policy quota/affinity detection remains independently applicable.
    """
    raw = Path("/proc/self/mountinfo").read_text()
    _need(len(raw) <= 4 * 1024**2, "RESOURCE_ENVELOPE_MOUNTINFO_LIMIT")
    mounts = []
    for line in raw.splitlines():
        before, after = line.split(" - ", 1)
        fields = before.split()
        _need(len(fields) >= 6 and bool(after.split()), "RESOURCE_ENVELOPE_MOUNTINFO_INVALID")
        def unescape(value):
            return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)
        root, mount = Path(unescape(fields[3])), Path(unescape(fields[4]))
        # nsfs roots are kernel namespace labels, not paths. Only covering
        # CPU mounts need complete '/' roots; every mountpoint must be a path.
        _need(mount.is_absolute() and ".." not in mount.parts,
              "RESOURCE_ENVELOPE_MOUNTINFO_INVALID")
        mounts.append((root, mount, after.split()[0]))
    cpuset, online = Path(path), Path("/sys/devices/system/cpu/online")
    for target, kind in ((cpuset, "cgroup2"), (online, "sysfs")):
        resolved = target.resolve(strict=True)
        _need(resolved == target, "RESOURCE_ENVELOPE_POOL_PATH_CHANGED")
        covering = [row for row in mounts if resolved.is_relative_to(row[1])]
        _need(bool(covering), "RESOURCE_ENVELOPE_ROOT_MOUNT_INCOMPLETE")
        depth = max(len(row[1].parts) for row in covering)
        deepest = [row for row in covering if len(row[1].parts) == depth]
        _need(len(deepest) == 1 and deepest[0][0] == Path("/") and deepest[0][2] == kind,
              "RESOURCE_ENVELOPE_ROOT_MOUNT_INCOMPLETE")
    root = _cpu_ids(cpuset.read_text())
    _need(root == _cpu_ids(online.read_text()), "RESOURCE_ENVELOPE_ROOT_INCOMPLETE")
    return root


def apply_cpu_envelope(envelope, policy):
    """Constrain this dedicated launcher before threads/children, or verify inheritance.

    Linux affinity is inherited by ordinary fork/exec descendants. This limits
    shared logical CPU capacity, not OS thread count or other host applications.
    There is no widening fallback or mutation of current configuration.
    """
    validate_cpu_envelope(envelope, policy)
    try:
        _need(callable(getattr(os, "sched_setaffinity", None)) and callable(getattr(os, "sched_getaffinity", None)),
              "RESOURCE_ENVELOPE_PLATFORM_UNAVAILABLE")
        _need(_complete_root_cpus(envelope["root_cpuset_path"]) == envelope["root_cpus"],
              "RESOURCE_ENVELOPE_ROOT_CHANGED")
        selected = set(envelope["selected_cpus"])
        original = set(os.sched_getaffinity(0))
        _need(selected <= original, "RESOURCE_ENVELOPE_ALLOWED_MASK_CHANGED")
        tasks = list(Path("/proc/self/task").iterdir())
        _need(all(not (task / "children").read_text().strip() for task in tasks),
              "RESOURCE_ENVELOPE_LATE_LAUNCH_BOUNDARY")
        if original != selected:
            _need(len(tasks) == 1,
                  "RESOURCE_ENVELOPE_LATE_LAUNCH_BOUNDARY")
            os.sched_setaffinity(0, selected)
        # Idempotent inherited verification is allowed after thread creation;
        # every existing launcher thread must already share this envelope.
        _need(all(set(os.sched_getaffinity(int(task.name))) <= selected for task in tasks),
              "RESOURCE_ENVELOPE_THREAD_READBACK")
        _need(set(os.sched_getaffinity(0)) == selected, "RESOURCE_ENVELOPE_READBACK")
    except ResourcePolicyError:
        raise
    except (OSError, AttributeError, ValueError) as error:
        raise ResourcePolicyError("RESOURCE_ENVELOPE_APPLY_UNAVAILABLE") from error
    return envelope


def cpu_envelope(policy):
    """Select the same canonical pool for independent fresh invocations, without mutation."""
    validate_snapshot(policy)
    path = Path(policy["cpu_detection"]["cgroups"][-1]["path"]) / "cpuset.cpus.effective"
    try:
        root = _complete_root_cpus(path)
    except ResourcePolicyError:
        raise
    except (OSError, AttributeError, ValueError) as error:
        raise ResourcePolicyError("RESOURCE_ENVELOPE_SELECTION_UNAVAILABLE") from error
    canonical = root[:policy["configured"]["max_cpu_threads"]]
    observed = policy["cpu_detection"]["affinity"]
    envelope = dict(schema="cec-cpu-envelope-v1", profile="inherited-linux-affinity-v1",
        policy_sha256=hashlib.sha256(json.dumps(policy, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest(), root_cpuset_path=str(path), root_cpus=root,
        canonical_cpus=canonical, selected_cpus=sorted(set(canonical).intersection(observed)),
        observed_affinity=observed, effective_cpu_threads=policy["effective_cpu_threads"],
        host_headroom_logical_cpus=len(root)-len(canonical))
    return validate_cpu_envelope(envelope, policy)
