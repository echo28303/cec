#!/usr/bin/env python3
"""Construct retained topology-time inputs for the positive N02 lifecycle.

The authenticated namespace coordinator calls this only after it owns the run
lease, isolated topology, retained transport client and service accounting, and
before it launches any native daemon.  This module does not open a transport
key, stage an executable, or start a child. It reads only the bounded private
invalid-proof fixture produced for this attempt and its public-safe report.
The returned ``NamespaceLaunch`` is prepared but unstarted and remains owned
by the caller.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat


INPUTS_SCHEMA = "cec-ironwood-n02-positive-inputs-v1"
PREINITIALIZATION_WORKLOAD_SCHEMA = (
    "cec-ironwood-n02-preinitialization-workload-qualification-v1"
)
BENCHMARK_SCHEMA = "cec-ironwood-n02-positive-namespace-benchmark-v1"
CONFIG_SCHEMA = "cec-ironwood-n02-positive-config-v1"
SOURCE_AUTHORITY_SCHEMA = "cec-ironwood-n02-positive-source-authority-v1"
N02_IMAGE_ROLE = "n02_test_only_malformed_pressure"
N02_IMAGE_SHA256 = "ef1070ebc4bd48da75cb13eb19cae32e49b5939d2ec4b3f7ef5f5afcdb7ce608"
N02_PROOF_IMAGE_ROLE = "n02_test_only_invalid_proof_generator"
N02_PROOF_IMAGE_SHA256 = "7472188a4d8803afaa9f394db39495a2b7e5729f62f396cf89c17f5e9b793b2d"
SOURCE_PATH = "scripts/cec-n02-positive-inputs.py"
ADAPTER_PATH = "crates/cec-lab/tests/ironwood_n02_positive_adapter.py"
PROOF_SOURCE_PATH = "crates/cec-crypto/examples/a4_malformed_proof.rs"
SELECTED_SOURCE_PATHS = frozenset({
    "scripts/ironwood-native-namespace-smoke.py",
    "scripts/ironwood-concurrent-namespace.py",
    "scripts/cec-lab",
    "scripts/cec-net-topology.py",
    "scripts/cec-net-routing.py",
    "scripts/cec-net-exec.py",
    "scripts/cec-net-forwarder.py",
    "scripts/cec-bench-concurrent.py",
    "scripts/cec-bench-closed-loop.py",
    "scripts/cec-benchmark-outage.py",
    "scripts/cec-bench-storage.py",
    "scripts/cec-bench-network.py",
    "scripts/cec-bench-network-producer.py",
    "scripts/cec-bench-network-hook.py",
    "scripts/cec-bench-client-transport.py",
    "scripts/cec-storage-metrics.py",
    "scripts/cec-native-storage-metrics.py",
    "scripts/cec-ram-only.py",
    "scripts/cec-bench-sequential.py",
    "scripts/cec-sequential-drain.py",
    "scripts/cec-w07-barrier-peer.py",
    "scripts/cec-benchmark-summary.py",
    "crates/cec-lab/tests/ironwood_n02_native.py",
    "crates/cec-lab/tests/ironwood_n02_positive_adapter.py",
    "crates/cec-node/examples/n02_malformed_pressure.rs",
    "crates/cec-crypto/examples/a4_malformed_proof.rs",
    "scripts/cec-n02-positive-inputs.py",
})
ROLES = ("v000", "v001", "v002", "v003")
TOPOLOGY_ROLES = (*ROLES, "client")
GIB = 1024**3
PAYMENT_BYTES = 9257
SEQUENTIAL_FIELDS = {
    "schema", "execution", "name", "kind", "run_id", "manifest_sha256",
    "workload", "workload_sha256", "driver", "driver_sha256", "driver_freeze",
    "driver_freeze_sha256", "network_freeze", "network_freeze_sha256",
    "cgroup_io_mode", "time_image",
}


class Failure(Exception):
    """Fixed public input-construction failures."""


def need(value, code):
    if not value:
        raise Failure(code)


def exact(value, fields, code):
    need(type(value) is dict and set(value) == set(fields), code)
    return value


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def git_id(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def absolute(value):
    need(type(value) is str and value.startswith("/") and "\x00" not in value,
         "N02_INPUT_PATH")
    path = Path(value)
    need(path.is_absolute() and ".." not in path.parts, "N02_INPUT_PATH")
    return path


def reference(value, code):
    exact(value, ("path", "sha256"), code)
    path = absolute(value["path"])
    need(digest(value["sha256"]), code)
    return path


def image(value, code):
    exact(value, ("path", "sha256", "bytes"), code)
    path = absolute(value["path"])
    need(digest(value["sha256"])
         and type(value["bytes"]) is int and not isinstance(value["bytes"], bool)
         and 1 <= value["bytes"] <= 1024**3, code)
    return path


def source_name(value):
    if type(value) is not str or not value or value.startswith("/") or "\x00" in value:
        return False
    path = Path(value)
    return ".." not in path.parts and "." not in path.parts and len(path.parts) <= 16


def validate_preinitialization_workload(value):
    """Validate the complete public N02 wallet chain without runtime imports."""
    need(type(value) is dict and type(value.get("actions")) is list,
         "N02_PREINITIALIZATION_WORKLOAD_SCHEMA")
    if value.get("schema") == "cec-closed-loop-workload-v0":
        need(set(value) == {"schema", "actions"},
             "N02_PREINITIALIZATION_WORKLOAD_SCHEMA")
    elif value.get("schema") == "cec-closed-loop-workload-v1":
        need(set(value) == {"schema", "actions", "drain_seconds"}
             and type(value["drain_seconds"]) is int
             and not isinstance(value["drain_seconds"], bool)
             and 1 <= value["drain_seconds"] <= 120,
             "N02_PREINITIALIZATION_WORKLOAD_SCHEMA")
    else:
        raise Failure("N02_PREINITIALIZATION_WORKLOAD_SCHEMA")
    actions = value["actions"]
    need(len(actions) == 3,
         "N02_PREINITIALIZATION_EXACT_PAYMENT_RESPEND")
    for index, action in enumerate(actions):
        need(type(action) is dict and set(action) == {
            "sample", "sender", "recipient", "amount", "depends_on"
        }, "N02_PREINITIALIZATION_ACTION_FIELDS")
        need(type(action["amount"]) is int
             and not isinstance(action["amount"], bool)
             and 0 < action["amount"] <= 2**63 - 1,
             "N02_PREINITIALIZATION_AMOUNT")
        for role in ("sender", "recipient"):
            need(type(action[role]) is str
                 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", action[role]),
                 "N02_PREINITIALIZATION_WALLET")
        need(action["sender"] != action["recipient"],
             "N02_PREINITIALIZATION_SELF_PAYMENT")
        prior = action["depends_on"]
        need(prior is None or type(prior) is int and not isinstance(prior, bool)
             and 0 <= prior < index,
             "N02_PREINITIALIZATION_DEPENDENCY")
    need([action["sample"] for action in actions]
         == ["warmup", "measured", "measured"]
         and [action["depends_on"] for action in actions] == [None, None, 1]
         and actions[2]["sender"] == actions[1]["recipient"],
         "N02_PREINITIALIZATION_EXACT_PAYMENT_RESPEND")
    return {
        "schema": PREINITIALIZATION_WORKLOAD_SCHEMA,
        "status": "PASS",
        "workload_schema": value["schema"],
        "actions": 3,
        "warmup_actions": 1,
        "measured_actions": 2,
        "payment_index": 1,
        "dependent_respend_index": 2,
        "dependencies": [None, None, 1],
    }


def qualify_preinitialization_workload(raw, expected_sha256):
    need(type(raw) is bytes and 1 <= len(raw) <= 65536 and digest(expected_sha256)
         and hashlib.sha256(raw).hexdigest() == expected_sha256,
         "N02_PREINITIALIZATION_WORKLOAD_HASH")
    try:
        value = json.loads(raw, object_pairs_hook=lambda rows: _unique_object(rows),
                           parse_constant=lambda _value: (_ for _ in ()).throw(
                               Failure("N02_PREINITIALIZATION_WORKLOAD_JSON")))
    except (ValueError, UnicodeError):
        raise Failure("N02_PREINITIALIZATION_WORKLOAD_JSON") from None
    result = validate_preinitialization_workload(value)
    return {**result, "workload_sha256": expected_sha256,
            "workload_bytes": len(raw)}


def _unique_object(rows):
    value = {}
    for name, item in rows:
        need(name not in value, "N02_PREINITIALIZATION_WORKLOAD_JSON")
        value[name] = item
    return value


def _stable_public_file(path, maximum):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        identity = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                                 info.st_nlink, info.st_size, info.st_mtime_ns,
                                 info.st_ctime_ns)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and before.st_nlink == 1 and 1 <= before.st_size <= maximum,
             "N02_PREINITIALIZATION_WORKLOAD_FILE")
        raw = b""
        while len(raw) < before.st_size:
            part = os.read(fd, min(65536, before.st_size - len(raw)))
            need(part, "N02_PREINITIALIZATION_WORKLOAD_FILE")
            raw += part
        need(not os.read(fd, 1) and identity(before) == identity(os.fstat(fd))
             == identity(path.stat(follow_symlinks=False)),
             "N02_PREINITIALIZATION_WORKLOAD_CHANGED")
        return raw
    finally:
        os.close(fd)


def write_preinitialization_qualification(workload, expected_sha256, output):
    raw = _stable_public_file(workload, 65536)
    result = qualify_preinitialization_workload(raw, expected_sha256)
    output = Path(output)
    need(output.is_absolute() and ".." not in output.parts
         and output.parent.is_dir(), "N02_PREINITIALIZATION_OUTPUT")
    encoded = (json.dumps(result, sort_keys=True, separators=(",", ":"),
                          allow_nan=False) + "\n").encode()
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        offset = 0
        while offset < len(encoded):
            written = os.write(fd, encoded[offset:])
            need(written > 0, "N02_PREINITIALIZATION_OUTPUT")
            offset += written
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"status": "PASS", "output_sha256": hashlib.sha256(encoded).hexdigest()}


def validate_source_authority(value, run, controller):
    exact(value, ("schema", "source_commit", "build",
        "source_archive", "network", "driver", "source_sha256", "helper_image",
        "proof_generator_image", "invalid_proof"),
        "N02_SOURCE_AUTHORITY_SCHEMA")
    need(value["schema"] == SOURCE_AUTHORITY_SCHEMA
         and git_id(value["source_commit"]),
         "N02_SOURCE_AUTHORITY_IDENTITY")
    for name in ("build", "source_archive", "network", "driver"):
        reference(value[name], "N02_SOURCE_AUTHORITY_REFERENCE")
    sources = value["source_sha256"]
    need(type(sources) is dict and set(sources) == set(SELECTED_SOURCE_PATHS)
         and all(source_name(name) and digest(pin) for name, pin in sources.items()),
         "N02_SOURCE_AUTHORITY_MAP")
    required = (controller.SELF, controller.HELPER_SOURCE, controller.PROOF_SOURCE,
        "scripts/cec-lab",
        "scripts/cec-net-exec.py", ADAPTER_PATH, SOURCE_PATH)
    need(all(name in sources for name in required)
         and sources[controller.HELPER_SOURCE] == controller.HELPER_SOURCE_SHA256
         and sources[controller.PROOF_SOURCE] == controller.PROOF_SOURCE_SHA256,
         "N02_SOURCE_AUTHORITY_REQUIRED")

    helper = exact(value["helper_image"],
        ("role", "path", "sha256", "sidecar", "observer"),
        "N02_HELPER_IMAGE_SCHEMA")
    helper_path = absolute(helper["path"])
    sidecar_path = reference(helper["sidecar"], "N02_HELPER_SIDECAR")
    observer_path = reference(helper["observer"], "N02_OBSERVER_IMAGE")
    run_path = Path(run.path)
    need(helper["role"] == N02_IMAGE_ROLE
         and helper_path == run_path / "bin" / "n02_malformed_pressure"
         and helper["sha256"] == N02_IMAGE_SHA256
         and sidecar_path != helper_path and observer_path != helper_path
         and helper["observer"]["sha256"] != helper["sha256"],
         "N02_HELPER_IMAGE_BINDING")
    observer = run.manifest.get("binaries", {}).get("helper")
    need(type(observer) is dict
         and observer.get("sha256") == helper["observer"]["sha256"],
         "N02_OBSERVER_ROLE_PRESERVED")

    generator = exact(value["proof_generator_image"],
        ("role", "path", "sha256", "sidecar"), "N02_PROOF_IMAGE_SCHEMA")
    generator_path = absolute(generator["path"])
    generator_sidecar = reference(generator["sidecar"], "N02_PROOF_SIDECAR")
    need(generator["role"] == N02_PROOF_IMAGE_ROLE
         and generator_path == run_path / "bin" / "a4_malformed_proof"
         and generator["sha256"] == N02_PROOF_IMAGE_SHA256
         and generator_path != helper_path and generator_sidecar != generator_path,
         "N02_PROOF_IMAGE_BINDING")
    proof = exact(value["invalid_proof"], ("payment", "report", "accepted_root_hex",
        "fee_atomic"), "N02_INVALID_PROOF_AUTHORITY_SCHEMA")
    payment = reference(proof["payment"], "N02_INVALID_PROOF_PAYMENT")
    report = reference(proof["report"], "N02_INVALID_PROOF_REPORT")
    need(payment == run_path / "evidence/native-n02/invalid-proof.bin"
         and report == run_path / "evidence/native-n02/invalid-proof.json"
         and payment != report and digest(proof["accepted_root_hex"])
         and type(proof["fee_atomic"]) is int and not isinstance(proof["fee_atomic"], bool)
         and 0 < proof["fee_atomic"] <= 2**63 - 1, "N02_INVALID_PROOF_AUTHORITY_BINDING")
    return value


def validate_resources(value):
    exact(value, ("cpus", "memory_max_bytes", "memory_swap_max_bytes"),
          "N02_SERVICE_RESOURCE_SCHEMA")
    cpus = value["cpus"]
    need(type(cpus) is list and 1 <= len(cpus) <= 12
         and all(type(cpu) is int and not isinstance(cpu, bool) and 0 <= cpu < 4096
                 for cpu in cpus)
         and cpus == sorted(set(cpus))
         and type(value["memory_max_bytes"]) is int
         and not isinstance(value["memory_max_bytes"], bool)
         and GIB <= value["memory_max_bytes"] <= 32 * GIB
         and type(value["memory_swap_max_bytes"]) is int
         and not isinstance(value["memory_swap_max_bytes"], bool)
         and value["memory_swap_max_bytes"] == 0,
         "N02_SERVICE_RESOURCE_BOUND")
    return value


def validate_invalid_proof_artifacts(authority, generated, run):
    proof = authority["invalid_proof"]
    payment_ref, report_ref = proof["payment"], proof["report"]
    payment_path, report_path = Path(payment_ref["path"]), Path(report_ref["path"])
    for path, reference_value, maximum in (
            (payment_path, payment_ref, PAYMENT_BYTES), (report_path, report_ref, 65536)):
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
             and info.st_uid == os.getuid() and info.st_nlink == 1
             and info.st_mode & 0o077 == 0 and 0 < info.st_size <= maximum,
             "N02_INVALID_PROOF_FILE_POLICY")
        raw = path.read_bytes()
        need(len(raw) == info.st_size
             and hashlib.sha256(raw).hexdigest() == reference_value["sha256"],
             "N02_INVALID_PROOF_FILE_HASH")
    payment_raw = payment_path.read_bytes()
    need(len(payment_raw) == PAYMENT_BYTES, "N02_INVALID_PROOF_PAYMENT_LENGTH")
    try:
        report = json.loads(report_path.read_bytes())
    except (ValueError, UnicodeError):
        raise Failure("N02_INVALID_PROOF_REPORT_JSON") from None
    exact(report, ("schema", "status", "classification", "payment_bytes",
        "payment_sha256", "network_id_hex", "config_hash_hex", "profile_id_hex",
        "accepted_root_hex", "fee_atomic", "private_material_persisted"),
        "N02_INVALID_PROOF_REPORT_SCHEMA")
    need(report == {"schema": "cec-a4-malformed-proof-v1", "status": "PASS",
        "classification": "INVALID_PROOF", "payment_bytes": PAYMENT_BYTES,
        "payment_sha256": payment_ref["sha256"],
        "network_id_hex": generated["network_id_hex"],
        "config_hash_hex": run.manifest["config_hash_hex"],
        "profile_id_hex": run.manifest["profile_id_hex"],
        "accepted_root_hex": proof["accepted_root_hex"],
        "fee_atomic": proof["fee_atomic"],
        "private_material_persisted": False}
        and report["accepted_root_hex"] == generated["genesis_root_hex"],
        "N02_INVALID_PROOF_REPORT_BINDING")
    return report


def validate_benchmark(value, authority, run):
    exact(value, ("schema", "sequential", "n02", "source_authority"),
          "N02_BENCHMARK_SCHEMA")
    need(value["schema"] == BENCHMARK_SCHEMA and value["source_authority"] == authority,
         "N02_BENCHMARK_AUTHORITY")
    sequential = exact(value["sequential"], SEQUENTIAL_FIELDS,
                       "N02_SEQUENTIAL_PROJECTION_SCHEMA")
    need(sequential["schema"] == "cec-ironwood-sequential-namespace-benchmark-v1"
         and sequential["execution"] == "sequential"
         and sequential["kind"] == "real_wallet"
         and sequential["run_id"] == run.manifest.get("run_id")
         and sequential["manifest_sha256"] == run.manifest_hash,
         "N02_SEQUENTIAL_PROJECTION_BINDING")
    config = exact(value["n02"], ("schema", "output_name", "limits", "resources"),
                   "N02_CONFIG_SCHEMA")
    need(config["schema"] == CONFIG_SCHEMA
         and type(config["output_name"]) is str
         and re.fullmatch(r"native-n02-positive-[a-z0-9][a-z0-9-]{0,31}",
                          config["output_name"]) is not None,
         "N02_CONFIG_IDENTITY")
    limits = exact(config["limits"], ("max_frame", "max_inflight", "max_per_peer",
        "request_timeout_ms", "overall_deadline_ms", "drain_timeout_ms", "hold_ms"),
        "N02_CONFIG_LIMIT_SCHEMA")
    # The controller is the single normative limit validator.  This local
    # check only prevents bools or unbounded values from reaching it.
    need(all(type(item) is int and not isinstance(item, bool) and 0 < item <= 2**31 - 1
             for item in limits.values()), "N02_CONFIG_LIMIT_TYPE")
    validate_resources(config["resources"])
    return sequential, config


def topology_inputs(value, run, config, net_exec):
    exact(value, ("held", "holders", "net_fds", "user_fd", "client", "accounting",
        "service_cgroup", "service_resources", "host_netns_inode", "host_userns_inode",
        "python_image", "time_image", "routes"), "N02_TOPOLOGY_SCHEMA")
    held, holders, net_fds = value["held"], value["holders"], value["net_fds"]
    need(callable(getattr(held, "assert_held", None))
         and getattr(held, "path", None) == run.path, "N02_TOPOLOGY_LEASE")
    held.assert_held(run)
    need(run.processes() == [], "N02_TOPOLOGY_FRESH_RUN")
    need(type(holders) is dict and set(holders) == set(TOPOLOGY_ROLES)
         and type(net_fds) is dict and set(net_fds) == set(TOPOLOGY_ROLES)
         and type(value["user_fd"]) is int and value["user_fd"] >= 0,
         "N02_TOPOLOGY_CENSUS")
    for role in TOPOLOGY_ROLES:
        row = holders[role]
        need(type(row) is dict and row.get("child") is not None
             and type(row.get("namespace")) is dict
             and set(row["namespace"]) == {"net", "user"}
             and all(type(item) is int and not isinstance(item, bool) and item > 0
                     for item in row["namespace"].values()), "N02_TOPOLOGY_HOLDER")
        need(net_exec.namespace_identity(net_fds[role], "net") == row["namespace"]["net"],
             "N02_TOPOLOGY_NET_DESCRIPTOR")
    user_inode = net_exec.namespace_identity(value["user_fd"], "user")
    need(len({row["namespace"]["net"] for row in holders.values()}) == len(TOPOLOGY_ROLES)
         and all(row["namespace"]["user"] == user_inode for row in holders.values()),
         "N02_TOPOLOGY_USER_DESCRIPTOR")
    need(type(value["host_netns_inode"]) is int and value["host_netns_inode"] > 0
         and type(value["host_userns_inode"]) is int and value["host_userns_inode"] > 0
         and all(row["namespace"]["net"] != value["host_netns_inode"]
                 for row in holders.values())
         and user_inode != value["host_userns_inode"], "N02_TOPOLOGY_HOST_ISOLATION")
    client = value["client"]
    need(client is not None and getattr(client, "holder", None) is holders["client"]
         and getattr(client, "net_fd", None) == net_fds["client"]
         and getattr(client, "user_fd", None) == value["user_fd"]
         and value["accounting"] is not None, "N02_TOPOLOGY_RETAINED_CLIENT")
    group = absolute(value["service_cgroup"])
    unit = group.name
    need(re.fullmatch(r"cec-bench-concurrent-[a-z0-9][a-z0-9-]{0,47}\.service", unit)
         is not None, "N02_TOPOLOGY_SERVICE")
    resources = validate_resources(value["service_resources"])
    need(resources == config["resources"], "N02_TOPOLOGY_RESOURCE_MISMATCH")
    image(value["python_image"], "N02_TOPOLOGY_PYTHON_IMAGE")
    image(value["time_image"], "N02_TOPOLOGY_TIME_IMAGE")
    return unit, resources, user_inode


def isolated_target(routes, run):
    need(type(routes) is dict and routes.get("schema") == "cec-isolated-network-routes-v2"
         and type(routes.get("context")) is dict
         and routes["context"].get("run_id") == run.manifest.get("run_id")
         and routes["context"].get("manifest_sha256") == run.manifest_hash
         and routes["context"].get("generated_public_sha256")
             == run.manifest.get("immutable_files_sha256", {}).get("generated-public.json")
         and routes["context"].get("config_sha256") == run.manifest.get("config_hash_hex")
         and routes["context"].get("engine_genesis_sha256")
             == run.manifest.get("engine_genesis_sha256")
         and routes["context"].get("mode") == run.manifest.get("mode") == "cec",
         "N02_ROUTE_CONTEXT")
    rows = [row for row in routes.get("routes", []) if type(row) is dict
            and row.get("namespace") == "v001" and row.get("direction") == "ingress"
            and row.get("service") == "cec_peer" and row.get("target_operator") == "v001"]
    participants = [row for row in routes.get("participants", []) if type(row) is dict
                    and row.get("role") == "v001" and row.get("validator") is True]
    need(len(rows) == 1 and len(participants) == 1, "N02_ROUTE_TARGET")
    match = re.fullmatch(r"(172\.28\.99\.[2-5]):([1-9][0-9]{0,4})", rows[0].get("listen", ""))
    need(match is not None and int(match[2]) <= 65535
         and participants[0].get("address") == match[1],
         "N02_ROUTE_TARGET")
    return f"/ip4/{match[1]}/tcp/{match[2]}"


def run_binaries(run, helper_sha, proof_sha):
    values = run.manifest.get("binaries")
    need(type(values) is dict, "N02_RUN_BINARY_CENSUS")
    result = {"helper": helper_sha, "proof_generator": proof_sha}
    for role in ("node", "wallet", "generator", "engine", "engine_guard"):
        row = values.get(role)
        need(type(row) is dict and digest(row.get("sha256")), "N02_RUN_BINARY_CENSUS")
        result[role] = row["sha256"]
    return result


def encode_plan(controller, contract, writer):
    first = controller.helper_plan(contract)
    raw = writer.encoded(first)
    need(type(raw) is bytes and 0 < len(raw) <= 65536, "N02_PLAN_ENCODING")
    pin = hashlib.sha256(raw).hexdigest()
    contract["helper"]["plan_sha256"] = pin
    plan = controller.helper_plan(contract)
    final = writer.encoded(plan)
    need(final == raw and hashlib.sha256(final).hexdigest() == pin,
         "N02_PLAN_SELF_BINDING")
    return plan, final


def build_positive_inputs(*, run, generated, benchmark, source_authority, topology,
                          controller, net_exec, writer):
    """Return a prepared, unstarted positive lifecycle input bundle.

    ``writer`` is the existing lab facade and must provide create-only
    ``new_directory``/``write_new`` plus canonical ``encoded``.  If launch
    construction or final validation fails, this function closes any launch
    descriptors it acquired before re-raising.
    """
    need(all(callable(getattr(writer, name, None))
             for name in ("new_directory", "write_new", "encoded")),
         "N02_WRITER_INTERFACE")
    need(type(generated) is dict and run is not None
         and callable(getattr(run, "processes", None)), "N02_RUN_INTERFACE")
    authority = validate_source_authority(source_authority, run, controller)
    sequential, config = validate_benchmark(benchmark, authority, run)
    unit, resources, user_inode = topology_inputs(topology, run, config, net_exec)
    need(sequential["time_image"] == topology["time_image"],
         "N02_TIME_IMAGE_BINDING")
    by_name = {row.get("operator_id"): row for row in generated.get("validators", [])
               if type(row) is dict}
    native_by_name = {row.get("operator_id"): row
                      for row in run.manifest.get("validators", [])
                      if type(row) is dict}
    need(generated.get("schema") == "cec-lab-generated-v0"
         and generated.get("mode") == run.manifest.get("mode") == "cec"
         and set(by_name) == set(ROLES) and digest(generated.get("network_id_hex"))
         and digest(generated.get("genesis_root_hex")),
         "N02_GENERATED_ROSTER")
    need(set(native_by_name) == set(ROLES)
         and all(type(row.get("engine_node_id")) is str
                 and re.fullmatch(r"[0-9a-f]{40}", row["engine_node_id"]) is not None
                 for row in native_by_name.values()),
         "N02_NATIVE_ROSTER")
    validate_invalid_proof_artifacts(authority, generated, run)
    target_address = isolated_target(topology["routes"], run)
    helper_root = Path(run.path) / "evidence" / "native-n02"
    helper_path = authority["helper_image"]["path"]
    contract = {
        "schema": controller.CONTRACT_SCHEMA,
        "run": str(run.path),
        "run_id": run.manifest["run_id"],
        "manifest_sha256": run.manifest_hash,
        "sentinel_sha256": run.manifest["sentinel_sha256"],
        "config_hash_hex": run.manifest["config_hash_hex"],
        "profile_id_hex": run.manifest["profile_id_hex"],
        "sources": {name: authority["source_sha256"][name] for name in (
            controller.SELF, controller.HELPER_SOURCE, controller.PROOF_SOURCE, "scripts/cec-lab",
            "scripts/cec-net-exec.py")},
        "binaries": run_binaries(run, authority["helper_image"]["sha256"],
                                authority["proof_generator_image"]["sha256"]),
        "helper": {"binary": helper_path, "plan": str(helper_root / "plan.json"),
            "plan_sha256": "0" * 64, "result": str(helper_root / "result.json"),
            "transport_key": str(Path(run.path) / "validators/v003/transport-key.bin"),
            "unit": unit},
        "sender": {"operator_id": "v003", "peer_id": by_name["v003"]["libp2p_peer_id"]},
        "target": {"operator_id": "v001", "peer_id": by_name["v001"]["libp2p_peer_id"],
            "engine_node_id": native_by_name["v001"]["engine_node_id"],
            "address": target_address,
            "expected_netns_inode": topology["holders"]["v001"]["namespace"]["net"],
            "expected_userns_inode": user_inode,
            "host_netns_inode": topology["host_netns_inode"],
            "host_userns_inode": topology["host_userns_inode"]},
        "context": {"network_hex": generated["network_id_hex"],
            "config_hex": run.manifest["config_hash_hex"],
            "profile_hex": run.manifest["profile_id_hex"]},
        "invalid_proof": {
            "generator": authority["proof_generator_image"]["path"],
            "payment": authority["invalid_proof"]["payment"]["path"],
            "payment_sha256": authority["invalid_proof"]["payment"]["sha256"],
            "report": authority["invalid_proof"]["report"]["path"],
            "report_sha256": authority["invalid_proof"]["report"]["sha256"],
            "accepted_root_hex": authority["invalid_proof"]["accepted_root_hex"],
            "fee_atomic": authority["invalid_proof"]["fee_atomic"],
            "attempts": controller.PROOF_ATTEMPTS,
            "max_inflight": controller.PROOF_MAX_INFLIGHT},
        "limits": dict(config["limits"]), "resources": dict(resources),
    }
    plan, plan_raw = encode_plan(controller, contract, writer)
    controller.validate_contract(contract)
    controller.validate_run_binding(contract, run, generated)
    runtime = {"schema": "cec-ironwood-n02-positive-adapter-runtime-v2",
        "source_commit": authority["source_commit"],
        "source_authority": authority,
        "directory": str(Path(run.path) / "evidence" / config["output_name"]),
        "benchmark": sequential,
        "holder": topology["holders"]["client"]["child"],
        "service_cgroup": topology["service_cgroup"],
        "python_image": topology["python_image"], "time_image": topology["time_image"],
        "unit": unit, "cgroup_io_mode": sequential["cgroup_io_mode"]}
    helper_info = helper_root.lstat()
    need(stat.S_ISDIR(helper_info.st_mode) and not stat.S_ISLNK(helper_info.st_mode)
         and helper_info.st_uid == os.getuid() and helper_info.st_mode & 0o077 == 0
         and {path.name for path in helper_root.iterdir()} in (
             {"invalid-proof.bin", "invalid-proof.json"},
             {"invalid-proof.bin", "invalid-proof.json", "plan.json"}),
         "N02_HELPER_DIRECTORY_POLICY")
    writer.write_new(helper_root / "plan.json", plan_raw)
    launch = None
    try:
        launch = net_exec.NamespaceLaunch(topology["net_fds"]["v001"], topology["user_fd"],
            controller.helper_argv(contract), authority["helper_image"]["sha256"],
            topology["service_cgroup"])
        controller.validate_existing_launch(launch, contract)
        topology["held"].assert_held(run)
        need(run.processes() == [], "N02_NATIVE_STARTED_DURING_INPUT_BUILD")
        return {"schema": INPUTS_SCHEMA, "contract": contract, "helper_plan": plan,
            "helper_plan_bytes": plan_raw, "helper_launch": launch, "runtime": runtime,
            "generated": generated, "retained": {name: topology[name] for name in (
                "held", "holders", "net_fds", "user_fd", "client", "accounting")}}
    except BaseException as primary:
        if launch is not None:
            try:
                launch.close()
            except BaseException as secondary:
                primary.cec_secondary_errors = (*getattr(primary, "cec_secondary_errors", ()),
                                                secondary)[:8]
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualify-workload", type=Path, required=True)
    parser.add_argument("--workload-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = write_preinitialization_qualification(
            args.qualify_workload, args.workload_sha256, args.output)
    except Exception:
        print("N02_PREINITIALIZATION_WORKLOAD_REFUSED", file=__import__("sys").stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
