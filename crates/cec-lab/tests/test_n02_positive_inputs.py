#!/usr/bin/env python3
"""Public topology-time checks for the positive N02 input builder.

Fixtures contain public identities and inert descriptor numbers.  No run key,
native process, namespace, socket, helper image or wallet traffic is opened.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
CONTROLLER = ROOT / "crates/cec-lab/tests/ironwood_n02_native.py"
CONTROLLER_SHA256 = "cf12e7df912c5fef1e240d280db4c220c3bced587988f7e15b81623cf3a8f00f"
SIDECAR = Path("/media/echo/WD4TB1/privacy_coin/cec-support/evidence/"
               "n02-helper-image-provenance-20260920/"
               "N02-HELPER-IMAGE-SIDECAR.candidate.json")
SIDECAR_SHA256 = "907b03bf01cb5180c3c431eef7575c74a9954ebd6887d3b0768dbb041b11915c"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


I = load("n02_positive_input_builder", ROOT / "scripts/cec-n02-positive-inputs.py")
E = load("n02_positive_real_net_exec", ROOT / "scripts/cec-net-exec.py")


class PublicWriter:
    def new_directory(self, path):
        Path(path).mkdir(mode=0o700)

    def write_new(self, path, raw):
        with Path(path).open("xb") as stream:
            stream.write(raw)

    @staticmethod
    def encoded(value):
        return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                           allow_nan=False) + "\n").encode()


class PublicRun:
    def __init__(self, path):
        self.path = path
        self.manifest_hash = "20" * 32
        hashes = {name: str(index) * 64 for index, name in enumerate(
            ("node", "wallet", "generator", "engine", "engine_guard"), 1)}
        hashes["helper"] = "a1" * 32
        self.manifest = {"run_id": "10" * 16, "sentinel_sha256": "30" * 32,
            "config_hash_hex": "40" * 32, "profile_id_hex": "50" * 32,
            "engine_genesis_sha256": "60" * 32, "mode": "cec",
            "immutable_files_sha256": {"generated-public.json": "70" * 32},
            "validators": [{"operator_id": f"v00{index}",
                            "engine_node_id": str(index + 1) * 40}
                           for index in range(4)],
            "binaries": {name: {"file": "bin/" + name, "sha256": pin}
                         for name, pin in hashes.items()}}
        self.rows = []

    def processes(self):
        return list(self.rows)


class PublicHeld:
    def __init__(self, path):
        self.path = path
        self.calls = 0
        self.failure_call = None

    def assert_held(self, run):
        self.calls += 1
        if self.calls == self.failure_call:
            raise RuntimeError("public lease failure")
        if run.path != self.path:
            raise RuntimeError("foreign public run")


class PublicLaunch:
    instances = []
    identities = {}

    def __init__(self, net_fd, user_fd, argv, executable_sha256, service_cgroup):
        self.expected = {"net_inode": self.identities[(net_fd, "net")],
            "user_inode": self.identities[(user_fd, "user")],
            "executable_sha256": executable_sha256, "argv": list(argv)}
        self.service_cgroup = service_cgroup
        self.closed = False
        self.started = False
        self.instances.append(self)

    def close(self):
        self.closed = True


class PreinitializationWorkloadQualification(unittest.TestCase):
    @staticmethod
    def workload():
        return {"schema": "cec-closed-loop-workload-v0", "actions": [
            {"sample": "warmup", "sender": "s00", "recipient": "r00",
             "amount": 2, "depends_on": None},
            {"sample": "measured", "sender": "s01", "recipient": "r01",
             "amount": 40, "depends_on": None},
            {"sample": "measured", "sender": "r01", "recipient": "r02",
             "amount": 20, "depends_on": 1},
        ]}

    def test_pure_gate_requires_exact_warmup_payment_and_respend(self):
        result = I.validate_preinitialization_workload(self.workload())
        self.assertEqual(result, {
            "schema": I.PREINITIALIZATION_WORKLOAD_SCHEMA,
            "status": "PASS", "workload_schema": "cec-closed-loop-workload-v0",
            "actions": 3, "warmup_actions": 1, "measured_actions": 2,
            "payment_index": 1, "dependent_respend_index": 2,
            "dependencies": [None, None, 1],
        })
        for mutate in (
                lambda value: value["actions"].append(copy.deepcopy(value["actions"][1])),
                lambda value: value["actions"][2].update(depends_on=None),
                lambda value: value["actions"][2].update(sender="foreign"),
                lambda value: value["actions"][0].update(sample="measured")):
            value = self.workload()
            mutate(value)
            with self.subTest(value=value), self.assertRaisesRegex(
                    I.Failure, "N02_PREINITIALIZATION_EXACT_PAYMENT_RESPEND"):
                I.validate_preinitialization_workload(value)

    def test_cli_binds_hash_and_create_only_public_record(self):
        with tempfile.TemporaryDirectory(prefix="cec-n02-preinitialization-") as tmp:
            directory = Path(tmp)
            workload = directory / "workload.json"
            output = directory / "qualification.json"
            raw = (json.dumps(self.workload(), sort_keys=True,
                              separators=(",", ":")) + "\n").encode()
            workload.write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            command = [sys.executable, "-I", "-B",
                str(ROOT / "scripts/cec-n02-positive-inputs.py"),
                "--qualify-workload", str(workload),
                "--workload-sha256", pin, "--output", str(output)]
            passed = subprocess.run(command, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, check=False)
            self.assertEqual(passed.returncode, 0, passed.stderr)
            record = json.loads(output.read_bytes())
            self.assertEqual(record["status"], "PASS")
            self.assertEqual(record["workload_sha256"], pin)
            self.assertEqual(record["dependencies"], [None, None, 1])
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            refused = subprocess.run(command, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, check=False)
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(refused.stderr,
                             b"N02_PREINITIALIZATION_WORKLOAD_REFUSED\n")


class PositiveInputs(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cec-n02-positive-inputs-")
        self.repo = Path(self.temp.name)
        self.run_path = self.repo / ".local/runs/ironwood-n4-cec-n02-99"
        (self.run_path / "evidence").mkdir(parents=True)
        self.run = PublicRun(self.run_path)
        self.environment = mock.patch.dict(os.environ, {"CEC_LAB_REPOSITORY": str(self.repo)})
        self.environment.start()
        self.N = load("n02_positive_controller_v2_" + self.temp.name.rsplit("/", 1)[-1],
                      CONTROLLER)
        self.writer = PublicWriter()
        self.benchmark, self.authority, self.topology, self.generated, self.net_exec = self.inputs()

    def tearDown(self):
        PublicLaunch.instances.clear()
        self.environment.stop()
        self.temp.cleanup()

    def sources(self):
        result = {}
        for relative in I.SELECTED_SOURCE_PATHS:
            path = CONTROLLER if relative == self.N.SELF else ROOT / relative
            result[relative] = sha(path)
        return result

    def inputs(self):
        observer = self.run.manifest["binaries"]["helper"]["sha256"]
        proof_payment = self.run_path / "evidence/native-n02/invalid-proof.bin"
        proof_report = self.run_path / "evidence/native-n02/invalid-proof.json"
        proof_payment.parent.mkdir(mode=0o700)
        payment_raw = bytes(I.PAYMENT_BYTES)
        proof_payment.write_bytes(payment_raw)
        proof_payment.chmod(0o600)
        proof_payment_sha = hashlib.sha256(payment_raw).hexdigest()
        report_value = {"schema": "cec-a4-malformed-proof-v1", "status": "PASS",
            "classification": "INVALID_PROOF", "payment_bytes": I.PAYMENT_BYTES,
            "payment_sha256": proof_payment_sha, "network_id_hex": "8c" * 32,
            "config_hash_hex": self.run.manifest["config_hash_hex"],
            "profile_id_hex": self.run.manifest["profile_id_hex"],
            "accepted_root_hex": "8e" * 32, "fee_atomic": 1,
            "private_material_persisted": False}
        report_raw = json.dumps(report_value, sort_keys=True).encode()
        proof_report.write_bytes(report_raw)
        proof_report.chmod(0o600)
        authority = {"schema": I.SOURCE_AUTHORITY_SCHEMA,
            "source_commit": "81" * 20,
            "build": {"path": str(self.repo / "public-build.json"), "sha256": "83" * 32},
            "source_archive": {"path": str(self.repo / "public-source.tar"),
                               "sha256": "84" * 32},
            "network": {"path": str(self.repo / "public-network.json"), "sha256": "85" * 32},
            "driver": {"path": str(self.repo / "public-driver.json"), "sha256": "86" * 32},
            "source_sha256": self.sources(),
            "helper_image": {"role": I.N02_IMAGE_ROLE,
                "path": str(self.run_path / "bin/n02_malformed_pressure"),
                "sha256": I.N02_IMAGE_SHA256,
                "sidecar": {"path": str(SIDECAR), "sha256": SIDECAR_SHA256},
                "observer": {"path": str(self.repo / "public-observer"), "sha256": observer}},
            "proof_generator_image": {"role": I.N02_PROOF_IMAGE_ROLE,
                "path": str(self.run_path / "bin/a4_malformed_proof"),
                "sha256": I.N02_PROOF_IMAGE_SHA256,
                "sidecar": {"path": str(self.repo / "public-proof-sidecar.json"),
                            "sha256": "82" * 32}},
            "invalid_proof": {"payment": {"path": str(proof_payment),
                                            "sha256": proof_payment_sha},
                "report": {"path": str(proof_report),
                           "sha256": hashlib.sha256(report_raw).hexdigest()},
                "accepted_root_hex": "8e" * 32, "fee_atomic": 1}}
        resources = {"cpus": [8, 9, 10, 11], "memory_max_bytes": 4 * I.GIB,
                     "memory_swap_max_bytes": 0}
        time_image = {"path": "/usr/bin/time", "sha256": "87" * 32, "bytes": 1}
        sequential = {"schema": "cec-ironwood-sequential-namespace-benchmark-v1",
            "execution": "sequential", "name": "public", "kind": "real_wallet",
            "run_id": self.run.manifest["run_id"], "manifest_sha256": self.run.manifest_hash,
            "workload": str(self.repo / "public-workload.json"), "workload_sha256": "88" * 32,
            "driver": str(self.repo / "public-driver"), "driver_sha256": "89" * 32,
            "driver_freeze": str(self.repo / "public-driver-freeze.json"),
            "driver_freeze_sha256": "8a" * 32,
            "network_freeze": str(self.repo / "public-network-freeze.json"),
            "network_freeze_sha256": "8b" * 32, "cgroup_io_mode": "leaf",
            "time_image": time_image}
        config = {"schema": I.CONFIG_SCHEMA, "output_name": "native-n02-positive-public",
            "limits": {"max_frame": 65536, "max_inflight": 32, "max_per_peer": 4,
                "request_timeout_ms": 1000, "overall_deadline_ms": 120000,
                "drain_timeout_ms": 1000, "hold_ms": 5000}, "resources": resources}
        benchmark = {"schema": I.BENCHMARK_SCHEMA, "sequential": sequential,
                     "n02": config, "source_authority": authority}
        generated = {"schema": "cec-lab-generated-v0", "mode": "cec",
            "network_id_hex": "8c" * 32, "genesis_root_hex": "8e" * 32,
            "validators": [{"operator_id": f"v00{index}",
                "libp2p_peer_id": "12D3KooW" + chr(65 + index) * 44}
                for index in range(4)]}
        holders, net_fds = {}, {}
        PublicLaunch.identities = {}
        for index, role in enumerate(I.TOPOLOGY_ROLES):
            net_fd, net_inode = 100 + index, 1000 + index
            net_fds[role] = net_fd
            holders[role] = {"child": object(),
                             "namespace": {"net": net_inode, "user": 2000}}
            PublicLaunch.identities[(net_fd, "net")] = net_inode
        user_fd = 200
        PublicLaunch.identities[(user_fd, "user")] = 2000
        client = types.SimpleNamespace(holder=holders["client"], net_fd=net_fds["client"],
                                       user_fd=user_fd)
        routes = {"schema": "cec-isolated-network-routes-v2",
            "context": {"run_id": self.run.manifest["run_id"],
                "manifest_sha256": self.run.manifest_hash,
                "generated_public_sha256": self.run.manifest[
                    "immutable_files_sha256"]["generated-public.json"],
                "config_sha256": self.run.manifest["config_hash_hex"],
                "engine_genesis_sha256": self.run.manifest["engine_genesis_sha256"],
                "mode": "cec"},
            "participants": [{"role": f"v00{index}", "address": f"172.28.99.{index + 2}",
                              "validator": True} for index in range(4)]
                + [{"role": "client", "address": "172.28.99.6", "validator": False}],
            "routes": [{"namespace": "v001", "direction": "ingress", "service": "cec_peer",
                        "target_operator": "v001", "listen": "172.28.99.3:32769",
                        "target": "127.0.0.1:22001"}]}
        topology = {"held": PublicHeld(self.run.path), "holders": holders,
            "net_fds": net_fds, "user_fd": user_fd, "client": client,
            "accounting": object(),
            "service_cgroup": "/user.slice/cec-bench-concurrent-public.service",
            "service_resources": resources, "host_netns_inode": 3000,
            "host_userns_inode": 4000,
            "python_image": {"path": "/usr/bin/python3", "sha256": "8d" * 32, "bytes": 1},
            "time_image": time_image, "routes": routes}
        net_exec = types.SimpleNamespace(NamespaceLaunch=PublicLaunch,
            namespace_identity=lambda fd, kind: PublicLaunch.identities[(fd, kind)])
        return benchmark, authority, topology, generated, net_exec

    def build(self):
        return I.build_positive_inputs(run=self.run, generated=self.generated,
            benchmark=self.benchmark, source_authority=self.authority,
            topology=self.topology, controller=self.N, net_exec=self.net_exec,
            writer=self.writer)

    def test_builds_real_v2_contract_plan_runtime_and_unstarted_launch(self):
        result = self.build()
        self.assertIs(self.N.validate_contract(result["contract"]), result["contract"])
        self.assertTrue(self.N.validate_run_binding(result["contract"], self.run,
                                                    self.generated))
        self.assertEqual(result["helper_plan"], self.N.helper_plan(result["contract"]))
        self.assertEqual(hashlib.sha256(result["helper_plan_bytes"]).hexdigest(),
                         result["contract"]["helper"]["plan_sha256"])
        self.assertEqual(result["contract"]["target"]["address"],
                         "/ip4/172.28.99.3/tcp/32769")
        self.assertNotIn("engine_node_id", self.generated["validators"][1])
        self.assertEqual(result["contract"]["target"]["engine_node_id"],
                         self.run.manifest["validators"][1]["engine_node_id"])
        self.assertEqual(result["contract"]["context"]["network_hex"],
                         self.generated["network_id_hex"])
        self.assertEqual(result["contract"]["resources"],
                         self.topology["service_resources"])
        self.assertEqual(result["contract"]["helper"]["unit"],
                         "cec-bench-concurrent-public.service")
        self.assertIs(result["runtime"]["benchmark"], self.benchmark["sequential"])
        self.assertIs(result["runtime"]["source_authority"], self.authority)
        self.assertIs(result["runtime"]["holder"],
                      self.topology["holders"]["client"]["child"])
        self.assertIs(result["retained"]["client"], self.topology["client"])
        self.assertIs(result["helper_launch"], PublicLaunch.instances[0])
        self.assertFalse(result["helper_launch"].started)
        self.assertFalse(result["helper_launch"].closed)
        self.assertFalse((self.run.path / "validators/v003/transport-key.bin").exists())
        result["helper_launch"].close()

    def test_refuses_tcp_port_above_u16_before_creating_outputs(self):
        self.topology["routes"]["routes"][0]["listen"] = "172.28.99.3:65536"
        with self.assertRaisesRegex(I.Failure, "N02_ROUTE_TARGET"):
            self.build()
        self.assertEqual(PublicLaunch.instances, [])
        self.assertFalse((self.run.path / "evidence/native-n02/plan.json").exists())

    def test_controller_accepts_u16_boundary_and_rejects_next_port(self):
        self.topology["routes"]["routes"][0]["listen"] = "172.28.99.3:65535"
        result = self.build()
        try:
            invalid = copy.deepcopy(result["contract"])
            invalid["target"]["address"] = "/ip4/172.28.99.3/tcp/65536"
            with self.assertRaisesRegex(self.N.Failure, "N02_ISOLATED_TARGET"):
                self.N.validate_contract(invalid)
        finally:
            result["helper_launch"].close()

    def test_requires_exact_service_resource_equality(self):
        self.topology["service_resources"] = copy.deepcopy(
            self.topology["service_resources"])
        self.topology["service_resources"]["cpus"] = [0, 1]
        with self.assertRaisesRegex(I.Failure, "N02_TOPOLOGY_RESOURCE_MISMATCH"):
            self.build()
        self.assertEqual(PublicLaunch.instances, [])

    def test_refuses_open_ended_source_map_and_observer_relabel(self):
        self.authority["source_sha256"]["README.md"] = "ff" * 32
        with self.assertRaisesRegex(I.Failure, "N02_SOURCE_AUTHORITY_MAP"):
            self.build()
        del self.authority["source_sha256"]["README.md"]
        self.authority["helper_image"]["observer"]["sha256"] = I.N02_IMAGE_SHA256
        with self.assertRaisesRegex(I.Failure, "N02_HELPER_IMAGE_BINDING"):
            self.build()

    def test_refuses_route_or_descriptor_drift(self):
        self.topology["routes"]["routes"][0]["listen"] = "172.28.99.4:32769"
        with self.assertRaisesRegex(I.Failure, "N02_ROUTE_TARGET"):
            self.build()
        self.topology["routes"]["routes"][0]["listen"] = "172.28.99.3:32769"
        PublicLaunch.identities[(self.topology["net_fds"]["v001"], "net")] += 1
        with self.assertRaisesRegex(I.Failure, "N02_TOPOLOGY_NET_DESCRIPTOR"):
            self.build()

    def test_refuses_native_history_before_writing_plan(self):
        self.run.rows.append({"operator": "v000", "kind": "node"})
        with self.assertRaisesRegex(I.Failure, "N02_TOPOLOGY_FRESH_RUN"):
            self.build()
        self.assertFalse((self.run.path / "evidence/native-n02/plan.json").exists())

    def test_create_only_plan_cannot_be_reused(self):
        result = self.build()
        result["helper_launch"].close()
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(len(PublicLaunch.instances), 1)

    def test_post_launch_lease_failure_closes_launch(self):
        self.topology["held"].failure_call = 2
        with self.assertRaisesRegex(RuntimeError, "public lease failure"):
            self.build()
        self.assertEqual(len(PublicLaunch.instances), 1)
        self.assertTrue(PublicLaunch.instances[0].closed)

    def test_refuses_superseded_proof_generator_image_pin(self):
        self.assertEqual(
            I.N02_PROOF_IMAGE_SHA256,
            "7472188a4d8803afaa9f394db39495a2b7e5729f62f396cf89c17f5e9b793b2d",
        )
        self.authority["proof_generator_image"]["sha256"] = (
            "24e61231fde5995bbc551d789c1790b74813c3af8dbd7d1b5ec54907d20751e1"
        )
        with self.assertRaisesRegex(I.Failure, "N02_PROOF_IMAGE_BINDING"):
            self.build()
        self.assertEqual(PublicLaunch.instances, [])

    def test_primary_controller_and_sidecar_inputs_are_exactly_pinned(self):
        self.assertEqual(sha(CONTROLLER), CONTROLLER_SHA256)
        self.assertEqual(sha(SIDECAR), SIDECAR_SHA256)
        self.assertEqual(self.authority["helper_image"]["sha256"], I.N02_IMAGE_SHA256)
        self.assertNotEqual(self.authority["helper_image"]["observer"]["sha256"],
                            I.N02_IMAGE_SHA256)

    def test_uses_the_supported_namespace_launch_constructor(self):
        self.assertEqual(list(inspect.signature(E.NamespaceLaunch).parameters),
            ["net_fd", "user_fd", "argv", "executable_sha256", "service_cgroup"])
        result = self.build()
        self.assertEqual(result["helper_launch"].service_cgroup,
                         self.topology["service_cgroup"])
        self.assertEqual(result["helper_launch"].expected["argv"],
                         self.N.helper_argv(result["contract"]))
        result["helper_launch"].close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
