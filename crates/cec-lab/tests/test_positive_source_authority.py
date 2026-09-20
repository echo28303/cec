"""Public metadata/data-flow tests for the N02 positive source authority.

No namespace, native binary, credential, private state, or malformed-traffic
operation is performed here.  The coordinator path can be overridden with
CEC_POSITIVE_SOURCE_SCRIPT so an immutable review snapshot can be exercised.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = Path(os.environ.get(
    "CEC_POSITIVE_SOURCE_SCRIPT", ROOT / "scripts/ironwood-concurrent-namespace.py"
)).resolve(strict=True)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_coordinator():
    spec = importlib.util.spec_from_file_location("cec_positive_source_authority_tested", SCRIPT)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


K = load_coordinator()
# A review copy has a different basename.  Restore the production identity that
# the frozen bytes have when installed at their intended coordinator path.
K.SELF = ROOT / "scripts/ironwood-concurrent-namespace.py"


class PublicRuntime:
    """Finite filesystem-backed substitute for the coordinator's runtime API."""

    def __init__(self, repository, directory):
        self.REPO = repository
        self.DIRECTORY = directory
        self.SELF = types.SimpleNamespace(name="ironwood-native-namespace-smoke.py")
        self.PINS = {
            "cec-lab": "0" * 64,
            "cec-net-topology.py": "1" * 64,
            "cec-net-routing.py": "2" * 64,
            "cec-net-exec.py": "3" * 64,
            "cec-net-forwarder.py": "4" * 64,
        }
        extras = {name: "5" * 64 for name in K.PINS}
        extras[K.SELF.name] = "6" * 64
        self.CONTRACT = types.SimpleNamespace(extra_sources=extras)
        self.PLAN = None

    @staticmethod
    def sha(raw):
        return sha(raw)

    @staticmethod
    def hexdigest(value, size=64):
        if type(value) is not str or len(value) != size:
            return False
        return all(character in "0123456789abcdef" for character in value)

    @staticmethod
    def integer(value, low, high):
        return type(value) is int and low <= value <= high

    @staticmethod
    def encoded(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

    @staticmethod
    def parsed(raw, maximum):
        if type(raw) is not bytes or len(raw) > maximum:
            raise K.Refused("PUBLIC_JSON_BOUND")
        return json.loads(raw)

    @staticmethod
    def read(path, maximum, _follow=True):
        raw = Path(path).read_bytes()
        if len(raw) > maximum:
            raise K.Refused("PUBLIC_FILE_BOUND")
        return raw

    @staticmethod
    def new_file(path, raw, mode):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            view = memoryview(raw)
            while view:
                view = view[os.write(descriptor, view):]
        finally:
            os.close(descriptor)


class PositiveSourceAuthority(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        os.umask(0o077)
        local = ROOT / ".local"
        local.mkdir(mode=0o700, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(
            prefix="positive-source-authority-public-", dir=local
        )
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.repository = self.base / "repository"
        self.directory = self.base / "run"
        self.repository.mkdir(mode=0o700)
        self.directory.mkdir(mode=0o700)
        self.runtime = PublicRuntime(self.repository, self.directory)
        K.S = self.runtime
        K.B = types.SimpleNamespace(GNU_TIME_SHA="9" * 64)
        K.POSITIVE_AUTHORITY_SHA256 = None
        self.script_raw = SCRIPT.read_bytes()

        names = K.positive_source_paths()
        self.assertEqual(len(names), 24, "fixture must exercise the exact public census")
        self.source_raw = {}
        for relative in names:
            if relative == "scripts/ironwood-concurrent-namespace.py":
                raw = self.script_raw
            elif relative == K.POSITIVE_CONTROLLER:
                raw = b"from pathlib import Path\nCONTROLLER_ROOT = Path(__file__).resolve().parents[3]\n"
            elif relative == K.POSITIVE_ADAPTER:
                raw = b"from pathlib import Path\nROOT = Path(__file__).resolve().parents[3]\n"
            elif relative == K.POSITIVE_BUILDER:
                raw = b"BUILDER_ROOT = __file__\n"
            else:
                path = ROOT / relative
                self.assertTrue(path.is_file(), relative)
                raw = path.read_bytes()
            self.source_raw[relative] = raw
            path = self.repository / relative
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_bytes(raw)
            path.chmod(0o600)

        selected = {name: sha(raw) for name, raw in self.source_raw.items()}
        self.runtime.PINS = {
            name: selected["scripts/" + name] for name in self.runtime.PINS
        }
        self.runtime.CONTRACT = types.SimpleNamespace(extra_sources={
            **{name: selected["scripts/" + name] for name in K.PINS},
            K.SELF.name: selected["scripts/" + K.SELF.name],
        })
        self.assertEqual(selected["scripts/" + self.runtime.SELF.name], K.BASE_SHA)

        self.archive = self.base / "qualified-source.tar"
        self.archive.write_bytes(b"public pinned source archive fixture\n")
        self.archive.chmod(0o600)
        self.run_path = self.repository / ".local/runs/ironwood-n4-cec-n02-01"
        self.plan = {"input": {
            "mode": "cec", "run": str(self.run_path), "run_id": "a" * 32,
            "manifest_sha256": "b" * 64,
        }}
        self.authority, self.sequential = self.make_authority(selected)
        self.plan["input"]["build_freeze"] = copy.deepcopy(self.authority["build"])
        self.runtime.PLAN = self.plan

    def put_json(self, name, value):
        path = self.base / name
        raw = self.runtime.encoded(value)
        path.write_bytes(raw)
        path.chmod(0o600)
        return {"path": str(path), "sha256": sha(raw)}

    def make_authority(self, selected):
        source_commit = "c" * 40
        full = {**selected, "README.md": "d" * 64}
        driver = self.put_json("driver.json", {
            "git_head": source_commit, "source_sha256": full,
        })
        network = self.put_json("network.json", {
            "source_sha256": full,
            "binaries": {"helper": {"path": "/public/observed-helper", "sha256": "e" * 64}},
        })
        build_value = {
            "source_commit": source_commit, "source_files": full,
            "source_archive": str(self.archive), "source_archive_sha256": sha(self.archive.read_bytes()),
        }
        build = self.put_json("build.json", build_value)
        binary = {"path": str(self.run_path / "bin/n02_malformed_pressure"), "sha256": "f" * 64}
        sidecar = self.put_json("helper-sidecar.json", {
            "schema": "cec-n02-helper-runtime-image-v1", "state": "REVIEWED_LOCAL_BUILD",
            "source_commit": source_commit,
            "helper_source_sha256": selected[K.POSITIVE_HELPER_SOURCE],
            "binary": binary, "build_freeze": build, "network_freeze": network,
            "compile_source_commit": "0" * 40,
            "compile_helper_source_sha256": selected[K.POSITIVE_HELPER_SOURCE],
            "compile_evidence": self.put_json("compile.json", {"scope": "public fixture"}),
        })
        authority = {
            "schema": K.POSITIVE_AUTHORITY_SCHEMA, "source_commit": source_commit,
            "build": build,
            "source_archive": {"path": str(self.archive), "sha256": sha(self.archive.read_bytes())},
            "network": network, "driver": driver, "source_sha256": selected,
            "helper_image": {
                "role": "n02_test_only_malformed_pressure", **binary,
                "sidecar": sidecar,
                "observer": {"path": "/public/observed-helper", "sha256": "e" * 64},
            },
        }
        sequential = self.sequential_value(driver, network)
        return authority, sequential

    def sequential_value(self, driver, network):
        absolute = str(self.base / "ordinary-public-reference.json")
        return {
            "schema": "cec-ironwood-sequential-namespace-benchmark-v1",
            "execution": "sequential", "name": "public-sequential", "kind": "real_wallet",
            "run_id": self.plan["input"]["run_id"],
            "manifest_sha256": self.plan["input"]["manifest_sha256"],
            "workload": absolute, "workload_sha256": "1" * 64,
            "driver": absolute, "driver_sha256": "2" * 64,
            "driver_freeze": driver["path"], "driver_freeze_sha256": driver["sha256"],
            "network_freeze": network["path"], "network_freeze_sha256": network["sha256"],
            "cgroup_io_mode": "unavailable",
            "time_image": {
                "path": str(self.repository / ".local/tools/time"),
                "sha256": K.B.GNU_TIME_SHA, "bytes": 4096,
            },
        }

    def benchmark_value(self):
        return {
            "schema": K.POSITIVE_SCHEMA,
            "sequential": copy.deepcopy(self.sequential),
            "n02": {
                "schema": "cec-ironwood-n02-positive-config-v1",
                "output_name": "native-n02-positive-public",
                "limits": {}, "resources": {},
            },
            "source_authority": copy.deepcopy(self.authority),
        }

    def expect_refused(self, code, function, *args, **kwargs):
        with self.assertRaisesRegex(K.Refused, "^" + code + "$"):
            function(*args, **kwargs)

    def test_external_equal_full_maps_and_archive_bind_exact_24_selected_paths(self):
        selected = self.authority["source_sha256"]
        expected = {
            *("scripts/" + name for name in {
                *self.runtime.PINS, *K.PINS, K.SELF.name, self.runtime.SELF.name,
            }),
            K.POSITIVE_CONTROLLER, K.POSITIVE_ADAPTER, K.POSITIVE_BUILDER,
            K.POSITIVE_HELPER_SOURCE,
        }
        self.assertEqual(K.positive_source_paths(), expected)
        self.assertEqual(len(selected), 24)
        self.assertIs(K.positive_authority(self.authority, self.plan, self.sequential), self.authority)
        external = [json.loads(Path(self.authority[name]["path"]).read_bytes())
                    for name in ("build", "driver", "network")]
        self.assertEqual(external[0]["source_files"], external[1]["source_sha256"])
        self.assertEqual(external[0]["source_files"], external[2]["source_sha256"])
        self.assertEqual(self.authority["source_archive"], {
            "path": external[0]["source_archive"], "sha256": external[0]["source_archive_sha256"],
        })

    def test_coordinator_has_no_reverse_embedded_adapter_digest(self):
        adapter_digest = self.authority["source_sha256"][K.POSITIVE_ADAPTER]
        self.assertIn(K.POSITIVE_ADAPTER.encode(), self.script_raw)
        self.assertNotIn(adapter_digest.encode(), self.script_raw)

    def test_dedicated_benchmark_rejects_other_mode_and_altered_references(self):
        value = self.benchmark_value()
        self.assertEqual(K.positive_benchmark(self.runtime.encoded(value), self.plan), value)

        wrong_mode = copy.deepcopy(self.plan)
        wrong_mode["input"]["mode"] = "consensus"
        self.expect_refused("POSITIVE_BENCHMARK_FIELDS", K.positive_benchmark,
                            self.runtime.encoded(value), wrong_mode)

        changed = copy.deepcopy(value)
        changed["sequential"]["network_freeze"] = str(self.base / "other-network.json")
        changed["sequential"]["network_freeze_sha256"] = "7" * 64
        self.expect_refused("POSITIVE_AUTHORITY_CONTEXT", K.positive_benchmark,
                            self.runtime.encoded(changed), self.plan)

    def test_retained_nested_tree_preserves_adapter_module_root(self):
        value = {"source_authority": self.authority, "sequential": self.sequential}
        loaded = K.retain_positive_sources(value, create=True)
        source_root = self.directory / "positive-source-root"
        retained = {str(path.relative_to(source_root)) for path in source_root.rglob("*") if path.is_file()}
        self.assertEqual(retained, set(self.authority["source_sha256"]))
        expected_adapter = source_root / K.POSITIVE_ADAPTER
        self.assertEqual(Path(loaded["adapter"].__file__), expected_adapter)
        self.assertEqual(loaded["adapter"].ROOT, source_root)
        self.assertEqual(K.POSITIVE_AUTHORITY_SHA256, sha(self.runtime.encoded(self.authority)))

    def test_missing_changed_incomplete_sources_and_unreviewed_sidecar_precede_import(self):
        incomplete = copy.deepcopy(self.authority)
        incomplete["source_sha256"].pop(K.POSITIVE_BUILDER)
        with patch.object(K.importlib.util, "spec_from_file_location") as importer:
            self.expect_refused("POSITIVE_SELECTED_SOURCE_JOIN", K.positive_authority,
                                incomplete, self.plan, self.sequential)
            importer.assert_not_called()

        unreviewed = copy.deepcopy(self.authority)
        sidecar_path = Path(unreviewed["helper_image"]["sidecar"]["path"])
        sidecar = json.loads(sidecar_path.read_bytes())
        sidecar["state"] = "UNREVIEWED"
        sidecar_path.write_bytes(self.runtime.encoded(sidecar))
        unreviewed["helper_image"]["sidecar"]["sha256"] = sha(sidecar_path.read_bytes())
        with patch.object(K.importlib.util, "spec_from_file_location") as importer:
            self.expect_refused("POSITIVE_HELPER_SIDECAR_UNQUALIFIED", K.retain_positive_sources,
                                {"source_authority": unreviewed, "sequential": self.sequential},
                                create=True)
            importer.assert_not_called()

        # Restore the qualified sidecar before source-tree refusal checks.
        qualified = copy.deepcopy(sidecar)
        qualified["state"] = "REVIEWED_LOCAL_BUILD"
        sidecar_path.write_bytes(self.runtime.encoded(qualified))
        self.authority["helper_image"]["sidecar"]["sha256"] = sha(sidecar_path.read_bytes())

        missing = self.repository / K.POSITIVE_HELPER_SOURCE
        missing.unlink()
        with patch.object(K.importlib.util, "spec_from_file_location") as importer:
            with self.assertRaises(FileNotFoundError):
                K.retain_positive_sources(
                    {"source_authority": self.authority, "sequential": self.sequential}, create=True
                )
            importer.assert_not_called()

    def test_changed_source_and_reference_are_refused_before_import(self):
        reference = copy.deepcopy(self.authority["build"])
        Path(reference["path"]).write_bytes(b"changed public build descriptor\n")
        self.expect_refused("POSITIVE_REFERENCE_CHANGED", K.positive_reference, reference)

        # Rebuild a fully valid authority before testing a changed selected source.
        self.authority, self.sequential = self.make_authority(self.authority["source_sha256"])
        self.plan["input"]["build_freeze"] = copy.deepcopy(self.authority["build"])
        changed = self.repository / K.POSITIVE_HELPER_SOURCE
        changed.write_bytes(changed.read_bytes() + b"\npublic change\n")
        with patch.object(K.importlib.util, "spec_from_file_location") as importer:
            self.expect_refused("SOURCE_PIN", K.retain_positive_sources,
                                {"source_authority": self.authority, "sequential": self.sequential},
                                create=True)
            importer.assert_not_called()

        missing_reference = {"path": str(self.base / "missing.json"), "sha256": "8" * 64}
        with patch.object(K.importlib.util, "spec_from_file_location") as importer:
            with self.assertRaises(FileNotFoundError):
                K.positive_reference(missing_reference)
            importer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
