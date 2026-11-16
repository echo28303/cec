"""Disposable admission/lifecycle checks of actual cec-lab methods; no retained runtime.

AST loading avoids cec-lab's unrelated top-level Git/support discovery. Admission
checks use disposable artifact-store adapters; lifecycle checks launch fresh
children and exercise the maintained process publication and cleanup methods.
"""
import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
import uuid
from unittest import mock


DRIVER = Path(__file__).resolve().with_name("cec-lab")
# Complete current compiled-profile query shape; values are disposable public
# fixture identities, while driver/artifact/context refusals remain exercised.
LOCAL_PROFILE_IDENTITIES = {name: "a" * 64 for name in (
    "dpos_p3_local_profile_hex", "dpos_p5_local_profile_hex", "dpos_p6_local_profile_hex",
    "dpos_p7_local_profile_hex", "dpos_p9_local_profile_hex", "dpos_p10_local_profile_hex",
    "dpos_p11_local_profile_hex", "nam_s10_local_profile_hex", "nam_s12_local_profile_hex",
    "nam_s12_service_capacity_hex", "dpos_s06_local_profile_hex", "swaps_s04_local_profile_hex", "swaps_s05_local_profile_hex", "swaps_s06_local_profile_hex",
)}
SUPPORT = Path(subprocess.check_output(
    ["git", "-C", str(DRIVER.parent.parent), "rev-parse", "--path-format=absolute", "--git-common-dir"],
    text=True,
).strip()).parent.parent / "cec-support"
RENEWED_SELECTION = "native-runtime-rescue-renewed-01.json"
RENEWED_REVIEW = "runtime-selection-review-renewed-01.json"
RENEWED_SELECTION02 = "native-runtime-rescue-renewed-02.json"
RENEWED_REVIEW02 = "runtime-selection-review-renewed-02.json"
RENEWED_SELECTION03 = "native-runtime-rescue-renewed-03.json"
RENEWED_REVIEW03 = "runtime-selection-review-renewed-03.json"
RETAINED_SELECTION = "native-runtime-rescue-renewed-04.json"
RETAINED_REVIEW = "runtime-selection-review-renewed-04.json"
RETAINED_SUCCESSOR_SELECTION = "native-runtime-rescue-renewed-05.json"
RETAINED_SUCCESSOR_REVIEW = "runtime-selection-review-renewed-05.json"


def subject_code():
    tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
    names = {"LabError", "require", "digest", "pairs", "read_json", "private"}
    body = [node for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
    assert {node.name for node in body} == names
    run = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Run")
    methods = [node for node in run.body if isinstance(node, ast.FunctionDef) and node.name in {
        "_select_s23_executables", "checked_s23_authority_validator", "require_s23_runtime_authority"}]
    assert len(methods) == 3
    body.append(ast.ClassDef(name="Run", bases=[], keywords=[], body=methods, decorator_list=[]))
    return compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])), str(DRIVER), "exec")


SUBJECT = subject_code()


def lifecycle_subject_code():
    tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
    names = {"LabError", "require", "encoded", "write_new", "atomic_json"}
    body = [node for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
    assert {node.name for node in body} == names
    run = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Run")
    methods = [node for node in run.body if isinstance(node, ast.FunctionDef)
               and node.name in {"check_process", "terminate", "spawn", "save_processes", "latest"}]
    assert len(methods) == 5
    body.append(ast.ClassDef(name="Run", bases=[], keywords=[], body=methods, decorator_list=[]))
    return compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])), str(DRIVER), "exec")


LIFECYCLE_SUBJECT = lifecycle_subject_code()


def node_selection_subject_code(*, controller_fixture=False):
    tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
    names = {"LabError", "require", "digest", "pairs", "private", "s28_node_selection_json",
             "validate_profile_identity", "reference_profile_identity", "profile_artifact_hashes",
             "profile_file", "require_generated_profile", "read_json", "immutable_file", "encoded",
             "s08_checked_execution_image", "s08_execution_image"}
    constants = {"MAX_LOCAL_PLAN", "MAX_PROFILE_FILE", "ACTIVE_PROFILE_NAME", "PROFILE_FILES"}
    body = [node for node in tree.body
            if ((isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names)
                or (isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
                    and target.id in constants for target in node.targets)))]
    assert {node.name for node in body if isinstance(node, (ast.FunctionDef, ast.ClassDef))} == names
    run = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Run")
    names = {"_select_s28_node", "_prepare_s28_node", "binary", "binary_sha256",
             "require_profile_artifacts", "require_active_profile"}
    if controller_fixture:
        names.add("_check_nam_supply_controller")
    methods = [node for node in run.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in methods} == names
    if controller_fixture:
        # Check the maintained physical-root pin, then map only that address
        # into a disposable tree. No retained DPoS path is opened or modified.
        check = next(node for node in methods if node.name == "_check_nam_supply_controller")
        roots = [node for node in ast.walk(check) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "Path"
                 and len(node.args) == 1 and isinstance(node.args[0], ast.Constant)
                 and node.args[0].value == "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source"]
        assert len(roots) == 1
        roots[0].args[0] = ast.Name(id="DPOS_CONTROLLER_TEST_ROOT", ctx=ast.Load())
        for node in ast.walk(check):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "Path" and len(node.args) == 1
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source"):
                node.args[0] = ast.Name(id="S18_CONTROLLER_TEST_ROOT", ctx=ast.Load())
    body.append(ast.ClassDef(name="Run", bases=[], keywords=[], body=methods, decorator_list=[]))
    return compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])), str(DRIVER), "exec")


NODE_SELECTION_SUBJECT = node_selection_subject_code()
CONTROLLER_SUBJECT = node_selection_subject_code(controller_fixture=True)


class S28NodeSelectionTests(unittest.TestCase):
    """Actual selector/materialization over disposable public-source fixtures."""
    def write(self, path, value):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        path.chmod(0o600)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-lab-node-selection-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.root, self.support = base / "cec", base / "cec-support"
        self.control = self.root / ".local/CEC-PNDR/S28/retained-finish-01"
        self.run_path = self.root / ".local/CEC-PNDR/S28/run-04/lab"
        (self.run_path / "bin").mkdir(mode=0o700, parents=True)
        self.control.mkdir(mode=0o700, parents=True)
        scope = {"__file__": str(self.root / "scripts/cec-lab"), "Path": Path,
                 "ROOT": self.root, "SUPPORT": self.support, "os": os,
                 "stat": stat, "re": re, "json": json, "hashlib": hashlib,
                 "subprocess": subprocess, "time": time, "sys": sys}
        exec(NODE_SELECTION_SUBJECT, scope)
        self.scope = scope
        self.subject = types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.run.manifest_hash = "1" * 64
        self.run.runtime_selection = None
        self.run._runtime_binaries = {}
        self.run._s28_node_selection = None
        self.run.check_process = lambda row: False
        self.run.manifest = {"binaries": {role: {"file": "bin/original-" + role,
            "sha256": hashlib.sha256(role.encode()).hexdigest()}
            for role in ("node", "engine", "engine_guard", "generator", "helper", "wallet", "driver")}}
        self.original_manifest = copy.deepcopy(self.run.manifest)
        for role in self.run.manifest["binaries"]:
            self.write(self.run_path / self.run.manifest["binaries"][role]["file"], role.encode())
        self.sources = {}
        for name in ("C/scripts/cec-lab", "C/scripts/cec_artifacts.py", "C/crates/cec-node/src/runtime.rs",
                     "C/crates/cec-api/src/http.rs", "S/programs/CEC-PNDR/conformance/s28/run.py"):
            path = (self.root if name.startswith("C/") else self.support) / name[2:]
            self.write(path, DRIVER.read_bytes() if name == "C/scripts/cec-lab" else name.encode())
            self.sources[name] = self.subject.digest(path)
        self.store_root = base / "objects"
        self.store_root.mkdir(mode=0o700)
        self.roles = {}
        for role, raw in (("node", b"disposable inert node"), ("native_launcher", DRIVER.read_bytes())):
            pin = hashlib.sha256(raw).hexdigest()
            path = self.store_root / pin
            self.write(path, raw)
            path.chmod(0o400)
            self.roles[role] = {"path": str(path), "sha256": pin, "bytes": len(raw)}
        self.build_id = "2" * 64
        self.build = {"roles": {role: {"sha256": row["sha256"], "bytes": row["bytes"]}
                      for role, row in self.roles.items()},
                      "provenance": {"source_expected": self.sources.copy(),
                                     "features": ["pndr-local-network-candidate"]}}
        self.materialized = []

        def select(build_id):
            self.assertEqual(build_id, self.build_id)
            return build_id, self.build

        def verify(pin, size):
            path = self.store_root / pin
            self.assertEqual(path.stat().st_size, size)
            self.assertEqual(self.subject.digest(path), pin)
            return path

        def materialize(pin, path, size):
            os.link(verify(pin, size), path)
            self.materialized.append(path)
            return path

        scope["s28_node_artifact_store"] = lambda root: types.SimpleNamespace(
            root=self.store_root, select=select, verify=verify, materialize=materialize)
        self.path = self.control / "node-selection-01.json"
        self.review_path = self.control / "node-selection-review-01.json"
        self.review = {"status": "ACCEPT", "run": str(self.run_path),
                       "original_manifest_sha256": self.run.manifest_hash, "build_id": self.build_id,
                       "source_expected": self.sources.copy(),
                       "selected_roles": {role: row["sha256"] for role, row in self.roles.items()}}
        self.value = {"schema": "cec-pndr-s28-node-selection-v1", "run": str(self.run_path),
                      "original_manifest_sha256": self.run.manifest_hash,
                      "artifact_store": str(self.store_root), "build_id": self.build_id,
                      "roles": copy.deepcopy(self.roles), "source_expected": self.sources.copy(),
                      "review": {"path": str(self.review_path), "sha256": "0" * 64}}

    def select(self):
        self.write(self.review_path, self.review)
        self.value["review"]["sha256"] = self.subject.digest(self.review_path)
        self.write(self.path, self.value)
        self.run._select_s28_node(self.path, self.subject.digest(self.path))

    def profile_fixture(self):
        """Current public NAM bindings; only the compiled query subprocess is replaced."""
        cargo = b"disposable Cargo lock"
        for name, value in (("nam-parameters.bin", b"disposable public NAM parameters"),
                            ("nam-verifier.bin", b"disposable public NAM verifier"),
                            ("Cargo.lock", cargo)):
            self.write(self.root / ("Cargo.lock" if name == "Cargo.lock" else "artifacts/" + name), value)
            self.write(self.run_path / "profile" / name, value)
        profile_hex, config_hex = "4" * 64, "6" * 64
        genesis_hex, policy_hex, descriptor_hex = "7" * 64, "8" * 64, "9" * 64
        expected = self.scope["profile_artifact_hashes"](self.root / "artifacts", self.root / "Cargo.lock")
        original_driver = self.run.manifest["binaries"]["driver"]["sha256"]
        identity = {"schema": "cec-lab-profile-identity-v1", "profile_name": self.scope["ACTIVE_PROFILE_NAME"],
                    "profile_id_hex": profile_hex, "artifact_sha256": expected,
                    "driver_sha256": original_driver, "dpos_i5_local_profile_hex": "a" * 64,
                    **LOCAL_PROFILE_IDENTITIES}
        self.write(self.run_path / "generated-public.json", {"pndr_local_authorization": True,
            "profile_id_hex": profile_hex, "config_hash_hex": config_hex,
            "genesis_artifact_hex": genesis_hex, "resource_policy_id_hex": policy_hex,
            "descriptor_id_hex": descriptor_hex})
        self.write(self.run_path / "network-descriptor.json", {
            "schema_version": "cec-network-nam-v1", "profile_id": profile_hex,
            "genesis_artifact": genesis_hex})
        self.write(self.run_path / "profile/initialization-trust.json", {
            "proof": profile_hex, "genesis_artifact": genesis_hex,
            "policy": policy_hex, "descriptor": descriptor_hex})
        self.write(self.run_path / "nam-genesis.bin", b"disposable public NAM genesis")
        self.write(self.run_path / "normalized-plan.json", {"pndr_local_authorization": True})
        self.write(self.run_path / "app-state.json", {
            "schema_version": "cec-engine-app-state-nam-v1",
            "network_descriptor_hex": (self.run_path / "network-descriptor.json").read_bytes().hex(),
            "nam_genesis_hex": (self.run_path / "nam-genesis.bin").read_bytes().hex()})
        self.write(self.run_path / "pndr-local-authorization.json", b"retained local authorization")
        self.run.manifest.update(driver_sha256=original_driver, profile_id_hex=profile_hex,
            config_hash_hex=config_hex, pndr_local_authorization="pndr-local-authorization.json",
            immutable_files_sha256={**{"profile/" + name: pin for name, pin in expected.items()},
                "pndr-local-authorization.json": self.subject.digest(self.run_path / "pndr-local-authorization.json")})
        return identity, expected

    def test_retained_profile_query_uses_original_driver_and_ordinary_default_stays_strict(self):
        self.select()
        identity, expected = self.profile_fixture()
        result = subprocess.CompletedProcess([], 0, json.dumps(identity).encode(), b"")
        # Exercises actual reference_profile_identity (including its global
        # validator) and actual Run.require_active_profile, not just the pinner.
        with mock.patch.object(subprocess, "run", return_value=result) as query:
            self.run.require_active_profile()
            self.assertEqual(query.call_args.args[0],
                [self.run.binary("generator"), "__profile_identity"])
            self.assertEqual(query.call_args.kwargs["timeout"], 30)
            self.run._s28_node_selection = None
            del self.run._compiled_profile_identity
            with self.assertRaisesRegex(self.subject.LabError, "REFERENCE_PROFILE_IDENTITY_MISMATCH"):
                self.run.require_active_profile()
        with self.assertRaisesRegex(self.subject.LabError, "REFERENCE_PROFILE_IDENTITY_MISMATCH"):
            self.scope["validate_profile_identity"](identity, expected)
        self.scope["validate_profile_identity"](identity, expected,
            expected_driver_sha256=self.run.manifest["driver_sha256"])
        # Ordinary admission still succeeds only against its executing driver.
        current = self.roles["native_launcher"]["sha256"]
        self.write(self.run_path / "bin/original-driver", DRIVER.read_bytes())
        self.run.manifest["binaries"]["driver"]["sha256"] = current
        self.run.manifest["driver_sha256"] = current
        identity["driver_sha256"] = current
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, json.dumps(identity).encode(), b"")):
            self.run.require_active_profile()

    def test_retained_profile_query_refuses_original_driver_profile_and_config_changes(self):
        self.select()
        identity, _ = self.profile_fixture()
        original = self.run_path / "bin/original-driver"
        self.write(original, b"changed retained driver")
        with mock.patch.object(subprocess, "run") as query:
            with self.assertRaisesRegex(self.subject.LabError, "S28_NODE_ORIGINAL_DRIVER_PIN"):
                self.run.require_active_profile()
            query.assert_not_called()
        self.write(original, b"driver")
        changed = {**identity, "driver_sha256": self.roles["native_launcher"]["sha256"]}
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, json.dumps(changed).encode(), b"")):
            with self.assertRaisesRegex(self.subject.LabError, "REFERENCE_PROFILE_IDENTITY_MISMATCH"):
                self.run.require_active_profile()
        self.run.manifest["config_hash_hex"] = "9" * 64
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, json.dumps(identity).encode(), b"")):
            with self.assertRaisesRegex(self.subject.LabError, "RUN_ACTIVE_PROFILE_IDENTITY_MISMATCH"):
                self.run.require_active_profile()

    def test_node_only_selection_materializes_once_and_preserves_original_roles(self):
        self.select()
        self.run._prepare_s28_node([])
        target = self.run_path / "bin" / ("cec-node-retained-" + self.roles["node"]["sha256"])
        self.assertEqual(self.run.binary("node"), str(target))
        self.assertEqual(self.run.binary_sha256("node"), self.roles["node"]["sha256"])
        self.run._prepare_s28_node([])
        self.assertEqual(self.materialized, [target])
        self.assertEqual(self.run.manifest, self.original_manifest)
        self.assertEqual(self.run._runtime_binaries, {})
        self.assertIsNone(self.run.runtime_selection)
        for role in set(self.original_manifest["binaries"]) - {"node"}:
            self.assertEqual(self.run.binary(role), str(self.run_path / "bin" / ("original-" + role)))
            self.assertEqual(self.run.binary_sha256(role), self.original_manifest["binaries"][role]["sha256"])
        self.assertEqual((self.run_path / "bin/original-node").read_bytes(), b"node")

    def test_scope_review_role_object_and_source_mismatches_refuse(self):
        controls = (
            ("scope", lambda: setattr(self.run, "path", self.run_path.parent.parent / "run-03/lab")),
            ("manifest", lambda: self.value.update(original_manifest_sha256="3" * 64)),
            ("review", lambda: self.review.update(status="REJECT")),
            ("role", lambda: self.value["roles"]["node"].update(path=self.roles["native_launcher"]["path"])),
            ("source", lambda: self.write(self.root / "crates/cec-api/src/http.rs", b"changed")),
            ("escape", lambda: self.value["source_expected"].update({"C/crates/cec-node/../../.local/value": "4" * 64})),
            ("launcher", lambda: self.scope.update(__file__=str(self.root / "scripts/cec_artifacts.py"))),
            ("build", lambda: self.build["provenance"].update(features=[])),
        )
        for label, mutate in controls:
            with self.subTest(label=label):
                self.setUp()
                mutate()
                with self.assertRaises(self.subject.LabError):
                    self.select()
                self.assertIsNone(self.run._s28_node_selection)
                self.assertFalse(self.materialized)

    def test_selection_pin_private_file_and_symlink_refuse(self):
        self.select()
        pin = self.subject.digest(self.path)
        with self.assertRaisesRegex(self.subject.LabError, "S28_NODE_SELECTION_PIN"):
            self.run._select_s28_node(self.path, "9" * 64)
        self.path.chmod(0o644)
        with self.assertRaisesRegex(self.subject.LabError, "S28_NODE_SELECTION_PRIVATE_FILE"):
            self.run._select_s28_node(self.path, pin)
        self.path.chmod(0o600)
        actual = self.path.with_name("saved-selection.json")
        self.path.rename(actual)
        self.path.symlink_to(actual)
        with self.assertRaisesRegex(self.subject.LabError, "S28_NODE_SELECTION_PATH"):
            self.run._select_s28_node(self.path, pin)

    def test_live_process_changed_source_or_materialized_object_blocks_launch(self):
        self.select()
        self.run.check_process = lambda row: True
        with self.assertRaisesRegex(self.subject.LabError, "S28_NODE_SELECTION_REQUIRES_STOPPED_RUN"):
            self.run._prepare_s28_node([{}])
        self.assertFalse(self.materialized)
        self.run.check_process = lambda row: False
        self.run._prepare_s28_node([])
        target = Path(self.run.binary("node"))
        target.unlink()
        self.write(target, b"different executable")
        with self.assertRaisesRegex(self.subject.LabError, "S28_NODE_MATERIALIZED_PIN"):
            self.run._prepare_s28_node([])
        target.unlink()
        self.write(self.root / "crates/cec-api/src/http.rs", b"late source change")
        with self.assertRaisesRegex(self.subject.LabError, "S28_NODE_SOURCE_CHANGED"):
            self.run._prepare_s28_node([])
        self.assertFalse(target.exists())


class ReviewedControllerBindingTests(unittest.TestCase):
    """Current controller bytes may query only the exact retained profile."""
    write = S28NodeSelectionTests.write

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-lab-controller-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.configure()

    def profile_fixture(self):
        for name in self.scope["PROFILE_FILES"]:
            value = ("disposable public "+name).encode()
            self.write(self.root / (name if name == "Cargo.lock" else "artifacts/"+name), value)
            self.write(self.run_path / "profile" / name, value)
        expected = self.scope["profile_artifact_hashes"](self.root / "artifacts", self.root / "Cargo.lock")
        proof, local, genesis, policy, descriptor, config = (str(i)*64 for i in range(1, 7))
        plan = {"pndr_local_authorization": True}
        network = {"schema_version": "cec-network-nam-v1", "profile_id": proof,
                   "genesis_artifact": genesis}
        if self.run._dpos_i5:
            plan["dpos_i5"] = {"local_profile_hex": local}
            network.update(schema_version="cec-network-dpos-i5-local-v1", staking=plan["dpos_i5"])
        self.write(self.run_path / "normalized-plan.json", plan)
        self.write(self.run_path / "network-descriptor.json", network)
        self.write(self.run_path / "nam-genesis.bin", b"disposable public NAM genesis")
        self.write(self.run_path / "app-state.json", {"schema_version": "cec-engine-app-state-nam-v1",
            "network_descriptor_hex": (self.run_path / "network-descriptor.json").read_bytes().hex(),
            "nam_genesis_hex": (self.run_path / "nam-genesis.bin").read_bytes().hex()})
        self.write(self.run_path / "profile/initialization-trust.json", {"proof": proof,
            "genesis_artifact": genesis, "policy": policy, "descriptor": descriptor})
        self.write(self.run_path / "generated-public.json", {"profile_id_hex": proof,
            "config_hash_hex": config, "genesis_artifact_hex": genesis, "resource_policy_id_hex": policy,
            "descriptor_id_hex": descriptor, "pndr_local_authorization": True, "dpos_i5": self.run._dpos_i5})
        self.write(self.run_path / "pndr-local-authorization.json", b"disposable local authorization")
        original_driver = self.run.manifest["binaries"]["driver"]["sha256"]
        self.run.manifest.update(driver_sha256=original_driver, profile_id_hex=proof,
            config_hash_hex=config, pndr_local_authorization="pndr-local-authorization.json",
            immutable_files_sha256={**{"profile/"+name: pin for name, pin in expected.items()},
                "pndr-local-authorization.json": self.subject.digest(self.run_path / "pndr-local-authorization.json")})
        return {"schema": "cec-lab-profile-identity-v1", "profile_name": self.scope["ACTIVE_PROFILE_NAME"],
                "profile_id_hex": proof, "artifact_sha256": expected, "driver_sha256": original_driver,
                "dpos_i5_local_profile_hex": local, **LOCAL_PROFILE_IDENTITIES}, expected

    def configure(self, *, nam=False, s18=False):
        self.root = self.base / ("s18" if s18 else "nam" if nam else "dpos")
        relative = (".local/CEC-SWAPS/S18-P2/r3/native" if s18 else
                    ".local/CEC-NAM/S08/integration-run-02/native" if nam
                    else ".local/CEC-DPoS/S04-I5/run-r3-01/native")
        self.run_path = self.root / relative
        (self.run_path / "bin").mkdir(mode=0o700, parents=True)
        scope = {"__file__": str(self.root / "scripts/cec-lab"), "ROOT": self.root,
                 "DPOS_CONTROLLER_TEST_ROOT": self.base / "dpos",
                 "S18_CONTROLLER_TEST_ROOT": self.base / "s18",
                 "SWAPS_S18_STANDING_AUTHORITY_SHA256": "6e7df53d7747be8727140c2744d63e66145d8c4bfc2fd63c10ae45ad12089b82",
                 "NAM_SUPPLY_SOURCE_ROOT": self.base / "nam",
                 "NAM_SUPPLY_ARTIFACT_STORE": self.base / "store",
                 "Path": Path, "os": os, "stat": stat, "re": re, "json": json,
                 "hashlib": hashlib, "subprocess": subprocess, "time": time, "sys": sys}
        exec(CONTROLLER_SUBJECT, scope)
        self.scope = scope
        self.subject = types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.run.runtime_selection = self.run._s28_node_selection = self.run._context = None
        self.run._runtime_binaries = {}
        self.run._dpos_i5 = not nam and not s18
        self.run._swaps_s18 = s18
        self.run.manifest = {"run_id": "disposable-controller", "binaries": {
            role: {"file": "bin/original-"+role, "sha256": hashlib.sha256(role.encode()).hexdigest()}
            for role in ("generator", "driver")}}
        for role, row in self.run.manifest["binaries"].items():
            self.write(self.run_path / row["file"], role.encode())
        self.source = self.root / "scripts/cec-lab"
        self.controller_bytes = DRIVER.read_bytes()
        self.write(self.source, self.controller_bytes)
        self.identity, self.expected = self.profile_fixture()
        self.write(self.run_path / "manifest.json", self.run.manifest)
        self.run.manifest_hash = self.subject.digest(self.run_path / "manifest.json")
        self.write(self.run_path.parent / "runtime.json", {"original_runtime": "disposable"})
        pin = self.subject.digest(self.source)
        self.artifact = self.base / "store/objects/sha256" / pin
        if not self.artifact.exists():
            self.write(self.artifact, self.controller_bytes)
        self.assertEqual(self.artifact.read_bytes(), self.controller_bytes)
        self.artifact.chmod(0o400)
        self.build = {"schema": "cec-artifact-build-v1",
            "roles": {"controller": {"sha256": pin, "bytes": len(self.controller_bytes)}},
            "provenance": {"native_manifest_sha256": self.run.manifest_hash,
                "run_id": self.run.manifest["run_id"],
                "original_generator_sha256": self.run.manifest["binaries"]["generator"]["sha256"],
                "original_driver_sha256": self.run.manifest["binaries"]["driver"]["sha256"],
                "original_runtime_sha256": self.subject.digest(self.run_path.parent / "runtime.json")}}
        if s18:
            self.build['provenance']['standing_authority_sha256'] = scope['SWAPS_S18_STANDING_AUTHORITY_SHA256']
        self.bind()

    def bind(self):
        image = (json.dumps(self.build, sort_keys=True, separators=(",", ":"))+"\n").encode()
        self.build_id = hashlib.sha256(image).hexdigest()
        self.run._nam_supply_controller = self.build_id, copy.deepcopy(self.build)

    def query(self, identity=None):
        return mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, json.dumps(self.identity if identity is None else identity).encode(), b""))

    def test_exact_dpos_controller_uses_original_driver_and_default_remains_strict(self):
        self.assertEqual(self.run._check_nam_supply_controller(),
                         (self.build_id, self.build["roles"]["controller"]["sha256"]))
        with self.query() as query:
            self.run.require_active_profile()
            query.assert_called_once()
        with self.assertRaisesRegex(self.subject.LabError, "REFERENCE_PROFILE_IDENTITY_MISMATCH"):
            self.scope["validate_profile_identity"](self.identity, self.expected)
        self.scope["validate_profile_identity"](self.identity, self.expected,
            expected_driver_sha256=self.run.manifest["driver_sha256"])
        retained = dict(self.identity)
        retained.pop("swaps_s06_local_profile_hex", None)
        self.scope["validate_profile_identity"](retained, self.expected,
            expected_driver_sha256=self.run.manifest["driver_sha256"])
        retained["swaps_s06_local_profile_hex"] = 123
        with self.assertRaisesRegex(self.subject.LabError, "REFERENCE_PROFILE_IDENTITY_MISMATCH"):
            self.scope["validate_profile_identity"](retained, self.expected,
                expected_driver_sha256=self.run.manifest["driver_sha256"])

    def test_existing_nam_scope_still_accepts_same_controller_contract(self):
        self.configure(nam=True)
        with self.query() as query:
            self.run.require_active_profile()
            query.assert_called_once()

    def test_wrong_root_run_dpos_type_or_exclusive_context_refuses(self):
        with mock.patch.dict(self.scope, {"ROOT": self.base / "foreign"}):
            with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_CONTROLLER_SCOPE"):
                self.run._check_nam_supply_controller()
        for name, value in (("path", self.root / ".local/CEC-DPoS/S04-I5/run-r3-02/native"),
                            ("_dpos_i5", False), ("_dpos_i5", 1), ("_context", object()),
                            ("runtime_selection", object()), ("_s28_node_selection", object())):
            with self.subTest(name=name, value=value), mock.patch.object(self.run, name, value):
                with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_CONTROLLER_SCOPE"):
                    self.run._check_nam_supply_controller()

    def test_all_original_context_fields_and_actual_files_remain_bound(self):
        original = copy.deepcopy(self.build)
        for name in original["provenance"]:
            with self.subTest(field=name):
                self.build = copy.deepcopy(original)
                self.build["provenance"][name] = "f" * 64
                self.bind()
                with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_CONTROLLER_ORIGINAL_CONTEXT"):
                    self.run._check_nam_supply_controller()
        self.build = original
        self.bind()
        for path in (self.run_path.parent / "runtime.json", self.run_path / "manifest.json"):
            before = path.read_bytes()
            self.write(path, b"changed original context")
            with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_CONTROLLER_ORIGINAL_CONTEXT"):
                self.run._check_nam_supply_controller()
            self.write(path, before)

    def test_current_controller_hash_and_readonly_object_are_required(self):
        self.write(self.source, b"changed current controller")
        with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_CONTROLLER_BYTES"):
            self.run._check_nam_supply_controller()
        self.write(self.source, self.controller_bytes)
        self.artifact.chmod(0o600)
        with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_CONTROLLER_BYTES"):
            self.run._check_nam_supply_controller()
        self.artifact.chmod(0o400)
        false_pin = "f" * 64
        false_object = self.artifact.parent / false_pin
        self.write(false_object, self.controller_bytes)
        false_object.chmod(0o400)
        self.build["roles"]["controller"]["sha256"] = false_pin
        self.bind()
        with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_CONTROLLER_BYTES"):
            self.run._check_nam_supply_controller()

    def test_mismatched_original_driver_refuses_before_profile_query(self):
        driver = self.run_path / self.run.manifest["binaries"]["driver"]["file"]
        for changed_bytes in (False, True):
            with self.subTest(changed_bytes=changed_bytes):
                if changed_bytes:
                    self.write(driver, b"changed original driver")
                else:
                    self.run.manifest["driver_sha256"] = "f" * 64
                with self.query() as query:
                    with self.assertRaisesRegex(self.subject.LabError, "NAM_SUPPLY_ORIGINAL_DRIVER_PIN"):
                        self.run.require_active_profile()
                    query.assert_not_called()
                self.run.manifest["driver_sha256"] = self.identity["driver_sha256"]

    def test_generator_cannot_substitute_current_controller_as_original_driver(self):
        changed = {**self.identity, "driver_sha256": self.build["roles"]["controller"]["sha256"]}
        with self.query(changed):
            with self.assertRaisesRegex(self.subject.LabError, "REFERENCE_PROFILE_IDENTITY_MISMATCH"):
                self.run.require_active_profile()


class StandingR3ControllerBindingTests(unittest.TestCase):
    write = ReviewedControllerBindingTests.write
    configure = ReviewedControllerBindingTests.configure
    profile_fixture = ReviewedControllerBindingTests.profile_fixture
    bind = ReviewedControllerBindingTests.bind

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='cec-lab-standing-r3-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.configure(s18=True)
        self.helper = mock.Mock()
        self.helper.SCHEDULING_ENV = ('CEC_SWAPS_S18_SCHEDULING_WINDOW_PATH', 'CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256')
        self.helper.validate_prelaunch.return_value = {'controller_build': self.build_id}
        self.scope['swaps_s18_authority'] = mock.Mock(return_value=self.helper)
        environment = mock.patch.dict(os.environ, {
            'CEC_SWAPS_S18_PRELAUNCH_SELECTION': str(self.run_path.parent/'prelaunch.json'),
            'CEC_SWAPS_S18_PRELAUNCH_SELECTION_SHA256': 'ab'*32,
        })
        environment.start()
        self.addCleanup(environment.stop)
        for name in self.helper.SCHEDULING_ENV:os.environ.pop(name,None)

    def test_r3_reset_controller_requires_exact_correction_provenance_and_current_bytes(self):
        reference=dict(path=str(self.run_path.parent/'operational-windows/window-0002.json'),sha256='ef'*32)
        context=dict(prelaunch=dict(controller_build='10'*32),parent_sha256='20'*32,window_sha256='30'*32,
            active_window_path=reference['path'],active_window_sha256=reference['sha256'])
        self.helper.validate_controller.return_value=context
        self.build['provenance'].update(original_controller_build=context['prelaunch']['controller_build'],
            original_parent_sha256=context['parent_sha256'],original_window_sha256=context['window_sha256'],
            scheduling_window=reference)
        self.bind()
        with mock.patch.dict(os.environ,dict(zip(self.helper.SCHEDULING_ENV,(reference['path'],reference['sha256'])))):
            self.assertEqual(self.run._check_nam_supply_controller(),
                (self.build_id,self.build['roles']['controller']['sha256']))
            self.helper.validate_prelaunch.assert_not_called()
            self.helper.validate_controller.assert_called_once_with(self.run_path.parent,self.build_id,
                self.build['roles']['controller']['sha256'])
            self.build['provenance']['original_window_sha256']='ff'*32;self.bind()
            with self.assertRaisesRegex(self.subject.LabError,'CORRECTION_PROVENANCE'):
                self.run._check_nam_supply_controller()
            self.helper.validate_controller.side_effect=RuntimeError('crossed scheduling selection')
            with self.assertRaisesRegex(self.subject.LabError,'PRELAUNCH_AUTHORITY'):
                self.run._check_nam_supply_controller()

    def test_r3_overlay_binds_original_native_context_and_selected_controller(self):
        self.assertEqual(self.run._check_nam_supply_controller(),
                         (self.build_id, self.build['roles']['controller']['sha256']))
        self.helper.validate.assert_not_called()
        self.helper.validate_prelaunch.assert_called_once_with(
            self.run_path.parent, self.run_path.parent/'prelaunch.json', 'ab'*32)
        self.helper.validate_prelaunch.return_value['controller_build'] = 'ff'*32
        with self.assertRaisesRegex(self.subject.LabError, '^SWAPS_S18_CONTROLLER_PRELAUNCH_BUILD$'):
            self.run._check_nam_supply_controller()

    def test_r3_foreign_authority_or_route_cannot_select_overlay(self):
        self.build['provenance']['standing_authority_sha256'] = 'ff'*32
        self.bind()
        with self.assertRaisesRegex(self.subject.LabError, '^NAM_SUPPLY_CONTROLLER_ORIGINAL_CONTEXT$'):
            self.run._check_nam_supply_controller()
        self.helper.validate.assert_not_called()
        self.run.path = self.run_path.with_name('foreign')
        with self.assertRaisesRegex(self.subject.LabError, '^NAM_SUPPLY_CONTROLLER_SCOPE$'):
            self.run._check_nam_supply_controller()
        self.run.path = self.run_path.parent.with_name('r2')/'native'
        with self.assertRaisesRegex(self.subject.LabError, '^NAM_SUPPLY_CONTROLLER_SCOPE$'):
            self.run._check_nam_supply_controller()

    def test_r3_missing_or_invalid_prelaunch_authority_refuses(self):
        self.helper.validate_prelaunch.side_effect = RuntimeError('standing grant refusal')
        with self.assertRaisesRegex(self.subject.LabError, '^SWAPS_S18_CONTROLLER_PRELAUNCH_AUTHORITY$'):
            self.run._check_nam_supply_controller()
        self.helper.validate.assert_not_called()

    def test_authority_helper_changed_bytes_or_symlink_refuse_before_execution(self):
        tree = ast.parse(DRIVER.read_text())
        loader = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'swaps_s18_authority')
        raw = b'MARKER = 1\n'
        source = self.root/'scripts/swaps_s18_authority.py'
        self.write(source, raw)
        scope = dict(ROOT=self.root, types=types, hashlib=hashlib,
                     require=self.subject.require,
                     SWAPS_S18_AUTHORITY_HELPER_SHA256=hashlib.sha256(raw).hexdigest())
        exec(compile(ast.Module(body=[loader], type_ignores=[]), str(DRIVER), 'exec'), scope)
        self.assertEqual(scope['swaps_s18_authority']().MARKER, 1)
        self.write(source, b'raise AssertionError("unreviewed bytes executed")\n')
        with self.assertRaisesRegex(self.subject.LabError, '^SWAPS_S18_AUTHORITY_HELPER_PIN$'):
            scope['swaps_s18_authority']()
        source.unlink()
        target = self.root/'same-reviewed-bytes.py'
        self.write(target, raw)
        source.symlink_to(target)
        with self.assertRaisesRegex(self.subject.LabError, '^SWAPS_S18_AUTHORITY_HELPER_FILE$'):
            scope['swaps_s18_authority']()

    def test_base_controller_selector_keeps_r3_standing_scope_and_r2_default(self):
        tree = ast.parse(DRIVER.with_name('nam-payments.py').read_text())
        selector = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'select_controller')
        store = types.SimpleNamespace(root=self.base/'.local/artifact-store',
                                      object=lambda pin:self.artifact)
        scope = dict(C=self.root, ROOT=self.run_path.parent, MAIN=self.base,
                     SUPPLY_ROOTS=(), FEE_ROOTS=(), Path=Path,
                     need=self.subject.require, sha=self.subject.digest,
                     read=lambda path:json.loads(path.read_text()),
                     module=lambda *args:types.SimpleNamespace(Store=lambda:store),
                     validated_build_selection=lambda selected, pin:(self.build_id,self.build))
        exec(compile(ast.Module(body=[selector], type_ignores=[]), str(DRIVER), 'exec'), scope)
        runtime = {'native_directory':str(self.run_path)}
        self.assertEqual(scope['select_controller'](runtime, self.build_id),
                         (self.build_id,self.build,self.artifact))
        self.build['provenance']['standing_authority_sha256'] = 'ff'*32
        self.bind()
        with self.assertRaisesRegex(self.subject.LabError, '^CONTROLLER_ORIGINAL_CONTEXT_REQUIRED$'):
            scope['select_controller'](runtime, self.build_id)
        scope['ROOT'] = self.run_path.parent.with_name('r2')
        with self.assertRaisesRegex(self.subject.LabError, '^EXACT_CONTROLLER_BUILD_REQUIRED$'):
            scope['select_controller'](runtime, self.build_id)


class PublicStatusEnvelopeTests(unittest.TestCase):
    def setUp(self):
        import io
        import urllib.request
        tree=ast.parse(DRIVER.read_text())
        names={'LabError','require','pairs','encoded','api_payload','api_envelope_selection','request','request_unix'}
        body=[node for node in tree.body if isinstance(node,(ast.FunctionDef,ast.ClassDef)) and node.name in names]
        run=next(node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=='Run')
        methods=[node for node in run.body if isinstance(node,ast.FunctionDef)
                 and node.name in ('public_request','_local_public_request')]
        body.append(ast.ClassDef(name='Run',bases=[],keywords=[],body=methods,decorator_list=[]))
        self.opener=mock.Mock()
        self.scope=dict(json=json,urllib=urllib,Path=Path,MAX_RESPONSE=1024,OPENER=self.opener,
            checkpoints=types.SimpleNamespace(is_checkpoint=lambda body:body.get('operation')=='get_checkpoint'))
        exec(compile(ast.fix_missing_locations(ast.Module(body=body,type_ignores=[])),str(DRIVER),'exec'),self.scope)
        self.run=self.scope['Run']();self.run.manifest={'validators':[]}
        self.body=dict(operation='get_payment_status',tx_id_hex='ab'*32)
        self.io=io

    def respond(self,value):
        raw=value if type(value) is bytes else json.dumps(value).encode()
        self.opener.open.side_effect=lambda *args,**kwargs:self.io.BytesIO(raw)

    def test_normal_transport_retains_refusal_and_success_envelopes_only_when_requested(self):
        for value in (dict(ok=True,code=None,data=dict(status='CHECKPOINTED')),
                      dict(ok=False,code='NATIVE_GUARDED',data=dict(status='UNAVAILABLE'),error='actual node refusal')):
            with self.subTest(ok=value['ok']):
                self.respond(value)
                self.assertEqual(self.run.public_request('127.0.0.1:12345',self.body,timeout=7,return_envelope=True),value)
                query=self.opener.open.call_args.args[0]
                self.assertEqual((query.full_url,query.get_method(),json.loads(query.data)),
                    ('http://127.0.0.1:12345/v0','POST',self.body))
                self.assertEqual(self.opener.open.call_args.kwargs,dict(timeout=7))
                if value['ok']:
                    self.assertEqual(self.run.public_request('127.0.0.1:12345',self.body),value['data'])
                else:
                    with self.assertRaisesRegex(self.scope['LabError'],'^API_REJECTED$'):
                        self.run.public_request('127.0.0.1:12345',self.body)
        self.respond(dict(ok=False,code='DENIED',data=None))
        self.run._local_public_request('127.0.0.1:12345',self.body,token='inert-token',return_envelope=True)
        self.assertEqual(self.opener.open.call_args.args[0].get_header('Authorization'),'Bearer inert-token')

    def test_raw_status_keeps_bounds_unique_json_loopback_and_transport_failures(self):
        for raw in (b' '*1025,b'{"ok":false,"ok":true}',b'[]'):
            self.respond(raw)
            with self.subTest(raw=raw[:30]),self.assertRaises(self.scope['LabError']):
                self.run.public_request('127.0.0.1:12345',self.body,return_envelope=True)
        self.opener.open.reset_mock()
        for operation in ('submit_payment','get_checkpoint'):
            with self.assertRaisesRegex(self.scope['LabError'],'API_ENVELOPE_READ_ONLY'):
                self.run.public_request('127.0.0.1:12345',dict(operation=operation),return_envelope=True)
            with self.assertRaisesRegex(self.scope['LabError'],'API_ENVELOPE_READ_ONLY'):
                self.scope['request_unix'](Path('/not-opened'),dict(operation=operation),return_envelope=True)
        with self.assertRaisesRegex(self.scope['LabError'],'LOOPBACK_ONLY'):
            self.run.public_request('example.com:12345',self.body,return_envelope=True)
        self.opener.open.assert_not_called()
        self.opener.open.side_effect=TimeoutError('inert transport timeout')
        with self.assertRaises(TimeoutError):
            self.run.public_request('127.0.0.1:12345',self.body,return_envelope=True)

    def test_context_remains_owner_and_private_unix_failure_never_falls_back(self):
        self.run._context=mock.Mock();expected=dict(ok=False,code='OWNER_REFUSAL')
        self.run._context.call.return_value=expected
        self.assertEqual(self.run.public_request('127.0.0.1:12345',self.body,return_envelope=True),expected)
        self.run._context.call.assert_called_once_with('request',self.run,'127.0.0.1:12345',self.body,
            timeout=5,return_envelope=True)
        self.run._context=None
        self.run.path=Path('/inert/native')
        self.run.manifest=dict(validators=[dict(api_address='127.0.0.1:12345',operator_id='v1',
            node_config='validators/v1/node.json')],private_api_unix_root='/inert/unix',
            immutable_files_sha256={'validators/v1/node.json':'pin'})
        self.scope.update(immutable_file=lambda *args:Path('/inert/config'),digest=lambda path:'pin',
            read_json=lambda path:dict(private_api_unix='/inert/unix/v1.sock'),
            private_api_endpoint=lambda *args:Path('/inert/unix/v1.sock'))
        unix=mock.Mock(side_effect=RuntimeError('inert Unix failure'))
        with mock.patch.dict(self.scope,request_unix=unix):
            with self.assertRaisesRegex(RuntimeError,'inert Unix failure'):
                self.run.public_request('127.0.0.1:12345',self.body,return_envelope=True)
        unix.assert_called_once_with(Path('/inert/unix/v1.sock'),self.body,token=None,timeout=5,return_envelope=True)
        self.opener.open.assert_not_called()


@unittest.skipUnless(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                     "Linux pidfd support required")

class LifecycleTerminationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-lab-terminate-")
        self.addCleanup(temporary.cleanup)
        self.run_path = Path(temporary.name)
        binary = self.run_path / "bin" / "sleep"
        binary.parent.mkdir(mode=0o700)
        shutil.copy2("/bin/sleep", binary)
        scope = {"__file__": str(DRIVER), "Path": Path, "os": os,
                 "signal": signal, "select": select}
        exec(LIFECYCLE_SUBJECT, scope)
        self.subject = types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.child = subprocess.Popen([str(binary), "60"], stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.reap_child)
        fields = Path(f"/proc/{self.child.pid}/stat").read_text().rsplit(")", 1)[1].split()
        self.record = {"pid": self.child.pid, "start_ticks": fields[19],
                       "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                       "executable": str(binary), "argv": [str(binary), "60"], "terminal": None}

    def reap_child(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait(timeout=5)

    def test_term_exit_uses_pidfd_without_post_signal_argv_checks(self):
        checked = self.run.check_process
        checks = 0

        def transient_shutdown_argv(record):
            nonlocal checks
            checks += 1
            if checks > 2:
                raise self.subject.LabError("RECORDED_ARGUMENTS_CHANGED")
            return checked(record)

        with mock.patch.object(self.run, "check_process", side_effect=transient_shutdown_argv):
            self.run.terminate(self.record)
        self.assertEqual(checks, 2)
        self.assertEqual(self.record["terminal"], "STOPPED_PIDFD_EXIT_OBSERVED")
        self.assertEqual(self.record["termination_signal"], "SIGTERM")
        self.assertEqual(self.child.wait(timeout=5), -signal.SIGTERM)

    def test_live_identity_refusal_before_either_signal_boundary(self):
        checked = self.run.check_process
        for refuse_at in (1, 2):
            checks = 0

            def refuse_live_identity(record):
                nonlocal checks
                checks += 1
                if checks == refuse_at:
                    raise self.subject.LabError("RECORDED_ARGUMENTS_CHANGED")
                return checked(record)

            with self.subTest(refuse_at=refuse_at), \
                    mock.patch.object(self.run, "check_process", side_effect=refuse_live_identity), \
                    mock.patch.object(signal, "pidfd_send_signal") as send:
                with self.assertRaisesRegex(self.subject.LabError, "RECORDED_ARGUMENTS_CHANGED"):
                    self.run.terminate(self.record)
                send.assert_not_called()
                self.assertIsNone(self.record["terminal"])
                self.assertIsNone(self.child.poll())

    def test_kill_escalation_rechecks_live_identity_and_observes_pidfd_exit(self):
        real_poll = select.poll
        real_send = signal.pidfd_send_signal
        waits = []
        signals = []

        class TermTimeoutPoll:
            def __init__(self):
                self.poller = real_poll()

            def register(self, descriptor, events):
                self.poller.register(descriptor, events)

            def poll(self, timeout):
                waits.append(timeout)
                # Deterministically reach escalation without spending ten seconds.
                return [] if timeout == 10_000 else self.poller.poll(timeout)

        def send(descriptor, sig):
            signals.append(sig)
            if sig != signal.SIGTERM:
                real_send(descriptor, sig)

        with mock.patch.object(self.run, "check_process", wraps=self.run.check_process) as checked, \
                mock.patch.object(select, "poll", TermTimeoutPoll), \
                mock.patch.object(signal, "pidfd_send_signal", side_effect=send):
            self.run.terminate(self.record)
        self.assertEqual(checked.call_count, 3)
        self.assertEqual(signals, [signal.SIGTERM, signal.SIGKILL])
        self.assertEqual(waits, [10_000, 0, 5_000])
        self.assertEqual(self.record["terminal"], "STOPPED_PIDFD_EXIT_OBSERVED")
        self.assertEqual(self.record["termination_signal"], "SIGKILL_AFTER_10_SECONDS")
        self.assertEqual(self.child.wait(timeout=5), -signal.SIGKILL)


    def test_signal_lookup_exit_requires_readable_retained_pidfd(self):
        real_send = signal.pidfd_send_signal

        def exited_during_signal(descriptor, sig):
            real_send(descriptor, sig)
            self.child.wait(timeout=5)
            raise ProcessLookupError("exit between identity check and signal")

        with mock.patch.object(signal, "pidfd_send_signal", side_effect=exited_during_signal):
            self.run.terminate(self.record)
        self.assertEqual(self.record["terminal"], "STOPPED_PIDFD_EXIT_OBSERVED")
        self.assertNotIn("termination_signal", self.record)

    def test_signal_lookup_without_pidfd_exit_remains_unknown(self):
        with mock.patch.object(signal, "pidfd_send_signal", side_effect=ProcessLookupError):
            with self.assertRaises(ProcessLookupError):
                self.run.terminate(self.record)
        self.assertIsNone(self.record["terminal"])
        self.assertIsNone(self.child.poll())

    def test_unconfirmed_post_term_exit_does_not_mark_terminal_or_send_kill(self):
        real_poll = select.poll
        checked = self.run.check_process
        checks = 0
        waits = []

        class UnconfirmedPoll:
            def __init__(self):
                self.poller = real_poll()

            def register(self, descriptor, events):
                self.poller.register(descriptor, events)

            def poll(self, timeout):
                waits.append(timeout)
                return []

        def no_longer_identifiable(record):
            nonlocal checks
            checks += 1
            return checked(record) if checks <= 2 else False

        with mock.patch.object(self.run, "check_process", side_effect=no_longer_identifiable), \
                mock.patch.object(select, "poll", UnconfirmedPoll), \
                mock.patch.object(signal, "pidfd_send_signal") as send:
            with self.assertRaisesRegex(self.subject.LabError, "OWNED_PROCESS_EXIT_UNCONFIRMED"):
                self.run.terminate(self.record)
        self.assertEqual(waits, [10_000, 0, 5_000])
        self.assertEqual(send.call_count, 1)
        self.assertEqual(send.call_args.args[1], signal.SIGTERM)
        self.assertIsNone(self.record["terminal"])
        self.assertIsNone(self.child.poll())


class LifecycleSpawnTests(unittest.TestCase):
    """Real disposable children through the maintained spawn/publication path."""
    class Expired(BaseException):
        pass

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-lab-spawn-")
        self.addCleanup(temporary.cleanup)
        self.run_path = Path(temporary.name)
        (self.run_path / "logs").mkdir(mode=0o700)
        scope = {"__file__": str(DRIVER), "Path": Path, "ROOT": self.run_path,
                 "os": os, "signal": signal, "select": select, "subprocess": subprocess,
                 "uuid": uuid, "time": time, "json": json,
                 "node_bench_event_path": lambda *_args: None}
        exec(LIFECYCLE_SUBJECT, scope)
        self.subject = types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.run.manifest = {"run_id": "disposable-spawn", "resources": {
            "engine_workers": 1, "node_proof_threads": 1}}
        self.run.manifest_hash = "1" * 64
        self.run.require_reference_signing = lambda: None
        self.argv = ["/bin/sleep", "60"]
        self.run.launch_arguments = lambda *_args: self.argv
        self.native_state = {"retained_test_history": "unchanged"}
        self.guard_saves = []
        self.run.native_preflight = lambda _operator: self.native_state
        self.run.save_native_guard = lambda *args: self.guard_saves.append(args)
        self.children = []
        self.addCleanup(self.reap_children)
        real_popen = subprocess.Popen

        def tracked(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            self.children.append(child)
            return child

        self.real_popen = real_popen
        self.tracked_popen = tracked
        patcher = mock.patch.object(subprocess, "Popen", side_effect=tracked)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.rows = []

    def reap_children(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)

    def raising_handlers(self):
        def expired(signum, _frame):
            raise self.Expired(str(signum))

        for signum in (signal.SIGALRM, signal.SIGTERM):
            old = signal.signal(signum, expired)
            self.addCleanup(signal.signal, signum, old)
        return expired, {s: signal.getsignal(s) for s in (
            signal.SIGALRM, signal.SIGTERM, signal.SIGINT)}

    def assert_reaped(self):
        self.assertTrue(self.children)
        for child in self.children:
            self.assertIsNotNone(child.returncode)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)

    def spawn(self, kind="node"):
        return self.run.spawn({"operator_id": "disposable"}, kind, self.rows)


    def test_raised_alarm_immediately_after_popen_captures_and_reaps_handle(self):
        _, handlers = self.raising_handlers()
        descriptors = len(os.listdir("/proc/self/fd"))

        def interrupted(*args, **kwargs):
            child = self.tracked_popen(*args, **kwargs)
            signal.raise_signal(signal.SIGALRM)
            return child

        with mock.patch.object(subprocess, "Popen", side_effect=interrupted):
            with self.assertRaises(self.Expired):
                self.spawn()
        self.assert_reaped()
        self.assertEqual(self.rows, [])
        self.assertFalse((self.run_path / "processes.json").exists())
        self.assertEqual({s: signal.getsignal(s) for s in handlers}, handlers)
        self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors)

    def test_proc_identity_failure_reaps_without_inventing_record(self):
        read_text = Path.read_text

        def failed(path, *args, **kwargs):
            if self.children and path == Path(f"/proc/{self.children[-1].pid}/stat"):
                raise OSError("disposable proc read refused")
            return read_text(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", failed):
            with self.assertRaisesRegex(OSError, "disposable proc read refused"):
                self.spawn()
        self.assert_reaped()
        self.assertEqual(self.rows, [])

    def test_interrupted_publication_retains_reaped_record_and_native_guard(self):
        for published in (False, True):
            with self.subTest(published=published):
                self.rows = []
                save = self.run.save_processes
                calls = []

                def interrupted(rows):
                    calls.append(copy.deepcopy(rows))
                    if len(calls) == 1:
                        if published:
                            save(rows)
                        raise self.Expired("disposable publication interrupted")
                    save(rows)

                with mock.patch.object(self.run, "save_processes", side_effect=interrupted):
                    with self.assertRaisesRegex(self.Expired, "disposable publication interrupted"):
                        self.spawn("engine")
                self.assert_reaped()
                self.assertEqual(len(calls), 2)
                self.assertIsNone(calls[0][0]["terminal"])
                self.assertEqual(self.rows[0]["terminal"], "STOPPED_STARTUP_FAILURE_REAPED")
                stored = json.loads((self.run_path / "processes.json").read_bytes())
                self.assertEqual(stored["processes"], self.rows)
                self.assertEqual(self.rows[0]["native_signing_state_before"], self.native_state)
                self.assertTrue(all(args[2:] == (True, "before_owned_engine_launch")
                                    for args in self.guard_saves))

    def test_persistent_publication_failure_still_reaps_and_preserves_uncertainty(self):
        def failed(_rows):
            raise OSError("disposable publication unavailable")

        with mock.patch.object(self.run, "save_processes", side_effect=failed):
            with self.assertRaisesRegex(OSError, "disposable publication unavailable"):
                self.spawn()
        self.assert_reaped()
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["terminal"], "STOPPED_STARTUP_FAILURE_REAPED")
        self.assertFalse((self.run_path / "processes.json").exists())

    def test_signal_during_restoration_and_second_signal_during_cleanup(self):
        expired, handlers = self.raising_handlers()
        real_signal = signal.signal
        injected = False

        def restore(signum, handler):
            nonlocal injected
            old = real_signal(signum, handler)
            if signum == signal.SIGTERM and handler is expired and not injected:
                injected = True
                signal.raise_signal(signal.SIGTERM)
            return old

        def tracked(*args, **kwargs):
            child = self.tracked_popen(*args, **kwargs)
            terminate = child.terminate

            def interrupted_cleanup():
                signal.raise_signal(signal.SIGALRM)
                terminate()

            child.terminate = interrupted_cleanup
            return child

        mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        with mock.patch.object(signal, "signal", side_effect=restore), \
                mock.patch.object(subprocess, "Popen", side_effect=tracked):
            with self.assertRaises(self.Expired):
                self.spawn()
        self.assertTrue(injected)
        self.assert_reaped()
        self.assertEqual({s: signal.getsignal(s) for s in handlers}, handlers)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), mask)

    def test_success_preserves_child_signal_mask_and_ignored_disposition(self):
        old_handler = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        self.addCleanup(signal.signal, signal.SIGTERM, old_handler)
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, mask)
        expected = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        result = self.run_path / "child-signals.json"
        self.argv = [sys.executable, "-c", "import json,signal,time; "
            f"open({str(result)!r},'w').write(json.dumps(["
            "sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK,set())),"
            "signal.getsignal(signal.SIGTERM)==signal.SIG_IGN])); time.sleep(60)"]
        row = self.spawn()
        deadline = time.monotonic()+5
        while not result.exists() and time.monotonic() < deadline:
            time.sleep(.01)
        observed = json.loads(result.read_bytes())
        self.assertEqual(observed, [sorted(int(s) for s in expected), True])
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), expected)
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
        self.assertIsNone(row["terminal"])
        self.assertEqual(json.loads((self.run_path / "processes.json").read_bytes())["processes"], [row])


class RenewedAdmissionTests(unittest.TestCase):
    def write(self, path, value):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        path.chmod(0o600)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-lab-renewed-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.root, self.support = base / "cec", base / "cec-support"
        self.control = self.root / ".local/CEC-PNDR/S23/attempt-01/rescue-01/control"
        self.control.mkdir(mode=0o700, parents=True)
        self.run_path = self.control.parent / "n"
        self.run_path.mkdir(mode=0o700)
        scope = {"__file__": str(DRIVER), "Path": Path, "hashlib": hashlib, "json": json,
                 "os": os, "stat": stat, "re": re, "ROOT": self.root,
                 "SUPPORT": self.support, "MAX_LOCAL_PLAN": 4 * 1024 * 1024}
        exec(SUBJECT, scope)
        self.subject = types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.run.manifest_hash = "1" * 64
        self.run.manifest = {"binaries": {role: {"sha256": str(index) * 64}
            for index, role in enumerate(("engine", "engine_guard", "helper"), 2)}}
        self.run.runtime_selection = None
        self.store = base / "objects"
        self.store.mkdir(mode=0o700)
        self.roles, self.objects = {}, {}
        for role in ("node", "generator", "driver"):
            raw = DRIVER.read_bytes() if role == "driver" else f"inert {role}".encode()
            pin = hashlib.sha256(raw).hexdigest()
            path = self.store / pin
            self.write(path, raw)
            self.roles[role] = {"path": str(path), "sha256": pin}
            self.objects[pin] = path
        source = self.root / "source-fixture.txt"
        self.write(source, b"disposable provenance")
        self.build = {"roles": {
            **copy.deepcopy(self.run.manifest["binaries"]),
            **{role: {"sha256": row["sha256"], "bytes": self.objects[row["sha256"]].stat().st_size}
               for role, row in self.roles.items()}}, "provenance": {"roles": {
            role: {"features": ["pndr-local-network-candidate"],
                   "source_expected": {"C/source-fixture.txt": self.subject.digest(source)}}
            for role in ("node", "generator")}}}

        def verify(pin, size):
            path = self.objects[pin]
            self.assertEqual(path.stat().st_size, size)
            self.assertEqual(self.subject.digest(path), pin)
            return path

        scope["s23_runtime_artifact_store"] = lambda path: types.SimpleNamespace(
            root=self.store, select=lambda build: (None, self.build), verify=verify)
        self.authority_path = self.support / "programs/CEC-PNDR/conformance/s23/RESCUE-AUTHORITY.json"
        self.authority = {
            "execution_authorized": True,
            "selected_root": "C/.local/CEC-PNDR/S23/attempt-01/rescue-01",
            "public_admission": False, "public_tor": False, "real_funds": False,
            "retained_continuations": {"evidence_driven_same_state": True, "maximum": None, "debited": 16},
            "next": {"slice": "S24", "execution_authorized": False},
            "completion_amendment": {"owner_prompt_sha256": "5" * 64},
            "renewed_completion_amendment": {
                "schema": "cec-pndr-s23-renewed-completion-amendment-v1",
                "owner_prompt_sha256": "5" * 64, "attempt13_authorized": True,
                "tail_execution_authorized": True, "new_financial_contexts": False,
                "same_signed_bytes_only": True, "reconciliation_first": True}}
        self.authority["retained_completion_amendment"] = {
            "schema": "cec-pndr-s23-retained-completion-amendment-v1",
            "owner_prompt_sha256": "5" * 64, "attempt16_authorized": True,
            "tail_execution_authorized": True, "new_financial_contexts": False,
            "same_signed_bytes_only": True, "reconciliation_first": True}
        self.write(self.authority_path, self.authority)

    def select(self, selection=RENEWED_SELECTION, review=RENEWED_REVIEW, *, explicit=True, validator_sha=None):
        reviewed = {"status": "PASS", "runtime_build_id": "6" * 64,
                    "owner_prompt_sha256": "5" * 64,
                    "selected_roles": {role: row["sha256"] for role, row in self.roles.items()}}
        if validator_sha is not None:
            reviewed["gated_authority_validator_sha256"] = validator_sha
        review_path = self.control / review
        self.write(review_path, reviewed)
        value = {"schema": "cec-pndr-s23-executable-selection-v1", "run": str(self.run_path),
                 "original_manifest_sha256": self.run.manifest_hash, "runtime_build_id": "6" * 64,
                 "artifact_store": str(self.store), "owner_prompt_sha256": "5" * 64,
                 "reviewed_selection_sha256": self.subject.digest(review_path), "roles": self.roles}
        if explicit:
            value["reviewed_selection_file"] = review
        path = self.control / selection
        self.write(path, value)
        self.run._select_s23_executables(path, self.subject.digest(path))
        return path

    def test_exact_renewed_pair_and_authority(self):
        for selection,review in ((RENEWED_SELECTION,RENEWED_REVIEW), (RENEWED_SELECTION02,RENEWED_REVIEW02),
                                 (RENEWED_SELECTION03,RENEWED_REVIEW03), (RETAINED_SELECTION,RETAINED_REVIEW),
                                 (RETAINED_SUCCESSOR_SELECTION,RETAINED_SUCCESSOR_REVIEW)):
            with self.subTest(selection=selection):
                selected = self.select(selection,review)
                self.assertEqual(self.run.runtime_selection["path"], str(selected))
                self.assertEqual(self.run._runtime_binaries, self.roles)
                self.run.require_s23_runtime_authority()

    def test_exact_storage_recovery_pairs_pin_validator_and_reject_crossed_reviews(self):
        source=self.support/'programs/CEC-PNDR/conformance/s23/gated_completion_authority.py'
        self.write(source,b'inert source pin, never imported by selection')
        for generation in ('03', '04', '05', '06', '07', '08', '09', '10'):
            name=f'native-runtime-gated-storage-recovery-{generation}.json'
            review=f'runtime-selection-review-gated-storage-recovery-{generation}.json'
            validator_sha=self.subject.digest(source) if generation in ('08','09','10') else '9'*64
            path=self.select(name,review,validator_sha=validator_sha)
            self.assertEqual(self.run.runtime_selection['path'],str(path))
            self.assertEqual(self.run._runtime_binaries,self.roles)
            self.assertEqual(self.run.runtime_selection['gated_authority_validator_sha256'],validator_sha)
            for other in ('01', '03', '04', '05', '06', '07', '08', '09', '10'):
                if other == generation:
                    continue
                with self.subTest(generation=generation,other=other),self.assertRaises(self.subject.LabError):
                    self.select(name,f'runtime-selection-review-gated-storage-recovery-{other}.json',validator_sha=validator_sha)
            with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_PIN'):
                self.select(name,review)
        with self.assertRaises(self.subject.LabError):
            self.select('native-runtime-gated-storage-recovery-11.json',
                        'runtime-selection-review-gated-storage-recovery-11.json',validator_sha='9'*64)

    def test_runtime10_current_pin_is_checked_before_reservation_with_finite_host_and_tor_pairs(self):
        source=self.support/'programs/CEC-PNDR/conformance/s23/gated_completion_authority.py'
        self.write(source,b'current reviewed authority source; pure pin check only')
        pin=self.subject.digest(source)
        path=self.select('native-runtime-gated-storage-recovery-10.json',
            'runtime-selection-review-gated-storage-recovery-10.json',validator_sha=pin)
        self.assertEqual(self.run.checked_s23_authority_validator(),source)
        self.assertFalse((source.parent/'GATED-COMPLETION-AUTHORITY.json').exists())
        # Exercise the real Host pair checker against this actual selected file.
        with mock.patch.object(sys,'path',[str(DRIVER.parent),*sys.path]):
            import cec_host
        runtime_path=self.control/'runtime-gated-storage-recovery-10.json'
        config={'schema':'cec-pndr-s23-rescue-runtime-v1','root':str(self.control.parent),
            'run':str(self.run_path),'private_api_root':str(self.control.parent/'a'),
            'runtime_selection':str(path),'runtime_selection_sha256':self.subject.digest(path)}
        self.write(runtime_path,config)
        runtime={'path':str(runtime_path),'sha256':self.subject.digest(runtime_path)}
        manifest={'roles':{'validator':{'run':str(self.run_path),'operator_index':0,
            'manifest_sha256':self.run.manifest_hash}}}
        selected={'path':str(path),'sha256':self.subject.digest(path)}
        with mock.patch.object(cec_host,'S23_NODE_TRACE_RUN',self.run_path):
            self.assertEqual(cec_host.checked_s23_retained_runtime(manifest,selected,runtime),runtime)
            with self.assertRaises(cec_host.Refused):
                cec_host.checked_s23_retained_runtime(manifest,dict(selected,path=str(self.control/'native-runtime-gated-storage-recovery-06.json')),runtime)
        # Run the actual pure profile function with inert constants; no paths read.
        tor_path=DRIVER.with_name('cec_s23_gated_tor.py')
        node=next(n for n in ast.parse(tor_path.read_bytes()).body if isinstance(n,ast.FunctionDef) and n.name=='recovery_profile')
        scope={'Path':Path,'re':re,'tor':types.SimpleNamespace(require=self.subject.require),
            'RECOVERY_SESSIONS':Path('/component/sessions'),'ORIGINAL':Path('/component/original'),
            'FINANCIAL':{'receive20':('receive-accounting',),'cold21':('cold',)},
            'PROFILES':{'receive20':{},'cold21':{},'observer':{}}}
        exec(compile(ast.Module(body=[node],type_ignores=[]),str(tor_path),'exec'),scope)
        for index,generation in ((17,'06'),(18,'06'),(19,'07'),(20,'08'),(21,'08'),(22,'09')):
            profile=scope['recovery_profile'](Path(f'/component/sessions/storage-recovery-{index:04}/tor-selection.json'),'receive-accounting')
            self.assertEqual(profile['runtime_config'].name,f'runtime-gated-storage-recovery-{generation}.json')
        # Actual Run selection and live launch share the same source-pin refusal.
        self.write(source,b'changed source requires a new reviewed selection')
        for check in (self.run.checked_s23_authority_validator,self.run.require_s23_runtime_authority):
            with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_CHANGED'):check()
        support=SUPPORT/'programs/CEC-PNDR/conformance/s23'
        with mock.patch.object(sys,'path',[str(support),*sys.path]):
            import gated_complete as controller
            import test_gated_complete as controls
            import test_gated_completion_authority as fixtures
        ledger=fixtures.storage_fixture()[0];helper=fixtures.ReservedStorageRecoveryTests()
        while ledger['stage']!='receive-accounting':ledger=helper.advance(ledger)
        adapter=controls.MockRecoveryRuntime(ledger)
        adapter.recovery_preflight=lambda *unused:self.select('native-runtime-gated-storage-recovery-10.json',
            'runtime-selection-review-gated-storage-recovery-10.json',validator_sha=pin)
        before=adapter.raw
        with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_CHANGED'):
            controller.run_recovery_stage(before,'receive-accounting',adapter.read_recovery_admission('receive-accounting'),adapter)
        self.assertEqual(adapter.raw,before)
        self.assertNotIn('persist',adapter.calls);self.assertNotIn('services',adapter.calls)
        # Read-only historical construction is retained; current launch is not.
        for generation in ('06','07'):
            self.select(f'native-runtime-gated-storage-recovery-{generation}.json',
                f'runtime-selection-review-gated-storage-recovery-{generation}.json',validator_sha=pin)
            with self.assertRaisesRegex(self.subject.LabError,'S23_GATED_AUTHORITY_VALIDATOR_CHANGED'):
                self.run.checked_s23_authority_validator()

    def test_storage03_rechecks_generator_embedded_driver_source_provenance(self):
        driver=self.root/'scripts/cec-lab'
        self.write(driver,b'disposable embedded driver source')
        self.build['provenance']['roles']['generator']['source_expected']={
            'C/scripts/cec-lab':self.subject.digest(driver)}
        self.select('native-runtime-gated-storage-recovery-03.json',
                    'runtime-selection-review-gated-storage-recovery-03.json',validator_sha='9'*64)
        self.write(driver,b'changed maintained driver requires matching generator provenance')
        with self.assertRaisesRegex(self.subject.LabError,'S23_RUNTIME_SOURCE_CHANGED'):
            self.select('native-runtime-gated-storage-recovery-03.json',
                        'runtime-selection-review-gated-storage-recovery-03.json',validator_sha='9'*64)

    def test_cross_pairs_and_unrelated_review_names_refuse(self):
        for selection, review, code in (
            (RENEWED_SELECTION, "runtime-selection-review-09.json", "S23_RENEWED_RUNTIME_REVIEW_FILE"),
            ("native-runtime-rescue-completion-09.json", RENEWED_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION, "runtime-selection-review-renewed-02.json", "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION, "unrelated-review.json", "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION02, RENEWED_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION02, "runtime-selection-review-09.json", "S23_RENEWED_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION03, RENEWED_REVIEW02, "S23_RUNTIME_REVIEW_FILE"),
            (RETAINED_SUCCESSOR_SELECTION, RETAINED_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RETAINED_SELECTION, RETAINED_SUCCESSOR_REVIEW, "S23_RUNTIME_REVIEW_FILE"),
            (RENEWED_SELECTION03, "runtime-selection-review-09.json", "S23_RENEWED_RUNTIME_REVIEW_FILE"),
            ("native-runtime-rescue-renewed-06.json", "runtime-selection-review-renewed-06.json", "S23_RENEWED_RUNTIME_SELECTION"),
        ):
            with self.subTest(selection=selection, review=review):
                with self.assertRaisesRegex(self.subject.LabError, "^" + code + "$"):
                    self.select(selection, review)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_REVIEW_FILE$"):
            self.select(review="runtime-selection-review.json", explicit=False)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_REVIEW_FILE$"):
            self.select(RENEWED_SELECTION02, "runtime-selection-review.json", explicit=False)

    def test_prospective_selection_requires_renewed_authority(self):
        self.select(RENEWED_SELECTION03,RENEWED_REVIEW03)
        original = copy.deepcopy(self.authority)
        original["completion_amendment"]["owner_prompt_sha256"] = "wrong"
        self.write(self.authority_path, original)
        self.run.require_s23_runtime_authority()
        del original["renewed_completion_amendment"]
        self.write(self.authority_path, original)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_AUTHORITY$"):
            self.run.require_s23_runtime_authority()

    def test_prospective_selection_preserves_strict_current_source_binding(self):
        self.write(self.root/"source-fixture.txt", b"changed disposable provenance")
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RUNTIME_SOURCE_CHANGED$"):
            self.select(RENEWED_SELECTION03,RENEWED_REVIEW03)

    def test_renewed_amendment_flags_and_prompt_required(self):
        self.select()
        amendment = self.authority["renewed_completion_amendment"]
        for key, value in amendment.items():
            for missing in (True, False):
                with self.subTest(key=key, missing=missing):
                    changed = copy.deepcopy(self.authority)
                    if missing:
                        del changed["renewed_completion_amendment"][key]
                    else:
                        changed["renewed_completion_amendment"][key] = not value if type(value) is bool else "wrong"
                    self.write(self.authority_path, changed)
                    code = "S23_RUNTIME_AUTHORITY" if key == "owner_prompt_sha256" else "S23_RENEWED_RUNTIME_AUTHORITY"
                    with self.assertRaisesRegex(self.subject.LabError, "^" + code + "$"):
                        self.run.require_s23_runtime_authority()
        changed = copy.deepcopy(self.authority)
        del changed["renewed_completion_amendment"]
        self.write(self.authority_path, changed)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RENEWED_RUNTIME_AUTHORITY$"):
            self.run.require_s23_runtime_authority()

    def test_common_scope_flags_remain_required(self):
        self.select()
        mutations = [
            ("execution_authorized", False), ("selected_root", "replacement"),
            ("public_admission", True), ("public_tor", True), ("real_funds", True),
            ("retained_continuations", {"evidence_driven_same_state": True, "maximum": 1}),
            ("retained_continuations", {"evidence_driven_same_state": False, "maximum": None}),
            ("next", {"slice": "S24", "execution_authorized": True}),
        ]
        for key, value in mutations:
            for missing in (True, False):
                with self.subTest(key=key, missing=missing):
                    changed = copy.deepcopy(self.authority)
                    if missing:
                        del changed[key]
                    else:
                        changed[key] = value
                    self.write(self.authority_path, changed)
                    with self.assertRaisesRegex(self.subject.LabError, "^S23_RUNTIME_AUTHORITY$"):
                        self.run.require_s23_runtime_authority()

    def test_old_completion_and_default_review_remain_unchanged(self):
        for review, explicit in (("runtime-selection-review-09.json", True),
                                 ("runtime-selection-review.json", False)):
            with self.subTest(review=review):
                self.select("native-runtime-rescue-completion-09.json", review, explicit=explicit)
                old = copy.deepcopy(self.authority)
                del old["renewed_completion_amendment"]
                self.write(self.authority_path, old)
                self.run.require_s23_runtime_authority()
                old["completion_amendment"]["owner_prompt_sha256"] = "wrong"
                self.write(self.authority_path, old)
                with self.assertRaisesRegex(self.subject.LabError, "^S23_RUNTIME_AUTHORITY$"):
                    self.run.require_s23_runtime_authority()

    def test_retained_selection_requires_new_amendment_and_preserves_counter(self):
        self.select(RETAINED_SELECTION, RETAINED_REVIEW)
        for key in self.authority["retained_completion_amendment"]:
            changed = copy.deepcopy(self.authority)
            del changed["retained_completion_amendment"][key]
            self.write(self.authority_path, changed)
            code = "S23_RUNTIME_AUTHORITY" if key == "owner_prompt_sha256" else "S23_RETAINED_RUNTIME_AUTHORITY"
            with self.subTest(key=key), self.assertRaisesRegex(self.subject.LabError, "^" + code + "$"):
                self.run.require_s23_runtime_authority()
        for count in (14, True, 0x100000000):
            changed = copy.deepcopy(self.authority)
            changed["retained_continuations"]["debited"] = count
            self.write(self.authority_path, changed)
            with self.subTest(count=count), self.assertRaisesRegex(self.subject.LabError, "^S23_RETAINED_RUNTIME_AUTHORITY$"):
                self.run.require_s23_runtime_authority()
        changed = copy.deepcopy(self.authority)
        changed["retained_continuations"]["debited"] = 25
        # Older amendments stay historical; only the new one binds renewed04.
        changed["renewed_completion_amendment"]["owner_prompt_sha256"] = "historical"
        self.write(self.authority_path, changed)
        self.run.require_s23_runtime_authority()

    def test_retained_successor_preserves_prior_debit_before_next_launch(self):
        self.select(RETAINED_SUCCESSOR_SELECTION, RETAINED_SUCCESSOR_REVIEW)
        self.run.require_s23_runtime_authority()
        changed = copy.deepcopy(self.authority)
        changed["retained_continuations"]["debited"] = 15
        self.write(self.authority_path, changed)
        with self.assertRaisesRegex(self.subject.LabError, "^S23_RETAINED_RUNTIME_AUTHORITY$"):
            self.run.require_s23_runtime_authority()

    def test_no_selection_needs_no_new_authority(self):
        self.authority_path.unlink()
        self.run.require_s23_runtime_authority()

    def test_real_v3_audit_and_read_cannot_use_historical_financial_runtime(self):
        support = SUPPORT / 'programs/CEC-PNDR/conformance/s23'
        with mock.patch.object(sys, 'path', [str(support), *sys.path]):
            import gated_completion_authority as authority
            import test_gated_completion_authority as fixtures
        here = self.support / 'programs/CEC-PNDR/conformance/s23'
        source = here / 'gated_completion_authority.py'
        self.write(source, (support / source.name).read_bytes())
        self.run.require_s23_runtime_authority.__func__.__globals__['importlib'] = importlib
        selected = self.control / 'native-runtime-gated-completion-01.json'
        recovery_selected = self.control / 'native-runtime-gated-storage-recovery-01.json'
        recovery_selected03 = self.control / 'native-runtime-gated-storage-recovery-03.json'
        recovery_selected04 = self.control / 'native-runtime-gated-storage-recovery-04.json'
        recovery_selected05 = self.control / 'native-runtime-gated-storage-recovery-05.json'
        recovery_selected06 = self.control / 'native-runtime-gated-storage-recovery-06.json'
        recovery_selected07 = self.control / 'native-runtime-gated-storage-recovery-07.json'
        recovery_selected08 = self.control / 'native-runtime-gated-storage-recovery-08.json'
        for path in (selected, recovery_selected, recovery_selected03, recovery_selected04, recovery_selected05, recovery_selected06, recovery_selected07, recovery_selected08):
            self.write(path, b'inert exact selection for admission-only test')
        pin = self.subject.digest(selected)

        def check(value, path, prompt):
            self.run.runtime_selection = {'path': str(path), 'sha256': pin,
                'owner_prompt_sha256': prompt,
                'gated_authority_validator_sha256': self.subject.digest(source)}
            raw = authority.encoded(value)
            self.write(self.control / 'gated-completion-authority.json', raw)
            self.write(here / 'GATED-COMPLETION-AUTHORITY.json', raw)
            self.run.require_s23_runtime_authority()

        # A real historical v2 financial reservation retains its admission.
        old = fixtures.StartupRecoveryTests().advance(fixtures.startup_fixture()[0])
        admission = fixtures.startup_admission(old,
            bindings=dict(old['bindings'], runtime_selection_sha256=pin))
        historical = authority.reserve(authority.encoded(old), 'completion', authority.encoded(admission))
        check(historical, selected, historical['user_prompt_sha256'])

        _, _, args, kwargs = fixtures.storage_fixture()
        kwargs['bindings']['runtime_selection_sha256'] = pin
        value = authority.storage_recovery_successor(*args, **kwargs)
        for stage in ('storage-audit', 'recovery-observation', 'completion'):
            running = authority.reserve_recovery(authority.encoded(value), stage,
                authority.encoded(fixtures.storage_admission(value)))
            # These are otherwise matching old prompt/runtime/debit identities;
            # the historical runtime must refuse the entire new schema.
            with self.subTest(stage=stage), self.assertRaisesRegex(
                    self.subject.LabError, '^S23_GATED_RUNTIME_AUTHORITY$'):
                check(running, selected, running['user_prompt_sha256'])
            prompt = running['storage_recovery']['user_prompt_sha256']
            for path in (recovery_selected,recovery_selected03,recovery_selected04,recovery_selected05,recovery_selected06,recovery_selected07,recovery_selected08):
                if stage == 'completion':
                    check(running,path,prompt)
                else:
                    with self.subTest(recovery=stage,selection=path.name), self.assertRaisesRegex(
                            self.subject.LabError, '^S23_STORAGE_RECOVERY_RUNTIME_AUTHORITY$'):
                        check(running,path,prompt)
            value = authority.finish_recovery(authority.encoded(running),
                authority.encoded(fixtures.storage_result(running)))


class S06PreparationReconciliationTests(unittest.TestCase):
    def test_status_is_not_a_plan_and_original_result_is_never_replaced(self):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name == 'Journey')
        method = next(n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name == 'command')
        with tempfile.TemporaryDirectory(prefix='cec-s06-prepare-reconcile-') as temporary:
            root = Path(temporary)/'run-03'
            (root/'requests').mkdir(parents=True)
            (root/'results').mkdir()
            def need(value,code):
                if not value:raise RuntimeError(code)
            def exact(path,value):
                if path.exists():self.assertEqual(path.read_bytes(),value)
                else:path.write_bytes(value)
            namespace = dict(base=types.SimpleNamespace(ROOT=root,encoded=lambda v:json.dumps(v).encode()),
                             need=need,exact=exact,read=lambda p:json.loads(p.read_text()))
            exec(compile(ast.Module(body=[method],type_ignores=[]),str(source),'exec'),namespace)
            command = namespace['command']
            label = 'alice-realize-entry-prepare'
            bad = dict(response=dict(status='observed',staking=dict(plans=[dict(plan='11'*32)])))
            original = root/'results'/f'{label}.json'
            original.write_text(json.dumps(bad))
            original_bytes = original.read_bytes()
            (root/'requests'/f'{label}.retained').write_text('original-retained-id')
            runner = types.SimpleNamespace(step=lambda *a,**kw:self.fail('existing result cannot dispatch'))
            operation = dict(op='realize_entry',fee=1,claim='22'*32)
            with self.assertRaisesRegex(RuntimeError,'^S06_PREPARE_UNKNOWN_RECONCILE_ORIGINAL$'):
                command(runner,label,0,operation)
            self.assertEqual(original.read_bytes(),original_bytes)
            self.assertFalse((root/'results'/f'{label}-reconciled.json').exists())
            good = dict(response=dict(status='observed',staking=dict(plan='33'*32)))
            (root/'results/bob-realize-entry-prepare.json').write_text(json.dumps(good))
            self.assertEqual(command(runner,'bob-realize-entry-prepare',1,operation),good)


class S06StableHistoryTests(unittest.TestCase):
    def test_new_capture_waits_for_successor_and_old_or_partial_bytes_are_preserved(self):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Journey')
        method = next(n for n in journey.body if isinstance(n, ast.FunctionDef) and n.name == 'history')
        with tempfile.TemporaryDirectory(prefix='cec-s06-stable-history-') as temporary:
            root = Path(temporary)
            (root/'history').mkdir()
            def need(value, code):
                if not value:raise RuntimeError(code)
            def exact(path, value):
                self.assertFalse(path.exists())
                path.write_bytes(value)
            namespace = dict(base=types.SimpleNamespace(ROOT=root,encoded=lambda v:json.dumps(v).encode()),
                             need=need,exact=exact,json=json,read=lambda p:json.loads(p.read_text()))
            exec(compile(ast.Module(body=[method],type_ignores=[]),str(source),'exec'),namespace)
            class Checkpoint:
                height = 1
                block = b'{"block":{"header":{"validators_hash":"same","next_validators_hash":"same"}}}'
                commit = b'canonical-commit-data'
                replay = types.SimpleNamespace(state_hash=bytes(32),root=bytes(32),tree_size=1,engine_block_hash=bytes(32))
            # Selection-order DATA only; this does not fake native finality.
            events = []
            observed = iter([1,2])
            def api(index, operation, **fields):
                self.assertEqual(index,1)
                events.append(operation)
                if operation == 'get_health':return dict(height=next(observed))
                self.assertEqual(events[:2],['get_health','get_health'])
                self.assertEqual(fields,dict(height=1))
                return Checkpoint()
            def until(observe, predicate, code, seconds):
                self.assertEqual((code,seconds),('S06_STABLE_HISTORY_FOLLOW_ON',120))
                self.assertFalse(predicate(observe()))
                self.assertTrue(predicate(observe()))
            runner = types.SimpleNamespace(api=api,until=until,
                lab=types.SimpleNamespace(checkpoints=types.SimpleNamespace(Checkpoint=Checkpoint)))
            namespace['history'](runner,1)
            self.assertEqual(events,['get_health','get_health','get_checkpoint'])
            commit = root/'history/commit-1.json'
            commit.write_bytes(b'original-retained-seen-commit')
            namespace['history'](runner,1)
            self.assertEqual(commit.read_bytes(),b'original-retained-seen-commit')
            self.assertEqual(len(events),3)
            (root/'history/block-2.json').write_bytes(b'original-partial')
            with self.assertRaisesRegex(RuntimeError,'^S06_PARTIAL_CAPTURE_RECONCILE_REQUIRED$'):
                namespace['history'](runner,2)
            self.assertEqual((root/'history/block-2.json').read_bytes(),b'original-partial')
            self.assertEqual(len(events),3)


class S06RestoreContinuationTests(unittest.TestCase):
    def test_completed_restore_finishes_only_missing_checks_and_refuses_bad_evidence(self):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Journey')
        methods = [n for n in journey.body if isinstance(n, ast.FunctionDef)
                   and n.name in ('finish_restore_checks', 'restore')]
        with tempfile.TemporaryDirectory(prefix='cec-s06-restored-checks-') as temporary:
            root = Path(temporary)
            def write(name, value):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
            def digest(path):
                return hashlib.sha256(path.read_bytes()).hexdigest()
            def need(value, code):
                if not value:raise RuntimeError(code)
            namespace = dict(base=types.SimpleNamespace(ROOT=root), read=lambda p:json.loads(p.read_text()),
                             need=need, sha=digest)
            exec(compile(ast.Module(body=methods, type_ignores=[]), str(source), 'exec'), namespace)
            write('restored/bob/restore-complete', b'CEC-S26-RESTORED-REOPENED\n')
            write('saved-recovery/bob-original-kit', b'kit')
            write('saved-recovery/bob-original-card.json', b'card')
            write('original-owner-offline.json', dict(kit_sha256=digest(root/'saved-recovery/bob-original-kit'),
                                                     card_sha256=digest(root/'saved-recovery/bob-original-card.json')))
            write('restored/bob/owner-paths.json', dict(status='ORIGINAL_KIT_RESTORED',disk_reopened=True,verified_height=5))
            write('saved-recovery/bob-original-writer-header', b'retained-header')
            header = digest(root/'saved-recovery/bob-original-writer-header')
            write('saved-recovery/bob-original-writer-header.saved.json', dict(sha256=header))
            refusal = dict(status='PASS',saved_original_header_sha256=header,
                           selected_original_survivor_denied_stale_header=True,
                           request_body_dispatched=False,new_signature_or_old_wallet_start=False)
            imported = dict(height=6,status='PASS',original_kit_only=True,healthy_original_pair=True,
                            disk_reopened=True,new_financial_approval_or_proof=False,inventory={},
                            scope='authenticated-mixed-liquid-funded-entry-move-exit-history')
            for kind in ('block','commit','replay'):write(f'history/{kind}-7.json', b'retained')
            calls = []
            def step(name):
                calls.append(name)
                if name == 'recovery-stale-writer-check':write('restored/recovery-stale-writer-refusal.json', refusal)
                elif name == 'recovery-import-checks':write('recovery-import-checks-s06-at-6-0.json', imported)
                else:raise AssertionError(name)
            runner = types.SimpleNamespace(step=step)
            runner.finish_restore_checks = lambda:namespace['finish_restore_checks'](runner)
            namespace['restore'](runner)
            self.assertEqual(calls, ['recovery-stale-writer-check','recovery-import-checks'])
            namespace['restore'](runner)
            self.assertEqual(len(calls), 2)
            (root/'recovery-import-checks-s06-at-6-0.json').unlink()
            namespace['restore'](runner)
            self.assertEqual(calls[-1], 'recovery-import-checks')
            write('restored/recovery-stale-writer-refusal.json', dict(refusal,request_body_dispatched=True))
            with self.assertRaisesRegex(RuntimeError, '^S06_ORIGINAL_STALE_WRITER_REFUSAL$'):
                namespace['restore'](runner)
            self.assertEqual(len(calls), 3)


class SwapsS05LauncherSelectionTests(unittest.TestCase):
    """Exercise slice admission and crossed-profile refusals without services."""
    def setUp(self):
        tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
        names = {"LabError", "require", "swaps_s04_run_path", "swaps_s05_run_path", "swaps_s06_run_path",
                 "_current_local_topology", "require_generated_profile", "reviewed_guard_candidate"}
        body = [node for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
        self.scope = dict(Path=Path, re=re, SWAPS_S05_GUARD_CANDIDATE_SHA256=None,
                          SWAPS_S05_GUARD_BINARY_SHA256=None, SWAPS_S06_GUARD_CANDIDATE_SHA256=None, SWAPS_S06_GUARD_BINARY_SHA256=None)
        exec(compile(ast.Module(body=body, type_ignores=[]), str(DRIVER), 'exec'), self.scope)
        self.scope.update(swaps_s07=False, swaps_s08=False, swaps_s09=False, swaps_s18=False,
                          wallet_s08_plan=lambda plan:False)
        self.base = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS')

    def test_only_explicit_s05_root_and_four_validators_are_admitted(self):
        admitted = self.scope['swaps_s05_run_path']
        self.assertTrue(admitted(self.base/'S05/r1/native'))
        for path in ('S05/r2/native', 'S05/p1/native', 'S05/r1/native-copy',
                     'S05/r1/../r1/native', 'S04/r1/native', 'S04/r15/native'):
            self.assertFalse(admitted(self.base/path), path)
        self.assertTrue(self.scope['swaps_s04_run_path'](self.base/'S04/r15/native'))
        self.assertFalse(self.scope['swaps_s04_run_path'](self.base/'S05/r1/native'))
        topology = self.scope['_current_local_topology']
        self.assertTrue(topology(dict(validator_count=4, swaps_s05={})))
        for plan in (dict(validator_count=9, swaps_s05={}),
                     dict(validator_count=True, swaps_s05={}),
                     dict(validator_count=4, swaps_s05={}, swaps_s04={}),
                     dict(validator_count=4, swaps_s05={}, dpos_s06={})):
            self.assertFalse(topology(plan))

    def profile_fixture(self):
        identity = dict(profile_id_hex='1'*64, artifact_sha256={'fixture':'2'*64},
                        swaps_s05_local_profile_hex='3'*64, nam_s12_service_capacity_hex='4'*64,
                        swaps_s04_local_profile_hex='5'*64)
        staking = dict(local_profile_hex=identity['swaps_s05_local_profile_hex'], epoch_blocks=240)
        policy = dict(selected='fixture')
        plan = dict(swaps_s05=staking, swaps_s05_binding=dict(capacity_id_hex='4'*64),
                    resource_policy=policy, pndr_local_authorization=True)
        descriptor = dict(schema_version='cec-network-swaps-s05-local-v1', staking=staking,
                          profile_id='1'*64, genesis_artifact='6'*64, resource_policy=policy)
        generated = dict(swaps_s05=True, profile_id_hex='1'*64, genesis_artifact_hex='6'*64,
                         resource_policy_id_hex='7'*64, descriptor_id_hex='8'*64,
                         pndr_local_authorization=True)
        files = {'normalized-plan.json':plan, 'network-descriptor.json':descriptor,
                 'generated-public.json':generated,
                 'app-state.json':dict(schema_version='cec-engine-app-state-nam-v1',
                     network_descriptor_hex=b'descriptor'.hex(), nam_genesis_hex=b'genesis'.hex()),
                 'initialization-trust.json':dict(proof='1'*64, genesis_artifact='6'*64,
                                                policy='7'*64, descriptor='8'*64)}
        self.scope.update(read_json=lambda path, *args:files[path.name],
                          profile_file=lambda path:b'descriptor' if path.name == 'network-descriptor.json' else b'genesis',
                          profile_artifact_hashes=lambda *args:identity['artifact_sha256'])
        return identity, files

    def test_generated_s05_binds_its_descriptor_profile_and_capacity(self):
        identity, files = self.profile_fixture()
        check = self.scope['require_generated_profile']
        self.assertIs(check(Path('/disposable-run'), identity), files['generated-public.json'])
        mutations = [('network-descriptor.json', 'schema_version', 'cec-network-swaps-s04-local-v1'),
                     ('generated-public.json', 'swaps_s05', False),
                     ('generated-public.json', 'profile_id_hex', '9'*64)]
        for filename, key, substituted in mutations:
            with self.subTest(boundary=key):
                saved = files[filename][key]
                files[filename][key] = substituted
                with self.assertRaisesRegex(self.scope['LabError'], '^RUN_CURRENT_NAM_IDENTITY_MISMATCH$'):
                    check(Path('/disposable-run'), identity)
                files[filename][key] = saved
        files['normalized-plan.json']['swaps_s05']['local_profile_hex'] = identity['swaps_s04_local_profile_hex']
        with self.assertRaisesRegex(self.scope['LabError'], '^RUN_CURRENT_NAM_IDENTITY_MISMATCH$'):
            check(Path('/disposable-run'), identity)
        files['normalized-plan.json']['swaps_s05']['local_profile_hex'] = identity['swaps_s05_local_profile_hex']
        files['normalized-plan.json']['swaps_s05_binding']['capacity_id_hex'] = '0'*64
        with self.assertRaisesRegex(self.scope['LabError'], '^RUN_CURRENT_NAM_IDENTITY_MISMATCH$'):
            check(Path('/disposable-run'), identity)

    def test_s05_permit_keeps_distinct_scope_and_exact_artifact_bindings(self):
        tree = ast.parse(DRIVER.read_text())
        tail = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_finish_initialization_tail')
        permit = next(node for node in tail.body if isinstance(node, ast.If)
                      and isinstance(node.test, ast.Name) and node.test.id == 'pndr_local')
        bind = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == 'bind_p3_pool_authorization')
        exec(compile(ast.Module(body=[bind], type_ignores=[]), str(DRIVER), 'exec'), self.scope)
        profiles = ['dpos_i5','dpos_p3','dpos_p5','dpos_p6','dpos_p7','dpos_p9',
                    'dpos_p10','dpos_p11','nam_s10','nam_s12','dpos_s06','swaps_s04','swaps_s05','swaps_s06','swaps_s07','swaps_s08','swaps_s09','swaps_s18']
        for selected in ('swaps_s04', 'swaps_s05'):
            with self.subTest(selected=selected):
                pools = [dict(consensus_hex=f'{index+1:064x}', pool_id_hex=f'{index+11:064x}',
                              operator_public_key_hex=f'{index+21:064x}', initial_power=100)
                         for index in range(4)]
                nodes = [dict(operator_id=f'v{index:03}', comet_public_key_hex=pool['consensus_hex'],
                              engine_node_id=f'node{index}', api_address='127.0.0.1:1',
                              abci_address='127.0.0.1:2', engine_rpc='127.0.0.1:3')
                         for index, pool in enumerate(pools)]
                generated = {key:'a'*64 for key in ('network_id_hex','config_hash_hex','genesis_hash_hex',
                    'profile_id_hex','genesis_artifact_hex','resource_policy_id_hex','descriptor_id_hex')}
                generated.update(native_genesis_pools=pools, validators=[dict(cec_public_key_hex='b'*64,
                    comet_public_key_hex=node['comet_public_key_hex'],libp2p_peer_id='peer',
                    listen_multiaddress='/ip4/127.0.0.1/tcp/4') for node in nodes])
                binaries = {role:dict(sha256=str(index)*64) for index, role in
                            enumerate(('engine','engine_guard','helper'), 1)}
                binding = dict(selected=selected)
                written = []
                self.scope.update({profile:profile == selected for profile in profiles})
                self.scope.update(run=Path('/disposable-run'), run_id='run', pndr_local=True,
                    nodes=nodes, generated=generated, binaries=binaries, genesis_hash='c'*64,
                    native_roster=[dict(engine_p2p='127.0.0.1:5') for _ in nodes],
                    plan=dict(validator_count=4, **{selected:dict(local_profile_hex='d'*64),
                        selected+'_binding':binding}, local=dict(optional_selection='selected')),
                    digest=lambda path:'e'*64, json=json,
                    write_new=lambda path, raw:written.append((path, json.loads(raw))))
                exec(compile(ast.Module(body=[permit], type_ignores=[]), str(DRIVER), 'exec'), self.scope)
                self.assertEqual(len(written), 1)
                authorization = written[0][1]
                self.assertEqual(authorization['schema_version'],
                                 'cec-'+selected.replace('_','-')+'-local-network-authorization-v1')
                self.assertEqual(authorization['pndr_binding'], binding)
                self.assertEqual(authorization['local_profile_hex'], 'd'*64)
                self.assertEqual(authorization['native_artifacts'],
                    {name+'_sha256_hex':binaries[role]['sha256'] for name, role in
                     (('engine','engine'),('guard','engine_guard'),('observer','helper'))})

    def test_s05_writer_initialization_refuses_s04_result(self):
        tree = ast.parse(DRIVER.read_text())
        tail = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_finish_initialization_tail')
        initialization = next(node for node in tail.body if isinstance(node, ast.If)
                              and any(isinstance(child, ast.Constant)
                                      and child.value == '__initialize_swaps_s05_writers'
                                      for child in ast.walk(node)))
        calls = []
        result = dict(status='SWAPS_S05_WRITERS_INITIALIZED', validators=4, engine_genesis_sha256='a'*64)
        self.scope.update(swaps_s04=False, swaps_s05=True, swaps_s06=False, run=Path('/disposable-run'),
            generator='/disposable-generator', genesis_hash='a'*64,
            plan=dict(local=dict(proof_workers=1)), read_json=lambda path:result,
            command=lambda argv, *args:calls.append(argv))
        exec(compile(ast.Module(body=[initialization], type_ignores=[]), str(DRIVER), 'exec'), self.scope)
        self.assertEqual(calls, [['/disposable-generator','__initialize_swaps_s05_writers','/disposable-run']])
        result['status'] = 'SWAPS_S04_WRITERS_INITIALIZED'
        with self.assertRaisesRegex(self.scope['LabError'], '^SWAPS_S05_NATIVE_WRITER_INITIALIZATION$'):
            exec(compile(ast.Module(body=[initialization], type_ignores=[]), str(DRIVER), 'exec'), self.scope)

    def test_s05_without_reviewed_guard_pin_refuses_before_file_access(self):
        with self.assertRaisesRegex(self.scope['LabError'], '^DPOS_I5_REVIEWED_GUARD_PIN_REQUIRED$'):
            self.scope['reviewed_guard_candidate'](Path('/must-not-open'), swaps_s05=True)


class SwapsS06LauncherSelectionTests(unittest.TestCase):
    """Exercise slice admission and crossed-profile refusals without services."""
    def setUp(self):
        tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
        names = {"LabError", "require", "swaps_s04_run_path", "swaps_s05_run_path", "swaps_s06_run_path",
                 "_current_local_topology", "require_generated_profile", "reviewed_guard_candidate"}
        body = [node for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
        self.scope = dict(Path=Path, re=re, SWAPS_S06_GUARD_CANDIDATE_SHA256=None,
                          SWAPS_S06_GUARD_BINARY_SHA256=None, SWAPS_S05_GUARD_CANDIDATE_SHA256=None, SWAPS_S05_GUARD_BINARY_SHA256=None)
        exec(compile(ast.Module(body=body, type_ignores=[]), str(DRIVER), 'exec'), self.scope)
        self.scope.update(swaps_s07=False, swaps_s08=False, swaps_s09=False, swaps_s18=False,
                          wallet_s08_plan=lambda plan:False)
        self.base = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS')

    def test_only_explicit_s05_root_and_four_validators_are_admitted(self):
        admitted = self.scope['swaps_s06_run_path']
        self.assertTrue(admitted(self.base/'S06/r3/native'))
        for path in ('S06/r1/native', 'S06/r2/native', 'S06/r4/native', 'S06/p1/native', 'S06/r3/native-copy',
                     'S06/r3/../r3/native', 'S04/r1/native', 'S04/r15/native'):
            self.assertFalse(admitted(self.base/path), path)
        self.assertTrue(self.scope['swaps_s04_run_path'](self.base/'S04/r15/native'))
        self.assertFalse(self.scope['swaps_s04_run_path'](self.base/'S06/r3/native'))
        topology = self.scope['_current_local_topology']
        self.assertTrue(topology(dict(validator_count=4, swaps_s06={})))
        for plan in (dict(validator_count=9, swaps_s06={}),
                     dict(validator_count=True, swaps_s06={}),
                     dict(validator_count=4, swaps_s06={}, swaps_s04={}),
                     dict(validator_count=4, swaps_s06={}, dpos_s06={})):
            self.assertFalse(topology(plan))

    def profile_fixture(self):
        identity = dict(profile_id_hex='1'*64, artifact_sha256={'fixture':'2'*64},
                        swaps_s06_local_profile_hex='3'*64, nam_s12_service_capacity_hex='4'*64,
                        swaps_s04_local_profile_hex='5'*64)
        staking = dict(local_profile_hex=identity['swaps_s06_local_profile_hex'], epoch_blocks=5)
        policy = dict(selected='fixture')
        plan = dict(swaps_s06=staking, swaps_s06_binding=dict(capacity_id_hex='4'*64),
                    resource_policy=policy, pndr_local_authorization=True)
        descriptor = dict(schema_version='cec-network-swaps-s06-local-v1', staking=staking,
                          profile_id='1'*64, genesis_artifact='6'*64, resource_policy=policy)
        generated = dict(swaps_s06=True, profile_id_hex='1'*64, genesis_artifact_hex='6'*64,
                         resource_policy_id_hex='7'*64, descriptor_id_hex='8'*64,
                         pndr_local_authorization=True)
        files = {'normalized-plan.json':plan, 'network-descriptor.json':descriptor,
                 'generated-public.json':generated,
                 'app-state.json':dict(schema_version='cec-engine-app-state-nam-v1',
                     network_descriptor_hex=b'descriptor'.hex(), nam_genesis_hex=b'genesis'.hex()),
                 'initialization-trust.json':dict(proof='1'*64, genesis_artifact='6'*64,
                                                policy='7'*64, descriptor='8'*64)}
        self.scope.update(read_json=lambda path, *args:files[path.name],
                          profile_file=lambda path:b'descriptor' if path.name == 'network-descriptor.json' else b'genesis',
                          profile_artifact_hashes=lambda *args:identity['artifact_sha256'])
        return identity, files

    def test_generated_s05_binds_its_descriptor_profile_and_capacity(self):
        identity, files = self.profile_fixture()
        check = self.scope['require_generated_profile']
        self.assertIs(check(Path('/disposable-run'), identity), files['generated-public.json'])
        mutations = [('network-descriptor.json', 'schema_version', 'cec-network-swaps-s04-local-v1'),
                     ('generated-public.json', 'swaps_s06', False),
                     ('generated-public.json', 'profile_id_hex', '9'*64)]
        for filename, key, substituted in mutations:
            with self.subTest(boundary=key):
                saved = files[filename][key]
                files[filename][key] = substituted
                with self.assertRaisesRegex(self.scope['LabError'], '^RUN_CURRENT_NAM_IDENTITY_MISMATCH$'):
                    check(Path('/disposable-run'), identity)
                files[filename][key] = saved
        files['normalized-plan.json']['swaps_s06']['local_profile_hex'] = identity['swaps_s04_local_profile_hex']
        with self.assertRaisesRegex(self.scope['LabError'], '^RUN_CURRENT_NAM_IDENTITY_MISMATCH$'):
            check(Path('/disposable-run'), identity)
        files['normalized-plan.json']['swaps_s06']['local_profile_hex'] = identity['swaps_s06_local_profile_hex']
        files['normalized-plan.json']['swaps_s06_binding']['capacity_id_hex'] = '0'*64
        with self.assertRaisesRegex(self.scope['LabError'], '^RUN_CURRENT_NAM_IDENTITY_MISMATCH$'):
            check(Path('/disposable-run'), identity)

    def test_s05_permit_keeps_distinct_scope_and_exact_artifact_bindings(self):
        self.check_permit_for_selections(('swaps_s04', 'swaps_s06'))

    def check_permit_for_selections(self, selections):
        tree = ast.parse(DRIVER.read_text())
        tail = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_finish_initialization_tail')
        permit = next(node for node in tail.body if isinstance(node, ast.If)
                      and isinstance(node.test, ast.Name) and node.test.id == 'pndr_local')
        bind = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == 'bind_p3_pool_authorization')
        exec(compile(ast.Module(body=[bind], type_ignores=[]), str(DRIVER), 'exec'), self.scope)
        profiles = ['dpos_i5','dpos_p3','dpos_p5','dpos_p6','dpos_p7','dpos_p9',
                    'dpos_p10','dpos_p11','nam_s10','nam_s12','dpos_s06','swaps_s04','swaps_s05','swaps_s06','swaps_s07','swaps_s08','swaps_s09','swaps_s18']
        for selected in selections:
            with self.subTest(selected=selected):
                pools = [dict(consensus_hex=f'{index+1:064x}', pool_id_hex=f'{index+11:064x}',
                              operator_public_key_hex=f'{index+21:064x}', initial_power=100)
                         for index in range(4)]
                nodes = [dict(operator_id=f'v{index:03}', comet_public_key_hex=pool['consensus_hex'],
                              engine_node_id=f'node{index}', api_address='127.0.0.1:1',
                              abci_address='127.0.0.1:2', engine_rpc='127.0.0.1:3')
                         for index, pool in enumerate(pools)]
                generated = {key:'a'*64 for key in ('network_id_hex','config_hash_hex','genesis_hash_hex',
                    'profile_id_hex','genesis_artifact_hex','resource_policy_id_hex','descriptor_id_hex')}
                generated.update(native_genesis_pools=pools, validators=[dict(cec_public_key_hex='b'*64,
                    comet_public_key_hex=node['comet_public_key_hex'],libp2p_peer_id='peer',
                    listen_multiaddress='/ip4/127.0.0.1/tcp/4') for node in nodes])
                binaries = {role:dict(sha256=str(index)*64) for index, role in
                            enumerate(('engine','engine_guard','helper'), 1)}
                binding = dict(selected=selected)
                written = []
                self.scope.update({profile:profile == selected for profile in profiles})
                self.scope.update(run=Path('/disposable-run'), run_id='run', pndr_local=True,
                    nodes=nodes, generated=generated, binaries=binaries, genesis_hash='c'*64,
                    native_roster=[dict(engine_p2p='127.0.0.1:5') for _ in nodes],
                    plan=dict(validator_count=4, **{selected:dict(local_profile_hex='d'*64),
                        selected+'_binding':binding}, local=dict(optional_selection='selected')),
                    digest=lambda path:'e'*64, json=json,
                    write_new=lambda path, raw:written.append((path, json.loads(raw))))
                exec(compile(ast.Module(body=[permit], type_ignores=[]), str(DRIVER), 'exec'), self.scope)
                self.assertEqual(len(written), 1)
                authorization = written[0][1]
                self.assertEqual(authorization['schema_version'],
                                 'cec-'+selected.replace('_','-')+'-local-network-authorization-v1')
                self.assertEqual(authorization['pndr_binding'], binding)
                self.assertEqual(authorization['local_profile_hex'], 'd'*64)
                self.assertEqual(authorization['native_artifacts'],
                    {name+'_sha256_hex':binaries[role]['sha256'] for name, role in
                     (('engine','engine'),('guard','engine_guard'),('observer','helper'))})

    def test_s05_writer_initialization_refuses_s04_result(self):
        tree = ast.parse(DRIVER.read_text())
        tail = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_finish_initialization_tail')
        initialization = next(node for node in tail.body if isinstance(node, ast.If)
                              and any(isinstance(child, ast.Constant)
                                      and child.value == '__initialize_swaps_s06_writers'
                                      for child in ast.walk(node)))
        calls = []
        result = dict(status='SWAPS_S06_WRITERS_INITIALIZED', validators=4, engine_genesis_sha256='a'*64)
        self.scope.update(swaps_s04=False, swaps_s05=False, swaps_s06=True, run=Path('/disposable-run'),
            generator='/disposable-generator', genesis_hash='a'*64,
            plan=dict(local=dict(proof_workers=1)), read_json=lambda path:result,
            command=lambda argv, *args:calls.append(argv))
        exec(compile(ast.Module(body=[initialization], type_ignores=[]), str(DRIVER), 'exec'), self.scope)
        self.assertEqual(calls, [['/disposable-generator','__initialize_swaps_s06_writers','/disposable-run']])
        result['status'] = 'SWAPS_S04_WRITERS_INITIALIZED'
        with self.assertRaisesRegex(self.scope['LabError'], '^SWAPS_S06_NATIVE_WRITER_INITIALIZATION$'):
            exec(compile(ast.Module(body=[initialization], type_ignores=[]), str(DRIVER), 'exec'), self.scope)

    def test_s05_without_reviewed_guard_pin_refuses_before_file_access(self):
        with self.assertRaisesRegex(self.scope['LabError'], '^DPOS_I5_REVIEWED_GUARD_PIN_REQUIRED$'):
            self.scope['reviewed_guard_candidate'](Path('/must-not-open'), swaps_s06=True)


class SwapsS18LauncherSelectionTests(SwapsS06LauncherSelectionTests):
    """The new exact enrollment and its crossed-profile refusals, without services."""
    def setUp(self):
        super().setUp()
        tree = ast.parse(DRIVER.read_text())
        names = {"swaps_s18_run_path", "guarded_engine_provenance",
                 "matches_guarded_engine_provenance", "reference_guard_candidate"}
        body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        # Load actual public pin constants; the missing reviewed S18 pins must
        # refuse, without allowing a predecessor constant to appoint them.
        body += [node for node in tree.body if isinstance(node, ast.Assign)
                 and any(isinstance(target, ast.Name) and ("GUARD_" in target.id)
                         and target.id != "DEFAULT_GUARD_CANDIDATE" for target in node.targets)]
        self.scope.update(DEFAULT_GUARD_CANDIDATE=Path('/must-not-open'), ROOT=DRIVER.parent.parent,
                          os=os)
        exec(compile(ast.Module(body=body, type_ignores=[]), str(DRIVER), 'exec'), self.scope)

    def profile_fixture(self):
        identity, files = super().profile_fixture()
        # Convert only the fresh disposable public fixture, never retained data.
        identity = {key.replace('s06', 's18'):value for key, value in identity.items()}
        files = json.loads(json.dumps(files).replace('swaps_s06', 'swaps_s18').replace('swaps-s06', 'swaps-s18'))
        self.scope.update(read_json=lambda path, *args:files[path.name],
                          profile_artifact_hashes=lambda *args:identity['artifact_sha256'])
        return identity, files

    def test_only_explicit_s05_root_and_four_validators_are_admitted(self):
        admitted = self.scope['swaps_s18_run_path']
        self.assertTrue(admitted(self.base/'S18-P2/r2/native'))
        self.assertTrue(admitted(self.base/'S18-P2/r3/native'))
        for path in ('S18-P2/r1/native', 'S18-P1/r1/native', 'S18-P2/r2/native-copy',
                     'S18-P2/r2/../r2/native', 'S18-P2/r4/native', 'S09-P2/r1/native', 'S08/r2/native'):
            self.assertFalse(admitted(self.base/path), path)
        for name in ('r2', 'r3'):
            for tail in (f'{name}/./native', f'{name}//native', f'{name}/native/',
                         f'{name}/../{name}/native'):
                self.assertFalse(admitted(str(self.base) + '/S18-P2/' + tail), tail)
        topology = self.scope['_current_local_topology']
        self.assertTrue(topology(dict(validator_count=4, swaps_s18={})))
        for plan in (dict(validator_count=9, swaps_s18={}),
                     dict(validator_count=True, swaps_s18={}),
                     dict(validator_count=4, swaps_s18={}, swaps_s09={}),
                     dict(validator_count=4, swaps_s18={}, dpos_s06={})):
            self.assertFalse(topology(plan))

    def test_r3_initialize_checks_raw_root_before_alias_normalization(self):
        tree = ast.parse(DRIVER.read_text())
        initialize = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                          and node.name == 'initialize')
        guard = next(node for node in initialize.body if isinstance(node, ast.Expr)
                     and any(isinstance(child, ast.Constant)
                             and child.value == 'SWAPS_S18_EXACT_FRESH_ROOT_REQUIRED'
                             for child in ast.walk(node)))
        subject = compile(ast.Module(body=[guard], type_ignores=[]), str(DRIVER), 'exec')
        self.scope['swaps_s18'] = True
        for name in ('r2', 'r3'):
            root = str(self.base) + f'/S18-P2/{name}'
            self.scope['args'] = types.SimpleNamespace(run_dir=root + '/native')
            exec(subject, self.scope)
            for alias in ('/./native', '/native/', '/../' + name + '/native'):
                self.scope['args'] = types.SimpleNamespace(run_dir=root + alias)
                with self.assertRaisesRegex(self.scope['LabError'], '^SWAPS_S18_EXACT_FRESH_ROOT_REQUIRED$'):
                    exec(subject, self.scope)

    def test_r3_start_requires_joined_standing_authority_before_signing_or_spawn(self):
        tree = ast.parse(DRIVER.read_text())
        run = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Run')
        methods = [node for node in run.body if isinstance(node, ast.FunctionDef)
                   and node.name in ('start', '_check_swaps_s18_start')]
        body = ast.ClassDef(name='StartRun', bases=[], keywords=[], body=methods, decorator_list=[])
        exec(compile(ast.fix_missing_locations(ast.Module(body=[body], type_ignores=[])), str(DRIVER), 'exec'), self.scope)
        subject = self.scope['StartRun']()
        subject.path = self.base/'S18-P2/r3/native'
        subject._context = None
        subject._swaps_s18 = True
        subject._nam_supply_controller = None
        subject.lock = mock.Mock(side_effect=RuntimeError('NORMAL_START_LOCK_REACHED'))
        subject.require_reference_signing = mock.Mock()
        subject.native_preflight = mock.Mock()
        subject.spawn = mock.Mock()
        with mock.patch.object(subprocess, 'Popen') as popen:
            with self.assertRaisesRegex(self.scope['LabError'], '^SWAPS_S18_R3_REVIEWED_CONTROLLER_REQUIRED$'):
                subject.start()
            subject.lock.assert_not_called()
            subject.require_reference_signing.assert_not_called()
            subject.native_preflight.assert_not_called()
            subject.spawn.assert_not_called()
            popen.assert_not_called()
            helper = mock.Mock()
            helper.validate_start.side_effect = RuntimeError('window/use/parent join refused')
            self.scope['swaps_s18_authority'] = mock.Mock(return_value=helper)
            subject._nam_supply_controller = ('ab'*32, {})
            subject._check_nam_supply_controller = mock.Mock(return_value=('ab'*32, 'cd'*32))
            subject.manifest_hash = '11'*32
            subject.manifest = {'engine_genesis_sha256':'22'*32,
                'immutable_files_sha256':{'pndr-local-authorization.json':'33'*32}}
            with self.assertRaisesRegex(self.scope['LabError'], '^SWAPS_S18_R3_START_AUTHORITY$'):
                subject.start()
            subject.lock.assert_not_called()
            helper.validate_start.assert_called_once_with(subject.path.parent,
                manifest_sha256='11'*32, engine_genesis_sha256='22'*32,
                permit_sha256='33'*32, controller_build_id='ab'*32, controller_sha256='cd'*32)
            helper.validate_start.side_effect = None
            with self.assertRaisesRegex(RuntimeError, '^NORMAL_START_LOCK_REACHED$'):
                subject.start()
            subject.lock.assert_called_once_with()
            subject.lock.reset_mock()
            # Retained R2 still reaches its unchanged normal startup guards.
            subject.path = self.base/'S18-P2/r2/native'
            with self.assertRaisesRegex(RuntimeError, '^NORMAL_START_LOCK_REACHED$'):
                subject.start()
            subject.lock.assert_called_once_with()
            popen.assert_not_called()

    def test_generated_s05_binds_its_descriptor_profile_and_capacity(self):
        identity, files = self.profile_fixture()
        check = self.scope['require_generated_profile']
        self.assertIs(check(Path('/disposable-run'), identity), files['generated-public.json'])
        for filename, key, value in (
                ('network-descriptor.json', 'schema_version', 'cec-network-swaps-s09-local-v1'),
                ('generated-public.json', 'swaps_s18', False),
                ('generated-public.json', 'profile_id_hex', '0'*64),
                ('normalized-plan.json', 'swaps_s18_binding', dict(capacity_id_hex='0'*64))):
            saved = files[filename][key]
            files[filename][key] = value
            with self.assertRaisesRegex(self.scope['LabError'], '^RUN_CURRENT_NAM_IDENTITY_MISMATCH$'):
                check(Path('/disposable-run'), identity)
            files[filename][key] = saved

    def test_s05_permit_keeps_distinct_scope_and_exact_artifact_bindings(self):
        self.check_permit_for_selections(('swaps_s18',))

    def test_s05_writer_initialization_refuses_s04_result(self):
        tree = ast.parse(DRIVER.read_text())
        tail = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_finish_initialization_tail')
        initialization = next(node for node in tail.body if isinstance(node, ast.If)
                              and any(isinstance(child, ast.Constant)
                                      and child.value == '__initialize_swaps_s18_writers'
                                      for child in ast.walk(node)))
        calls = []
        result = dict(status='SWAPS_S18_WRITERS_INITIALIZED', validators=4, engine_genesis_sha256='a'*64)
        self.scope.update(swaps_s04=False, swaps_s05=False, swaps_s06=False, swaps_s18=True,
            run=Path('/disposable-run'), generator='/disposable-generator', genesis_hash='a'*64,
            plan=dict(local=dict(proof_workers=1)), read_json=lambda path:result,
            command=lambda argv, *args:calls.append(argv))
        subject = compile(ast.Module(body=[initialization], type_ignores=[]), str(DRIVER), 'exec')
        exec(subject, self.scope)
        self.assertEqual(calls, [['/disposable-generator','__initialize_swaps_s18_writers','/disposable-run']])
        result['status'] = 'SWAPS_S09_WRITERS_INITIALIZED'
        with self.assertRaisesRegex(self.scope['LabError'], '^SWAPS_S18_NATIVE_WRITER_INITIALIZATION$'):
            exec(subject, self.scope)

    def test_native_progress_does_not_claim_financial_readiness(self):
        tree = ast.parse(DRIVER.read_text())
        run = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Run')
        status = next(node for node in run.body if isinstance(node, ast.FunctionDef) and node.name == 'status')
        body = ast.ClassDef(name='StatusRun', bases=[], keywords=[], body=[status], decorator_list=[])
        exec(compile(ast.fix_missing_locations(ast.Module(body=[body], type_ignores=[])), str(DRIVER), 'exec'), self.scope)
        subject = self.scope['StatusRun']()
        subject._swaps_s09, subject._swaps_s18 = False, True
        subject.manifest = dict(run_id='run', config_hash_hex='c'*64, profile_id_hex='p'*64,
            validators=[dict(operator_id=f'v{index:03}', api_address='127.0.0.1:1') for index in range(4)])
        subject.processes = lambda:[]
        subject.latest = lambda *args:dict(active=True)
        subject.check_process = lambda record:True
        health = dict(config_hash_hex='c'*64, profile_id_hex='p'*64, ready=False,
                      consensus_ready=True, signing_halted=False, height=10)
        subject.public_request = lambda *args, **kwargs:health
        actual = subject.status()
        self.assertTrue(actual['native_consensus_ready'])
        self.assertFalse(actual['ready'])
        health['ready'] = True
        self.assertTrue(subject.status()['ready'])
        health['signing_halted'] = True
        self.assertFalse(subject.status()['native_consensus_ready'])
        self.assertFalse(subject.status()['ready'])

    def test_s05_without_reviewed_guard_pin_refuses_before_file_access(self):
        self.scope.update(SWAPS_S18_GUARD_CANDIDATE_SHA256=None, SWAPS_S18_GUARD_BINARY_SHA256=None)
        with self.assertRaisesRegex(self.scope['LabError'], '^DPOS_I5_REVIEWED_GUARD_PIN_REQUIRED$'):
            self.scope['reviewed_guard_candidate'](Path('/must-not-open'), swaps_s18=True)
        provenance = self.scope['guarded_engine_provenance'](swaps_s18=True)
        self.assertFalse(self.scope['matches_guarded_engine_provenance'](provenance, swaps_s18=True))
        with self.assertRaisesRegex(self.scope['LabError'], '^DPOS_REVIEWED_GUARD_CANDIDATE_REQUIRED$'):
            self.scope['reference_guard_candidate'](swaps_s18=True)


class S06FreshObserverTests(unittest.TestCase):
    """Normal fresh selection; no retained run or executable is opened."""
    def test_only_fast_fresh_roots_are_admitted_and_all_finish_roots_refuse(self):
        tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
        method = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'dpos_s06_run_path')
        namespace = dict(Path=Path)
        exec(compile(ast.Module(body=[method], type_ignores=[]), str(DRIVER), 'exec'), namespace)
        prefix = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS')
        base = prefix/'S06-FAST/v1'
        for name, admitted in [('preflight-02',True),('run-02',True),('preflight-01',False),('run-01',False),
                               ('preflight-06',False),('run-04',False),('run-02-copy',False)]:
            with self.subTest(root=name):
                self.assertEqual(namespace['dpos_s06_run_path'](base/name/'native'),admitted)
        for version in ('v1','v2'):
            for name in ('run-01','run-02','run-03','run-04','preflight-01','preflight-06'):
                self.assertFalse(namespace['dpos_s06_run_path'](prefix/'S06-FINISH'/version/name/'native'))
        for slice_name in ('view-s03','view-s07'):
            view = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec/.local')/slice_name
            for name in ('r1','r2'):
                self.assertTrue(namespace['dpos_s06_run_path'](view/name/'native'))
            for name in ('r3','r1-copy','r2-extra','r1/../r2'):
                self.assertFalse(namespace['dpos_s06_run_path'](view/name/'native'))

    def test_normal_initializer_selects_s06_lock_and_preserves_legacy_lock(self):
        tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
        initializer = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                           and node.name == 'initialize')
        selection = next(node for node in ast.walk(initializer) if isinstance(node, ast.Assign)
                         and any(isinstance(target, ast.Name) and target.id == 'observer_lock'
                                 for target in node.targets))
        for s06, swaps, s05, name in [(True, False, False, 'abci-observer-s06-subset-lock.json'),
                                 (False, False, False, 'abci-observer-lock.json'),
                                 (False, True, False, 'abci-observer-swaps-s04-lock.json'),
                                 (False, False, True, 'abci-observer-swaps-s04-lock.json')]:
            with self.subTest(s06=s06, swaps=swaps):
                reads = []
                lock = dict(binary_sha256='ab'*32)
                def read_json(path):
                    reads.append(path)
                    return lock
                namespace = dict(ROOT=Path('/disposable-source'), dpos_s06=s06,
                                 swaps_s04=swaps, swaps_s05=s05, swaps_s06=False, read_json=read_json)
                exec(compile(ast.Module(body=[selection], type_ignores=[]), str(DRIVER), 'exec'), namespace)
                self.assertEqual(reads, [Path('/disposable-source/artifacts')/name])
                self.assertIs(namespace['observer_lock'], lock)

    def test_only_s06_genesis_inspection_passes_subset_flag(self):
        tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
        initializer = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                           and node.name == '_complete_native_initialization')
        inspection = next(node for node in ast.walk(initializer) if isinstance(node, ast.Expr)
                          and isinstance(node.value, ast.Call)
                          and any(isinstance(child, ast.Constant) and child.value == '--inspect-genesis'
                                  for child in ast.walk(node)))
        for s06 in (True, False):
            with self.subTest(s06=s06):
                calls = []
                def run_command(argv, log, timeout, workers):
                    calls.append((argv, log, timeout, workers))
                    return 'inspection-result'
                namespace = dict(run=Path('/disposable-run'), binaries=dict(helper=dict(file='bin/observer')),
                                 dpos_s06=s06, genesis_hash='cd'*32, contract_log=Path('/disposable-log'),
                                 commands=[], run_command=run_command)
                exec(compile(ast.Module(body=[inspection], type_ignores=[]), str(DRIVER), 'exec'), namespace)
                self.assertEqual(len(calls), 1)
                argv, log, timeout, workers = calls[0]
                self.assertEqual(argv, ['/disposable-run/bin/observer', '--inspect-genesis',
                    '--genesis', '/disposable-run/engine-genesis.json', '--genesis-sha256', 'cd'*32]
                    + (['--s06-known-subset'] if s06 else []))
                self.assertEqual((log, timeout, workers), (Path('/disposable-log'), 120, 1))
                self.assertEqual(namespace['commands'], ['inspection-result'])


class S06NativeRecoveryContinuationTests(unittest.TestCase):
    def test_lost_owner_reuses_confirmed_prefix_without_status_or_financial_dispatch(self):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Journey')
        method = next(n for n in journey.body if isinstance(n, ast.FunctionDef) and n.name == 'native_prefix')
        with tempfile.TemporaryDirectory(prefix='cec-s06-recovery-prefix-') as temporary:
            root = Path(temporary)
            def write(name, value):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(value))
            def need(ok, why):
                if not ok:raise RuntimeError(why)
            source_pool, target_pool = '30'*32, '31'*32
            snapshots = {'initial':dict(entitlements=[dict(owner='alice',role=0,pool=source_pool)]),
                         'removed-operator':dict(power=[1,2,3],moves=['original-move']),
                         'protected-original-exit-unrealized':dict(exits=['original-exit'])}
            for label, value in snapshots.items():
                write(f'results/snapshot-{label}-1.json', value)
                write(f's06-{label}-owner-1-snapshot.json', value)
            completed = ('alice-topup','bob-deposit','bob-realize-entry','bob-move','alice-adopt',
                         'alice-full-self-exit','alice-realize-entry','independent-inactive-exit','bob-pending-topup')
            for i, label in enumerate(completed,1):
                write(f'results/{label}-confirmed.json',dict(response=dict(status='observed',staking=dict(height=i,transaction=f'{i:064x}'))))
                write(f'results/{label}-prove-candidate.json',dict(transaction=f'{i:064x}'))
            write('original-owner-offline.json', {})
            write('operator-offline.json',dict(never_restart=True))
            write('results/alice-liquid-funding.json',{})
            write('results/held-before-removal.json',{})
            write('owners.json',dict(alice='alice'))
            write('native/generated-public.json',dict(native_genesis_pools=[dict(commission=250000,pool_id_hex=target_pool)]))
            namespace = dict(base=types.SimpleNamespace(ROOT=root),read=lambda p:json.loads(p.read_text()),need=need)
            exec(compile(ast.Module(body=[method],type_ignores=[]),str(source),'exec'),namespace)
            calls = []
            def forbidden(*args,**kwargs):raise AssertionError('completed native work redispatched')
            runner = types.SimpleNamespace(plan=dict(offered_fee_atoms=1),native_directory=root/'native',
                snapshot=lambda label:(calls.append(label),snapshots[label])[1],status=forbidden,
                transfer=forbidden,settle=forbidden,handover=forbidden,stop_operator=forbidden,boundary=forbidden)
            result = namespace['native_prefix'](runner)
            self.assertEqual(result[:2],(source_pool,target_pool))
            self.assertEqual(result[2:4],(snapshots['removed-operator'],snapshots['protected-original-exit-unrealized']))
            self.assertEqual(calls,list(snapshots))
            write('results/bob-move-prove-candidate.json',dict(transaction='ff'*32))
            with self.assertRaisesRegex(RuntimeError,'^S06_RETAINED_EXACT_CONFIRMED_OPERATION$'):
                namespace['native_prefix'](runner)
            write('results/bob-move-prove-candidate.json',dict(transaction=f'{4:064x}'))
            (root/'s06-removed-operator-owner-1-snapshot.json').unlink()
            with self.assertRaisesRegex(RuntimeError,'^S06_RETAINED_PRELOSS_SNAPSHOTS_REQUIRED$'):
                namespace['native_prefix'](runner)

            # No late authorization means the already mixed inventory is sufficient.
            write('s06-removed-operator-owner-1-snapshot.json',snapshots['removed-operator'])
            (root/'results/bob-pending-topup-confirmed.json').unlink()
            (root/'results/bob-pending-topup-prove-candidate.json').unlink()
            self.assertIsNone(namespace['native_prefix'](runner)[4])
            # Even a lost preparation reply retains the original obligation.
            write('requests/bob-pending-topup-prepare.json',dict(operation=dict(op='deposit')))
            with self.assertRaises(FileNotFoundError):
                namespace['native_prefix'](runner)


class S06FastControllerTests(unittest.TestCase):
    """Controller ordering/data checks; these do not establish native finality."""
    def load(self,root,*names):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name == 'Journey')
        nodes = [n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
        nodes += [n for n in tree.body if isinstance(n,ast.ClassDef) and n.name in names]
        nodes += [n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name in names]
        def need(ok,code):
            if not ok:raise RuntimeError(code)
        def save(path,value):
            with path.open('xb') as stream:stream.write(json.dumps(value,sort_keys=True).encode())
        def exact(path,raw):
            if path.exists():need(path.read_bytes() == raw,'RETAINED_BYTES_CHANGED')
            else:path.write_bytes(raw)
        namespace = dict(base=types.SimpleNamespace(ROOT=root,hashlib=hashlib,
            encoded=lambda value:json.dumps(value,sort_keys=True).encode()),need=need,read=lambda p:json.loads(p.read_text()),
            save=save,exact=exact,sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest(),
            base64=__import__('base64'),re=re,time=time,EPOCH_BLOCKS=5,Path=Path,json=json,
            socket=__import__('socket'),subprocess=subprocess,os=os)
        exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source),'exec'),namespace)
        return namespace

    def pin(self,nodes,old_height=1,target_height=7,powers=(4,3,2,1),target_powers=None):
        base64 = __import__('base64')
        value = {}
        raw = b'CEC-HANDOVER-TRANSITION-v2\0'+bytes([99])*96
        for side,height,selected in [('old',old_height,powers),('target',target_height,target_powers or powers)]:
            tag = height.to_bytes(8,'little')+bytes([height])*32
            value[side+'_authority_hex'] = tag.hex(); raw += tag
            members = []
            for signer,(node,power) in enumerate(zip(nodes,selected)):
                key = node['cec_public_key_hex']
                members.append(dict(signer=signer,key_hex=key,power=power))
                raw += bytes.fromhex(key)+power.to_bytes(8,'little')
            value[side+'_members'] = members
            value[side+'_signers'] = [i for i,power in enumerate(selected) if power]
        raw += b'R'*32
        value.update(transition_b64=base64.b64encode(raw).decode(),
            transition_id_hex=hashlib.sha256(b'CEC-HANDOVER-ID-v2\0'+len(raw).to_bytes(8,'little')+raw).hexdigest(),pending=False)
        return value

    def test_existing_owner_ipc_refuses_before_expensive_resume(self):
        import argparse
        import socket
        with tempfile.TemporaryDirectory(prefix='cec-s06-ipc-') as temporary:
            root = Path(temporary)
            ns = self.load(root,'require_unbound_owner_ipc','main')
            constructor = mock.Mock(side_effect=RuntimeError('JOURNEY_REACHED'))
            ns.update(os=os,argparse=argparse,ROOTS=(root/'cold',root),
                      Journey=constructor,__doc__='disposable preflight')
            def resume():
                with mock.patch.object(sys,'argv',['dpos-s06.py','resume','--root',str(root)]):
                    ns['main']()
            with self.assertRaisesRegex(RuntimeError,'^JOURNEY_REACHED$'):
                resume()
            constructor.assert_called_once()
            constructor.reset_mock()
            endpoint = root/'owner-1.sock'
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
                listener.bind(str(endpoint))
                inode = endpoint.lstat().st_ino
                with self.assertRaisesRegex(RuntimeError,'^S06_OWNER_IPC_RECONCILIATION_REQUIRED$'):
                    resume()
                constructor.assert_not_called()
                self.assertEqual(endpoint.lstat().st_ino,inode)
            # Closing the listener leaves the exact stale entry that previously
            # cost a full native/provider startup before the actor refused.
            with self.assertRaisesRegex(RuntimeError,'^S06_OWNER_IPC_RECONCILIATION_REQUIRED$'):
                resume()
            constructor.assert_not_called()
            self.assertEqual(endpoint.lstat().st_ino,inode)

    def test_fast_plan_cadence_and_prospective_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); ns = self.load(root,'policy'); path = root/'plan.json'
            plan = dict(schema='cec-dpos-s06-reviewed-plan-v2',clock=dict(trust_seconds=300,evidence_seconds=360,unbonding_seconds=420),
                checkpoint_interval_ms=12000,maximum_height=4096,controller_seconds=50400,work_budget_seconds=36000,
                offered_fee_atoms=1,resource_policy={},optional_selection={},history_address='127.0.0.1:32001')
            path.write_text(json.dumps(plan)); self.assertEqual(ns['policy'](path),plan)
            for field,value,code in [('schema','cec-dpos-s06-reviewed-plan-v1','S06_REVIEWED_PLAN'),
                    ('checkpoint_interval_ms',1200,'S06_FINITE_PLAN'),('work_budget_seconds',49000,'S06_PROSPECTIVE_NATIVE_HEIGHT_HEADROOM')]:
                path.write_text(json.dumps({**plan,field:value}))
                with self.subTest(field=field),self.assertRaisesRegex(RuntimeError,'^'+code+'$'):ns['policy'](path)

    def test_pin_keeps_zero_power_slots_and_reference_binds_target(self):
        nodes = [dict(cec_public_key_hex=f'{i+1:064x}') for i in range(4)]
        ns = self.load(Path('/unused'),'pinned_transition'); runner = types.SimpleNamespace(nodes=nodes)
        pin = self.pin(nodes,7,12,target_powers=(0,3,2,1))
        selected = ns['pinned_transition'](runner,pin)
        self.assertEqual((selected['target_epoch'],selected['reference_height']),(2,11))
        self.assertEqual(selected['target_signers'],[1,2,3]); self.assertEqual(len(selected['target_members']),4)
        wrong = copy.deepcopy(pin); wrong['target_members'][0]['key_hex'] = 'ff'*32
        with self.assertRaisesRegex(RuntimeError,'^S06_PIN_ALL_MATCHING_MEMBERS$'):ns['pinned_transition'](runner,wrong)
        wrong = {**pin,'transition_id_hex':'ff'*32}
        with self.assertRaisesRegex(RuntimeError,'^S06_PIN_ID$'):ns['pinned_transition'](runner,wrong)

    def test_pending_old_cut_finishes_then_catches_up_same_block_and_budget_persists(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'results').mkdir()
            ns = self.load(root,'pinned_transition','readiness_gate','handover')
            nodes = [dict(cec_public_key_hex=f'{i+1:064x}',operator_id=str(i)) for i in range(4)]
            first,second,third = self.pin(nodes,1,7),self.pin(nodes,7,12),self.pin(nodes,12,17)
            state = dict(financial=first['old_authority_hex'],effective=second['target_authority_hex'],pending=first,latest=second)
            events = []
            def control(node,kind):
                events.append((node['operator_id'],kind))
                if kind == 'transition':return state['pending'] or state['latest']
                self.assertEqual(kind,'status')
                # Only slot 0 has the old unfinished pin; querying slot 1 alone
                # would incorrectly select the overtaking cut.
                pending = state['pending'] if node == nodes[0] else None
                return dict(financial_ready=state['financial'] == state['effective'],
                    financial_authority_hex=state['financial'],effective_authority_hex=state['effective'],
                    pending_transition_b64=pending['transition_b64'] if pending else None,
                    pending_transition_id_hex=pending['transition_id_hex'] if pending else None)
            completed = []
            def complete(pin,old,target):
                self.assertTrue((root/'results'/f"handover-pending-{pin['target_epoch']}.json").exists())
                completed.append(pin['transition_id_hex']); state['financial'] = pin['target_authority_hex']; state['pending'] = None
                return dict(pin=pin,manifest=dict(target_members=[dict(cec_key_hex=n['cec_public_key_hex'],power=1) for n in target]),
                            after=50,pinned_release_success=True,current_ready=state['financial'] == state['effective'])
            runner = types.SimpleNamespace(nodes=nodes,active_indices=[0,1,2,3],financial_members={n['cec_public_key_hex'] for n in nodes},
                capture=types.SimpleNamespace(deadline_ns=time.monotonic_ns()+100*10**9),fee_control=control,
                complete_handover=complete,dispatch_window=lambda states:True)
            for name in ('readiness_gate','pinned_transition'):setattr(runner,name,types.MethodType(ns[name],runner))
            deadline = runner.readiness_gate('same-gate')['deadline_ns']/10**9
            ns['handover'](runner,'same-gate',deadline)
            self.assertEqual(completed,[first['transition_id_hex'],second['transition_id_hex']])
            self.assertTrue((root/'results/handover-1.json').exists()); self.assertTrue((root/'results/handover-2.json').exists())
            self.assertFalse(json.loads((root/'results/handover-1.json').read_text())['current_ready'])
            self.assertEqual(len(runner.readiness_gate('same-gate')['completed']),2)
            ns['handover'](runner,'same-gate',deadline)  # same authority is a no-op
            state.update(effective=third['target_authority_hex'],latest=third)
            with self.assertRaisesRegex(RuntimeError,'^S06_READINESS_TWO_CUTS_EXHAUSTED$'):
                ns['handover'](runner,'same-gate',deadline)
            self.assertEqual(len(completed),2)
            with self.assertRaisesRegex(RuntimeError,'^S06_UNCHANGED_NATIVE_READY_DEADLINE$'):
                runner.readiness_gate('same-gate',deadline+1)

    def test_conflicting_pending_participants_fail_before_fresh_selection_or_seal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'results').mkdir(); ns = self.load(root,'readiness_gate','handover')
            nodes = [dict(cec_public_key_hex=str(i)) for i in range(4)]
            def control(node,kind):
                self.assertEqual(kind,'status')
                return dict(pending_transition_b64='pin-'+node['cec_public_key_hex'],pending_transition_id_hex='id')
            runner = types.SimpleNamespace(nodes=nodes,financial_members={str(i) for i in range(4)},active_indices=[0,1,2,3],
                capture=types.SimpleNamespace(deadline_ns=time.monotonic_ns()+100*10**9),fee_control=control)
            runner.readiness_gate = types.MethodType(ns['readiness_gate'],runner)
            with self.assertRaisesRegex(RuntimeError,'^S06_CONFLICTING_PENDING_TRANSITIONS$'):ns['handover'](runner,'conflict')

    def test_complete_cut_uses_pinned_reference_and_cached_exact_reports_after_overtaking(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'results').mkdir(); ns = self.load(root,'pinned_transition','complete_handover')
            nodes = [dict(cec_public_key_hex=f'{i+1:064x}',operator_id=str(i)) for i in range(4)]
            runner = types.SimpleNamespace(nodes=nodes,height=lambda:50)
            pin = ns['pinned_transition'](runner,self.pin(nodes,1,7))
            events = []
            manifest = dict(manifest_hex='aa',old_members=[],target_members=[])
            for side in ('old','target'):
                manifest[side+'_members'] = [dict(cec_key_hex=r['key_hex'],power=r['power']) for r in pin[side+'_members']]
                raw = bytes.fromhex(pin[side+'_authority_hex'])
                manifest[side+'_authority'] = dict(effective_height=int.from_bytes(raw[:8],'little'),identity=list(raw[8:]))
            def control(node,kind,**fields):
                events.append((kind,node['operator_id']))
                if kind == 'seal_transition':
                    self.assertEqual(fields,dict(transition_b64=pin['transition_b64']))
                    return dict(report_b64='YQ==')
                if kind == 'install':return dict(ack_b64='Yg==')
                if kind == 'release':return {}
                self.assertEqual(kind,'status')
                return dict(financial_authority_hex=pin['target_authority_hex'],effective_authority_hex='newer-target',financial_ready=False)
            def assemble(request):
                self.assertEqual(runner.fee_height,6)
                events.append(('assemble',request['operation']))
                return manifest if request['operation'] == 'manifest' else dict(completion_hex='bb')
            runner.fee_control = control; runner.fee_assemble = assemble
            runner.history = lambda height:events.append(('history',height))
            runner.fee_upload = lambda *args:'digest'
            record = ns['complete_handover'](runner,pin,nodes,nodes)
            self.assertTrue(record['pinned_release_success']); self.assertFalse(record['current_ready'])
            self.assertEqual([v for k,v in events if k == 'seal_transition'],['0','1','2','3'])
            self.assertNotIn(('history',7),events)
            self.assertEqual(runner.fee_height,6)
            self.assertEqual([v for k,v in events if k == 'assemble'],['manifest','completion'])
            events.clear()
            repeated = ns['complete_handover'](runner,pin,nodes,nodes)
            self.assertEqual(repeated,record)
            self.assertFalse(any(k in ('seal_transition','assemble','install') for k,_ in events))

    def test_phase_passes_fresh_nonce_callback_and_original_absolute_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); ns = self.load(root,'phase')
            ns.update(os=os,secrets=types.SimpleNamespace(token_hex=lambda n:'ab'*n),SELECTOR='phase-selector',Path=Path,
                owner_sandbox=lambda args:['/usr/bin/bwrap',*args])
            folder = root/'capture'; folder.mkdir(); (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored DPOS_S06_PHASE_PASS')
            deadline = time.monotonic_ns()+30*10**9; captured = []
            def call(label,argv,env,**options):
                captured.append((argv,env,options)); return folder
            capture = types.SimpleNamespace(deadline_ns=deadline,call=call)
            callback = lambda deadline:None
            ns['phase'](capture,dict(wallet_test=dict(path='/unused-wallet')),'command',5,native_ready=callback,
                        CEC_NAM_PHASE_DEADLINE_NS=str(deadline))
            argv,env,options = captured[-1]
            self.assertEqual(env['CEC_NAM_NATIVE_READY_NONCE'],'ab'*32)
            self.assertEqual(options['native_ready_deadline_ns'],deadline)
            self.assertIs(options['native_ready'],callback)
            self.assertEqual(env['CEC_NAM_PHASE_DEADLINE_NS'],str(deadline))
            with self.assertRaisesRegex(RuntimeError,'^S06_UNCHANGED_ORIGINAL_PHASE_DEADLINE$'):
                ns['phase'](capture,dict(wallet_test=dict(path='/unused-wallet')),'command',5,native_ready=callback,
                            CEC_NAM_PHASE_DEADLINE_NS=str(deadline+1))

    def test_epoch_boundary_includes_accepted_h_and_keeps_signed_successor(self):
        ns = self.load(Path('/unused'),'boundary'); observed = []
        runner = types.SimpleNamespace(plan=dict(controller_seconds=500),height=lambda:100,
            until=lambda *a,**k:None,history=observed.append)
        for accepted,effective in [(5,7),(6,12),(10,12),(11,17)]:
            self.assertEqual(ns['boundary'](runner,accepted),effective)
            self.assertEqual(observed[-1],effective+1)
        with self.assertRaisesRegex(RuntimeError,'^S06_EPOCH_HEADROOM$'):ns['boundary'](runner,4095)

    def test_step_reserves_stable_history_successor_before_phase_work(self):
        ns = self.load(Path('/unused'),'step'); events = []
        ns['phase'] = lambda *a,**kw:events.append('phase')
        runner = types.SimpleNamespace(height=lambda:4096,capture=None,roles=None,
            until=lambda *a,**kw:events.append('wait'),history=lambda h:events.append(h),
            start_recovery_history=lambda h:events.append(('history',h)))
        ns['step'](runner,'snapshot',4094)
        self.assertEqual(events,['wait',4095,('history',4095),'phase'])
        for height in (4095,4096,None):
            events.clear()
            with self.assertRaisesRegex(RuntimeError,'^S06_STABLE_HISTORY_HEADROOM$'):
                ns['step'](runner,'snapshot',height)
            self.assertEqual(events,[])

    def test_history_server_uses_supported_lifetime_and_original_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'history').mkdir()
            for kind,value in [('block',dict(block=dict(header=dict(validators_hash='00',next_validators_hash='00')))),
                               ('commit',{}),('replay',{})]:
                (root/'history'/f'{kind}-1.json').write_text(json.dumps(value))
            worker = root/'history-worker'; worker.write_text('synthetic immutable worker identity')
            ns = self.load(root,'start_recovery_history')
            ns['private_dir'] = lambda p:p.mkdir(exist_ok=True)
            calls = []
            capture = types.SimpleNamespace(deadline_ns=time.monotonic_ns()+50400*10**9,
                spawn=lambda label,argv:(calls.append(argv) or types.SimpleNamespace(poll=lambda:None),None))
            runner = types.SimpleNamespace(history_server=None,capture=capture,
                roles=dict(history=dict(path=str(worker),sha256_hex=hashlib.sha256(worker.read_bytes()).hexdigest())),
                runtime=dict(history_address='127.0.0.1:1234'),until=lambda *a,**kw:None)
            ns['start_recovery_history'](runner,1)
            self.assertEqual(calls[-1][-2:],['--lifetime-seconds','21600'])
            runner.history_server = None
            capture.deadline_ns = time.monotonic_ns()+30*10**9
            ns['start_recovery_history'](runner,1)
            self.assertTrue(0 < int(calls[-1][-1]) <= 30)
            runner.history_server = None; capture.deadline_ns = time.monotonic_ns()-1
            with self.assertRaisesRegex(RuntimeError,'^S06_HISTORY_PARENT_EXPIRED$'):
                ns['start_recovery_history'](runner,1)
            self.assertEqual(len(calls),2)

    def test_controller_correction_admission_is_same_fixture_and_action_bounded(self):
        roots = (Path('/isolated/preflight-01'),Path('/isolated/run-01'))
        ns = self.load(roots[0],'main','require_unbound_owner_ipc'); events = []; constructed = []
        ns['ROOTS'] = roots
        ns['os'] = os
        ns['Journey'] = lambda **kw:(constructed.append(kw) or types.SimpleNamespace(execute_s06=lambda **flags:events.append(flags),
            original_controller_sha256='original',plan=dict(clock={}),runtime=dict(roles={})))
        class Parser:
            def add_argument(self,*a,**kw):pass
            def parse_args(self):return selected
        ns['argparse'] = types.SimpleNamespace(ArgumentParser=lambda **kw:Parser())
        selected = types.SimpleNamespace(root=roots[0],action='cold-preflight',controller_build='pinned',owner_build=None,provider_daemon_build=None,fee_continuation=False,completion_stage=None)
        ns['main'](); self.assertEqual(events,[dict(cold=True)])
        for root,action,error in [(roots[0],'run','S06_CONTROLLER_ACTION'),
                                  (Path('/retired/run-04'),'cold-preflight','S06_EXACT_ROOT')]:
            selected.root=root; selected.action=action
            with self.assertRaisesRegex(RuntimeError,'^'+error+'$'):ns['main']()
        self.assertEqual(events,[dict(cold=True)])
        selected.root=roots[1]; selected.action='resume'
        frozen=dict(status='PASS',controller_sha256='original',clock={},roles={})
        ns['read'] = lambda p:frozen
        ns['main'](); self.assertEqual(events,[dict(cold=True),dict(cold=False)])
        frozen['controller_sha256']='unbound-replacement'
        with self.assertRaisesRegex(RuntimeError,'^S06_COLD_PREFLIGHT_FIRST$'):ns['main']()
        frozen['controller_sha256']='original'
        selected.provider_daemon_build='daemon'
        for root,action in [(roots[0],'cold-preflight'),(roots[1],'run'),(roots[1],'phase')]:
            selected.root=root; selected.action=action
            with self.assertRaisesRegex(RuntimeError,'^S06_PROVIDER_DAEMON_REQUIRES_EXPLICIT_RESUME$'):ns['main']()
        selected.root=roots[1]; selected.action='resume'
        ns['main']()
        self.assertEqual(constructed[-1]['provider_daemon_build'],'daemon')

    def test_submit_and_transfer_hooks_follow_proof_and_share_logical_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            ns = self.load(root,'command'); events = []
            def step(name,**extra):
                events.append(extra.get('native_ready_gate'))
                label = Path(extra['CEC_DPOS_S06_REQUEST']).stem
                (root/'results'/f'{label}.json').write_text(json.dumps(dict(response=dict(status='observed'))))
            runner = types.SimpleNamespace(step=step)
            for op in ('status','prove','check','submit','confirm'):
                ns['command'](runner,'example-'+op,1,dict(op=op,plan='11'*32))
            self.assertEqual(events,[None,None,None,'example-submit',None])
            tree = ast.parse(DRIVER.with_name('dpos-s06.py').read_text())
            journey = next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name == 'Journey')
            settle = next(n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name == 'settle')
            calls = [n.func.attr for n in ast.walk(settle) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)]
            self.assertNotIn('handover',calls); self.assertNotIn('reserve_before_removal',calls)
            transfer = next(n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name == 'transfer')
            self.assertTrue(any(isinstance(n,ast.keyword) and n.arg == 'native_ready_gate' for n in ast.walk(transfer)))

    def test_held_transfer_reserves_exact_prepared_bytes_and_refuses_late_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            ns = self.load(root,'prepare_held_transfer'); events = []; raw = b'ordinary-candidate'
            candidate = dict(schema='cec-dpos-s06-prepared-ordinary-v1',dispatch='WITHHELD_BEFORE_TCP',amount=1,fee=1,
                candidate_b64=__import__('base64').b64encode(raw).decode(),candidate_sha256=hashlib.sha256(raw).hexdigest(),transaction='11'*32)
            def step(name,**extra):
                self.assertEqual(name,'transfer-prepare'); self.assertNotIn('native_ready_gate',extra)
                events.append('prepare'); (root/'results/held-before-removal-prepared.json').write_text(json.dumps(candidate))
            def api(index,operation,**fields):
                self.assertEqual((index,operation,fields),(1,'reserve_payment',dict(payment_b64=candidate['candidate_b64'])))
                events.append('reserve'); return dict(status='RESERVED_NOT_PUBLISHED',reserve_b64='certificate')
            runner = types.SimpleNamespace(plan=dict(offered_fee_atoms=1),step=step,api=api,height=lambda:20,
                handover=lambda label:events.append(label),snapshot=lambda label:events.append('snapshot') or dict(power=[1,2,3,4]))
            held = ns['prepare_held_transfer'](runner)
            self.assertEqual(events,['prepare','snapshot','reserve-held-before-removal','reserve']); self.assertEqual(held['candidate'],candidate)
            self.assertEqual(ns['prepare_held_transfer'](runner),held); self.assertEqual(len(events),4)
            (root/'results/outstanding-financial-before-subset.json').unlink()
            (root/'requests/alice-full-self-exit-submit.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_RESERVE_BEFORE_FIRST_EXIT_SUBMIT$'):ns['prepare_held_transfer'](runner)
            source = DRIVER.with_name('dpos-s06.py').read_text()
            self.assertLess(source.index("self.settle('alice-realize-entry'"),source.index("self.settle('alice-adopt'"))
            self.assertLess(source.index('held = self.prepare_held_transfer()'),source.index("operator_exit = self.settle('alice-full-self-exit'"))
            self.assertIn("('alice-liquid-funding','held-before-removal','retain-exact-redemption-fee','exact-redeemed-note-onward')",source)

    def test_dispatch_window_uses_actual_signers_next_height_without_a_readiness_lease(self):
        ns = self.load(Path('/unused'),'dispatch_window')
        nodes = [dict(operator_id=str(i)) for i in range(4)]
        tag = (12).to_bytes(8,'little').hex()+'11'*32
        states = [(node,dict(effective_authority_hex=tag)) for node in nodes[1:]]
        heights = [999,11,12,11]
        def api(index,operation):
            self.assertNotEqual(index,0); self.assertEqual(operation,'get_health')
            return dict(height=heights[index])
        runner = types.SimpleNamespace(nodes=nodes,api=api)
        self.assertTrue(ns['dispatch_window'](runner,states))
        runner.handover_assembler_path = '/explicitly-checked-helper'
        self.assertFalse(ns['dispatch_window'](runner,states))
        heights[1:] = [10,10,10]
        self.assertFalse(ns['dispatch_window'](runner,states))
        heights[1:] = [11,11,11]
        self.assertTrue(ns['dispatch_window'](runner,states))
        runner.dispatch_window_observation = (11,time.monotonic_ns()-1)
        self.assertFalse(ns['dispatch_window'](runner,states))
        heights[2] = 13
        self.assertFalse(ns['dispatch_window'](runner,states))
        heights[2] = 12
        states[0][1]['effective_authority_hex'] = (17).to_bytes(8,'little').hex()+'22'*32
        self.assertFalse(ns['dispatch_window'](runner,states))

    def test_late_dispatch_window_waits_without_spending_or_replacing_a_cut(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'results').mkdir()
            ns = self.load(root,'readiness_gate','pinned_transition','handover')
            nodes = [dict(cec_public_key_hex=f'{i+1:064x}',operator_id=str(i)) for i in range(4)]
            pin = self.pin(nodes,1,7); state = dict(early=False,ready=False); events = []
            def sleep(unused):events.append('wait'); state['early']=True
            ns['time'] = types.SimpleNamespace(monotonic_ns=time.monotonic_ns,sleep=sleep)
            def control(node,kind):
                if kind == 'transition':return pin
                return dict(financial_ready=state['ready'],effective_authority_hex=pin['target_authority_hex'],
                    financial_authority_hex=pin['target_authority_hex'] if state['ready'] else pin['old_authority_hex'])
            def complete(selected,old,target):
                self.assertTrue(state['early']); events.append('cut'); state['ready']=True
                return dict(pin=selected,manifest=dict(target_members=[dict(cec_key_hex=n['cec_public_key_hex'],power=1) for n in target]))
            runner = types.SimpleNamespace(nodes=nodes,active_indices=[0,1,2,3],
                financial_members={n['cec_public_key_hex'] for n in nodes},fee_control=control,
                dispatch_window=lambda rows:state['early'],complete_handover=complete,
                capture=types.SimpleNamespace(deadline_ns=time.monotonic_ns()+100*10**9))
            for name in ['readiness_gate','pinned_transition']:setattr(runner,name,types.MethodType(ns[name],runner))
            deadline=runner.readiness_gate('dispatch')['deadline_ns']/1e9
            ns['handover'](runner,'dispatch',deadline)
            self.assertEqual(events,['wait','cut']); self.assertEqual(len(runner.readiness_gate('dispatch')['completed']),1)

    def test_preloaded_handover_returns_without_loading_another_genesis(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'results').mkdir()
            ns=self.load(root,'readiness_gate','pinned_transition','handover')
            nodes=[dict(cec_public_key_hex=f'{i+1:064x}',operator_id=str(i)) for i in range(4)]
            pin=self.pin(nodes,1,7); state=dict(early=False,ready=False); events=[]
            def preload(runner):
                events.append('preload')
                return types.SimpleNamespace(close=lambda:events.append('close'))
            ns['HandoverAssembler']=preload
            def sleep(unused):events.append('wait'); state['early']=True
            ns['time']=types.SimpleNamespace(monotonic_ns=time.monotonic_ns,sleep=sleep)
            def control(node,kind):
                if kind=='transition':return pin
                return dict(financial_ready=state['ready'],effective_authority_hex=pin['target_authority_hex'],
                    financial_authority_hex=pin['target_authority_hex'] if state['ready'] else pin['old_authority_hex'])
            def complete(selected,old,target):
                self.assertTrue(state['early']); events.append('cut'); state['ready']=True
                return dict(pin=selected,manifest=dict(target_members=[dict(cec_key_hex=n['cec_public_key_hex'],power=1) for n in target]))
            runner=types.SimpleNamespace(nodes=nodes,active_indices=[0,1,2,3],
                financial_members={n['cec_public_key_hex'] for n in nodes},fee_control=control,
                dispatch_window=lambda rows:state['early'],complete_handover=complete,
                handover_assembler_path='/checked-helper',handover_pair=None,
                capture=types.SimpleNamespace(deadline_ns=time.monotonic_ns()+100*10**9))
            for name in ['readiness_gate','pinned_transition']:setattr(runner,name,types.MethodType(ns[name],runner))
            deadline=runner.readiness_gate('dispatch')['deadline_ns']/1e9
            ns['handover'](runner,'dispatch',deadline)
            self.assertEqual(events,['preload','wait','cut','close'])
            self.assertIsNone(runner.handover_pair)

    def test_payout_continuation_preserves_old_gate_and_is_one_use(self):
        for stage,seconds in [('tail-continuation',1200),('tail-read-admission',1400)]:
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary); (root/'results').mkdir(); (root/'requests').mkdir()
                ns=self.load(root,'transfer_gate'); now=time.monotonic_ns()
                old=root/'results/readiness-gate-transfer-exact-redeemed-note-onward.json'
                old.write_text(json.dumps(dict(deadline_ns=now-1)))
                approval=root/'requests/exact-redeemed-note-onward-approval.json'; approval.write_text('{"original":true}')
                value=dict(issued_ns=now,bindings={str(p.relative_to(root)):ns['sha'](p) for p in (old,approval)})
                selection=root/'results'/f'completion-{stage}.json'; selection.write_text(json.dumps(value))
                original=old.read_bytes()
                runner=types.SimpleNamespace(completion_stage=stage,completion_component_budget=value,
                    capture=types.SimpleNamespace(deadline_ns=now+10000*10**9))
                gate=ns['transfer_gate'](runner,'exact-redeemed-note-onward')
                self.assertEqual(gate,'transfer-exact-redeemed-note-onward-'+stage)
                self.assertEqual(json.loads((root/'results'/f'readiness-gate-{gate}.json').read_text())['deadline_ns'],now+seconds*10**9)
                self.assertEqual(old.read_bytes(),original)
                with self.assertRaisesRegex(RuntimeError,'^S06_PAYOUT_CONTINUATION_ALREADY_USED$'):
                    ns['transfer_gate'](runner,'exact-redeemed-note-onward')
                approval.write_text('{"changed":true}')
                with self.assertRaisesRegex(RuntimeError,'^S06_PAYOUT_ORIGINAL_BINDINGS$'):
                    ns['transfer_gate'](runner,'exact-redeemed-note-onward')


    def test_completed_subset_witness_is_historical_and_refuses_changed_original(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'results').mkdir()
            ns = self.load(root,'pinned_transition','subset_witness')
            nodes = [dict(cec_public_key_hex=f'{i+1:064x}',operator_id=str(i)) for i in range(4)]
            runner = types.SimpleNamespace(nodes=nodes,handover=lambda label:self.fail('completed scenario must not renew readiness'))
            runner.pinned_transition = types.MethodType(ns['pinned_transition'],runner)
            first = runner.pinned_transition(self.pin(nodes,1,7,target_powers=(0,3,2,1)))
            second = runner.pinned_transition(self.pin(nodes,7,12,powers=(0,3,2,1)))
            for epoch,pin,ready,after in [(1,first,False,12),(2,second,True,14)]:
                (root/'results'/f'handover-{epoch}.json').write_text(json.dumps(dict(pin=pin,
                    gate_label='post-removal',pinned_release_success=True,current_ready=ready,after=after,
                    withheld_old_report_native_before=8 if epoch==1 else None,
                    withheld_target_ack_native_before=9 if epoch==1 else None,exact_reopened_ack=epoch==1)))
            for name in ['outstanding-financial-before-subset','alice-full-self-exit-confirmed',
                         'readiness-gate-transfer-held-before-removal']:
                (root/'results'/f'{name}.json').write_text('{}')
            held = dict(candidate=dict(candidate_sha256='ab'*32))
            ns['subset_witness'](runner,7,held)
            witness = (root/'results/subset-handover-witness.json').read_bytes()
            ns['subset_witness'](runner,7,held)
            self.assertEqual((root/'results/subset-handover-witness.json').read_bytes(),witness)
            with self.assertRaisesRegex(RuntimeError,'^RETAINED_BYTES_CHANGED$'):
                ns['subset_witness'](runner,7,dict(candidate=dict(candidate_sha256='cd'*32)))
            (root/'results/outstanding-financial-before-subset.json').write_text('{"changed":true}')
            with self.assertRaisesRegex(RuntimeError,'^RETAINED_BYTES_CHANGED$'):
                ns['subset_witness'](runner,7,held)

    def fee_continuation_fixture(self,root):
        for name in ['requests','results','native']:(root/name).mkdir()
        ns = self.load(root,'readiness_gate','transfer_gate')
        now = time.monotonic_ns()
        runner = types.SimpleNamespace(fee_continuation=True,owner_build='ab'*32,
            original_global_deadline_ns=now+8000*10**9,
            capture=types.SimpleNamespace(deadline_ns=now+8000*10**9),
            controller_correction=dict(provider_daemon_build_id='cd'*32,
                provider_daemon_selection_sha256='ef'*32))
        runner.readiness_gate = types.MethodType(ns['readiness_gate'],runner)
        bindings = ['runtime.json','native/manifest.json','provider-plan',
            'requests/retain-exact-redemption-fee.json',
            'requests/retain-exact-redemption-fee-approval.json',
            'results/readiness-gate-transfer-retain-exact-redemption-fee.json']
        for name in bindings:(root/name).write_text('{}')
        (root/bindings[-1]).write_text(json.dumps(dict(schema='cec-dpos-s06-readiness-gate-v1',
            label='transfer-retain-exact-redemption-fee',deadline_ns=now-10**9)))
        value = dict(schema='cec-dpos-s06-fee-continuation-v1',root=str(root),
            label='retain-exact-redemption-fee',bindings={name:ns['sha'](root/name) for name in bindings},
            owner_build_id=runner.owner_build,**runner.controller_correction,
            issued_ns=now,deadline_ns=now+120*10**9,
            original_global_deadline_ns=runner.original_global_deadline_ns)
        selection = root/'results/fee-transfer-continuation.json'
        selection.write_text(json.dumps(value))
        return ns,runner,value,selection

    def test_prospective_fee_window_keeps_original_approval_and_expiry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ns,runner,value,selection = self.fee_continuation_fixture(root)
            old = {name:(root/name).read_bytes() for name in value['bindings']}
            continued = ns['transfer_gate'](runner,'retain-exact-redemption-fee')
            self.assertEqual(runner.readiness_gate(continued)['deadline_ns'],value['deadline_ns'])
            self.assertEqual({name:(root/name).read_bytes() for name in old},old)
            started = (root/'results/fee-transfer-continuation-started.json').read_bytes()
            # Reobserving the exact selection retains its window; no refill.
            self.assertEqual(ns['transfer_gate'](runner,'retain-exact-redemption-fee'),continued)
            self.assertEqual((root/'results/fee-transfer-continuation-started.json').read_bytes(),started)
            value['deadline_ns'] += 10**9
            selection.write_text(json.dumps(value))
            with self.assertRaisesRegex(RuntimeError,'^RETAINED_BYTES_CHANGED$'):
                ns['transfer_gate'](runner,'retain-exact-redemption-fee')
            self.assertEqual(runner.readiness_gate(continued)['deadline_ns'],value['deadline_ns']-10**9)
            runner.fee_continuation = False
            self.assertEqual(ns['transfer_gate'](runner,'retain-exact-redemption-fee'),
                'transfer-retain-exact-redemption-fee')

    def test_prospective_fee_window_refuses_context_and_budget_changes(self):
        cases = [('provider','S06_EXACT_FEE_CONTINUATION_ROLES'),
                 ('owner','S06_EXACT_FEE_CONTINUATION_ROLES'),
                 ('approval','S06_EXACT_FEE_CONTINUATION_BINDINGS'),
                 ('expired','S06_FEE_CONTINUATION_BOUNDED_WINDOW'),
                 ('hour','S06_FEE_CONTINUATION_BOUNDED_WINDOW'),
                 ('global','S06_FEE_CONTINUATION_BOUNDED_WINDOW'),
                 ('global-overrun','S06_FEE_CONTINUATION_BOUNDED_WINDOW')]
        for kind,error in cases:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                ns,runner,value,selection = self.fee_continuation_fixture(root)
                if kind=='provider':value['provider_daemon_build_id']='11'*32
                if kind=='owner':value['owner_build_id']='11'*32
                if kind=='approval':(root/'requests/retain-exact-redemption-fee-approval.json').write_text('{"changed":true}')
                if kind=='expired':value['deadline_ns']=time.monotonic_ns()-1
                if kind=='hour':value['deadline_ns']=value['issued_ns']+3601*10**9
                if kind=='global':value['original_global_deadline_ns']+=1
                if kind=='global-overrun':
                    runner.original_global_deadline_ns=value['issued_ns']+60*10**9
                    value['original_global_deadline_ns']=runner.original_global_deadline_ns
                selection.write_text(json.dumps(value))
                with self.assertRaisesRegex(RuntimeError,'^'+error+'$'):
                    ns['transfer_gate'](runner,'retain-exact-redemption-fee')
                self.assertFalse((root/'results/fee-transfer-continuation-started.json').exists())

    def measured_fee_fixture(self,root):
        ns,runner,prior,selection = self.fee_continuation_fixture(root)
        ns['transfer_gate'](runner,'retain-exact-redemption-fee')
        started = root/'results/fee-transfer-continuation-started.json'
        now = prior['deadline_ns']+10**9
        ns['time'] = types.SimpleNamespace(monotonic_ns=lambda:now)
        value = {**prior,'schema':'cec-dpos-s06-fee-measured-continuation-v1',
                 'issued_ns':now,'deadline_ns':now+840*10**9,
                 'previous_selection_sha256':ns['sha'](selection),
                 'previous_started_sha256':ns['sha'](started)}
        measured = root/'results/fee-transfer-measured-continuation.json'
        measured.write_text(json.dumps(value))
        return ns,runner,value,measured,selection,started

    def test_measured_fee_window_preserves_originals_and_cannot_refill(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            ns,runner,value,selection,prior,started=self.measured_fee_fixture(root)
            kept={p:p.read_bytes() for p in [prior,started,*(root/name for name in value['bindings'])]}
            gate=ns['transfer_gate'](runner,'retain-exact-redemption-fee')
            self.assertEqual(gate,'transfer-retain-exact-redemption-fee-measured-continuation')
            self.assertEqual(runner.readiness_gate(gate)['deadline_ns'],value['deadline_ns'])
            self.assertEqual(ns['transfer_gate'](runner,'retain-exact-redemption-fee'),gate)
            value['deadline_ns']+=10**9;selection.write_text(json.dumps(value))
            with self.assertRaisesRegex(RuntimeError,'^RETAINED_BYTES_CHANGED$'):
                ns['transfer_gate'](runner,'retain-exact-redemption-fee')
            self.assertEqual({p:p.read_bytes() for p in kept},kept)
            runner.fee_continuation=False
            self.assertEqual(ns['transfer_gate'](runner,'retain-exact-redemption-fee'),
                             'transfer-retain-exact-redemption-fee')

    def test_measured_fee_window_refuses_changed_history_and_limits(self):
        cases=[('prior-hash','S06_MEASURED_FEE_PRIOR_RECORDS'),
               ('started-hash','S06_MEASURED_FEE_PRIOR_RECORDS'),
               ('changed-approval','S06_MEASURED_FEE_PRIOR_WINDOW'),
               ('unexpired-prior','S06_MEASURED_FEE_PRIOR_WINDOW'),
               ('limit','S06_FEE_CONTINUATION_BOUNDED_WINDOW'),
               ('expired','S06_FEE_CONTINUATION_BOUNDED_WINDOW'),
               ('global','S06_MEASURED_FEE_PRIOR_WINDOW')]
        for kind,error in cases:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary)
                ns,runner,value,selection,prior,started=self.measured_fee_fixture(root)
                if kind=='prior-hash':value['previous_selection_sha256']='00'*32
                if kind=='started-hash':value['previous_started_sha256']='00'*32
                if kind=='changed-approval':
                    name='requests/retain-exact-redemption-fee-approval.json'
                    (root/name).write_text('{"changed":true}')
                    value['bindings'][name]=ns['sha'](root/name)
                if kind=='unexpired-prior':value['issued_ns']=json.loads(prior.read_text())['deadline_ns']-1
                if kind=='limit':value['deadline_ns']=value['issued_ns']+901*10**9
                if kind=='expired':value['deadline_ns']=value['issued_ns']
                if kind=='global':value['original_global_deadline_ns']+=1
                selection.write_text(json.dumps(value))
                with self.assertRaisesRegex(RuntimeError,'^'+error+'$'):
                    ns['transfer_gate'](runner,'retain-exact-redemption-fee')
                self.assertFalse((root/'results/fee-transfer-measured-continuation-started.json').exists())

    def test_fee_owner_timer_unwinds_existing_cleanup_and_refuses_expiry(self):
        import signal
        ns=self.load(Path('/unused'),'execute_fee_continuation');ns['signal']=signal
        events=[]
        def execute(**flags):
            self.assertEqual(flags,dict(cold=False));events.append('started')
            try:time.sleep(1)
            finally:events.append('guarded-cleanup')
        runner=types.SimpleNamespace(capture=types.SimpleNamespace(deadline_ns=time.monotonic_ns()+30_000_000),execute_s06=execute)
        previous=signal.getsignal(signal.SIGALRM)
        with self.assertRaisesRegex(SystemExit,'^S06_FEE_CONTINUATION_WINDOW_EXPIRED$'):
            ns['execute_fee_continuation'](runner)
        self.assertEqual(events,['started','guarded-cleanup'])
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.0,0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM),previous)
        with self.assertRaisesRegex(RuntimeError,'^S06_FEE_CONTINUATION_BOUNDED_WINDOW$'):
            ns['execute_fee_continuation'](runner)
        self.assertEqual(events,['started','guarded-cleanup'])
        # Exercise the real finally's first statement: a normal work return
        # must disarm the owned timer before cleanup crosses its deadline.
        tree=ast.parse(DRIVER.with_name('dpos-s06.py').read_text())
        method=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='execute_s06')
        final=next(n for n in method.body if isinstance(n,ast.Try)).finalbody
        cancel=compile(ast.Module(body=final[:1],type_ignores=[]),str(DRIVER),'exec')
        def normal(**flags):
            try:events.append('normal-return')
            finally:
                exec(cancel,dict(self=runner,signal=signal))
                time.sleep(.06)
                events.append('cleanup-crossed-work-deadline')
        runner.execute_s06=normal
        runner.capture.deadline_ns=time.monotonic_ns()+30_000_000
        ns['execute_fee_continuation'](runner)
        self.assertEqual(events[-2:],['normal-return','cleanup-crossed-work-deadline'])
        self.assertFalse(runner.fee_continuation_timer)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.0,0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM),previous)

    def fee_component_fixture(self, root):
        ns,runner,prior,measured,first,first_started = self.measured_fee_fixture(root)
        ns['transfer_gate'](runner,'retain-exact-redemption-fee')
        budget_ns = self.load(root,'fee_component_budget')
        now = runner.original_global_deadline_ns+10**9
        budget_ns.update(ROOTS=(Path('/unused'),root),os=os,
            __file__=str(DRIVER.with_name('dpos-s06.py')),time=types.SimpleNamespace(monotonic_ns=lambda:now))
        ns['time'] = budget_ns['time']
        previous = ['results/fee-transfer-continuation.json','results/fee-transfer-continuation-started.json',
            'results/fee-transfer-measured-continuation.json','results/fee-transfer-measured-continuation-started.json',
            'original-owner-offline.json','operator-offline.json','reviewed-plan.json','clock-origin.json']
        for name in previous[4:]:(root/name).write_text('{}')
        authorization = root/'results/fee-transfer-batch-authorization.json'
        approval = dict(schema='cec-dpos-s06-fee-component-authorization-v1',root=str(root),
            scope='original fee and paired intakes; stop before Redeem',allow_after_original_global_expiry=True,
            work_seconds=840,cleanup_seconds=60,controller_sha256=ns['sha'](Path(budget_ns['__file__'])),
            owner_build_id=runner.owner_build,provider_daemon_build_id=runner.controller_correction['provider_daemon_build_id'])
        authorization.write_text(json.dumps(approval))
        value = {**prior,'schema':'cec-dpos-s06-fee-batch-continuation-v1',
            'issued_ns':now,'deadline_ns':now+840*10**9,'cleanup_seconds':60,
            'authorization_sha256':ns['sha'](authorization),
            'previous_records':{name:ns['sha'](root/name) for name in previous}}
        completed = ['restored/bob/restore-complete','restored/recovery-stale-writer-refusal.json',
                     'recovery-import-checks-s06-at-100-fixture.json']
        for label in ('restored-realize-exit','restored-close-exit'):
            completed += [f'results/{label}-{suffix}.json' for suffix in ('confirmed','prove-candidate','session-finished')]
        for label in ('initial','removed-operator','protected-original-exit-unrealized','recovered-unrealized-move','maturing'):
            completed += [f'results/snapshot-{label}-1.json',f's06-{label}-owner-1-snapshot.json']
        for name in completed:
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text('CEC-S26-RESTORED-REOPENED\n' if name.endswith('/restore-complete')
                            else json.dumps(dict(operation_complete=True)))
        value['completed']={name:ns['sha'](root/name) for name in completed}
        selection = root/'results/fee-transfer-batch-continuation.json'
        selection.write_text(json.dumps(value))
        def validate():
            return budget_ns['fee_component_budget'](root,ns['sha'](selection),
                runner.original_global_deadline_ns,runner.owner_build,
                runner.controller_correction['provider_daemon_build_id'])
        return ns,runner,value,selection,authorization,validate

    def test_explicit_fee_component_keeps_expired_history_and_one_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            ns,runner,value,selection,authorization,validate=self.fee_component_fixture(root)
            retained={root/name:(root/name).read_bytes() for name in (*value['bindings'],*value['previous_records'])}
            original=runner.original_global_deadline_ns
            runner.fee_component_budget=validate()
            runner.capture.deadline_ns=value['deadline_ns']
            gate=ns['transfer_gate'](runner,'retain-exact-redemption-fee')
            self.assertEqual(gate,'transfer-retain-exact-redemption-fee-batch-continuation')
            self.assertEqual(runner.readiness_gate(gate)['deadline_ns'],value['deadline_ns'])
            self.assertEqual(runner.original_global_deadline_ns,original)
            self.assertEqual({p:p.read_bytes() for p in retained},retained)
            self.assertEqual(ns['transfer_gate'](runner,'retain-exact-redemption-fee'),gate)
            (root/'results/fee-transfer-batch-controller-started.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_FEE_COMPONENT_ALREADY_USED$'):validate()
            value['deadline_ns']+=1;selection.write_text(json.dumps(value))
            with self.assertRaisesRegex(RuntimeError,'^S06_FEE_COMPONENT_SELECTION_CHANGED$'):
                ns['transfer_gate'](runner,'retain-exact-redemption-fee')

    def test_explicit_fee_component_refuses_missing_authority_or_changed_history(self):
        for change,error in [('approval','S06_FEE_COMPONENT_EXPLICIT_AUTHORIZATION'),
                             ('owner','S06_FEE_COMPONENT_EXPLICIT_AUTHORIZATION'),
                             ('history','S06_FEE_COMPONENT_RETAINED_BINDINGS'),
                             ('completion','S06_FEE_COMPONENT_PRIOR_COMPLETION_REQUIRED'),
                             ('deadline','S06_FEE_COMPONENT_FIXED_ALLOWANCE'),
                             ('original','S06_FEE_COMPONENT_FIXED_ALLOWANCE')]:
            with self.subTest(change=change),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary)
                ns,runner,value,selection,authorization,validate=self.fee_component_fixture(root)
                if change=='approval':
                    approval=json.loads(authorization.read_text());approval['allow_after_original_global_expiry']=False
                    authorization.write_text(json.dumps(approval));value['authorization_sha256']=ns['sha'](authorization)
                if change=='owner':value['owner_build_id']='00'*32
                if change=='history':(root/'results/fee-transfer-measured-continuation-started.json').write_text('{}')
                if change=='completion':(root/'results/restored-close-exit-session-finished.json').unlink()
                if change=='deadline':value['deadline_ns']+=1
                if change=='original':value['original_global_deadline_ns']+=1
                selection.write_text(json.dumps(value))
                with self.assertRaisesRegex(RuntimeError,'^'+error+'$'):validate()
                self.assertFalse((root/'results/fee-transfer-batch-controller-started.json').exists())

    def test_completion_component_preserves_prior_results_roles_and_one_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            ns,runner,prior,_,_,_=self.fee_component_fixture(root)
            scope=self.load(root,'completion_component_budget')
            now=prior['deadline_ns']+10**9
            scope.update(ROOTS=(Path('/unused'),root),os=os,__file__=str(DRIVER.with_name('dpos-s06.py')),
                time=types.SimpleNamespace(monotonic_ns=lambda:now))
            bindings=dict(prior['bindings'],**prior['previous_records'],**prior['completed'])
            for name in ('results/fee-transfer-batch-controller-started.json',
                         'results/fee-transfer-batch-continuation-started.json',
                         'results/retain-exact-redemption-fee.json'):(root/name).write_text('{}')
            for name in ('results/fee-transfer-batch-continuation.json','results/fee-transfer-batch-authorization.json',
                         'results/fee-transfer-batch-controller-started.json','results/fee-transfer-batch-continuation-started.json',
                         'results/retain-exact-redemption-fee.json'):bindings[name]=ns['sha'](root/name)
            authorization=root/'results/completion-fee-intakes-authorization.json'
            approval=dict(schema='cec-dpos-s06-completion-authorization-v1',root=str(root),stage='fee-intakes',
                owner_authorization='I approve for you to continue until this goal is complete.',
                controller_sha256=ns['sha'](Path(scope['__file__'])),owner_build_id=runner.owner_build,
                provider_daemon_build_id=runner.controller_correction['provider_daemon_build_id'],
                work_seconds=2400,cleanup_seconds=60)
            authorization.write_text(json.dumps(approval))
            value=dict(schema='cec-dpos-s06-completion-component-v1',root=str(root),stage='fee-intakes',bindings=bindings,
                owner_build_id=approval['owner_build_id'],provider_daemon_build_id=approval['provider_daemon_build_id'],
                issued_ns=now,deadline_ns=now+2400*10**9,original_global_deadline_ns=runner.original_global_deadline_ns,
                authorization_sha256=ns['sha'](authorization))
            selection=root/'results/completion-fee-intakes.json'
            def validate(value=value):
                selection.write_text(json.dumps(value))
                return scope['completion_component_budget'](root,ns['sha'](selection),runner.original_global_deadline_ns,
                    runner.owner_build,approval['provider_daemon_build_id'],'fee-intakes')
            self.assertEqual(validate(),value)
            for changed,code in [(dict(value,deadline_ns=value['deadline_ns']+1),'S06_COMPLETION_BOUNDED_UNUSED_WINDOW'),
                                 (dict(value,owner_build_id='foreign'),'S06_COMPLETION_BOUND_AUTHORIZATION'),
                                 (dict(value,original_global_deadline_ns=0),'S06_COMPLETION_RETAINED_BINDINGS')]:
                with self.assertRaisesRegex(RuntimeError,'^'+code+'$'):validate(changed)
            kept=root/'results/retain-exact-redemption-fee.json';original=kept.read_bytes();kept.write_text('{"changed":true}')
            with self.assertRaisesRegex(RuntimeError,'^S06_COMPLETION_RETAINED_BINDINGS$'):validate()
            kept.write_bytes(original)
            (root/'results/completion-fee-intakes-started.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_COMPLETION_BOUNDED_UNUSED_WINDOW$'):validate()

    def test_tail_continuation_requires_redeem_original_attempt_and_consumed_cuts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); ns,runner,prior,_,_,_=self.fee_component_fixture(root)
            scope=self.load(root,'completion_component_budget','move_confirmation_continuation'); now=prior['deadline_ns']+10**9
            scope.update(ROOTS=(Path('/unused'),root),os=os,__file__=str(DRIVER.with_name('dpos-s06.py')),
                time=types.SimpleNamespace(monotonic_ns=lambda:now))
            names=['results/fee-transfer-batch-controller-started.json','results/fee-transfer-batch-continuation-started.json',
                'results/retain-exact-redemption-fee.json','results/fee-transfer-continuation-complete.json',
                'results/retain-exact-redemption-fee-inputs.json','results/snapshot-retain-exact-redemption-fee-received-1.json',
                'results/snapshot-retain-exact-redemption-fee-received-2.json','s06-retain-exact-redemption-fee-received-owner-1-snapshot.json',
                's06-retain-exact-redemption-fee-received-owner-2-snapshot.json','results/completion-tail-authorization.json',
                'results/restored-redeem-prepare.json','results/restored-redeem-prove.json','results/restored-redeem-prove-candidate.json',
                'results/restored-redeem-submit.json','results/restored-redeem-confirmed.json','results/restored-redeem-session.json',
                'results/restored-redeem-session-finished.json','requests/exact-redeemed-note-onward.json',
                'requests/exact-redeemed-note-onward-approval.json','results/readiness-gate-transfer-exact-redeemed-note-onward.json',
                's06-exact-redeemed-note-onward-actor.json']
            for name in names:(root/name).write_text('{}')
            tail=root/'results/completion-tail.json'
            tail.write_text(json.dumps(dict(original_global_deadline_ns=runner.original_global_deadline_ns,bindings=prior['bindings'])))
            (root/'results/completion-tail-started.json').write_text(json.dumps(dict(selection_sha256=ns['sha'](tail))))
            for epoch in (620,621):
                (root/'results'/f'handover-{epoch}.json').write_text(json.dumps(dict(
                    gate_label='transfer-exact-redeemed-note-onward',pin=dict(transition_id_hex=str(epoch)))))
            names += ['results/fee-transfer-batch-continuation.json','results/fee-transfer-batch-authorization.json',
                'results/completion-tail.json','results/completion-tail-started.json','results/handover-620.json','results/handover-621.json']
            bindings=dict(prior['bindings'],**prior['previous_records'],**prior['completed'])
            bindings.update({name:ns['sha'](root/name) for name in names})
            authorization=root/'results/completion-tail-continuation-authorization.json'
            approval=dict(schema='cec-dpos-s06-completion-authorization-v1',root=str(root),stage='tail-continuation',
                owner_authorization='I approve for you to continue until this goal is complete.',
                controller_sha256=ns['sha'](Path(scope['__file__'])),owner_build_id=runner.owner_build,
                provider_daemon_build_id=runner.controller_correction['provider_daemon_build_id'],
                handover_assembler_build_id='ab'*32,payout_continuation_seconds=1200,maximum_new_payout_cuts=2,
                work_seconds=10000,cleanup_seconds=60)
            authorization.write_text(json.dumps(approval))
            value=dict(schema='cec-dpos-s06-completion-component-v1',root=str(root),stage='tail-continuation',bindings=bindings,
                owner_build_id=approval['owner_build_id'],provider_daemon_build_id=approval['provider_daemon_build_id'],
                handover_assembler_build_id='ab'*32,issued_ns=now,deadline_ns=now+10000*10**9,
                original_global_deadline_ns=runner.original_global_deadline_ns,authorization_sha256=ns['sha'](authorization))
            selection=root/'results/completion-tail-continuation.json'; selection.write_text(json.dumps(value))
            def validate():return scope['completion_component_budget'](root,ns['sha'](selection),runner.original_global_deadline_ns,
                runner.owner_build,approval['provider_daemon_build_id'],'tail-continuation')
            self.assertEqual(validate(),value)
            for name in ('requests/exact-redeemed-note-onward-approval.json','results/restored-redeem-confirmed.json','results/handover-621.json'):
                path=root/name; kept=path.read_bytes(); path.write_text('{"changed":true}')
                with self.assertRaises(RuntimeError):validate()
                path.write_bytes(kept)
            (root/'results/completion-tail-continuation-started.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_COMPLETION_BOUNDED_UNUSED_WINDOW$'):validate()

            # A compatible correction must bind the consumed failed attempt,
            # its original payout gate and its real additional handover.
            (root/'results/completion-tail-continuation-started.json').write_text(json.dumps(dict(selection_sha256=ns['sha'](selection))))
            extra=['results/completion-tail-continuation.json','results/completion-tail-continuation-authorization.json',
                'results/completion-tail-continuation-started.json','results/payout-tail-continuation-started.json',
                'results/readiness-gate-transfer-exact-redeemed-note-onward-tail-continuation.json',
                's06-exact-redeemed-note-onward-attempt-1-actor.json']
            for name in extra[3:]:(root/name).write_text('{}')
            cut=root/'results/handover-659.json'
            cut.write_text(json.dumps(dict(gate_label='transfer-exact-redeemed-note-onward-tail-continuation')))
            kept_cut=cut.read_bytes(); extra.append(str(cut.relative_to(root)))
            previous_selection=selection
            approval.update(stage='tail-read-admission',payout_continuation_seconds=1400,work_seconds=9000)
            authorization=root/'results/completion-tail-read-admission-authorization.json'
            authorization.write_text(json.dumps(approval))
            value=dict(value,stage='tail-read-admission',bindings=dict(bindings,**{name:ns['sha'](root/name) for name in extra}),
                deadline_ns=now+9000*10**9,authorization_sha256=ns['sha'](authorization))
            selection=root/'results/completion-tail-read-admission.json'; selection.write_text(json.dumps(value))
            def validate_read():return scope['completion_component_budget'](root,ns['sha'](selection),runner.original_global_deadline_ns,
                runner.owner_build,approval['provider_daemon_build_id'],'tail-read-admission')
            self.assertEqual(validate_read(),value)
            cut.write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_PAYOUT_READ_PRIOR_CUTS$'):validate_read()
            cut.write_bytes(kept_cut)
            actor=root/extra[-2]; kept_actor=actor.read_bytes(); actor.write_text('{"changed":true}')
            with self.assertRaisesRegex(RuntimeError,'^S06_COMPLETION_RETAINED_BINDINGS$'):validate_read()
            actor.write_bytes(kept_actor)
            kept=previous_selection.read_bytes(); previous_selection.write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_PAYOUT_READ_PRIOR_ATTEMPT$'):validate_read()
            previous_selection.write_bytes(kept)
            (root/'results/completion-tail-read-admission-started.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_COMPLETION_BOUNDED_UNUSED_WINDOW$'):validate_read()

            # The publication correction retains completed payout evidence and
            # the failed resident request; it cannot renew a payout gate.
            (root/'results/completion-tail-read-admission-started.json').write_text(json.dumps(dict(selection_sha256=ns['sha'](selection))))
            extra=['results/completion-fee-intakes.json','results/completion-fee-intakes-authorization.json',
                'results/completion-fee-intakes-started.json','results/completion-tail-read-admission.json',
                'results/completion-tail-read-admission-authorization.json','results/completion-tail-read-admission-started.json',
                'results/payout-tail-read-admission-started.json',
                'results/readiness-gate-transfer-exact-redeemed-note-onward-tail-read-admission.json',
                's06-exact-redeemed-note-onward-attempt-2-actor.json',
                'results/exact-redeemed-note-onward.json','results/exact-redeemed-note-onward-inputs.json',
                'results/snapshot-exact-redeemed-note-onward-received-1.json',
                'results/snapshot-exact-redeemed-note-onward-received-2.json',
                's06-exact-redeemed-note-onward-received-owner-1-snapshot.json',
                's06-exact-redeemed-note-onward-received-owner-2-snapshot.json',
                'results/readiness-gate-restored-realize-move-submit.json']
            for name in extra:
                if not (root/name).exists():(root/name).write_text('{}')
            for epoch,gate in [(674,'transfer-exact-redeemed-note-onward-tail-read-admission'),(716,'restored-realize-move-submit')]:
                path=root/'results'/f'handover-{epoch}.json'
                path.write_text(json.dumps(dict(gate_label=gate)));extra.append(str(path.relative_to(root)))
            permit=S06ConfirmationContinuationTests.permit_fixture(root,now+5200*10**9)
            extra.append('results/restored-realize-move-confirmation-continuation.json')
            bindings=dict(value['bindings'],**{name:ns['sha'](root/name) for name in extra},**permit['bindings'])
            approval.update(stage='tail-publication',work_seconds=5200)
            approval.pop('payout_continuation_seconds');approval.pop('maximum_new_payout_cuts')
            authorization=root/'results/completion-tail-publication-authorization.json'
            authorization.write_text(json.dumps(approval))
            value=dict(value,stage='tail-publication',bindings=bindings,deadline_ns=now+5200*10**9,
                authorization_sha256=ns['sha'](authorization))
            selection=root/'results/completion-tail-publication.json';selection.write_text(json.dumps(value))
            def validate_publication():return scope['completion_component_budget'](root,ns['sha'](selection),runner.original_global_deadline_ns,
                runner.owner_build,approval['provider_daemon_build_id'],'tail-publication')
            self.assertEqual(validate_publication(),value)
            payout=root/'results/exact-redeemed-note-onward.json';kept=payout.read_bytes();payout.write_text('{"changed":true}')
            with self.assertRaisesRegex(RuntimeError,'^S06_COMPLETION_RETAINED_BINDINGS$'):validate_publication()
            payout.write_bytes(kept)
            (root/'results/restored-realize-move-confirmation-continuation-started.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_CONFIRMATION_CONTINUATION_ALREADY_USED$'):validate_publication()

            # A failed provider startup never consumed the actor permit. A new
            # controller must keep that permit's shorter original parent.
            (root/'results/restored-realize-move-confirmation-continuation-started.json').unlink()
            (root/'results/completion-tail-publication-started.json').write_text(json.dumps(dict(selection_sha256=ns['sha'](selection))))
            original_deadline=value['deadline_ns'];original_permit=(root/'results/restored-realize-move-confirmation-continuation.json').read_bytes()
            stops=dict(native='stopped-highwater-1.json',controller='controller-stop-1.json')
            (root/stops['native']).write_text(json.dumps(dict(observed_before_stop=3658,
                actual_guarded_stop=dict(status='STOPPED',history_preserved=True))))
            (root/stops['controller']).write_text(json.dumps(dict(success=False,clock_error=None)))
            extra=['results/completion-tail-publication.json','results/completion-tail-publication-authorization.json',
                   'results/completion-tail-publication-started.json',*stops.values()]
            now+=1000*10**9
            approval.update(stage='tail-sealed-parent',work_seconds=5000,confirmation_deadline_ns=original_deadline)
            authorization=root/'results/completion-tail-sealed-parent-authorization.json';authorization.write_text(json.dumps(approval))
            value=dict(value,stage='tail-sealed-parent',confirmation_deadline_ns=original_deadline,previous_stops=stops,
                bindings=dict(value['bindings'],**{name:ns['sha'](root/name) for name in extra}),issued_ns=now,
                deadline_ns=now+5000*10**9,authorization_sha256=ns['sha'](authorization))
            selection=root/'results/completion-tail-sealed-parent.json';selection.write_text(json.dumps(value))
            def validate_parent():return scope['completion_component_budget'](root,ns['sha'](selection),runner.original_global_deadline_ns,
                runner.owner_build,approval['provider_daemon_build_id'],'tail-sealed-parent')
            self.assertEqual(validate_parent(),value)
            self.assertEqual((root/'results/restored-realize-move-confirmation-continuation.json').read_bytes(),original_permit)
            changed=dict(value,confirmation_deadline_ns=original_deadline+1);selection.write_text(json.dumps(changed))
            with self.assertRaisesRegex(RuntimeError,'^S06_CONFIRMATION_CONTINUATION_BINDINGS$'):validate_parent()
            selection.write_text(json.dumps(value))
            (root/'results/restored-realize-move-confirmation-continuation-started.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'^S06_CONFIRMATION_CONTINUATION_ALREADY_USED$'):validate_parent()

    def test_one_original_continuation_preserves_old_cuts_bytes_and_deadline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ['requests','results','native']:(root/name).mkdir()
            ns = self.load(root,'readiness_gate','transfer_gate')
            runner = types.SimpleNamespace(capture=types.SimpleNamespace(deadline_ns=time.monotonic_ns()+200*10**9))
            runner.readiness_gate = types.MethodType(ns['readiness_gate'],runner)
            original = 'transfer-held-before-removal'
            old = runner.readiness_gate(original)
            for epoch in [1,2]:
                (root/'results'/f'handover-{epoch}.json').write_text(json.dumps(dict(
                    gate_label=original,pin=dict(transition_id_hex=f'{epoch:064x}'))))
            bindings = ['requests/held-before-removal.json','requests/held-before-removal-approval.json',
                'results/held-before-removal-prepared.json','results/outstanding-financial-before-subset.json',
                'results/held-before-exit-submit.json','results/readiness-gate-transfer-held-before-removal.json']
            for name in ['runtime.json','native/manifest.json',*bindings[:-1]]:(root/name).write_text('{}')
            value = dict(schema='cec-dpos-s06-original-transfer-continuation-v1',label='held-before-removal',
                root=str(root),runtime_sha256=ns['sha'](root/'runtime.json'),
                native_manifest_sha256=ns['sha'](root/'native/manifest.json'),deadline_ns=old['deadline_ns'],
                bindings={name:ns['sha'](root/name) for name in bindings})
            selection = root/'results/original-transfer-continuation.json'
            selection.write_text(json.dumps({**value,'deadline_ns':old['deadline_ns']+1}))
            with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_CONTINUATION_DEADLINE$'):
                ns['transfer_gate'](runner,'held-before-removal')
            selection.write_text(json.dumps(value))
            original_bytes = (root/'results/outstanding-financial-before-subset.json').read_bytes()
            (root/'results/outstanding-financial-before-subset.json').write_text('{"changed":true}')
            with self.assertRaisesRegex(RuntimeError,'^S06_UNCHANGED_ORIGINAL_CONTINUATION_BYTES$'):
                ns['transfer_gate'](runner,'held-before-removal')
            (root/'results/outstanding-financial-before-subset.json').write_bytes(original_bytes)
            continued = ns['transfer_gate'](runner,'held-before-removal')
            self.assertEqual(continued,original+'-continuation')
            self.assertEqual(runner.readiness_gate(continued)['deadline_ns'],old['deadline_ns'])
            self.assertEqual(len(runner.readiness_gate(original)['completed']),2)
            self.assertEqual(runner.readiness_gate(continued)['completed'],[])
            with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_CONTINUATION_ALREADY_STARTED_QUERY_ORIGINAL$'):
                ns['transfer_gate'](runner,'held-before-removal')
            first_started = root/'results/original-transfer-continuation-started.json'
            preserved = {path:path.read_bytes() for path in [selection,first_started]}
            final_selection = root/'results/original-transfer-final-continuation.json'
            final_value = {**value,'schema':'cec-dpos-s06-original-transfer-final-continuation-v1',
                'first_selection_sha256':ns['sha'](selection),'first_started_sha256':ns['sha'](first_started)}
            final_selection.write_text(json.dumps({**final_value,'first_started_sha256':'00'*32}))
            with self.assertRaisesRegex(RuntimeError,'^S06_FINAL_CONTINUATION_PRIOR_ATTEMPT$'):
                ns['transfer_gate'](runner,'held-before-removal')
            self.assertFalse((root/'results/original-transfer-final-continuation-started.json').exists())
            final_selection.write_text(json.dumps({**final_value,'deadline_ns':old['deadline_ns']+1}))
            with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_CONTINUATION_DEADLINE$'):
                ns['transfer_gate'](runner,'held-before-removal')
            final_selection.write_text(json.dumps(final_value))
            final_gate = ns['transfer_gate'](runner,'held-before-removal')
            self.assertEqual(final_gate,original+'-final-continuation')
            self.assertEqual(runner.readiness_gate(final_gate)['deadline_ns'],old['deadline_ns'])
            self.assertEqual(runner.readiness_gate(final_gate)['completed'],[])
            self.assertEqual(len(runner.readiness_gate(original)['completed']),2)
            self.assertEqual({path:path.read_bytes() for path in preserved},preserved)
            with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_CONTINUATION_ALREADY_STARTED_QUERY_ORIGINAL$'):
                ns['transfer_gate'](runner,'held-before-removal')
            source = DRIVER.with_name('dpos-s06.py').read_text()
            self.assertNotIn("self.handover('final-current-ready')",source)


class S06ControllerReuseTests(unittest.TestCase):
    load = S06FastControllerTests.load

    def test_completed_transfer_missing_inputs_only_exports_then_intakes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            ns=self.load(root,'transfer'); calls=[]; label='original'; tx='11'*32
            (root/'results/original.json').write_text(json.dumps(dict(transaction=tx,amount=98,fee=1)))
            def step(phase,**options):
                self.assertEqual(phase,'transfer-export-completed')
                self.assertNotIn('native_ready_gate',options)
                calls.append(phase)
                (root/'results/original-inputs.json').write_text(json.dumps(dict(inputs=['22'*32])))
            def snapshot(label,owners):calls.append((label,owners))
            runner=types.SimpleNamespace(plan=dict(offered_fee_atoms=1),step=step,snapshot=snapshot,
                transfer_gate=lambda *args:self.fail('completed payment entered financial gate'),
                api=lambda *args,**kw:dict(status='CHECKPOINTED',checkpoint_height=9),height=lambda:10,
                until=lambda action,condition,*args,**kwargs: action())
            self.assertEqual(ns['transfer'](runner,label,1,2,98),tx)
            self.assertEqual(calls,['transfer-export-completed',('original-received',(1,2))])
            (root/'results/original-inputs.json').unlink()
            def refuse(*args,**kwargs):raise RuntimeError('BAD_PUBLIC_ARTIFACT')
            runner.step=refuse
            with self.assertRaisesRegex(RuntimeError,'^BAD_PUBLIC_ARTIFACT$'):
                ns['transfer'](runner,label,1,2,98)
            self.assertFalse((root/'results/original-inputs.json').exists())

    def test_prepare_prove_retain_original_terms_without_duplicate_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'requests').mkdir()
            ns = self.load(root,'prepare_staking'); calls = []
            plan,tx = '11'*32,'22'*32
            operation = dict(op='close',fee=1,claim='33'*32)
            path = root/'requests/original-prepare.json'
            path.write_text(json.dumps(dict(operation=operation)))
            def command(label,owner,op):
                calls.append((label,owner,op))
                if label.endswith('-prepare'):return dict(response=dict(staking=dict(plan=plan)))
                if label.endswith('-prove'):return dict(status=dict(plans=[dict(plan='ff'*32,tx='ee'*32),dict(plan=plan,tx=tx)]))
                self.fail('duplicate Check or financial dispatch')
            runner = types.SimpleNamespace(command=command)
            actual = ns['prepare_staking'](runner,'original',1,lambda:self.fail('original terms replaced'))
            self.assertEqual(actual,(plan,tx))
            self.assertEqual(calls,[('original-prepare',1,operation),('original-prove',1,dict(op='prove',plan=plan))])
            self.assertEqual(json.loads(path.read_text()),dict(operation=operation))

    def fixture(self,root):
        (root/'results').mkdir(); (root/'requests').mkdir()
        output,pool = '11'*32,'22'*32
        (root/'results/producer-prepare.json').write_text(json.dumps(dict(response=dict(staking=dict(outputs=[output])))))
        return output,pool

    def test_snapshot_lineage_refuses_wrong_output_class_pool_and_original_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); output,pool = self.fixture(root)
            ns = self.load(root,'lineage_claim'); call = ns['lineage_claim']
            claim = dict(claim=output,pool=pool,**{'class':4})
            runner = types.SimpleNamespace(plan=dict(offered_fee_atoms=1))
            def lineage(rows):return call(runner,'producer','consumer',4,pool,'close',rows)
            self.assertEqual(lineage([claim]),claim)
            for rows in [[],[dict(claim,claim='33'*32)],[dict(claim,**{'class':6})],[dict(claim,pool='33'*32)],[claim,claim]]:
                with self.subTest(rows=rows),self.assertRaisesRegex(RuntimeError,'^S06_EXACT_ORIGINAL_EXIT_LINEAGE_METADATA$'):
                    lineage(rows)
            path = root/'requests/consumer-prepare.json'
            path.write_text(json.dumps(dict(operation=dict(op='close',fee=1,claim=output))))
            self.assertEqual(lineage([claim]),claim)
            original = path.read_bytes()
            path.write_text(json.dumps(dict(operation=dict(op='close',fee=2,claim=output))))
            wrong = path.read_bytes()
            with self.assertRaisesRegex(RuntimeError,'^S06_RETAINED_ORIGINAL_EXIT_LINEAGE$'):lineage([claim])
            self.assertEqual(path.read_bytes(),wrong)
            path.write_bytes(original)

    def tail_block(self,start,end):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        method = next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name == 'execute_s06')
        matches = []
        for node in ast.walk(method):
            for _,value in ast.iter_fields(node):
                if isinstance(value,list) and any(isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id == start for t in n.targets) for n in value):
                    matches.append(value)
        self.assertEqual(len(matches),1)
        body = matches[0]
        first = next(i for i,n in enumerate(body) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id == start for t in n.targets))
        last = next(i for i,n in enumerate(body[first:],first) if (isinstance(n,ast.FunctionDef) and n.name == end) or (isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id == end for t in n.targets)))
        # Keep the controller's real function scope, including early returns.
        wrapper = ast.parse('def test_tail():\n    pass\nglobals().update(test_tail() or {})\n')
        wrapper.body[0].body = body[first:last] + ast.parse('return locals()').body
        return compile(ast.fix_missing_locations(wrapper),str(source),'exec')

    def test_reused_cuts_follow_producers_and_keep_original_maturity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); output,pool = self.fixture(root)
            ns = self.load(root,'lineage_claim'); runner = types.SimpleNamespace(plan=dict(offered_fee_atoms=1))
            runner.lineage_claim = types.MethodType(ns['lineage_claim'],runner)
            for label in ('restored-realize-exit','restored-close-exit'):
                (root/'results'/f'{label}-prepare.json').write_text(json.dumps(dict(response=dict(staking=dict(outputs=[output])))))
            cut = dict(height=20,claims=[dict(claim=output,pool=pool,maturity_seconds='700',**{'class':4})])
            runner.settle = lambda *args:dict(height=20)
            runner.snapshot = lambda *args,**kwargs:cut
            ns.update(self=runner,root=root,source_pool=pool,recovered_move=dict(exits=[dict(maturity_seconds='700')]),fee=1)
            code = self.tail_block('realized_exit','mature')
            exec(code,ns)
            cut['height'] = 19
            with self.assertRaisesRegex(RuntimeError,'^S06_MATURING_SNAPSHOT_AFTER_REALIZATION$'):exec(code,ns)
            cut['height'] = 20; cut['claims'][0]['maturity_seconds'] = '701'
            with self.assertRaisesRegex(RuntimeError,'^S06_REALIZATION_RETAINS_ORIGINAL_MATURITY$'):exec(code,ns)
            cut['claims'][0]['class'] = 6
            (root/'s06-retain-exact-redemption-fee-received-owner-1-snapshot.json').write_text(json.dumps(dict(balances={'00'*32:3})))
            ns.update(closed_exit=dict(height=20),retained_fees=3)
            code = self.tail_block('selected','redemption')
            exec(code,ns)
            cut['height'] = 19
            with self.assertRaisesRegex(RuntimeError,'^S06_FEE_SELECTION_AFTER_CLOSE$'):exec(code,ns)



    def test_close_fee_delta_reuses_authenticated_maturing_cash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            ns=self.load(root,'lineage_claim')
            claim,plan,tx='33'*32,'44'*32,'55'*32
            request=dict(schema='cec-dpos-s06-command-v1',label='restored-close-exit-prepare',owner=1,
                         operation=dict(op='close',fee=1,claim=claim))
            (root/'results/restored-close-exit-prepare.json').write_text(json.dumps(dict(response=dict(staking=dict(plan=plan)))))
            (root/'results/restored-close-exit-prove-candidate.json').write_text(json.dumps(dict(transaction=tx)))
            req_path=root/'requests/restored-close-exit-prepare.json'
            money_path=root/'s06-maturing-owner-1-snapshot.json'
            closed=dict(plan=plan,transaction=tx,height=21,action=7,payout_atoms=0)
            def forbidden(*args,**kwargs):self.fail('fee calculation reopened a wallet or sent a payment')
            runner=types.SimpleNamespace(settle=lambda *a:dict(closed),snapshot=forbidden,transfer=forbidden)
            ns.update(self=runner,root=root,fee=1,exit_claim=dict(claim=claim),cut=dict(height=20))
            code=self.tail_block('closed_exit','retained_fees')
            def reset():
                req_path.write_text(json.dumps(request))
                money_path.write_text(json.dumps(dict(height=20,balances={'00'*32:'10'})))
            reset();exec(code,ns);self.assertEqual(ns['available'],9)
            for field,value in [('plan','66'*32),('transaction','66'*32),('height',19),('action',9),('payout_atoms',1)]:
                with self.subTest(field=field):
                    before=closed[field];closed[field]=value
                    with self.assertRaisesRegex(RuntimeError,'^S06_EXACT_ZERO_PAYOUT_CLOSE_FOR_FEE_REUSE$'):exec(code,ns)
                    closed[field]=before
            for change in ('fee','owner','claim','height'):
                with self.subTest(change=change):
                    reset()
                    if change=='height':money_path.write_text(json.dumps(dict(height=19,balances={'00'*32:'10'})))
                    else:
                        bad=json.loads(req_path.read_text())
                        if change=='fee':bad['operation']['fee']=2
                        elif change=='claim':bad['operation']['claim']='77'*32
                        else:bad['owner']=2
                        req_path.write_text(json.dumps(bad))
                    with self.assertRaisesRegex(RuntimeError,'^S06_EXACT_ZERO_PAYOUT_CLOSE_FOR_FEE_REUSE$'):exec(code,ns)
            self.assertFalse((root/'s06-redemption-fee-before-owner-1-snapshot.json').exists())

    def test_exact_payout_spend_uses_existing_intakes_and_preserves_fee_inventory(self):
        for case in ('valid','recipient','change','payout-origin','payout-amount','payout-spent','payout-nullifier','fees'):
            with self.subTest(case=case),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);(root/'results').mkdir();(root/'requests').mkdir()
                ns=self.load(root,'lineage_claim');tx,payout_tx,nf='11'*32,'22'*32,'33'*32
                recipient=dict(notes=[dict(origin=tx,eligible=True,asset='00'*32,amount='3')])
                owner=dict(balances={'00'*32:'3'},notes=[
                    dict(origin=tx,nullifier='44'*32,eligible=True,spent=False,asset='00'*32,amount='1'),
                    dict(origin=payout_tx,nullifier=nf,eligible=False,spent=True,asset='00'*32,amount='5')])
                if case=='recipient':recipient['notes'][0]['amount']='2'
                if case=='change':owner['notes'][0]['amount']='2'
                if case=='payout-origin':owner['notes'][1]['origin']='55'*32
                if case=='payout-amount':owner['notes'][1]['amount']='4'
                if case=='payout-spent':owner['notes'][1]['spent']=False
                if case=='payout-nullifier':owner['notes'][1]['nullifier']='66'*32
                if case=='fees':owner['balances']['00'*32]='4'
                (root/'s06-exact-redeemed-note-onward-received-owner-2-snapshot.json').write_text(json.dumps(recipient))
                (root/'s06-exact-redeemed-note-onward-received-owner-1-snapshot.json').write_text(json.dumps(owner))
                events=[]
                def transfer(*args):events.append(('transfer',args));return tx
                def settle(*args):events.append(('settle',args[0]))
                runner=types.SimpleNamespace(transfer=transfer,settle=settle)
                ns.update(self=runner,root=root,fee=1,after_redeem_fees=2,source_pool='77'*32,
                          redemption=dict(transaction=payout_tx,payout_nullifier=nf,payout_atoms=5))
                code=self.tail_block('onward','moved_ids')
                if case=='valid':
                    exec(code,ns);self.assertEqual(events[-1],('settle','restored-realize-move'))
                else:
                    with self.assertRaises(RuntimeError):exec(code,ns)
                    self.assertFalse(any(event[0]=='settle' for event in events))
                self.assertEqual(events[0],('transfer',('exact-redeemed-note-onward',1,2,3,nf)))
                self.assertFalse((root/'s06-redemption-owner-1-snapshot.json').exists())


class S06ResidentControllerTests(unittest.TestCase):
    """Pure protocol/ownership checks; no wallet, service or native qualification."""
    def restored_fixture(self,root):
        (root/'restored/bob').mkdir(parents=True)
        (root/'restored/bob/restore-complete').write_bytes(b'CEC-S26-RESTORED-REOPENED\n')
        (root/'original-owner-offline.json').write_text('{}')

    def load(self,root,*names):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name == 'Journey')
        methods = [n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name in names]
        def need(ok,code):
            if not ok:raise RuntimeError(code)
        def save(path,value):
            with path.open('xb') as stream:stream.write(json.dumps(value,sort_keys=True).encode())
        def exact(path,raw):
            if path.exists():need(path.read_bytes() == raw,'RETAINED_BYTES_CHANGED')
            else:path.write_bytes(raw)
        ns = dict(base=types.SimpleNamespace(ROOT=root,hashlib=hashlib,encoded=lambda v:json.dumps(v,sort_keys=True).encode()),
            need=need,save=save,exact=exact,read=lambda p:json.loads(p.read_text()),
            sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest(),time=time,re=re,
            threading=__import__('threading'),base64=__import__('base64'))
        exec(compile(ast.Module(body=methods,type_ignores=[]),str(source),'exec'),ns)
        return ns

    def test_fresh_owner_only_and_any_original_namespace_refuses_residency(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            ns=self.load(root,'resident_fresh','settle_resident'); runner=types.SimpleNamespace()
            runner.resident_fresh=types.MethodType(ns['resident_fresh'],runner)
            self.assertFalse(runner.resident_fresh('new-close',1))
            self.restored_fixture(root)
            self.assertTrue(runner.resident_fresh('new-close',1))
            self.assertFalse(runner.resident_fresh('new-close',0))
            for folder,name in [('requests','new-close-prepare.json'),('requests','new-close-prove.retained'),
                                ('results','new-close-prove.json'),('results','new-close.json')]:
                path=root/folder/name; path.write_text('{}')
                self.assertFalse(runner.resident_fresh('new-close',1))
                with self.assertRaisesRegex(RuntimeError,'^S06_RESIDENT_REQUIRES_FRESH_PLAN$'):
                    ns['settle_resident'](runner,'new-close',1,{})
                path.unlink()
            marker=root/'restored/bob/restore-complete'; marker.write_bytes(b'incomplete\n')
            with self.assertRaisesRegex(RuntimeError,'^S06_EXACT_RESTORED_OWNER_MARKER$'):
                runner.resident_fresh('new-close',1)

    def test_serial_clients_original_parent_ready_inclusion_stop_join_export(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            self.restored_fixture(root)
            ns=self.load(root,'resident_fresh','settle_resident'); threading=ns['threading']
            stopped,submit,handed=threading.Event(),threading.Event(),threading.Event()
            events=[]; parent=time.monotonic_ns()+30*10**9
            plan,tx='11'*32,'22'*32; raw=b'one-exact-candidate'
            process=types.SimpleNamespace(poll=lambda:0)
            def spawn(label,argv,env=None,*args,**kwargs):
                events.append(('spawn',label)); return process,root
            def forbidden_stop(process):self.fail('healthy SDK Stop/join must not signal process')
            capture=types.SimpleNamespace(deadline_ns=parent,spawn=spawn,stop_one=forbidden_stop)
            original_spawn=capture.spawn
            def phase(cap,roles,name,height,native_ready=None,**extra):
                self.assertEqual(extra['CEC_NAM_PHASE_DEADLINE_NS'],str(parent))
                session=Path(extra['CEC_DPOS_S06_SESSION']); label=json.loads(session.read_text())['label']
                cap.spawn(name,[],dict(CEC_DPOS_S06_PHASE=name))
                if name=='owner-session':
                    self.assertIsNotNone(native_ready)
                    ns['save'](root/'results'/f'{label}-session.json',dict(identity=dict(
                        schema='cec-dpos-s06-owner-session-admission-v1',label=label,owner=1,root=str(root),
                        session_input_sha256=ns['sha'](session),original_deadline_monotonic_ns=str(parent))))
                    self.assertTrue(submit.wait(5)); native_ready(parent/1e9); handed.set()
                    self.assertTrue(stopped.wait(5)); events.append(('owner','joined'))
                    ns['save'](root/'results'/f'{label}-prove-candidate.json',dict(transaction=tx,
                        candidate_b64=ns['base64'].b64encode(raw).decode(),candidate_sha256=hashlib.sha256(raw).hexdigest()))
                    ns['save'](root/'results'/f'{label}-session-finished.json',dict(
                        schema='cec-dpos-s06-owner-session-finished-v1',label=label,owner=1,
                        healthy=True,candidate_exported=True,operation_complete=True))
                    events.append(('owner','exported')); return
                self.assertIsNone(native_ready)
                if name=='owner-session-stop':events.append(('client','stop')); stopped.set(); return
                request=ns['read'](Path(extra['CEC_DPOS_S06_REQUEST'])); op=request['operation']['op']
                events.append(('client',op))
                if op=='close':value=dict(response=dict(status='observed',staking=dict(plan=plan)))
                elif op=='prove':value=dict(status=dict(plans=[dict(plan=plan,tx=tx)]))
                elif op=='submit':
                    submit.set(); self.assertTrue(handed.wait(5)); value={}
                elif op=='confirm':
                    self.assertEqual(height,10); value=dict(response=dict(staking=dict(transaction=tx,height=9)))
                else:self.fail(op)
                ns['save'](root/'results'/f"{request['label']}.json",value)
            ns['phase']=phase
            runner=types.SimpleNamespace(capture=capture,roles={},height=lambda:10,
                history=lambda h:events.append(('history',h)),start_recovery_history=lambda h:events.append(('history-server',h)),
                readiness_gate=lambda label:dict(deadline_ns=parent),
                handover=lambda label,end:events.append(('ready',(label,end))),
                api=lambda *a,**k:dict(status='CHECKPOINTED',checkpoint_height=9))
            def until(observe,predicate,*args,**kwargs):
                result=observe(); self.assertTrue(predicate(result)); return result
            runner.until=until; runner.resident_fresh=types.MethodType(ns['resident_fresh'],runner)
            result=ns['settle_resident'](runner,'new-close',1,dict(op='close',fee=1,claim='33'*32))
            self.assertEqual(result,dict(transaction=tx,height=9))
            self.assertEqual([v for k,v in events if k=='client'],['close','prove','submit','confirm','stop'])
            self.assertEqual([v for k,v in events if k=='ready'],[('new-close-submit',parent/1e9)])
            self.assertLess(events.index(('client','stop')),events.index(('owner','joined')))
            self.assertLess(events.index(('owner','joined')),events.index(('owner','exported')))
            self.assertIs(capture.spawn,original_spawn); self.assertEqual(capture.deadline_ns,parent)

    def test_expired_parent_refuses_actor_before_spawn_and_restores_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            self.restored_fixture(root)
            ns=self.load(root,'resident_fresh','settle_resident')
            def spawn(*args,**kwargs):self.fail('expired parent spawned actor')
            original=time.monotonic_ns()+30*10**9
            capture=types.SimpleNamespace(deadline_ns=original,spawn=spawn)
            runner=types.SimpleNamespace(capture=capture,roles={},height=lambda:10,history=lambda h:None,
                start_recovery_history=lambda h:None,readiness_gate=lambda label:dict(deadline_ns=time.monotonic_ns()-1))
            runner.resident_fresh=types.MethodType(ns['resident_fresh'],runner)
            with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_RESIDENT_PARENT_EXPIRED$'):
                ns['settle_resident'](runner,'new-close',1,dict(op='close'))
            self.assertIs(capture.spawn,spawn); self.assertEqual(capture.deadline_ns,original)

    def test_partial_resident_stages_never_enter_ordinary_or_new_resident_path(self):
        for stage in ('before-prepare','prepared','proved','unknown-submit'):
            with self.subTest(stage=stage),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
                ns=self.load(root,'settle')
                (root/'requests/new-close-session.json').write_text('{}')
                if stage!='before-prepare':(root/'results/new-close-prepare.json').write_text('{}')
                if stage in ('proved','unknown-submit'):(root/'results/new-close-prove.json').write_text('{}')
                if stage=='unknown-submit':(root/'requests/new-close-submit.retained').write_text('original-unknown')
                preserved={p:p.read_bytes() for folder in ('requests','results') for p in (root/folder).iterdir()}
                def forbidden(*args,**kwargs):self.fail('partial session created or dispatched another operation')
                runner=types.SimpleNamespace(resident_fresh=forbidden,settle_resident=forbidden,
                    prepare_staking=forbidden,command=forbidden)
                with self.assertRaisesRegex(RuntimeError,'^S06_RESIDENT_INCOMPLETE_QUERY_ORIGINAL$'):
                    ns['settle'](runner,'new-close',1,{})
                self.assertEqual({p:p.read_bytes() for folder in ('requests','results') for p in (root/folder).iterdir()},preserved)

    def test_lost_confirmation_observes_exact_plan_without_replaying_financial_work(self):
        for case in ('current','cached','incomplete','unknown','wrong-transaction'):
            with self.subTest(case=case),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
                ns=self.load(root,'settle')
                plan,tx='11'*32,'22'*32
                original=root/'requests/old-exit-confirmed.json'
                original.write_text(json.dumps(dict(schema='cec-dpos-s06-command-v1',label='old-exit-confirmed',
                    owner=1,operation=dict(op='confirm',plan=plan))))
                retained=root/'requests/old-exit-confirmed.retained'; retained.write_text('original-request-id')
                (root/'results/old-exit-prepare.json').write_text(json.dumps(dict(response=dict(staking=dict(plan=plan)))))
                (root/'results/old-exit-prove-candidate.json').write_text(json.dumps(dict(transaction=tx)))
                pins={p:p.read_bytes() for folder in ('requests','results') for p in (root/folder).iterdir()}
                confirmation=dict(schema='cec-dpos-confirmation-observation-v1',freshness=case if case=='cached' else 'current',
                    completed=case!='incomplete',plan=plan,transaction='33'*32 if case=='wrong-transaction' else tx,height=9)
                calls=[]
                def command(label,owner,operation):
                    calls.append((label,owner,operation))
                    return dict(response=dict(status='unknown' if case=='unknown' else 'observed',
                                              error_code=None,staking=confirmation))
                def forbidden(*args,**kwargs):self.fail('lost confirmation replayed financial work')
                runner=types.SimpleNamespace(command=command,resident_fresh=forbidden,settle_resident=forbidden,
                    prepare_staking=forbidden,until=forbidden,api=forbidden)
                if case in ('current','cached'):
                    self.assertEqual(ns['settle'](runner,'old-exit',1,forbidden),confirmation)
                else:
                    with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_CONFIRMATION_UNRESOLVED_QUERY_ONLY$'):
                        ns['settle'](runner,'old-exit',1,forbidden)
                self.assertEqual(calls,[('old-exit-confirmation-observation',1,dict(op='lookup_confirmation',plan=plan))])
                self.assertEqual({p:p.read_bytes() for folder in ('requests','results') for p in (root/folder).iterdir()},pins)
                self.assertFalse((root/'results/old-exit-confirmed.json').exists())

    def test_confirmed_resident_without_join_export_witness_is_query_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            ns=self.load(root,'settle')
            (root/'requests/new-close-session.json').write_text('{}')
            confirmed=dict(response=dict(staking=dict(transaction='11'*32,height=9)))
            (root/'results/new-close-confirmed.json').write_text(json.dumps(confirmed))
            runner=types.SimpleNamespace(resident_fresh=lambda *a:self.fail('completed namespace redispatched'))
            with self.assertRaisesRegex(RuntimeError,'^S06_RESIDENT_INCOMPLETE_QUERY_ORIGINAL$'):
                ns['settle'](runner,'new-close',1,{})
            (root/'results/new-close-session-finished.json').write_text(json.dumps(dict(operation_complete=True)))
            with self.assertRaisesRegex(RuntimeError,'^S06_RESIDENT_INCOMPLETE_QUERY_ORIGINAL$'):
                ns['settle'](runner,'new-close',1,{})
            (root/'results/new-close-prove-candidate.json').write_text('{}')
            self.assertEqual(ns['settle'](runner,'new-close',1,{}),confirmed['response']['staking'])

    def test_confirmed_resident_export_continuation_keeps_original_parent_and_never_dispatches(self):
        for expired in (False,True):
            with self.subTest(expired=expired), tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
                ns=self.load(root,'settle'); parent=time.monotonic_ns()+30*10**9
                original=time.monotonic_ns()-1 if expired else parent-10**9
                (root/'requests/new-close-session.json').write_text('{}')
                (root/'results/new-close-session.json').write_text(json.dumps(dict(identity=dict(original_deadline_monotonic_ns=str(original)))))
                confirmed=dict(response=dict(staking=dict(transaction='11'*32,height=9)))
                (root/'results/new-close-confirmed.json').write_text(json.dumps(confirmed))
                retained={p:p.read_bytes() for folder in ('requests','results') for p in (root/folder).iterdir()}
                calls=[]
                def forbidden(*args,**kwargs):self.fail('confirmed operation redispatched')
                runner=types.SimpleNamespace(capture=types.SimpleNamespace(deadline_ns=parent),roles={},
                    resident_fresh=forbidden,settle_resident=forbidden,prepare_staking=forbidden,command=forbidden)
                def phase(capture,roles,name,height,**env):
                    calls.append(name); self.assertEqual(name,'owner-session-export'); self.assertEqual(height,10)
                    self.assertEqual(env['CEC_NAM_PHASE_DEADLINE_NS'],str(original))
                    self.assertEqual(env['CEC_DPOS_S06_SESSION'],str(root/'requests/new-close-session.json'))
                    (root/'results/new-close-session-finished.json').write_text(json.dumps(dict(operation_complete=True)))
                    (root/'results/new-close-prove-candidate.json').write_text('{}')
                ns['phase']=phase
                if expired:
                    with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_EXPORT_PARENT_EXPIRED$'):
                        ns['settle'](runner,'new-close',1,forbidden)
                    self.assertEqual(calls,[])
                else:
                    self.assertEqual(ns['settle'](runner,'new-close',1,forbidden),confirmed['response']['staking'])
                    self.assertEqual(calls,['owner-session-export'])
                self.assertTrue(all(p.read_bytes()==raw for p,raw in retained.items()))




class S06ConfirmationContinuationTests(unittest.TestCase):
    load = S06FastControllerTests.load

    @staticmethod
    def permit_fixture(root,deadline):
        label='restored-realize-move';plan='11'*32;tx='22'*32
        for directory in ('requests','results'):(root/directory).mkdir(exist_ok=True)
        names=[f'{directory}/{label}-{suffix}.json' for suffix in ('session','prepare','prove','submit')
               for directory in ('requests','results')]
        names += [f's06-{label}-session-actor.json',f'results/{label}-session-finished.json',
                  f'requests/{label}-confirmed.json',f'requests/{label}-confirmed.retained']
        for name in names:(root/name).write_text('{}')
        (root/'results'/f'{label}-prepare.json').write_text(json.dumps(dict(response=dict(staking=dict(plan=plan)))))
        (root/'results'/f'{label}-session.json').write_text(json.dumps(dict(identity=dict(original_deadline_monotonic_ns='1'))))
        (root/'requests'/f'{label}-confirmed.json').write_text(json.dumps(dict(schema='cec-dpos-s06-command-v1',
            label=label+'-confirmed',owner=1,operation=dict(op='confirm',plan=plan))))
        permit=dict(schema='cec-dpos-s06-confirmation-continuation-v1',root=str(root),label=label,owner=1,
            plan=plan,transaction=tx,candidate_sha256=hashlib.sha256(b'candidate').hexdigest(),deadline_ns=deadline,
            original_deadline_ns=1,actor_label=f's06-{label}-confirmed',
            bindings={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in names})
        (root/'results'/f'{label}-confirmation-continuation.json').write_text(json.dumps(permit))
        return permit

    def test_continuation_joins_original_request_and_refuses_changed_or_renewed_bindings(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);permit=self.permit_fixture(root,100)
            ns=self.load(root,'move_confirmation_continuation')
            self.assertEqual(ns['move_confirmation_continuation'](root,100),permit)
            with self.assertRaisesRegex(RuntimeError,'^S06_CONFIRMATION_CONTINUATION_BINDINGS$'):
                ns['move_confirmation_continuation'](root,101)
            original=root/'requests/restored-realize-move-confirmed.retained';original.write_text('replacement')
            with self.assertRaisesRegex(RuntimeError,'^S06_CONFIRMATION_CONTINUATION_BINDINGS$'):
                ns['move_confirmation_continuation'](root,100)

    def test_selected_original_confirm_requires_healthy_stop_and_exact_export_witness(self):
        for fault in (None,'ordinary-confirm','startup-correction','expired-original-parent',
                      'failed-actor','new-proof','different-export','incomplete','lost-result'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);permit=self.permit_fixture(root,100)
                ns=self.load(root,'move_confirmation_continuation','settle_confirmation_continuation','settle')
                ns['time']=types.SimpleNamespace(monotonic_ns=lambda:101 if fault=='expired-original-parent' else 50)
                stage='tail-sealed-parent' if fault in ('startup-correction','expired-original-parent') else 'tail-publication'
                selected=dict(bindings=permit['bindings'])
                if stage=='tail-sealed-parent':selected['confirmation_deadline_ns']=100
                selection=root/'results'/f'completion-{stage}.json'
                selection.write_text(json.dumps(selected));calls=[]
                preserved={root/name:(root/name).read_bytes() for name in permit['bindings']}
                runner=types.SimpleNamespace(completion_stage=stage,completion_component_budget=selected,
                    capture=types.SimpleNamespace(deadline_ns=200 if stage=='tail-sealed-parent' else 100))
                runner.settle_confirmation_continuation=types.MethodType(ns['settle_confirmation_continuation'],runner)
                def step(name,**env):
                    self.assertEqual(name,'owner-session-confirmation');calls.append(name)
                    self.assertEqual(env['CEC_DPOS_S06_REQUEST'],str(root/'requests/restored-realize-move-confirmed.json'))
                    self.assertEqual(env['CEC_NAM_PHASE_DEADLINE_NS'],'100');self.assertNotIn('CEC_DPOS_S06_SESSION',env)
                    (root/'results/restored-realize-move-confirmation-continuation-started.json').write_text('{}')
                    if fault=='lost-result':raise RuntimeError('UNKNOWN_ORIGINAL_ONLY')
                    label=permit['label'];actor=f's06-{label}-confirmed-actor.json'
                    (root/actor).write_text(json.dumps(dict(outcome='failed' if fault=='failed-actor' else 'stopped',
                        terminal_error=None,terminal_stage=None,terminal_wallet_error=None,
                        proof_jobs_started=1 if fault=='new-proof' else 0,network_jobs_started=0,worker_failures=0)))
                    confirmation=dict(schema='cec-dpos-confirmation-observation-v1',plan=permit['plan'],transaction=permit['transaction'],
                        action=17,height=9,outputs=1,payout_atoms=0,payout_nullifier=None,reserve_result=None,
                        completed=fault!='incomplete',freshness='current')
                    if fault=='ordinary-confirm':
                        for key in ('schema','completed','freshness'):confirmation.pop(key)
                    confirmed=root/'results'/f'{label}-confirmed.json';confirmed.write_text(json.dumps(dict(
                        response=dict(status='observed',error_code=None,staking=confirmation))))
                    candidate=root/'results'/f'{label}-prove-candidate.json'
                    candidate.write_text(json.dumps(dict(transaction=permit['transaction'],candidate_sha256=permit['candidate_sha256'],
                        candidate_b64=__import__('base64').b64encode(b'foreign' if fault=='different-export' else b'candidate').decode())))
                    witness=dict(schema='cec-dpos-s06-confirmation-continuation-finished-v1',label=label,owner=1,
                        plan=permit['plan'],transaction=permit['transaction'],height=9,operation_complete=True,
                        continuation_sha256=ns['sha'](root/'results'/f'{label}-confirmation-continuation.json'),
                        actor_report=actor,actor_report_sha256=ns['sha'](root/actor),confirmed_sha256=ns['sha'](confirmed),
                        candidate_export_sha256=ns['sha'](candidate))
                    (root/'results'/f'{label}-confirmation-continuation-finished.json').write_text(json.dumps(witness))
                runner.step=step
                def forbidden():self.fail('continuation evaluated replacement operation')
                if fault in (None,'ordinary-confirm','startup-correction'):
                    self.assertEqual(ns['settle'](runner,permit['label'],1,forbidden)['transaction'],permit['transaction'])
                    self.assertEqual(ns['settle'](runner,permit['label'],1,forbidden)['height'],9)
                else:
                    with self.assertRaises(RuntimeError):ns['settle'](runner,permit['label'],1,forbidden)
                    if fault=='lost-result':
                        with self.assertRaisesRegex(RuntimeError,'^S06_CONFIRMATION_CONTINUATION_ALREADY_USED$'):
                            ns['settle'](runner,permit['label'],1,forbidden)
                self.assertEqual(calls,[] if fault=='expired-original-parent' else ['owner-session-confirmation'])
                self.assertTrue(all(path.read_bytes()==raw for path,raw in preserved.items()))


class S06SnapshotProducerLineageTests(unittest.TestCase):
    load = S06FastControllerTests.load

    def test_final_snapshot_requires_exact_height_and_authenticated_reopen_witness(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);ns=self.load(root,'require_final_reopen')
            path=root/'recovery-reopen-s06-at-40-0.json'
            witness=dict(status='PASS',height=40,original_kit_only=True,healthy_original_pair=True,
                disk_reopened=True,new_financial_approval_or_proof=False,
                scope='authenticated-mixed-liquid-funded-entry-move-exit-history')
            path.write_text(json.dumps(witness))
            reference=dict(path=path.name,sha256=ns['sha'](path))
            snapshot=dict(height=40,recovery_reopen=reference)
            self.assertEqual(ns['require_final_reopen'](root,snapshot),reference)
            for value in [dict(snapshot,height=41),dict(snapshot,recovery_reopen=None),
                          dict(snapshot,recovery_reopen=dict(reference,path='../'+path.name)),
                          dict(snapshot,recovery_reopen=dict(reference,sha256='00'*32))]:
                with self.assertRaisesRegex(RuntimeError,'^S06_FINAL_REOPEN_WITNESS$'):
                    ns['require_final_reopen'](root,value)
            for field,value in [('height',39),('disk_reopened',False),('original_kit_only',False),
                                ('healthy_original_pair',False),('new_financial_approval_or_proof',True),('status','FAIL')]:
                path.write_text(json.dumps(dict(witness,**{field:value})))
                snapshot['recovery_reopen']=dict(reference,sha256=ns['sha'](path))
                with self.assertRaisesRegex(RuntimeError,'^S06_FINAL_REOPEN_CHECKS$'):
                    ns['require_final_reopen'](root,snapshot)

    def test_multi_output_selection_keeps_exact_producer_and_current_sdk_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'results').mkdir();(root/'requests').mkdir()
            a,b,pool='11'*32,'22'*32,'33'*32
            path=root/'results/producer-prepare.json'
            path.write_text(json.dumps(dict(response=dict(staking=dict(outputs=[a,b])))))
            ns=self.load(root,'lineage_claim')
            runner=types.SimpleNamespace(plan=dict(offered_fee_atoms=1))
            rows=[dict(claim=a,pool=pool,**{'class':3}),dict(claim=b,pool=pool,**{'class':7})]
            call=lambda claims:ns['lineage_claim'](runner,'producer','consumer',7,pool,'realize',claims,allow_multiple=True)
            self.assertEqual(call(rows),rows[1])
            for claims in [rows[:1],[dict(rows[1],claim='44'*32)],
                           [dict(rows[1],pool='44'*32)],[rows[1],rows[1]]]:
                with self.subTest(claims=claims),self.assertRaisesRegex(RuntimeError,'^S06_EXACT_ORIGINAL_EXIT_LINEAGE_METADATA$'):
                    call(claims)
            retained=root/'requests/consumer-prepare.json'
            retained.write_text(json.dumps(dict(operation=dict(op='realize',fee=1,claim=a))))
            original=retained.read_bytes()
            with self.assertRaisesRegex(RuntimeError,'^S06_RETAINED_ORIGINAL_EXIT_LINEAGE$'):
                call(rows)
            self.assertEqual(retained.read_bytes(),original)
            retained.unlink()
            for outputs in [[a,a],[],[a,'foreign']]:
                path.write_text(json.dumps(dict(response=dict(staking=dict(outputs=outputs)))))
                with self.subTest(outputs=outputs),self.assertRaisesRegex(RuntimeError,'^S06_EXACT_ORIGINAL_EXIT_LINEAGE_OUTPUT$'):
                    call(rows)




class S06RetainedControllerDeadlineTests(unittest.TestCase):
    def test_supplement_preserves_birth_bound_and_refuses_duplicate_or_renewed_controller(self):
        source=DRIVER.with_name('dpos-s06.py');tree=ast.parse(source.read_text())
        journey=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Journey')
        ctor=next(n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name=='__init__')
        block=None
        for node in ast.walk(ctor):
            for _,items in ast.iter_fields(node):
                if isinstance(items,list):
                    for i,item in enumerate(items):
                        if isinstance(item,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='prior' for t in item.targets):
                            block=items[i:i+3]
        self.assertIsNotNone(block)
        code=compile(ast.Module(body=block,type_ignores=[]),str(source),'exec')
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        ticks=int(Path(f'/proc/{os.getpid()}/stat').read_text().rsplit(')',1)[1].split()[19])
        bound=ticks*10**9//os.sysconf('SC_CLK_TCK')+50400*10**9
        record=dict(boot_id=boot,pid=2147483647,start_ticks=ticks,deadline_ns=bound)
        def need(ok,why):
            if not ok:raise RuntimeError(why)
        def check(prior, allowance=None, mode=False):
            provenance=dict(retained_controller=prior)
            if allowance is not None:provenance['fee_component_budget_sha256']='ab'*32
            ns=dict(supplement=dict(provenance=provenance),root=Path('/disposable/primary'),
                    ROOTS=(Path('/disposable/preflight'),Path('/disposable/primary')),need=need,Path=Path,
                    os=os,time=time,policy=lambda p:dict(controller_seconds=50400),retained_deadline=None,
                    self=types.SimpleNamespace(fee_component_budget=None),fee_continuation=mode,
                    owner_build='owner',provider_daemon_build='provider',
                    fee_component_budget=lambda *args:allowance)
            exec(code,ns);return ns['retained_deadline']
        self.assertEqual(check(record),bound)
        for prior,why in [(None,'S06_PRIMARY_REQUIRES_ORIGINAL_CONTROLLER_DEADLINE'),
                          (dict(record,boot_id='foreign'),'S06_RETAINED_CONTROLLER_IDENTITY'),
                          (dict(record,pid=os.getpid()),'S06_PREVIOUS_CONTROLLER_STILL_LIVE'),
                          (dict(record,deadline_ns=bound+1),'S06_ORIGINAL_CONTROLLER_DEADLINE_BOUND'),
                          (dict(record,deadline_ns=time.monotonic_ns()-1),'S06_ORIGINAL_CONTROLLER_DEADLINE_BOUND')]:
            with self.subTest(why=why),self.assertRaisesRegex(RuntimeError,'^'+why+'$'):
                check(prior)
        expired=dict(record,deadline_ns=time.monotonic_ns()-1)
        allowance=dict(deadline_ns=time.monotonic_ns()+840*10**9,
                       original_global_deadline_ns=expired['deadline_ns'])
        with self.assertRaisesRegex(RuntimeError,'^S06_FEE_COMPONENT_REQUIRES_FEE_MODE$'):
            check(expired,allowance)
        self.assertEqual(check(expired,allowance,mode=True),allowance['deadline_ns'])
        with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_CONTROLLER_DEADLINE_BOUND$'):
            check(dict(record,deadline_ns=bound+1),allowance,mode=True)


if __name__ == "__main__":
    unittest.main()
