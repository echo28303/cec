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


def node_selection_subject_code(*, controller_fixture=False, s06_fixture=False):
    tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
    names = {"LabError", "require", "digest", "pairs", "private", "s28_node_selection_json",
             "validate_profile_identity", "reference_profile_identity", "profile_artifact_hashes",
             "profile_file", "require_generated_profile", "read_json", "immutable_file", "encoded"}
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
    if s06_fixture:
        names.update({"_s06_image", "_s06_original_context", "_select_s06_node",
                      "_s06_capacity_context", "_s06_receipt_context", "_s06_prepaid_context", "_s06_claim_reservation_context", "_s06_reservation_certificate_context", "_select_s06_node_build", "_select_s06_node_artifacts",
                      "_check_s06_node", "_prepare_s06_node"})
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
    if s06_fixture:
        check = next(node for node in methods if node.name == "_select_s06_node")
        roots = [node for node in ast.walk(check) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "Path"
                 and len(node.args) == 1 and isinstance(node.args[0], ast.Constant)
                 and node.args[0].value == "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source"]
        assert len(roots) == 1
        roots[0].args[0] = ast.Name(id="DPOS_S06_TEST_ROOT", ctx=ast.Load())
        capacity = next(node for node in methods if node.name == "_s06_capacity_context")
        roots = [node for node in ast.walk(capacity) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "Path"
                 and len(node.args) == 1 and isinstance(node.args[0], ast.Constant)
                 and node.args[0].value == "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1/run-02"]
        assert len(roots) == 1
        roots[0].args[0] = ast.Name(id="DPOS_S06_CAPACITY_TEST_ROOT", ctx=ast.Load())
    body.append(ast.ClassDef(name="Run", bases=[], keywords=[], body=methods, decorator_list=[]))
    return compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])), str(DRIVER), "exec")


NODE_SELECTION_SUBJECT = node_selection_subject_code()
CONTROLLER_SUBJECT = node_selection_subject_code(controller_fixture=True)
S06_NODE_SUBJECT = node_selection_subject_code(s06_fixture=True)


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
                 "subprocess": subprocess, "time": time}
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
                    "driver_sha256": original_driver, "dpos_i5_local_profile_hex": "a" * 64}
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
                "dpos_i5_local_profile_hex": local}, expected

    def configure(self, *, nam=False):
        self.root = self.base / ("nam" if nam else "dpos")
        relative = (".local/CEC-NAM/S08/integration-run-02/native" if nam
                    else ".local/CEC-DPoS/S04-I5/run-r3-01/native")
        self.run_path = self.root / relative
        (self.run_path / "bin").mkdir(mode=0o700, parents=True)
        scope = {"__file__": str(self.root / "scripts/cec-lab"), "ROOT": self.root,
                 "DPOS_CONTROLLER_TEST_ROOT": self.base / "dpos",
                 "NAM_SUPPLY_SOURCE_ROOT": self.base / "nam",
                 "NAM_SUPPLY_ARTIFACT_STORE": self.base / "store",
                 "Path": Path, "os": os, "stat": stat, "re": re, "json": json,
                 "hashlib": hashlib, "subprocess": subprocess, "time": time}
        exec(CONTROLLER_SUBJECT, scope)
        self.scope = scope
        self.subject = types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.run.runtime_selection = self.run._s28_node_selection = self.run._context = None
        self.run._runtime_binaries = {}
        self.run._dpos_i5 = not nam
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


@unittest.skipUnless(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                     "Linux pidfd support required")
class S06NodeCorrectionTests(unittest.TestCase):
    """Exact retained-context selection using disposable bytes, never native state."""
    write = S28NodeSelectionTests.write

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cec-lab-s06-correction-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "cec"
        self.run_path = self.root / ".local/CEC-DPoS/S06-FINISH/v1/run-01/native"
        (self.run_path / "bin").mkdir(mode=0o700, parents=True)
        scope = {"__file__": str(self.root / "scripts/cec-lab"), "Path": Path,
                 "ROOT": self.root, "DPOS_S06_TEST_ROOT": str(self.root), "os": os,
                 "DPOS_S06_CAPACITY_TEST_ROOT": str(self.run_path.parent.parent / "run-02"),
                 "stat": stat, "re": re, "json": json, "hashlib": hashlib,
                 "subprocess": subprocess, "time": time}
        exec(S06_NODE_SUBJECT, scope)
        self.scope, self.subject = scope, types.SimpleNamespace(**scope)
        self.run = self.subject.Run()
        self.run.path = self.run_path
        self.run._context = self.run.runtime_selection = None
        self.run._s28_node_selection = self.run._p7_node_selection = None
        self.run._nam_supply_controller = self.run._s06_node_selection = None
        self.run._runtime_binaries = {}
        self.run._dpos_s06 = True
        self.run.check_process = lambda row: row.get("live", False)
        self.run.manifest = {"run_id": "disposable-s06", "binaries": {}}
        for role in ("node", "driver", "generator", "engine", "helper", "engine_guard", "wallet"):
            path = self.run_path / ("bin/original-" + role)
            self.write(path, role.encode())
            self.run.manifest["binaries"][role] = {"file": str(path.relative_to(self.run_path)),
                "sha256": self.subject.digest(path)}
        self.run.manifest["driver_sha256"] = self.run.manifest["binaries"]["driver"]["sha256"]
        for relative in ("manifest.json", "engine-genesis.json", "pndr-local-authorization.json"):
            self.write(self.run_path / relative, {"retained": relative})
        self.run.manifest_hash = self.subject.digest(self.run_path / "manifest.json")
        self.write(self.run_path.parent / "runtime.json", {"retained": "runtime"})
        self.write(self.run_path.parent / "results/alice-topup-prove-candidate.json",
                   {"candidate_sha256": "a" * 64, "transaction": "b" * 64})
        self.sources = {}
        names = ("scripts/cec-lab", "scripts/cec_artifacts.py", "Cargo.lock",
                 "crates/cec-node/src/runtime.rs", "crates/cec-abci/src/application.rs",
                 "crates/cec-ledger/src/state_view.rs", "crates/cec-ledger/src/staking/accountant.rs",
                 "crates/cec-ledger/src/staking/rewards.rs", "crates/cec-ledger/src/staking/scheduler.rs",
                 "crates/cec-ledger/src/staking/mod.rs", "crates/cec-ledger/src/staking/codec.rs")
        for name in names:
            self.write(self.root / name, DRIVER.read_bytes() if name == "scripts/cec-lab" else name.encode())
            self.sources["C/" + name] = self.subject.digest(self.root / name)
        self.store_root = Path(temporary.name) / "store"
        self.roles = {}
        for role, raw in (("node", b"disposable corrected node"), ("controller", DRIVER.read_bytes())):
            pin = hashlib.sha256(raw).hexdigest()
            path = self.store_root / pin
            self.write(path, raw)
            path.chmod(0o500)
            self.roles[role] = {"sha256": pin, "bytes": len(raw)}
        self.build = {"schema": "cec-artifact-build-v1", "roles": copy.deepcopy(self.roles),
            "provenance": {**self.run._s06_original_context(), "source_revision": "c" * 40,
                "source_dirty": False, "features": ["pndr-local-network-candidate"],
                "source_expected": self.sources.copy()}}
        self.select_calls, self.materialized = [], []
        spec = importlib.util.spec_from_file_location("s06_test_artifacts", DRIVER.with_name("cec_artifacts.py"))
        artifact_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(artifact_module)
        self.artifact_encoded = artifact_module.encoded

        def select(build_id):
            self.select_calls.append(build_id)
            self.assertEqual(build_id, hashlib.sha256(self.artifact_encoded(self.build)).hexdigest())
            for row in self.build["roles"].values():
                path = self.store_root / row["sha256"]
                self.assertEqual(path.stat().st_size, row["bytes"])
                self.assertEqual(self.subject.digest(path), row["sha256"])
            return build_id, self.build

        def materialize(pin, path, size):
            self.assertEqual((self.store_root / pin).stat().st_size, size)
            os.link(self.store_root / pin, path)
            self.materialized.append(path)

        scope["s28_node_artifact_store"] = lambda root: types.SimpleNamespace(
            select=select, object=lambda pin: self.store_root / pin, materialize=materialize)
        self.original_files = {path: path.read_bytes() for path in self.run_path.rglob("*") if path.is_file()}

    def select(self):
        self.build_id = hashlib.sha256(self.artifact_encoded(self.build)).hexdigest()
        self.run._select_s06_node(self.build_id, self.build)

    def test_one_validated_image_for_all_four_operators_preserves_originals(self):
        self.select()
        self.run._prepare_s06_node([])
        node = self.run.binary("node")
        rows = []
        for operator in range(4):
            self.run._prepare_s06_node(rows)
            self.assertEqual(self.run.binary("node"), node)
            self.assertEqual(self.run.binary_sha256("node"), self.roles["node"]["sha256"])
            rows.append({"live": True, "kind": "node", "operator": str(operator), "executable": node,
                         "s06_node_build_id": self.build_id, "node_binary_sha256": self.roles["node"]["sha256"],
                         "native_launcher_sha256": self.roles["controller"]["sha256"]})
        self.assertEqual(self.select_calls, [self.build_id])
        self.assertEqual(len(self.materialized), 1)
        self.assertEqual(self.run.binary("driver"), str(self.run_path / "bin/original-driver"))
        for path, raw in self.original_files.items():
            self.assertEqual(path.read_bytes(), raw)

    def test_initial_alias_requires_stopped_services_and_mixed_nodes_refuse(self):
        self.select()
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_REQUIRES_STOPPED_RUN"):
            self.run._prepare_s06_node([{"live": True, "kind": "engine"}])
        self.assertFalse(self.materialized)
        self.run._prepare_s06_node([])
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_MIXED_RUNNING_IMAGES"):
            self.run._prepare_s06_node([{"live": True, "kind": "node",
                                       "executable": self.run.binary("driver")}])

    def test_scope_build_context_and_sources_fail_closed(self):
        for field, value in (("retained_transaction", "d" * 64), ("source_dirty", True),
                             ("original_node_sha256", "e" * 64)):
            old = self.build["provenance"][field]
            self.build["provenance"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_PROVENANCE"):
                self.select()
            self.build["provenance"][field] = old
        self.build["roles"]["wallet"] = self.roles["node"]
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_BUILD"):
            self.select()
        del self.build["roles"]["wallet"]
        self.write(self.root / "crates/cec-ledger/src/state_view.rs", b"changed source")
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_SOURCE_CHANGED"):
            self.select()
        self.run.path = self.run_path.parent / "preflight-02/native"
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_SCOPE"):
            self.select()

    def test_changed_candidate_and_mutated_object_refuse_without_revalidation(self):
        self.select()
        self.run._prepare_s06_node([])
        candidate = self.run_path.parent / "results/alice-topup-prove-candidate.json"
        original = candidate.read_bytes()
        self.write(candidate, {"candidate_sha256": "f" * 64, "transaction": "b" * 64})
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_ORIGINAL_CONTEXT_CHANGED"):
            self.run.binary("node")
        self.write(candidate, original)
        Path(self.run.binary("node")).chmod(0o700)
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_OBJECT_MODE"):
            self.run._prepare_s06_node([])
        self.assertEqual(self.select_calls, [self.build_id])


class S06CapacityCorrectionTests(unittest.TestCase):
    """Run-02 correction binds the retained Move without reinitializing native state."""
    write = S28NodeSelectionTests.write
    capacity_sources = ("crates/cec-store/src/financial_handover.rs", "crates/cec-store/src/writer.rs",
                        "crates/cec-core/src/handover.rs", "crates/cec-core/src/protocol_handover.rs",
                        "crates/cec-node/src/dpos_p5.rs")

    def setUp(self):
        S06NodeCorrectionTests.setUp(self)
        old = self.run_path.parent
        new = old.parent / "run-02"
        old.rename(new)
        self.run_path = self.run.path = new / "native"
        self.original_files = {new / path.relative_to(old): raw for path, raw in self.original_files.items()}
        self.candidate = new / "results/bob-move-prove-candidate.json"
        self.write(self.candidate, {"candidate_sha256": "d" * 64, "transaction": "e" * 64})
        for name in self.capacity_sources:
            self.write(self.root / name, name.encode())
            self.sources["C/" + name] = self.subject.digest(self.root / name)
        self.build["provenance"].update(self.run._s06_capacity_context(), source_expected=self.sources.copy())

    def select(self):
        self.build_id = hashlib.sha256(self.artifact_encoded(self.build)).hexdigest()
        self.run._select_s06_node_build(self.build_id, self.build)

    test_all_four_nodes_preserve_originals_and_validate_once = (
        S06NodeCorrectionTests.test_one_validated_image_for_all_four_operators_preserves_originals)
    test_stopped_alias_and_mixed_image_refusal = (
        S06NodeCorrectionTests.test_initial_alias_requires_stopped_services_and_mixed_nodes_refuse)

    def test_crossed_preview_cold_future_and_root_bindings_refuse(self):
        scope = self.build["provenance"]["scope"]
        self.build["provenance"]["scope"] = "S06 run-01 native proposal preview correction"
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_SCOPE"):
            self.select()
        self.build["provenance"]["scope"] = scope
        for name in ("run-01", "preflight-03", "run-03"):
            self.run.path = self.run_path.parent.parent / name / "native"
            with self.subTest(name=name), self.assertRaisesRegex(self.subject.LabError, "S06_CAPACITY_CORRECTION_SCOPE"):
                self.select()
        self.run.path = self.run_path
        self.build["provenance"]["root"] = str(self.run_path.parent.parent / "run-01")
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_PROVENANCE"):
            self.select()

    def test_retained_move_and_financial_source_are_mandatory(self):
        for name in self.capacity_sources:
            source = self.build["provenance"]["source_expected"].pop("C/" + name)
            with self.subTest(name=name), self.assertRaisesRegex(self.subject.LabError, "S06_NODE_SOURCE_SCHEMA"):
                self.select()
            self.build["provenance"]["source_expected"]["C/" + name] = source
        self.build["provenance"]["retained_transaction"] = "f" * 64
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_PROVENANCE"):
            self.select()
        self.build["provenance"]["retained_transaction"] = "e" * 64
        self.select()
        self.run._prepare_s06_node([])
        self.write(self.candidate, {"candidate_sha256": "f" * 64, "transaction": "e" * 64})
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_ORIGINAL_CONTEXT_CHANGED"):
            self.run.binary("node")
        self.assertEqual(self.select_calls, [self.build_id])


class S06ReceiptCompletionTests(unittest.TestCase):
    """Retained publication evidence is bound without becoming node input."""
    write = S28NodeSelectionTests.write
    capacity_sources = S06CapacityCorrectionTests.capacity_sources + ("crates/cec-node/src/publication.rs",)

    def setUp(self):
        S06CapacityCorrectionTests.setUp(self)
        self.witness = self.run_path.parent / "retained-publication-witness.json"
        self.evidence = {"schema": "cec-dpos-s06-retained-publication-v1",
                         "candidate_file_sha256": self.subject.digest(self.candidate),
                         "candidate_sha256": "d" * 64, "transaction": "e" * 64}
        self.write(self.witness, self.evidence)
        self.build["provenance"].update(self.run._s06_receipt_context())

    select = S06CapacityCorrectionTests.select
    test_all_four_nodes_preserve_originals_and_validate_once = (
        S06NodeCorrectionTests.test_one_validated_image_for_all_four_operators_preserves_originals)
    test_stopped_alias_and_mixed_image_refusal = (
        S06NodeCorrectionTests.test_initial_alias_requires_stopped_services_and_mixed_nodes_refuse)
    test_crossed_preview_cold_future_and_root_bindings_refuse = (
        S06CapacityCorrectionTests.test_crossed_preview_cold_future_and_root_bindings_refuse)

    def test_wrong_scope_witness_hash_and_original_runtime_refuse(self):
        for field, wrong in (("scope", "S06 run-02 retained publication receipt completion-extra"),
                             ("retained_publication_witness_sha256", "f" * 64),
                             ("original_runtime_sha256", "f" * 64)):
            original = self.build["provenance"][field]
            self.build["provenance"][field] = wrong
            refusal = "S06_NODE_CORRECTION_SCOPE" if field == "scope" else "S06_NODE_CORRECTION_PROVENANCE"
            with self.subTest(field=field), self.assertRaisesRegex(self.subject.LabError, refusal):
                self.select()
            self.build["provenance"][field] = original

    def test_witness_schema_and_candidate_context_refuse(self):
        for field, wrong in (("schema", "cec-dpos-s06-retained-publication-v0"),
                             ("candidate_file_sha256", "f" * 64), ("transaction", "f" * 64)):
            self.write(self.witness, {**self.evidence, field: wrong})
            with self.subTest(field=field), self.assertRaisesRegex(self.subject.LabError, "S06_RETAINED_PUBLICATION_WITNESS"):
                self.select()

    def test_publication_and_capacity_sources_are_required_and_checked(self):
        sources = self.build["provenance"]["source_expected"]
        for name in self.capacity_sources:
            original = sources.pop("C/" + name)
            with self.subTest(name=name), self.assertRaisesRegex(self.subject.LabError, "S06_NODE_SOURCE_SCHEMA"):
                self.select()
            sources["C/" + name] = original
        sources["C/crates/cec-node/src/publication.rs"] = "f" * 64
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_SOURCE_CHANGED"):
            self.select()

    def test_evidence_remains_unchanged_and_later_mutation_refuses(self):
        before = self.witness.read_bytes()
        self.select()
        self.run._prepare_s06_node([])
        self.assertEqual(self.witness.read_bytes(), before)
        self.write(self.witness, {**self.evidence, "evidence_note": "changed retained evidence"})
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_ORIGINAL_CONTEXT_CHANGED"):
            self.run.binary("node")
        self.assertEqual(self.select_calls, [self.build_id])


class S06PrepaidCompletionTests(S06ReceiptCompletionTests):
    """The writer correction is selected only for the preserved run-02 state."""

    def setUp(self):
        super().setUp()
        self.prepaid_witness = self.run_path.parent / "prepaid-completion-witness.json"
        self.write(self.prepaid_witness, b"retained preparation outcome evidence; no state import")
        self.prepaid_witness.chmod(0o600)
        self.build["provenance"].update(self.run._s06_prepaid_context())

    def test_prepaid_witness_hash_and_exact_mode_are_bound(self):
        field = "prepaid_completion_witness_sha256"
        original = self.build["provenance"][field]
        self.build["provenance"][field] = "f" * 64
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_CORRECTION_PROVENANCE"):
            self.select()
        self.build["provenance"][field] = original
        self.prepaid_witness.chmod(0o400)
        with self.assertRaisesRegex(self.subject.LabError, "S06_PREPAID_COMPLETION_WITNESS_MODE"):
            self.select()

    def test_prepaid_evidence_is_not_rewritten_and_mutation_refuses(self):
        original = self.prepaid_witness.read_bytes()
        self.select()
        self.run._prepare_s06_node([])
        self.assertEqual(self.prepaid_witness.read_bytes(), original)
        self.prepaid_witness.write_bytes(original + b" changed")
        with self.assertRaisesRegex(self.subject.LabError, "S06_NODE_ORIGINAL_CONTEXT_CHANGED"):
            self.run.binary("node")
        self.assertEqual(self.select_calls, [self.build_id])


class S06ClaimReservationTests(S06PrepaidCompletionTests):
    """The native API correction keeps the exact existing claim and context."""

    def setUp(self):
        super().setUp()
        name = "crates/cec-node/src/fee_market.rs"
        self.write(self.root / name, name.encode())
        self.build["provenance"]["source_expected"]["C/"+name] = self.subject.digest(self.root/name)
        self.claim_witness = self.run_path.parent / "retained-claim-reservation-witness.json"
        self.write(self.claim_witness,b"original claim proof and definite pre-collector rejection evidence")
        self.claim_witness.chmod(0o600)
        self.build["provenance"].update(self.run._s06_claim_reservation_context())

    def test_claim_witness_hash_mode_and_fee_market_source_are_required(self):
        field = "retained_claim_reservation_witness_sha256"
        original = self.build["provenance"][field]
        self.build["provenance"][field] = "f"*64
        with self.assertRaisesRegex(self.subject.LabError,"S06_NODE_CORRECTION_PROVENANCE"):
            self.select()
        self.build["provenance"][field] = original
        self.claim_witness.chmod(0o400)
        with self.assertRaisesRegex(self.subject.LabError,"S06_CLAIM_RESERVATION_WITNESS_MODE"):
            self.select()
        self.claim_witness.chmod(0o600)
        sources = self.build["provenance"]["source_expected"]
        original = sources.pop("C/crates/cec-node/src/fee_market.rs")
        with self.assertRaisesRegex(self.subject.LabError,"S06_NODE_SOURCE_SCHEMA"):
            self.select()
        sources["C/crates/cec-node/src/fee_market.rs"] = "f"*64
        with self.assertRaisesRegex(self.subject.LabError,"S06_NODE_SOURCE_CHANGED"):
            self.select()
        sources["C/crates/cec-node/src/fee_market.rs"] = original
        self.select()

    def test_later_claim_witness_mutation_refuses(self):
        self.select()
        self.run._prepare_s06_node([])
        self.claim_witness.write_bytes(b"changed claim evidence")
        with self.assertRaisesRegex(self.subject.LabError,"S06_NODE_ORIGINAL_CONTEXT_CHANGED"):
            self.run.binary("node")


class S06ReservationCertificateTests(S06ClaimReservationTests):
    """Public certificate retention is bound to the same original state."""
    added_sources = ("crates/cec-store/src/events.rs","crates/cec-store/src/validation.rs",
                     "crates/cec-api/src/dpos_p5.rs","crates/cec-api/src/dpos_p6.rs",
                     "crates/cec-core/src/protocol_conditional.rs")

    def setUp(self):
        super().setUp()
        for name in self.added_sources:
            self.write(self.root/name,name.encode())
            self.build["provenance"]["source_expected"]["C/"+name] = self.subject.digest(self.root/name)
        self.certificate_witness = self.run_path.parent/"retained-reservation-certificate-witness.json"
        self.write(self.certificate_witness,b"actual original public RC and exact candidate evidence")
        self.certificate_witness.chmod(0o600)
        self.build["provenance"].update(self.run._s06_reservation_certificate_context())

    def test_certificate_witness_and_new_writer_api_sources_are_bound(self):
        field = "retained_reservation_certificate_witness_sha256"
        original = self.build["provenance"][field]
        self.build["provenance"][field] = "f"*64
        with self.assertRaisesRegex(self.subject.LabError,"S06_NODE_CORRECTION_PROVENANCE"):
            self.select()
        self.build["provenance"][field] = original
        self.certificate_witness.chmod(0o400)
        with self.assertRaisesRegex(self.subject.LabError,"S06_RESERVATION_CERTIFICATE_WITNESS_MODE"):
            self.select()
        self.certificate_witness.chmod(0o600)
        sources=self.build["provenance"]["source_expected"]
        for name in self.added_sources:
            field="C/"+name;original=sources.pop(field)
            with self.subTest(source=name),self.assertRaisesRegex(self.subject.LabError,"S06_NODE_SOURCE_SCHEMA"):
                self.select()
            sources[field]="f"*64
            with self.subTest(changed=name),self.assertRaisesRegex(self.subject.LabError,"S06_NODE_SOURCE_CHANGED"):
                self.select()
            sources[field]=original
        self.select()

    def test_later_certificate_evidence_mutation_refuses(self):
        self.select();self.run._prepare_s06_node([])
        self.certificate_witness.write_bytes(b"changed certificate evidence")
        with self.assertRaisesRegex(self.subject.LabError,"S06_NODE_ORIGINAL_CONTEXT_CHANGED"):
            self.run.binary("node")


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

    def test_s06_actual_spawn_record_names_selected_node_and_controller(self):
        prepared = []
        self.run._s06_node_selection = {"build_id": "a" * 64, "build": {"roles": {
            "node": {"sha256": "b" * 64}, "controller": {"sha256": "c" * 64}}}}
        self.run._prepare_s06_node = lambda rows: prepared.append(list(rows))
        row = self.spawn()
        self.assertEqual(prepared, [[]])
        self.assertEqual(row["executable"], self.argv[0])
        self.assertEqual(row["s06_node_build_id"], "a" * 64)
        self.assertEqual(row["node_binary_sha256"], "b" * 64)
        self.assertEqual(row["native_launcher_sha256"], "c" * 64)
        self.assertEqual(json.loads((self.run_path / "processes.json").read_bytes())["processes"], [row])
        self.assertFalse(self.guard_saves)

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


class S06OriginalSubmitContinuationTests(unittest.TestCase):
    def test_original_move_approval_and_result_are_reused_under_exact_correction(self):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Journey')
        method = next(node for node in journey.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'continue_original_move_submission')
        with tempfile.TemporaryDirectory(prefix='cec-s06-submit-controller-') as temporary:
            root = Path(temporary)/'run-02'
            (root/'requests').mkdir(parents=True)
            (root/'results').mkdir()
            base = types.SimpleNamespace(ROOT=root)
            def need(value, code):
                if not value:
                    raise RuntimeError(code)
            namespace = dict(base=base, ROOTS=(root.parent/'preflight-03', root), need=need,
                             read=lambda path: json.loads(path.read_text()))
            exec(compile(ast.Module(body=[method], type_ignores=[]), str(source), 'exec'), namespace)
            invoke = namespace['continue_original_move_submission']
            plan, tx, correction = '11'*32, '22'*32, '33'*32
            original = root/'requests/bob-move-submit.json'
            approval = dict(schema='cec-dpos-s06-command-v1',label='bob-move-submit',owner=1,
                            operation=dict(op='submit',plan=plan))
            original.write_text(json.dumps(approval))
            original_bytes = original.read_bytes()
            (root/'results/bob-move-prove-candidate.json').write_text(json.dumps(dict(transaction=tx)))
            result = root/'results'/f'bob-move-submit-continuation-{correction}.json'
            calls = []
            def step(phase, **environment):
                self.assertEqual(phase, 'command')
                self.assertEqual(environment, dict(CEC_DPOS_S06_REQUEST=str(original),
                                 CEC_DPOS_S06_CONTINUE_ORIGINAL_SUBMIT=correction))
                calls.append(phase)
                result.write_text(json.dumps(dict(transaction=tx)))
            runner = types.SimpleNamespace(owner_build='44'*32, native_build_id=correction,
                native_correction_scope='S06 run-02 financial completion capacity correction', step=step)
            invoke(runner, 'bob-move', 1, plan)
            invoke(runner, 'bob-move', 1, plan)
            self.assertEqual(calls, ['command'])
            self.assertEqual(original.read_bytes(), original_bytes)
            for changed in [dict(approval,owner=0), dict(approval,operation=dict(op='submit',plan='55'*32))]:
                original.write_text(json.dumps(changed))
                with self.assertRaisesRegex(RuntimeError, '^S06_ORIGINAL_MOVE_APPROVAL_CHANGED$'):
                    invoke(runner, 'bob-move', 1, plan)
            original.write_bytes(original_bytes)
            for key, value in [('owner_build',None), ('native_correction_scope','S06 run-01 native proposal preview correction')]:
                previous = getattr(runner,key)
                setattr(runner,key,value)
                with self.assertRaisesRegex(RuntimeError, '^S06_EXACT_ORIGINAL_MOVE_CONTINUATION$'):
                    invoke(runner, 'bob-move', 1, plan)
                setattr(runner,key,previous)
            self.assertEqual(calls, ['command'])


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


class S06IdentityOnlyPrepareTests(unittest.TestCase):
    def fixture(self, root):
        source = DRIVER.with_name('dpos-s06.py')
        spec = importlib.util.spec_from_file_location('s06_prepare_fixture', source)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.ROOTS = (root, root/'unused-primary')
        root.chmod(0o700)
        for name in ('captures','history','requests','results','surfaces','w'):
            (root/name).mkdir(mode=0o700)
        owners = {'alice':'fixture-owner'}
        plan = dict(clock=dict(trust_seconds=500,evidence_seconds=600,unbonding_seconds=700),
                    checkpoint_interval_ms=12000,resource_policy={},optional_selection={})
        values = {'reviewed-plan.json':plan,
                  'identity-input.json':dict(schema='cec-dpos-s06-identity-v1',root=str(root)),
                  'identities.json':dict(owners=owners,admission_key_hex='fixture-admission'),
                  'owners.json':owners,'limits.json':{},
                  'plan.json':dict(nam_owners=owners,nam_admission_key_hex='fixture-admission',
                                   dpos_s06=plan['clock'],local=dict(checkpoint_interval_ms=12000,
                                   optional_selection={}),resource_policy={}),
                  'runtime.json':dict(native_directory=str(root/'native'))}
        for name,value in values.items():module.save(root/name,value)
        for name in ('p','q','r','s','reserve'):
            folder = root/'w'/name
            folder.mkdir(mode=0o700)
            module.base.put(folder/'setup-secrets',b'x'*224)
            module.base.put(folder/'setup.lock',b'')
        identities = module.identity_only(root,plan)
        module.save(root/'finish-prepare-correction.json',dict(
            schema='cec-dpos-s06-identity-only-correction-v1',root=str(root),
            reviewed_plan_sha256=module.sha(root/'reviewed-plan.json'),identity_files=identities))
        module.save(root/'finish-prepare-cleanup.json',[])
        return module,plan,identities

    def test_prior_failed_preparation_keeps_exact_identities_and_records(self):
        with tempfile.TemporaryDirectory(prefix='cec-s06-prepare-') as temporary:
            root = Path(temporary)
            module,plan,identities = self.fixture(root)
            records = {p.name:p.read_bytes() for p in root.glob('finish-prepare-*.json')}
            self.assertEqual(len(identities),15)
            self.assertEqual(module.identity_only(root,plan),identities)
            self.assertEqual({p.name:p.read_bytes() for p in root.glob('finish-prepare-*.json')},records)

    def test_changed_identity_cannot_reuse_failed_preparation(self):
        with tempfile.TemporaryDirectory(prefix='cec-s06-prepare-') as temporary:
            root = Path(temporary)
            module,plan,_ = self.fixture(root)
            (root/'w/q/setup-secrets').write_bytes(b'y'*224)
            with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_CORRECTION_IDENTITIES$'):
                module.identity_only(root,plan)

    def test_native_or_provider_enrollment_still_forbids_preparation(self):
        with tempfile.TemporaryDirectory(prefix='cec-s06-prepare-') as temporary:
            root = Path(temporary)
            module,plan,_ = self.fixture(root)
            for name,code in [('native','S06_IDENTITY_ONLY_PREFLIGHT'),
                              ('provider-plan','MISSING_FUNDING_CUSTODY_AFTER_PROVIDER_ENROLLMENT')]:
                marker = root/name
                marker.mkdir(mode=0o700)
                with self.subTest(marker=name),self.assertRaisesRegex(RuntimeError,'^'+code+'$'):
                    module.identity_only(root,plan)
                marker.rmdir()


class S06PayoutRunwayTests(unittest.TestCase):
    def load(self, root, *names):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        journey = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Journey')
        nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'exit_reservation_boundary']
        nodes += [n for n in journey.body if isinstance(n, ast.FunctionDef) and n.name in names]
        def need(ok, code):
            if not ok:raise RuntimeError(code)
        namespace = dict(base=types.SimpleNamespace(ROOT=root, encoded=lambda v:json.dumps(v).encode()),
            base64=__import__('base64'), need=need, read=lambda p:json.loads(p.read_text()),
            exact=lambda p,b:p.write_bytes(b))
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), 'exec'), namespace)
        return namespace

    def test_proof_and_check_precede_selected_runway_and_first_handover(self):
        with tempfile.TemporaryDirectory(prefix='cec-s06-payout-order-') as temporary:
            root = Path(temporary)
            (root/'requests').mkdir(); (root/'results').mkdir()
            ns = self.load(root, 'prepare_staking', 'settle')
            for label, runway, retained in [('restored-realize-exit',None,False),
                    ('alice-full-self-exit',120,False), ('bob-pending-topup',100,False),
                    ('restored-realize-exit',None,True)]:
                with self.subTest(label=label, retained=retained):
                    events = []
                    marker = root/'requests'/f'{label}-submit.retained'
                    if retained:marker.write_bytes(b'original-retained-command')
                    def command(name, owner, operation):
                        suffix = name.rsplit('-',1)[1]; events.append(suffix)
                        if suffix == 'prepare':return dict(response=dict(staking=dict(plan='11'*32)))
                        if suffix == 'prove':return dict(status=dict(plans=[dict(plan='11'*32, tx='22'*32)]))
                        if suffix == 'confirmed':return dict(response=dict(staking=dict(transaction='22'*32,height=1923)))
                        return {}
                    runner = types.SimpleNamespace(command=command, height=lambda:1923,
                        reserve_before_removal=lambda n:events.append(('runway',n)),
                        handover=lambda retained_continuation=False:events.append(('handover',retained_continuation)),
                        api=lambda *a,**k:dict(status='CHECKPOINTED',checkpoint_height=1923),
                        until=lambda *a,**k:1923, history=lambda h:None,
                        plan=dict(controller_seconds=7200),native_correction_scope=None)
                    runner.prepare_staking = types.MethodType(ns['prepare_staking'],runner)
                    result = ns['settle'](runner,label,1,dict(op='realize'))
                    self.assertEqual(result['transaction'],'22'*32)
                    expected = ['prepare','prove','check']
                    if runway is not None:expected.append(('runway',runway))
                    expected += [('handover',retained),'submit','confirmed']
                    self.assertEqual(events,expected)
            self.assertIsNone(ns['exit_reservation_boundary'](1923,100))
            self.assertEqual(ns['exit_reservation_boundary'](2061,100),2163)

    def test_new_profile_has_no_payout_count_gate_and_reconciles_original_seals(self):
        with tempfile.TemporaryDirectory(prefix='cec-s06-payout-seal-') as temporary:
            root = Path(temporary); (root/'results').mkdir()
            ns = self.load(root,'handover')
            nodes = [dict(comet_public_key_hex=f'{i:064x}',cec_public_key_hex=f'{i+10:064x}') for i in range(3)]
            vector = dict(validators=[dict(pub_key=dict(value=ns['base64'].b64encode(bytes.fromhex(n['comet_public_key_hex'])).decode()),voting_power=p)
                for n,p in zip(nodes,(4,3,1))])
            for i in range(7):(root/'results'/f'handover-{i}.json').write_text('{}')
            for retained,sealed,ready in [(False,False,False),(True,False,False),
                                         (False,True,False),(False,False,True)]:
                with self.subTest(retained=retained,sealed=sealed,ready=ready):
                    events = []
                    def fee_control(node, operation):
                        events.append(operation)
                        if operation == 'status':return dict(financial_ready=ready,sealed=sealed)
                        raise RuntimeError('TEST_REACHED_ORIGINAL_SEAL')
                    runner = types.SimpleNamespace(api=lambda *a,**k:vector,height=lambda:2163,
                        nodes=nodes,fee_control=fee_control,financial_members={n['cec_public_key_hex'] for n in nodes})
                    if ready:ns['handover'](runner,retained_continuation=retained)
                    else:
                        with self.assertRaisesRegex(RuntimeError,'^TEST_REACHED_ORIGINAL_SEAL$'):
                            ns['handover'](runner,retained_continuation=retained)
                    self.assertEqual('seal' in events,not ready)
            events = []
            runner = types.SimpleNamespace(api=lambda *a,**k:vector,height=lambda:2163,
                nodes=nodes,fee_control=lambda node,op:(events.append(op) or dict(financial_ready=False,sealed=False)))
            ns['handover'](runner,sealed_only=True)
            self.assertEqual(events,['status']*3)

    def test_sealed_cut_reconciles_before_runway_is_rechecked(self):
        with tempfile.TemporaryDirectory(prefix='cec-s06-payout-sealed-wait-') as temporary:
            root = Path(temporary); (root/'results').mkdir()
            ns = self.load(root,'reserve_before_removal')
            for reconciled_height in (2061,2163):
                with self.subTest(reconciled_height=reconciled_height):
                    height = [2061]; events = []
                    def handover(retained_continuation=False,sealed_only=False):
                        self.assertTrue(sealed_only)
                        events.append('reconcile-original-sealed-cut')
                        height[0]=reconciled_height
                    def until(observe,predicate,code,seconds):
                        self.assertEqual(code,'S06_OLD_AUTHORITY_RESERVATION_RUNWAY')
                        self.assertTrue(predicate(2163))
                        events.append('wait');height[0]=2163
                    runner = types.SimpleNamespace(height=lambda:height[0],handover=handover,
                        until=until,history=lambda h:events.append(('history',h)),plan=dict(controller_seconds=7200))
                    ns['reserve_before_removal'](runner,100)
                    expected = ['reconcile-original-sealed-cut']
                    if reconciled_height == 2061:expected += ['wait',('history',2163)]
                    self.assertEqual(events,expected)
                    self.assertEqual(height[0],2163)

    def test_fresh_payout_checks_epoch_runway_before_and_after_handover(self):
        with tempfile.TemporaryDirectory(prefix='cec-s06-payout-epoch-') as temporary:
            root = Path(temporary); (root/'requests').mkdir(); (root/'results').mkdir()
            ns = self.load(root,'transfer')
            for label in ('retain-exact-redemption-fee','exact-redeemed-note-onward'):
                for first,after,retained,expected in [(2061,2061,False,[]),
                        (2020,2061,False,[('handover',False)]),
                        (1923,1923,False,[('handover',False),'dispatch']),
                        (2061,2061,True,[('handover',True),'dispatch'])]:
                    with self.subTest(label=label, first=first, after=after, retained=retained):
                        marker = root/'requests'/f'{label}-approval.json'
                        if retained:marker.write_text('{}')
                        elif marker.exists():marker.unlink()
                        events = []; height = [first]
                        def handover(retained_continuation=False):
                            events.append(('handover',retained_continuation)); height[0]=after
                        def step(*a,**k):
                            events.append('dispatch'); raise RuntimeError('TEST_REACHED_ORIGINAL_TRANSFER')
                        runner = types.SimpleNamespace(height=lambda:height[0],handover=handover,
                            step=step,plan=dict(offered_fee_atoms=1))
                        message = 'TEST_REACHED_ORIGINAL_TRANSFER' if 'dispatch' in expected else 'S06_FRESH_PAYOUT_TRANSFER_HEADROOM'
                        with self.assertRaisesRegex(RuntimeError,'^'+message+'$'):
                            ns['transfer'](runner,label,1,2,10)
                        self.assertEqual(events,expected)


class S06ExitRunwayTests(unittest.TestCase):
    def test_original_exit_waits_for_reservation_runway_and_transition_completion(self):
        source = DRIVER.with_name('dpos-s06.py')
        tree = ast.parse(source.read_text())
        helper = next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name == 'exit_reservation_boundary')
        journey = next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name == 'Journey')
        method = next(n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name == 'reserve_before_removal')
        def need(value,code):
            if not value:raise RuntimeError(code)
        namespace = dict(need=need)
        exec(compile(ast.Module(body=[helper,method],type_ignores=[]),str(source),'exec'),namespace)
        boundary = namespace['exit_reservation_boundary']
        for height,expected in [(840,None),(841,963),(948,963),(960,963),(961,963),(962,963),
                                (963,None),(1080,None),(1081,1203),(1200,1203),(1203,None)]:
            with self.subTest(height=height):self.assertEqual(boundary(height),expected)
        for height,expected in [(1340,None),(1341,1443),(1440,1443),(1442,1443),(1443,None)]:
            with self.subTest(late_height=height):self.assertEqual(boundary(height,100),expected)
        for invalid in (0,240,True):
            with self.subTest(runway=invalid),self.assertRaisesRegex(RuntimeError,'^S06_RESERVATION_RUNWAY$'):
                boundary(1340,invalid)
        heights = iter([948,948,963])
        events = []
        def until(observe,predicate,code,seconds):
            self.assertEqual(code,'S06_OLD_AUTHORITY_RESERVATION_RUNWAY')
            self.assertEqual(seconds,21600)
            self.assertTrue(predicate(963))
            events.append(('wait',963))
        runner = types.SimpleNamespace(height=lambda:next(heights),until=until,
            handover=lambda sealed_only=False:events.append(('sealed-only',sealed_only)),
            history=lambda h:events.append(('history',h)),plan=dict(controller_seconds=21600))
        namespace['reserve_before_removal'](runner)
        self.assertEqual(events,[('sealed-only',True),('wait',963),('history',963)])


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


class S06FreshObserverTests(unittest.TestCase):
    """Normal fresh selection; no retained run or executable is opened."""
    def test_only_fresh_preflight06_and_run04_roots_are_admitted(self):
        tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
        method = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'dpos_s06_run_path')
        namespace = dict(Path=Path)
        exec(compile(ast.Module(body=[method], type_ignores=[]), str(DRIVER), 'exec'), namespace)
        base = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1')
        for name, admitted in [('preflight-06', True), ('run-04', True), ('preflight-05', False),
                               ('preflight-04', False), ('run-03', False), ('cold-05', False),
                               ('preflight-03', False), ('run-02', False), ('run-01', False)]:
            with self.subTest(root=name):
                self.assertEqual(namespace['dpos_s06_run_path'](base/name/'native'), admitted)
        self.assertFalse(namespace['dpos_s06_run_path'](base/'run-04-copy/native'))

    def test_normal_initializer_selects_s06_lock_and_preserves_legacy_lock(self):
        tree = ast.parse(DRIVER.read_text(), filename=str(DRIVER))
        initializer = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                           and node.name == 'initialize')
        selection = next(node for node in ast.walk(initializer) if isinstance(node, ast.Assign)
                         and any(isinstance(target, ast.Name) and target.id == 'observer_lock'
                                 for target in node.targets))
        for s06, name in [(True, 'abci-observer-s06-subset-lock.json'),
                          (False, 'abci-observer-lock.json')]:
            with self.subTest(s06=s06):
                reads = []
                lock = dict(binary_sha256='ab'*32)
                def read_json(path):
                    reads.append(path)
                    return lock
                namespace = dict(ROOT=Path('/disposable-source'), dpos_s06=s06, read_json=read_json)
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


if __name__ == "__main__":
    unittest.main()
