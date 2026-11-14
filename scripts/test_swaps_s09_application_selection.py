"""Disposable checks of the real S09 selection method; no retained signing state."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import types
import unittest

DRIVER = Path(__file__).resolve().with_name("cec-lab")
SOURCE = DRIVER.read_text()
TREE = ast.parse(SOURCE, filename=str(DRIVER))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(value, sort_keys=True) + "\n").encode())
    path.chmod(mode)
    return digest(path)


class Store:
    def __init__(self, root):
        self.root = root
        self.calls = 0

    def object(self, sha):
        return self.root / "objects" / sha

    def select(self, build_id):
        self.calls += 1
        build = json.loads((self.root / "builds" / (build_id + ".json")).read_bytes())
        for row in build["roles"].values():
            assert digest(self.object(row["sha256"])) == row["sha256"]
        return build_id, build


class S09ApplicationSelection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "source"
        self.scope = self.root / ".local/CEC-SWAPS/S09-P2/r1"
        self.run = self.scope / "native"
        self.run.mkdir(parents=True)
        tree = ast.parse(SOURCE, filename=str(DRIVER))
        names = {"LabError", "require", "pairs", "read_json", "s28_node_selection_json"}
        body = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names]
        real_run = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Run")
        methods = [n for n in real_run.body if isinstance(n, ast.FunctionDef)
                   and n.name in {"_select_swaps_s09_application", "binary", "binary_sha256"}]
        # Relocate only the workstation root literal into this disposable tree;
        # execute the actual method body and its closed field/path checks.
        class Relocate(ast.NodeTransformer):
            def visit_Constant(inner, node):
                if node.value == "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source":
                    return ast.copy_location(ast.Constant(str(self.root)), node)
                return node
        body.append(ast.ClassDef(name="Run", bases=[], keywords=[], body=methods, decorator_list=[]))
        module = Relocate().visit(ast.Module(body=body, type_ignores=[]))
        self.store = Store(self.root / "store")
        env = {"Path": Path, "ROOT": self.root, "os": os, "stat": stat, "re": re,
               "json": json, "hashlib": hashlib, "MAX_LOCAL_PLAN": 4*1024*1024,
               "digest": digest, "immutable_file": lambda root, name: root / name,
               "s28_node_artifact_store": lambda root: self.store,
               "__file__": str(self.root / "scripts/cec-lab")}
        exec(compile(ast.fix_missing_locations(module), str(DRIVER), "exec"), env)
        self.error = env["LabError"]
        self.subject = env["Run"].__new__(env["Run"])
        self.subject.path = self.run
        self.subject._swaps_s09 = True
        for name in ("_context", "runtime_selection", "_s28_node_selection", "_p7_node_selection",
                     "_s04_application_selection", "_s08_operational_selection", "_nam_supply_controller",
                     "_swaps_s09_application_selection"):
            setattr(self.subject, name, None)
        self.parent = {"schema": "cec-swaps-s09-parent-v1", "budget_seconds": 21600,
                       "deadline_monotonic_ns": 123456789}
        parent_sha = save(self.scope / "controller-parent.json", self.parent)
        cleanup = {"native_stop_complete": True, "success": False, "original_parent_deadline_ns": 123456789,
                   "owned_children": [], "owner_stop_errors": []}
        cleanup_path = self.scope / "s09-initial-startup-cleanup.json"
        cleanup_sha = save(cleanup_path, cleanup)
        logs = {}
        for i in range(4):
            relative = f"native/logs/v00{i}-node-{'1'*31}{i}.log"
            path = self.scope / relative
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"STORAGE_FAILURE\n")
            logs[relative] = digest(path)
        failed_sha = save(self.scope / "s09-application-failed-startup.json", {
            "schema": "cec-swaps-s09-failed-startup-v1", "run": str(self.run),
            "original_parent_sha256": parent_sha, "original_parent_deadline_ns": 123456789,
            "cleanup": {"path": str(cleanup_path), "sha256": cleanup_sha}, "node_logs": logs})
        permit_sha = save(self.run / "pndr-local-authorization.json", {"original": True}, 0o400)
        engine_sha = save(self.run / "engine-genesis.json", {"original": True}, 0o400)
        self.subject.manifest = {"engine_genesis_sha256": engine_sha,
                                "immutable_files_sha256": {"pndr-local-authorization.json": permit_sha}}
        manifest_sha = save(self.run / "manifest.json", self.subject.manifest, 0o400)
        self.subject.manifest_hash = manifest_sha
        runtime_sha = save(self.scope / "runtime.json", {"original": True}, 0o400)
        bindings_sha = save(self.scope / "artifact-bindings.json", {"runtime": {"provenance": {"source_files": {}}}})
        sources = {}
        for name in ("Cargo.toml", "Cargo.lock", "scripts/cec-lab", "scripts/cec_artifacts.py",
                     "scripts/nam-payments.py", "scripts/swaps-s09.py", "crates/cec-abci/src/application.rs",
                     "crates/cec-abci/src/observer.rs"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(SOURCE if name == "scripts/cec-lab" else name)
            sources[name] = digest(path)
        roles = {}
        for role in ("node", "generator", "driver", "wallet_test"):
            raw = SOURCE.encode() if role == "driver" else role.encode()
            sha = hashlib.sha256(raw).hexdigest()
            path = self.store.object(sha)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o500)
            roles[role] = {"path": str(path), "sha256": sha, "bytes": len(raw)}
        context = {"original_manifest_sha256": manifest_sha, "original_engine_genesis_sha256": engine_sha,
                   "original_runtime_sha256": runtime_sha, "original_permit_sha256": permit_sha,
                   "original_artifact_bindings_sha256": bindings_sha, "original_parent_sha256": parent_sha,
                   "original_parent_deadline_ns": 123456789, "failed_startup_sha256": failed_sha}
        self.build_id = "a" * 64
        save(self.store.root / "builds" / (self.build_id + ".json"), {
            "roles": {role: {k: row[k] for k in ("sha256", "bytes")} for role, row in roles.items()},
            "provenance": {**context, "source_expected": sources}}, 0o400)
        self.value = {"schema": "cec-swaps-s09-application-correction-v1", "run": str(self.run),
                      **context, "artifact_store": str(self.store.root), "build_id": self.build_id,
                      "roles": roles, "source_expected": sources}
        self.path = self.scope / "s09-application-selection.json"

    def select(self):
        pin = save(self.path, self.value)
        self.subject._select_swaps_s09_application(self.path, pin)
        return pin

    def test_exact_selection_and_immutable_object_reuse(self):
        pin = self.select()
        self.assertEqual(self.subject.binary("node"), self.value["roles"]["node"]["path"])
        self.assertEqual(self.subject.binary_sha256("wallet_test"), self.value["roles"]["wallet_test"]["sha256"])
        self.subject._select_swaps_s09_application(self.path, pin)
        self.assertEqual(self.store.calls, 1)
        node = Path(self.subject.binary("node"))
        node.chmod(0o700)
        with self.assertRaises(self.error):
            self.subject.binary("node")

    def test_content_addressed_selection_binds_its_exact_filename(self):
        pin = save(self.path, self.value)
        named = self.scope / f"s09-application-{pin}.json"
        self.path.rename(named)
        self.subject._select_swaps_s09_application(named, pin)
        self.assertEqual(self.subject.binary("node"), self.value["roles"]["node"]["path"])
        with self.assertRaises(self.error):
            self.subject._select_swaps_s09_application(
                self.scope / f"s09-application-{'f'*64}.json", pin)

    def test_crossed_schema_root_parent_and_original_pins_refuse(self):
        original = json.loads(json.dumps(self.value))
        for field, wrong in (("schema", "cec-swaps-s04-application-correction-v1"),
                             ("schema", "cec-swaps-s08-application-correction-v1"),
                             ("run", str(self.run).replace("/r1/", "/r2/")),
                             ("original_parent_deadline_ns", 123456790),
                             ("original_permit_sha256", "f"*64),
                             ("original_runtime_sha256", "f"*64)):
            self.value = json.loads(json.dumps(original))
            self.value[field] = wrong
            with self.assertRaises(self.error):
                self.select()
        self.value = original
        wrong_path = self.scope / "s04-application-selection.json"
        pin = save(wrong_path, self.value)
        with self.assertRaises(self.error):
            self.subject._select_swaps_s09_application(wrong_path, pin)
        self.subject._s04_application_selection = {}
        with self.assertRaises(self.error):
            self.select()

    def test_missing_source_and_wrong_immutable_role_refuse(self):
        original = json.loads(json.dumps(self.value))
        self.value["source_expected"].pop("crates/cec-abci/src/application.rs")
        with self.assertRaises(self.error):
            self.select()
        self.value = original
        self.value["roles"]["node"]["sha256"] = self.value["roles"]["generator"]["sha256"]
        with self.assertRaises(self.error):
            self.select()


if __name__ == "__main__":
    unittest.main()
