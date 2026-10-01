"""Public positive-preparation component tests; no native process or private state."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "positive_namespace_prepare", ROOT / "scripts/cec-namespace-benchmark-prepare.py"
)
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)


def config():
    return {
        "schema": P.POSITIVE_CONFIG_SCHEMA,
        "output_name": "native-n02-positive-public",
        "limits": {
            "max_frame": 1024, "max_inflight": 4, "max_per_peer": 2,
            "request_timeout_ms": 100, "overall_deadline_ms": 10000,
            "drain_timeout_ms": 100, "hold_ms": 100,
        },
        "resources": {
            "cpus": list(range(12)), "memory_max_bytes": 32 * 1024**3,
            "memory_swap_max_bytes": 0,
        },
    }


def base_plan(root, support, positive):
    keys = (P.POSITIVE_REFS | P.VALIDATION_REFS) if positive else P.REFS
    refs = {key: {"path": str(support / "evidence" / f"{key}.json"),
                  "sha256": "a" * 64} for key in keys}
    refs["freeze_producer"]["path"] = (str(root / P.VALIDATION_PUBLISHER) if positive
        else str(support / "evidence" / "freeze-producer.py"))
    value = {
        "schema": P.POSITIVE_PLAN_SCHEMA if positive
                  else "cec-namespace-benchmark-preparation-plan-v1",
        "execution": P.POSITIVE_EXECUTION if positive else "sequential",
        "kind": "real_wallet", "mode": "cec",
        "run": str(root / ".local/runs/ironwood-n4-cec-n02-01"),
        "run_id": "1" * 32, "manifest_sha256": "2" * 64,
        "source_commit": "3" * 40, "controller_sha256": "4" * 64,
        "self_sha256": "5" * 64, "name": "public-positive",
        "destination": str(root / ".local/public-positive-input"),
        "prepared_output": str(support / "evidence/public-positive-result.json"),
        "initializer_label": "public-init", "initializer_cpus": "4-7",
        "freeze_label": "public-freeze", "freeze_timeout": 120,
        "freeze_cpus": "20-23", "references": refs,
    }
    if positive:
        value["n02"] = config()
        value["freeze_output"] = str(support / "evidence/n02-descriptors")
    return value


def sequential(plan, root):
    reference = str(root / ".local/public-reference.json")
    return {
        "schema": "cec-ironwood-sequential-namespace-benchmark-v1",
        "execution": "sequential", "name": plan["name"], "kind": "real_wallet",
        "run_id": plan["run_id"], "manifest_sha256": plan["manifest_sha256"],
        "workload": reference, "workload_sha256": "6" * 64,
        "driver": reference, "driver_sha256": "7" * 64,
        "driver_freeze": plan["references"]["driver_freeze"]["path"],
        "driver_freeze_sha256": plan["references"]["driver_freeze"]["sha256"],
        "network_freeze": plan["references"]["network_freeze"]["path"],
        "network_freeze_sha256": plan["references"]["network_freeze"]["sha256"],
        "cgroup_io_mode": "unavailable",
        "time_image": {"path": str(root / ".local/bin/time"),
                       "sha256": "8" * 64, "bytes": 4096},
    }


class PositivePreparation(unittest.TestCase):
    def test_distinct_positive_plan_and_ordinary_plan_regression(self):
        with tempfile.TemporaryDirectory(prefix="cec-public-positive-plan-") as temporary:
            root = Path(temporary) / "repo"
            support = Path(temporary) / "support"
            (root / ".local/runs").mkdir(parents=True)
            (support / "evidence").mkdir(parents=True)
            positive = base_plan(root, support, True)
            ordinary = base_plan(root, support, False)
            with patch.object(P, "ROOT", root), patch.object(P, "SUPPORT", support):
                P.plan_shape(positive)
                P.plan_shape(ordinary)
                for key, value in (("mode", "bft-control"), ("kind", "consensus_only"),
                                   ("execution", "sequential")):
                    changed = copy.deepcopy(positive)
                    changed[key] = value
                    with self.subTest(key=key), self.assertRaises(P.Refused):
                        P.plan_shape(changed)
                changed = copy.deepcopy(ordinary)
                changed["n02"] = config()
                with self.assertRaises(P.Refused):
                    P.plan_shape(changed)
                for key, value in (("cpus", [4, 5, 6, 7]), ("memory_max_bytes", 4*1024**3)):
                    changed = copy.deepcopy(positive)
                    changed['n02']['resources'][key] = value
                    with self.subTest(resource=key), self.assertRaisesRegex(P.Refused, 'POSITIVE_SERVICE_RESOURCES'):
                        P.plan_shape(changed)

    def test_positive_projection_preserves_sequential_record(self):
        with tempfile.TemporaryDirectory(prefix="cec-public-positive-record-") as temporary:
            root = Path(temporary) / "repo"
            support = Path(temporary) / "support"
            plan = base_plan(root, support, True)
            original = sequential(plan, root)
            before = P.encoded(original)
            authority = {"schema": P.POSITIVE_AUTHORITY_SCHEMA}
            projected = P.positive_benchmark(original, plan["n02"], authority)
            self.assertIs(projected["sequential"], original)
            self.assertEqual(P.encoded(projected["sequential"]), before)
            self.assertEqual(set(projected), {"schema", "sequential", "n02", "source_authority"})
            self.assertEqual(projected["schema"], P.POSITIVE_BENCHMARK_SCHEMA)

    def test_source_projection_and_reviewed_staged_helper_join(self):
        with tempfile.TemporaryDirectory(prefix="cec-public-positive-authority-") as temporary:
            root = Path(temporary) / "repo"
            support = Path(temporary) / "support"
            evidence = support / "evidence"
            run = root / ".local/runs/ironwood-n4-cec-n02-01"
            (run / "bin").mkdir(parents=True, mode=0o700)
            evidence.mkdir(parents=True)
            plan = base_plan(root, support, True)

            required = {
                "crates/cec-node/examples/n02_malformed_pressure.rs",
                "crates/cec-crypto/examples/a4_malformed_proof.rs",
                "scripts/ironwood-concurrent-namespace.py",
                "scripts/cec-namespace-benchmark-prepare.py",
            }
            paths = required | {f"public/source-{index}.txt" for index in range(23)}
            self.assertEqual(len(paths), P.POSITIVE_SOURCE_COUNT)
            full = {name: P.sha(("source:" + name).encode()) for name in paths}
            source_helper=root/'scripts/cec_artifacts.py';source_helper.parent.mkdir(parents=True,mode=0o700)
            source_helper.write_bytes((ROOT/'scripts/cec_artifacts.py').read_bytes());source_helper.chmod(0o600)
            full['scripts/cec_artifacts.py']=P.sha(source_helper.read_bytes())
            self.assertEqual(full['scripts/cec_artifacts.py'],P.ARTIFACT_HELPER_SHA256)
            spec=importlib.util.spec_from_file_location('positive_real_artifact_fixture',source_helper)
            artifact=importlib.util.module_from_spec(spec);spec.loader.exec_module(artifact)
            store=artifact.Store(root=root/'.local/artifact-store',free_margin=0)
            build = {"source_commit": plan["source_commit"], "source_files": full,
                     "source_archive": str(root / ".local/public-source.tar"),
                     "source_archive_sha256": "9" * 64}
            driver = {"git_head": plan["source_commit"], "source_sha256": dict(full)}
            observer = {"path": str(root / ".local/bin/helper"), "sha256": "a" * 64}
            network = {"source_sha256": dict(full), "binaries": {"helper": observer}}

            helper = run / "bin/n02_malformed_pressure"
            helper.write_bytes(b"\x7fELFpublic synthetic helper image\n")
            helper.chmod(0o500)
            compile_evidence = evidence / "public-compile-evidence.json"
            compile_evidence.write_bytes(b'{"scope":"synthetic-public-fixture"}\n')
            compile_ref = {"path": str(compile_evidence),
                           "sha256": P.sha(compile_evidence.read_bytes())}
            sidecar = {
                "schema": P.POSITIVE_HELPER_SCHEMA, "state": "REVIEWED_LOCAL_BUILD",
                "source_commit": plan["source_commit"],
                "helper_source_sha256": full["crates/cec-node/examples/n02_malformed_pressure.rs"],
                "binary": {"path": str(helper), "sha256": P.sha(helper.read_bytes())},
                "build_freeze": plan["references"]["build_freeze"],
                "network_freeze": plan["references"]["network_freeze"],
                "compile_source_commit": "b" * 40,
                "compile_helper_source_sha256": full["crates/cec-node/examples/n02_malformed_pressure.rs"],
                "compile_evidence": compile_ref,
            }
            sidecar_path = Path(plan["references"]["n02_helper_sidecar"]["path"])
            sidecar_path.write_bytes(P.encoded(sidecar))
            plan["references"]["n02_helper_sidecar"]["sha256"] = P.sha(sidecar_path.read_bytes())
            proof = run / "bin/a4_malformed_proof"
            proof.write_bytes(b"\x7fELFpublic synthetic proof generator\n")
            proof.chmod(0o500)
            # Publish independent objects, then retain genuine store-backed aliases.
            for image in (helper,proof):
                compiler=image.with_name(image.name+'-compiler');image.rename(compiler)
                pin=store.import_file(compiler);store.materialize(pin,image)
            proof_sidecar = {
                "schema": P.POSITIVE_PROOF_SCHEMA, "state": "REVIEWED_LOCAL_BUILD",
                "source_commit": plan["source_commit"],
                "proof_source_sha256": full["crates/cec-crypto/examples/a4_malformed_proof.rs"],
                "binary": {"path": str(proof), "sha256": P.sha(proof.read_bytes())},
                "build_freeze": plan["references"]["build_freeze"],
                "network_freeze": plan["references"]["network_freeze"],
                "compile_source_commit": "b" * 40,
                "compile_proof_source_sha256": full[
                    "crates/cec-crypto/examples/a4_malformed_proof.rs"],
                "compile_evidence": compile_ref,
            }
            proof_sidecar_path = Path(plan["references"]["n02_proof_sidecar"]["path"])
            proof_sidecar_path.write_bytes(P.encoded(proof_sidecar))
            plan["references"]["n02_proof_sidecar"]["sha256"] = P.sha(
                proof_sidecar_path.read_bytes())
            runtime = types.SimpleNamespace(positive_source_paths=lambda: set(paths))
            reads = P.Reads()
            try:
                with patch.object(P, "ROOT", root), patch.object(P, "SUPPORT", support), \
                        patch.object(P,'CANONICAL_ARTIFACT_STORE',store.root):
                    reads.bind_artifacts(full['scripts/cec_artifacts.py'])
                    authority = P.positive_authority(plan, build, driver, network, reads, runtime)
                    self.assertEqual(authority["source_sha256"], {name:full[name]for name in paths})
                    self.assertEqual(set(authority["source_sha256"]), paths)
                    self.assertEqual(authority["source_archive"], {
                        "path": build["source_archive"], "sha256": build["source_archive_sha256"]})
                    self.assertEqual(authority["helper_image"]["observer"], observer)
                    self.assertNotEqual(authority["helper_image"]["sha256"], observer["sha256"])
                    self.assertEqual(authority["proof_generator_image"]["role"],
                                     P.POSITIVE_PROOF_ROLE)
                    reads.recheck()
            finally:
                reads.close()

            # Explicit synthetic mutations prove that no candidate state or
            # changed compile-source binding can cross the preparation seam.
            for key, value in (("state", "CANDIDATE_METADATA_JOIN"),
                               ("compile_helper_source_sha256", "0" * 64)):
                changed = copy.deepcopy(sidecar)
                changed[key] = value
                sidecar_path.write_bytes(P.encoded(changed))
                plan["references"]["n02_helper_sidecar"]["sha256"] = P.sha(sidecar_path.read_bytes())
                rejected = P.Reads()
                try:
                    with self.subTest(key=key), patch.object(P, "ROOT", root), \
                            patch.object(P, "SUPPORT", support), self.assertRaisesRegex(
                                P.Refused, "POSITIVE_HELPER_SOURCE"
                            ):
                        P.positive_authority(plan, build, driver, network, rejected, runtime)
                finally:
                    rejected.close()

    def test_reader_accepts_exact_qualified_supplemental_image_sizes(self):
        helper_bytes = 83_468_200
        proof_bytes = 55_967_592
        self.assertLess(helper_bytes, P.POSITIVE_SUPPLEMENTAL_IMAGE_MAX)
        self.assertLess(proof_bytes, P.POSITIVE_SUPPLEMENTAL_IMAGE_MAX)
        self.assertLess(128 * 1024**2, helper_bytes + proof_bytes)
        self.assertLess(P.READ_INPUT_TOTAL_MAX, helper_bytes + proof_bytes)
        self.assertLess(helper_bytes + proof_bytes, P.POSITIVE_READ_INPUT_TOTAL_MAX)
        with tempfile.TemporaryDirectory(prefix="cec-qualified-image-bounds-") as temporary:
            reads = P.Reads()
            reads.allow_positive_inputs()
            try:
                for name, size in (("n02_malformed_pressure", helper_bytes),
                                   ("a4_malformed_proof", proof_bytes)):
                    image = Path(temporary) / name
                    with image.open("wb") as stream:
                        stream.write(b"\x7fELF")
                        stream.truncate(size)
                    image.chmod(0o500)
                    with image.open("rb") as stream:
                        wanted = hashlib.file_digest(stream, "sha256").hexdigest()
                    raw = reads.read(image, P.POSITIVE_SUPPLEMENTAL_IMAGE_MAX,
                                     wanted, private=True)
                    self.assertEqual(len(raw), size)
                    del raw
                self.assertEqual(reads.total, helper_bytes + proof_bytes)
                reads.recheck()
            finally:
                reads.close()

    def test_coordinator_cli_prefix_and_ordinary_argv_are_stable(self):
        with tempfile.TemporaryDirectory(prefix="cec-public-positive-command-") as temporary:
            root = Path(temporary) / "repo"
            support = Path(temporary) / "support"
            positive = base_plan(root, support, True)
            ordinary = base_plan(root, support, False)
            destination = Path(positive["destination"])
            with patch.object(P, "ROOT", root):
                positive_unit, positive_argv = P.command(positive, destination, b"input", b"benchmark")
                ordinary_unit, ordinary_argv = P.command(ordinary, destination, b"input", b"benchmark")
            controller = str(root / "scripts/ironwood-concurrent-namespace.py")
            index = positive_argv.index(controller)
            self.assertEqual(positive_argv[index + 1:index + 4],
                             ["--n02-positive", "--input", str(destination / "input.json")])
            self.assertNotIn("--n02-positive", ordinary_argv)
            ordinary_index = ordinary_argv.index(controller)
            self.assertEqual(ordinary_argv[ordinary_index + 1], "--input")
            self.assertEqual(positive_unit, ordinary_unit)


if __name__ == "__main__":
    unittest.main()
