#!/usr/bin/env python3
"""Pure R4 privacy companion tests using owner-only synthetic temporary bytes."""
import copy
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import tempfile
import types
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[3] / "scripts/cec-nsr-recovery-privacy.py"
spec = importlib.util.spec_from_file_location("r4_privacy_candidate", SOURCE)
P = importlib.util.module_from_spec(spec); spec.loader.exec_module(P)


class Exporter:
    @staticmethod
    def file_record(path, maximum=P.FILE_LIMIT, *, contents=False):
        raw = P.read_bytes(path, maximum)
        info = Path(path).stat()
        record = {"bytes": len(raw), "sha256": P.digest(raw), "identity": list(P.identity(info))}
        return (record, raw) if contents else record


def result_fixture():
    tx = "a" * 64
    balances = {"SPENDABLE": "40", "FINAL_NOT_YET_SPENDABLE": "0", "PENDING": "0", "GUARDED_SEED_RECOVERY": "0"}
    backup = {"schema": "cec-a4-successor-wallet-backup-rescan-v1", "outcome": "PASS", "tx_id_hex": tx,
        "fresh_wallet_directory": True, "full_history_from_trusted_genesis": True,
        "verified_height": 7, "checkpointed_payment_independently_owned": True,
        "owned_values_match": True, "seed_recovery_guard_preserved": True,
        "backup_sha256": "b" * 64, "backup_mode": "0600", "backup_plaintext_exported": False,
        "scope": "actual encrypted secret backup; complete authenticated checkpoint replay; fresh production wallet scan"}
    admitted = {"schema": "cec-a4-successor-sender-admitted-v1", "tx_id_hex": tx,
        "state": "PENDING_UNKNOWN", "admission_reported": True, "retry_exact_bytes": True, "owned_sender_pid": 123,
        "awaiting_explicit_disconnect": True}
    return {"schema": "cec-nsr-original-state-recovery-v1", "status": "CAPTURED_RECOVERY_PRIVACY_NOT_RUN",
        "cleanup": "STOPPED_OWNED_CHILDREN_REAPED", "native_initializers": 0, "privacy_status": "NOT_RUN",
        "original_measurement_and_manifest_unchanged": True, "private_history_reset": False,
        "original_measurement_relabelled": False, "original_recipient_spendability": "CHECKPOINTED",
        "restored_wallet_spendability": "GUARDED_NOT_UNLOCKED",
        "private_path": "/synthetic/owner/private", "private_balance": "40",
        "stages": {"nine-signed-replays": {"status": "PASS", "validators": 9, "exact_inclusions": 1,
                "height": 7, "value_fee_conservation": True},
            "fresh-guarded-backup-rescan": backup, "sender-admitted": admitted,
            "recipient-after": {"balances_atomic": balances, "verified_height": 7}}}


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve(); self.root.chmod(0o700)
        self.result = result_fixture(); self.tx = self.result["stages"]["sender-admitted"]["tx_id_hex"]

    def tearDown(self):
        self.temp.cleanup()

    def file(self, path, raw=b"synthetic public bytes"):
        P.write_bytes(path, raw)
        return {"path": str(path), "sha256": P.digest(raw), "bytes": len(raw)}

    def continuation(self):
        cont = P.directory(self.root / "continuation")
        backup = P.directory(cont / "backup")
        P.directory(backup / "restored-wallet"); P.directory(backup / "restored-keyring")
        self.file(backup / "secret-backup.age", b"synthetic encrypted archive")
        self.file(backup / "restored-wallet/wallet.age", b"synthetic encrypted journal")
        self.file(backup / "restored-keyring/identity.txt", b"AGE-SECRET-KEY-1" + b"A" * 59)
        self.file(backup / "restored-keyring/current-head", b"synthetic head")
        self.file(backup / "restored-keyring/writer.lock", b"")
        return cont

    def commands(self):
        cont = P.directory(self.root / "continuation")
        commands = P.directory(cont / "commands")
        held = P.directory(commands / "held-sender")
        rows = [self.result["stages"]["sender-admitted"], {"schema": "cec-a4-successor-sender-disconnected-v1",
                "tx_id_hex": self.tx, "outcome": "NORMAL_EXIT"}]
        output = self.file(held / "stdout", b"".join(P.encoded(row) for row in rows))
        error = self.file(held / "stderr", b"")
        return cont, [{"file": output, "kind": "routine"}, {"file": error, "kind": "strict"}]

    def test_private_read_rejects_public_permissions_symlink_and_hardlink(self):
        self.file(self.root / "safe")
        (self.root / "alias").symlink_to(self.root / "safe")
        with self.assertRaisesRegex(P.Refused, "PRIVATE_PATH"): P.read_bytes(self.root / "alias")
        os.link(self.root / "safe", self.root / "linked")
        with self.assertRaisesRegex(P.Refused, "PRIVATE_PATH"): P.read_bytes(self.root / "safe")
        (self.root / "linked").unlink(); (self.root / "safe").chmod(0o644)
        with self.assertRaisesRegex(P.Refused, "PRIVATE_PATH"): P.read_bytes(self.root / "safe")

    def test_exact_pin_refuses_replaced_bytes_and_size_boundary(self):
        row = self.file(self.root / "input", b"ab")
        self.assertEqual(P.read_bytes(self.root / "input", 2), b"ab")
        with self.assertRaisesRegex(P.Refused, "INPUT_BOUND"): P.read_bytes(self.root / "input", 1)
        (self.root / "input").write_bytes(b"ac")
        with self.assertRaisesRegex(P.Refused, "FILE_CHANGED"): P.pinned(row, self.root)

    def test_private_outputs_are_fresh_and_never_overwrite_failure(self):
        path = self.root / "failure.json"
        P.write(path, {"status": "FAIL_RETAINED"})
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError): P.write(path, {"status": "PASS"})
        self.assertEqual(P.decode(P.read_bytes(path))["status"], "FAIL_RETAINED")

    def test_duplicate_and_nonfinite_json_refused(self):
        for raw, code in [(b'{"a":1,"a":2}', "DUPLICATE_KEY"), (b'{"a":NaN}', "NONFINITE")]:
            with self.assertRaisesRegex(P.Refused, code): P.decode(raw)

    def test_projection_drops_associations_paths_balances_and_keeps_not_run(self):
        projected = P.summary(self.result); raw = P.encoded(projected)
        for value in [self.tx.encode(), b"/synthetic", b"balances", b"backup_sha256", b"owned_sender_pid"]:
            self.assertNotIn(value, raw)
        self.assertEqual(projected["privacy_status"], "NOT_RUN")
        self.assertEqual(projected["restored_wallet_spendability"], "GUARDED_NOT_UNLOCKED")

    def test_projection_refuses_waived_history_wrong_inclusion_guard_or_spendability(self):
        mutations = [lambda x: x.update(private_history_reset=True),
            lambda x: x.update(native_initializers=True),
            lambda x: x.update(restored_wallet_spendability="SPENDABLE"),
            lambda x: x["stages"]["nine-signed-replays"].update(exact_inclusions=True),
            lambda x: x["stages"]["nine-signed-replays"].update(exact_inclusions=2),
            lambda x: x["stages"]["fresh-guarded-backup-rescan"].update(seed_recovery_guard_preserved=False)]
        for mutate in mutations:
            value = copy.deepcopy(self.result); mutate(value)
            with self.assertRaises(P.Refused): P.summary(value)

    def test_extra_full_census_detects_added_deleted_and_changed_private_files(self):
        cont = self.continuation(); before = P.extra_snapshot(Exporter, cont)
        archive = cont / "backup/secret-backup.age"
        archive.write_bytes(b"changed encrypted archive")
        self.assertNotEqual(P.extra_snapshot(Exporter, cont), before)
        extra = cont / "backup/restored-wallet/new-private-entry"
        self.file(extra)
        self.assertIn("backup/restored-wallet/new-private-entry", [r["file"] for r in P.extra_snapshot(Exporter, cont)])
        extra.unlink(); (cont / "backup/restored-keyring/current-head").unlink()
        self.assertNotEqual(P.extra_snapshot(Exporter, cont), before)

    def test_extra_census_rejects_symlink_and_bound_overflow(self):
        cont = self.continuation()
        link = cont / "backup/restored-wallet/alias"; link.symlink_to(cont / "backup/secret-backup.age")
        with self.assertRaisesRegex(P.Refused, "PRIVATE_PATH"): P.extra_snapshot(Exporter, cont)
        link.unlink()
        with patch.object(P, "EXTRA_LIMIT", 1):
            with self.assertRaisesRegex(P.Refused, "INPUT_BOUND"): P.extra_snapshot(Exporter, cont)

    def test_supplement_actual_synthetic_identity_and_paths_without_duplicate_roster(self):
        cont = self.continuation(); original = {"values": ["synthetic-private-address"]}
        supplemented = P.supplementary_values(Exporter, cont, original)
        self.assertEqual(original, {"values": ["synthetic-private-address"]})
        self.assertIn("AGE-SECRET-KEY-1" + "A" * 59, supplemented["values"])
        self.assertIn(str(cont / "backup/restored-keyring"), supplemented["values"])
        self.assertEqual(set(supplemented), {"values"})
        self.assertNotIn("wallets", supplemented)

    def test_supplement_refuses_bad_wrapping_format_and_not_literal_printed_values(self):
        cont = self.continuation()
        (cont / "backup/restored-keyring/identity.txt").write_bytes(b"unexpected wrapping text")
        with self.assertRaisesRegex(P.Refused, "WRAPPING_FORMAT") as caught:
            P.supplementary_values(Exporter, cont, {"values": []})
        self.assertNotIn("unexpected wrapping", str(caught.exception))

    def test_routine_shape_retains_not_run_and_never_returns_raw_values(self):
        value = {"height": 7, "balances_atomic": self.result["stages"]["recipient-after"]["balances_atomic"], "pending_tx_ids": []}
        audit = P.routine_shape("recipient-after", P.encoded(value), self.tx, self.result["stages"])
        self.assertEqual(audit["secret_pattern_coverage"], "NOT_RUN")
        self.assertNotIn("balances_atomic", audit)
        value["secret_key"] = "synthetic-only"
        with self.assertRaisesRegex(P.Refused, "STATUS_SHAPE"):
            P.routine_shape("recipient-after", P.encoded(value), self.tx, self.result["stages"])

    def test_known_local_sender_bytes_never_enter_strict_export_candidate(self):
        cont, rows = self.commands()
        strict, audits = P.surfaces(rows, self.root, cont, self.result)
        self.assertEqual(strict, [("surface-001.txt", b"")])
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["secret_pattern_coverage"], "NOT_RUN")
        wrong = copy.deepcopy(rows); wrong[0]["kind"] = "strict"
        with self.assertRaisesRegex(P.Refused, "RAW_WALLET_NOT_EXPORT"):
            P.surfaces(wrong, self.root, cont, self.result)

    def test_admitted_fixture_matches_exact_reviewed_helper_and_refuses_retry_field_changes(self):
        # The private proposal has no copy of the helper; inspect only its public
        # source in the enclosing reviewed checkout. Installed tests use parents[3].
        roots = [path for path in Path(__file__).resolve().parents
                 if (path / "scripts/cec-nsr-recovery.py").is_file()]
        self.assertTrue(roots, "Reviewed helper checkout is required for source-applicable fixture")
        helper = roots[0] / "crates/cec-lab/examples/a4_successor_wallet_recovery.rs"
        raw = helper.read_bytes()
        self.assertEqual(P.digest(raw), "fa5bd89fbf185475be4a00142f1bcfcdc0517f8c43eeaeee41562cb9e7fb326f",
                         "Helper changed; review and renew the exact admitted fixture")
        match = re.search(r'&json!\(\{("schema":"cec-a4-successor-sender-admitted-v1"[^}]+)\}\)', raw.decode())
        self.assertIsNotNone(match)
        source_keys = set(re.findall(r'"([a-z_]+)":', match.group(1)))
        admitted = self.result["stages"]["sender-admitted"]
        self.assertEqual(set(admitted), source_keys)
        self.assertIn('"retry_exact_bytes":true', match.group(1))
        disconnected = {"schema": "cec-a4-successor-sender-disconnected-v1", "tx_id_hex": self.tx,
                        "outcome": "NORMAL_EXIT"}
        for mutate in [lambda x: x.pop("retry_exact_bytes"), lambda x: x.update(retry_exact_bytes=False),
                       lambda x: x.update(unreviewed_secret="synthetic")]:
            bad = copy.deepcopy(admitted); mutate(bad)
            stages = copy.deepcopy(self.result["stages"]); stages["sender-admitted"] = bad
            with self.assertRaisesRegex(P.Refused, "SENDER_SHAPE"):
                P.routine_shape("held-sender", P.encoded(bad) + P.encoded(disconnected), self.tx, stages)

    def test_command_census_rejects_missing_errors_duplicates_and_new_commands(self):
        cont, rows = self.commands()
        with self.assertRaisesRegex(P.Refused, "COMMAND_SURFACE_CENSUS"):
            P.surfaces(rows[:1], self.root, cont, self.result)
        with self.assertRaisesRegex(P.Refused, "SURFACE_DUPLICATE"):
            P.surfaces(rows + [rows[0]], self.root, cont, self.result)
        other = P.directory(cont / "commands/unexpected")
        self.file(other / "stdout", b""); self.file(other / "stderr", b"")
        with self.assertRaisesRegex(P.Refused, "COMMAND_SURFACE_CENSUS"):
            P.surfaces(rows, self.root, cont, self.result)

    def test_surface_input_change_and_aggregate_bound_refuse(self):
        cont, rows = self.commands()
        with patch.object(P, "TOTAL_LIMIT", 1):
            with self.assertRaisesRegex(P.Refused, "SURFACE_TOTAL"):
                P.surfaces(rows, self.root, cont, self.result)
        Path(rows[1]["file"]["path"]).write_bytes(b"new actual error")
        with self.assertRaisesRegex(P.Refused, "FILE_CHANGED"):
            P.surfaces(rows, self.root, cont, self.result)

    def test_source_gate_precedes_loading_helpers_or_runtime_for_unreviewed_plan(self):
        plan = {name: None for name in P.PLAN_KEYS}
        plan.update(schema="cec-nsr-r4-privacy-input-v1", scanner_seconds=1, source_manifest={})
        path = self.root / "plan.json"; P.write(path, plan)
        with patch.object(P, "load") as load:
            with self.assertRaisesRegex(P.Refused, "SOURCE_CENSUS"): P.worker(self.root, path)
        load.assert_not_called()

    def mocked_worker(self, fault=None):
        """The complete worker runs solely against synthetic bytes and fake APIs."""
        repo = P.directory(self.root / "repo")
        source_manifest = {}
        for name in P.SOURCES:
            path = repo / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.file(path, b"# synthetic source fixture only\n")
            source_manifest[name] = P.digest(P.read_bytes(path))
        local = P.directory(repo / ".local")
        run_root = P.directory(local / "run")
        evidence = P.directory(run_root / "evidence")
        cont = P.directory(evidence / "continuation")
        backup = P.directory(cont / "backup")
        P.directory(backup / "restored-wallet"); P.directory(backup / "restored-keyring")
        self.file(backup / "secret-backup.age", b"synthetic encrypted archive")
        self.file(backup / "restored-wallet/wallet.age", b"synthetic encrypted restored state")
        self.file(backup / "restored-keyring/identity.txt", b"AGE-SECRET-KEY-1" + b"A" * 59)
        commands_root = P.directory(cont / "commands"); held = P.directory(commands_root / "held-sender")
        ack = {"schema": "cec-a4-successor-sender-disconnected-v1", "tx_id_hex": self.tx, "outcome": "NORMAL_EXIT"}
        surfaces = [{"file": self.file(held / "stdout", P.encoded(self.result["stages"]["sender-admitted"]) + P.encoded(ack)), "kind": "routine"},
                    {"file": self.file(held / "stderr", (str(run_root).encode() +
                        (("synthetic-secret-key-" + "A" * 40).encode() if fault == "raw-key" else
                         str(run_root / "wallets/synthetic-wallet").encode() if fault == "raw-walletpath" else b""))), "kind": "strict"}]
        self.file(run_root / "manifest.json", b'{"synthetic":true}')
        wallet_top = P.directory(run_root / "wallets"); keyring_top = P.directory(run_root / "keyrings")
        wallet = P.directory(wallet_top / "synthetic-wallet"); keyring = P.directory(keyring_top / "synthetic-wallet")
        canonical = wallet / "wallet.age"; self.file(canonical, b"synthetic encrypted original state")
        image = repo / "synthetic-scanner-object"
        self.file(image, b"synthetic image never executed"); image.chmod(0o400)
        role = {"sha256": P.digest(image.read_bytes()), "bytes": image.stat().st_size}
        provenance = {"schema": "cec-nsr-qualified-build-v1", "role_producers": {"auxiliary": {"nsr_privacy": role}}}
        provenance_pin = self.file(repo / "provenance.json", P.encoded(provenance))
        binding = {"schema": "cec-nsr-recovery-binding-v1", "original_manifest_sha256": P.digest(P.read_bytes(run_root / "manifest.json")),
            "adapter_source_sha256": source_manifest["scripts/cec-nsr-recovery.py"], "runtime_provenance_sha256": provenance_pin["sha256"],
            "helper_build": "b" * 64, "helper_sha256": "c" * 64}
        binding_pin = self.file(cont / "binding.json", P.encoded(binding))
        capture = {"height": 7, "rows": [{"operator": f"n{index}", "directory": str(cont / "final" / f"n{index}")} for index in range(9)]}
        result = copy.deepcopy(self.result); result["stages"]["final-capture"] = capture
        result_pin = self.file(cont / "continuation-result.json", P.encoded(result))
        capture_pin = self.file(cont / "final-capture.json", P.encoded(capture))
        original = P.directory(evidence / "original-public-candidate")
        originals = {name: self.file(original / name, b'{"synthetic":true}') for name in P.FOUR}
        requests = P.directory(evidence / "requests")
        self.file(requests / "request.json", b'{"address":"synthetic-address","amount":40}')
        plan = {"schema": "cec-nsr-r4-privacy-input-v1", "run_directory": str(run_root),
            "continuation_directory": str(cont), "output_directory": str(cont / "privacy"),
            "original_manifest_sha256": binding["original_manifest_sha256"], "source_manifest": source_manifest,
            "auxiliary_build": "a" * 64, "runtime_provenance": provenance_pin, "binding": binding_pin,
            "continuation_result": result_pin, "final_capture": capture_pin, "original_candidates": originals,
            "request_directory": str(requests), "surfaces": surfaces, "scanner_seconds": 60}
        plan_path = repo / "privacy-input.json"; P.write(plan_path, plan)
        trace = []
        self.mock_trace = trace
        class Run:
            def __init__(self, path):
                self.path = path; self.manifest_hash = binding["original_manifest_sha256"]
                self.manifest = {"validators": [{"operator_id": f"n{index}"} for index in range(9)]}
            @contextlib.contextmanager
            def continuation(self):
                trace.append("lease")
                yield
        class FakeExporter(Exporter):
            @staticmethod
            def history_snapshot(run, require_stopped):
                require_stopped(); trace.append("canonical_snapshot")
                return {"files": [Exporter.file_record(canonical)]}
            @staticmethod
            def verify_unchanged(run, before, require_stopped):
                trace.append("canonical_after")
                if FakeExporter.history_snapshot(run, require_stopped) != before:
                    raise P.Refused("synthetic_canonical_change")
                return {"status": "PASS"}
            @staticmethod
            def prepare_scan(run, verified, candidate, output, *, requests_directory, require_stopped):
                require_stopped(); trace.append("prepare_scan")
                if {path.name for path in candidate.iterdir()} != P.FOUR:
                    raise AssertionError("Canonical producer census changed")
                values_path = output / "privacy-values.json"
                values = [str(wallet), "synthetic-address", "synthetic-secret-key-" + "A" * 40]
                if fault != "profile": values.append(str(run.path))
                P.write(values_path, {"values": sorted(values)})
                job = {"schema": "cec-nsr-privacy-plan-v1", "run_directory": str(run.path),
                    "history_directory": str(cont / "final/n0"), "history_height": verified["height"],
                    "candidate_directory": str(candidate), "output_file": str(output / "privacy-result.json"),
                    "private_values_file": str(values_path), "expected_wallet_count": 1, "smoke": False,
                    "wallets": [{"wallet_dir": str(wallet), "keyring_dir": str(keyring)}]}
                job_path = output / "privacy-plan.json"; P.write(job_path, job)
                return {"plan_path": str(job_path), "values_path": str(values_path),
                    "snapshot": FakeExporter.history_snapshot(run, require_stopped), "required_nofile": 65}
        class Store:
            def __init__(self, create):
                if create is not False: raise AssertionError("Store mutation")
            def select(self, build):
                if build == "a" * 64:
                    return build, {"roles": {"nsr_privacy": role}, "provenance": {"source_manifest": source_manifest}}
                return build, {"roles": {"nsr_recovery": {"sha256": "c" * 64}},
                    "provenance": {"qualification": {"status": "PASS"}, "source_manifest": source_manifest}}
            def verify(self, sha256, byte_count):
                if sha256 != role["sha256"] or byte_count != role["bytes"]: raise AssertionError("Wrong role pin")
                return image
        test = self
        class Commands:
            def __init__(self, path, repository):
                P.directory(path); self.active = []
            def run(self, label, argv, seconds):
                trace.append("scanner")
                trace.append(label)
                test.assertIn(label, {"recovery-privacy-raw-local", "recovery-privacy-public-summary"}); test.assertEqual(len(argv), 2)
                test.assertEqual(argv[0], str(image)); test.assertGreater(seconds, 0); test.assertLessEqual(seconds, 60)
                job = P.decode(P.read_bytes(argv[1]))
                test.assertEqual(job["schema"], "cec-nsr-privacy-plan-v1")
                test.assertEqual(job["wallets"], [{"wallet_dir": str(wallet), "keyring_dir": str(keyring)}])
                values = P.decode(P.read_bytes(job["private_values_file"]))
                test.assertIn("AGE-SECRET-KEY-1" + "A" * 59, values["values"])
                if fault == "sigterm" or fault == "sigterm-public" and label == "recovery-privacy-public-summary":
                    self.active.append("synthetic owned scanner")
                    signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
                is_public = label == "recovery-privacy-public-summary"
                if is_public: test.assertIn(str(run_root), values["values"])
                else: test.assertNotIn(str(run_root), values["values"])
                test.assertIn(str(wallet), values["values"])
                test.assertIn("synthetic-secret-key-" + "A" * 40, values["values"])
                if fault == "public-root" and is_public:
                    # Synthetic public root leak must fail full-profile matcher;
                    # it is never accepted under the local context permission.
                    path = Path(job["candidate_directory"])/"continuation-summary.json"
                    path.write_bytes(str(run_root).encode())
                if fault == "scanner" or fault == "public" and is_public:
                    return {"exit_code": 1, "timed_out": False}
                def encoded_patterns(value):
                    raw = value.encode(); patterns = [raw]
                    if len(raw) >= 32:
                        import base64
                        patterns += [raw.hex().encode(), raw.hex().upper().encode(), base64.b64encode(raw),
                                     json.dumps(list(raw), separators=(",", ":")).encode()]
                    return patterns
                candidates = list(Path(job["candidate_directory"]).iterdir())
                if any(pattern in path.read_bytes() for path in candidates for value in values["values"]
                       for pattern in encoded_patterns(value)):
                    return {"exit_code": 1, "timed_out": False}
                files = [{"file": path.name, **{key: value for key, value in Exporter.file_record(path).items() if key != "identity"}}
                    for path in sorted(Path(job["candidate_directory"]).iterdir())]
                P.write(job["output_file"], {"schema": "cec-nsr-privacy-result-v1", "status": "PASS",
                    "candidate_files": files, "wallet_count": 1, "history_height": 7,
                    "private_histories_unchanged": True, "positive_scan_material_probe_count": 100 + P.supplementary_pattern_count(values),
                    "pattern_count": 100 + P.supplementary_pattern_count(values),
                    "extra_private_value_count": len(values["values"]), "scanned_files": len(files),
                    "scanned_bytes": sum(x["bytes"] for x in files),
                    **{field: (2 if fault == "counts" and is_public else 1) for field in P.GENUINE_COUNT_FIELDS}})
                if fault == "public-extra" and is_public:
                    P.write_bytes(Path(job["candidate_directory"])/"unexpected.txt", b"synthetic unexpected public row")
                if fault == "raw-values" and is_public:
                    (Path(job["private_values_file"]).parent/"raw-local-private-values.json").write_bytes(P.encoded({"values": ["changed"]}))
                if fault == "plan" and is_public:
                    Path(argv[1]).write_bytes(P.encoded({"changed": True}))
                if fault == "extra": (backup / "restored-wallet/wallet.age").write_bytes(b"injected change")
                if fault == "canonical": canonical.write_bytes(b"injected canonical change")
                if fault == "values" and is_public:
                    Path(job["private_values_file"]).write_bytes(P.encoded({"values": ["changed"]}))
                return {"exit_code": 0, "timed_out": False}
            def finish(self, handle, timed_out=False):
                test.assertTrue(timed_out)
                test.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
                test.assertEqual(signal.getsignal(signal.SIGINT), signal.SIG_IGN)
                trace.append("scanner_settled"); self.active.remove(handle)
        recovery = types.SimpleNamespace(continuation_run_type=lambda _: Run,
            validate_run=lambda *_: trace.append("validate_stopped"), stopped=lambda _: None,
            HELPER_SOURCES=(), source_match=lambda *_: None)
        modules = {"cec-nsr-recovery.py": recovery, "cec-nsr-export.py": FakeExporter,
            "cec-nsr.py": types.SimpleNamespace(Commands=Commands), "cec-lab": object(),
            "cec_artifacts.py": types.SimpleNamespace(Store=Store)}
        original_read = P.read_bytes
        result_changed = [False]
        def controlled_read(path, maximum=P.FILE_LIMIT):
            raw = original_read(path, maximum)
            if fault == "result" and Path(path).name == "public-summary-scan-result.json" and not result_changed[0]:
                result_changed[0] = True
                Path(path).write_bytes(P.encoded({"status": "altered after initial verified read"}))
            return raw
        with patch.object(P, "read_bytes", side_effect=controlled_read), \
                patch.object(P, "__file__", str(repo / "scripts/cec-nsr-recovery-privacy.py")), \
                patch.object(P, "load", side_effect=lambda path, _: modules[path.name]), patch.dict(os.environ), P.cancellation_scope():
            record = P.worker(repo, plan_path)
        return record, trace, cont

    def test_mocked_worker_preserves_scanner_schema_roster_and_partial_not_run(self):
        record, trace, cont = self.mocked_worker()
        self.assertLess(trace.index("prepare_scan"), trace.index("scanner"))
        self.assertLess(trace.index("scanner"), trace.index("canonical_after"))
        self.assertEqual(record["strict_candidate_status"], "PASS")
        self.assertEqual(record["status"], "SCOPED_R4_PRIVACY_CAPTURED_ROOT_REVIEW_PENDING")
        self.assertEqual(record["privacy_status"], "NOT_RUN")
        self.assertEqual(record["routine_output_secret_pattern_coverage"], "NOT_RUN")
        self.assertTrue(record["additional_history_unchanged"])
        self.assertEqual([row["file"] for row in record["allowlisted_public_candidate_files"]], ["continuation-summary.json"])
        self.assertEqual(P.decode(P.read_bytes(cont / "continuation-result.json"))["privacy_status"], "NOT_RUN")

    def test_mocked_scanner_failure_is_retained_and_never_derivative_pass(self):
        record, trace, _ = self.mocked_worker("scanner")
        self.assertIn("canonical_after", trace)
        self.assertEqual(record["status"], "FAIL_RETAINED")
        self.assertEqual(record["privacy_status"], "FAIL")
        self.assertEqual(record["strict_candidate_status"], "FAIL")

    def test_mocked_additional_state_change_refuses_any_result_promotion(self):
        with self.assertRaisesRegex(P.Refused, "ADDITIONAL_HISTORY_CHANGED"):
            self.mocked_worker("extra")
        self.assertFalse((self.root / "repo/.local/run/evidence/continuation/privacy/result.json").exists())

    def test_mocked_sigterm_settles_scanner_then_checks_histories_and_restores_handlers(self):
        previous = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
        record, trace, _ = self.mocked_worker("sigterm")
        self.assertLess(trace.index("scanner_settled"), trace.index("canonical_after"))
        self.assertEqual(record["status"], "FAIL_RETAINED")
        self.assertEqual(record["failure_code"], "R4_PRIVACY_INTERRUPTED")
        self.assertEqual(record["strict_candidate_status"], "FAIL")
        self.assertTrue(record["additional_history_unchanged"])
        self.assertEqual({number: signal.getsignal(number) for number in previous}, previous)

    def test_local_profile_excludes_exact_root_only_preserves_walletpaths_keys_encodings(self):
        root = str(self.root)
        secret = "synthetic-secret-key-" + "A" * 40
        paths = [str(self.root / "wallets/w0"), str(self.root / "keyrings/w0"),
                 str(self.root / "backup/restored-keyring"), "synthetic-private-address", secret]
        full = {"values": sorted([root] + paths)}
        before = P.encoded(full)
        local = P.local_diagnostic_values(self.root, full)
        self.assertEqual(local, {"values": sorted(paths)})
        self.assertEqual(P.encoded(full), before)
        self.assertEqual(P.supplementary_pattern_count(full)-P.supplementary_pattern_count(local),
                         5 if len(root.encode()) >= 32 else 1)
        for wrong in [{"values": sorted(paths)}, {"values": sorted([root, root] + paths)},
                      {"values": sorted([root] + paths), "ignored": []}]:
            with self.assertRaises(P.Refused): P.local_diagnostic_values(self.root, wrong)

    def test_mocked_both_jobs_bind_independent_counts_full_publicvalues_shared_budget(self):
        record, trace, cont = self.mocked_worker()
        self.assertEqual([x["name"] for x in record["scan_profiles"]], ["raw-local", "public-summary"])
        self.assertEqual([x["status"] for x in record["scan_profiles"]], ["PASS", "PASS"])
        self.assertEqual([x["expected_candidate_count"] for x in record["scan_profiles"]], [1, 1])
        self.assertNotEqual(record["scan_profiles"][0]["values_sha256"], record["scan_profiles"][1]["values_sha256"])
        self.assertLess(trace.index("recovery-privacy-raw-local"), trace.index("recovery-privacy-public-summary"))
        self.assertLess(trace.index("recovery-privacy-public-summary"), trace.index("canonical_after"))
        self.assertEqual(record["local_operational_context"]["excluded_extra_value_count"], 1)
        self.assertEqual(record["local_operational_context"]["portable_public_context_exclusion_count"], 0)
        self.assertEqual(record["scanner_deadline_scope"], "ONE_SHARED_MONOTONIC_DEADLINE_BOTH_JOBS")
        self.assertEqual(record["input_surface_counts"], {"total": 2, "raw_diagnostics": 1, "routine_field_reviews": 1})
        self.assertEqual([x["genuine_wallet_derived_positive_probe_count"] for x in record["scan_profiles"]], [100, 100])

    def test_public_job_failure_cannot_promote_first_local_success(self):
        record, trace, _ = self.mocked_worker("public")
        self.assertEqual([x["status"] for x in record["scan_profiles"]], ["PASS", "FAIL_RETAINED"])
        self.assertEqual(record["status"], "FAIL_RETAINED")
        self.assertEqual(record["privacy_status"], "FAIL")
        self.assertIn("canonical_after", trace)

    def test_failed_first_job_keeps_public_not_run(self):
        record, _, _ = self.mocked_worker("scanner")
        self.assertEqual([x["status"] for x in record["scan_profiles"]], ["FAIL_RETAINED", "NOT_RUN"])

    def test_public_root_canary_in_summary_never_allowed_by_local_profile(self):
        with self.assertRaisesRegex(P.Refused, "PUBLIC_SUMMARY_CHANGED"):
            self.mocked_worker("public-root")
        self.assertFalse((self.root / "repo/.local/run/evidence/continuation/privacy/result.json").exists())

    def test_changed_full_values_result_or_canonical_history_refuses_promotion(self):
        for fault, code in [("values", "VALUES_CHANGED"), ("result", "RESULT_CHANGED"),
                            ("canonical", "synthetic_canonical_change"), ("raw-values", "VALUES_CHANGED"),
                            ("plan", "PLAN_CHANGED"), ("public-extra", "PUBLIC_SUMMARY_CHANGED")]:
            with self.subTest(fault=fault):
                # Each complete synthetic worker needs its own fresh owner-only tree.
                with tempfile.TemporaryDirectory() as name:
                    previous = self.root; self.root = Path(name).resolve(); self.root.chmod(0o700)
                    try:
                        with self.assertRaisesRegex(P.Refused, code): self.mocked_worker(fault)
                        self.assertFalse((self.root / "repo/.local/run/evidence/continuation/privacy/result.json").exists())
                    finally: self.root = previous

    def test_raw_local_key_or_private_wallet_path_canary_still_fails(self):
        for fault in ["raw-key", "raw-walletpath"]:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as name:
                previous = self.root; self.root = Path(name).resolve(); self.root.chmod(0o700)
                try:
                    record, trace, _ = self.mocked_worker(fault)
                    self.assertEqual(record["status"], "FAIL_RETAINED")
                    self.assertEqual(record["scan_profiles"][0]["status"], "FAIL_RETAINED")
                    self.assertEqual(record["scan_profiles"][1]["status"], "NOT_RUN")
                    self.assertIn("canonical_after", trace)
                finally: self.root = previous

    def test_genuine_counts_mismatch_never_promotes_two_passing_profile_jobs(self):
        record, _, _ = self.mocked_worker("counts")
        self.assertEqual(record["status"], "FAIL_RETAINED")
        self.assertEqual(record["strict_candidate_status"], "FAIL")
        self.assertEqual(record["privacy_status"], "FAIL")

    def test_shared_phase_deadline_refuses_second_job_instead_of_new7200_budget(self):
        with patch.object(P.time, "monotonic", side_effect=[100.0, 101.0, 200.0]):
            record, trace, _ = self.mocked_worker()
        self.assertEqual(record["status"], "FAIL_RETAINED")
        self.assertEqual(trace.count("scanner"), 1)
        self.assertEqual([x["status"] for x in record["scan_profiles"]], ["PASS", "FAIL_RETAINED"])
        self.assertIn("canonical_after", trace)

    def test_second_job_cancellation_settles_before_complete_fingerprints(self):
        record, trace, _ = self.mocked_worker("sigterm-public")
        self.assertEqual(record["status"], "FAIL_RETAINED")
        self.assertEqual(record["failure_code"], "R4_PRIVACY_INTERRUPTED")
        self.assertEqual([x["status"] for x in record["scan_profiles"]], ["PASS", "FAIL_RETAINED"])
        self.assertLess(trace.index("scanner_settled"), trace.index("canonical_after"))

    def test_profile_refusal_checks_full_stopped_history_without_starting_scanner(self):
        with self.assertRaisesRegex(P.Refused, "EXACT_LOCAL_CONTEXT"):
            self.mocked_worker("profile")
        self.assertIn("canonical_after", self.mock_trace)
        self.assertNotIn("scanner", self.mock_trace)
        self.assertFalse((self.root / "repo/.local/run/evidence/continuation/privacy/result.json").exists())


if __name__ == "__main__":
    unittest.main()
