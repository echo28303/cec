#!/usr/bin/env python3
"""Focused issuer publication and restart guards with real Ed25519 keys."""

import importlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


service = importlib.import_module("wallet-installed-services")


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        for name in ("issuer", "admission", "public-retained", "public-retained/history", "w", "w/q", "q"):
            (self.root / name).mkdir(mode=0o700)
        self.issuer = service.issuer_init(self.root)
        self.key = self.root / "issuer/key.pem"
        self.selected = {"clock_seconds": 2000, "funded_until": 3800}
        self.selection = "ab" * 32
        self.args = SimpleNamespace(selection_sha256=self.selection)
        self.reader = {"path": "/immutable/installed-reader", "sha256_hex": "e0" * 32}
        names = ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex")
        self.permit = {name: f"{index:02x}" * 32 for index, name in enumerate(names, 1)}
        self.permit["pndr_binding"] = {"owners": [{"owner_key_hex": key} for key in (
            "50" * 32, self.issuer, "52" * 32)]}
        self.original = b"".join(bytes.fromhex(self.permit[key]) for key in names) + bytes([5]) * 32
        self.recipient = b"age1" + b"a" * 58
        self.setup = (bytes.fromhex(self.selection) + bytes([6]) * 32 + service.digest(self.original)
                      + bytes([7]) * 32 + bytes([8]) * 32)
        for name, raw in (("w/q/setup-admission", self.setup), ("w/q/original", self.original),
                          ("w/q/setup-authority-recipient", self.recipient),
                          ("q/sender-original", b"PNDRS17RK\x01" + bytes(256))):
            service.publish(self.root / name, raw)
        projected = b"PNDRW09EV1synthetic-private-projection"
        sealed = service.CAPSULE_HEADER + b"sealed-ciphertext-placeholder"
        facts = {"schema": service.FUNDING_SCHEMA, "original_sha256": service.digest(self.original).hex(),
                 "enrollment_sha256": "01" * 32, "service_kit_sha256": "02" * 32,
                 "receiver_evidence_sha256": service.digest(projected).hex(),
                 "origin": self.selected["clock_seconds"], "funded_until": 604800, "prepaid": [10, 10]}
        for target, mocked in (("history_config", lambda *_: {"independent_history": True}),
                               ("runtime_config", lambda *_: {"scoped_runtime": True}),
                               ("evidence_projection", lambda *_: (projected, facts)),
                               ("seal_evidence", lambda *_: sealed)):
            patcher = patch.object(service, target, mocked)
            patcher.start()
            self.addCleanup(patcher.stop)
        time = patch.object(service.time, "time", lambda: 2010)
        time.start()
        self.addCleanup(time.stop)

    def admit(self):
        # A fresh issuer invocation loads the bootstrap permit anew.
        permit = service.decode(service.encode(self.permit))
        return service.admit(self.root, self.args, self.selected, permit, self.key, {},
                             {"verifier": self.reader}, self.reader)

    def test_signed_bundle_recovers_exactly_after_projection_interrupt(self):
        with patch.object(service, "project_bundle", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.admit()
        ledger = self.root / "issuer/enrollment"
        self.assertTrue((ledger / "signature").is_file())
        self.assertFalse((self.root / "admission/signature").exists())
        with patch.object(service, "signature", wraps=service.signature) as sign:
            result = self.admit()
            self.assertEqual(len(result), 64)
            self.assertTrue(all(call.args[2:] for call in sign.mock_calls))
        self.assertEqual(self.admit(), result)
        for filename in service.ADMISSION_FILES:
            self.assertEqual((ledger / filename).read_bytes(), (self.root / "admission" / filename).read_bytes())
        self.assertTrue((ledger / service.EVIDENCE_FILE).read_bytes().startswith(service.CAPSULE_HEADER))
        public_facts = service.decode((ledger / service.FUNDING_FILE).read_bytes())
        self.assertEqual(public_facts["wrapping_recipient"], self.recipient.decode())
        self.assertFalse((ledger / "original-recovery-kit").exists())
        self.assertFalse(any(path.name.startswith(".enrollment-") for path in ledger.parent.iterdir()))

    def test_incomplete_changed_and_crossed_records_refuse(self):
        stage = self.root / "w/q/setup-admission"
        stage.unlink()
        with self.assertRaises(FileNotFoundError):
            self.admit()
        self.assertFalse((self.root / "admission/signature").exists())
        service.publish(stage, bytes([12]) * 32 + self.setup[32:])
        with self.assertRaisesRegex(service.Refused, "CROSSED_OR_INCOMPLETE_SETUP_HANDOFF"):
            self.admit()
        stage.unlink()
        service.publish(stage, self.setup)
        self.admit()
        recipient_file = self.root / "w/q/setup-authority-recipient"
        service.publish(recipient_file, b"age1" + b"b" * 58, replace=True)
        with self.assertRaisesRegex(service.Refused, "CONFLICTING_NATIVE_RECIPIENT"):
            self.admit()
        service.publish(recipient_file, self.recipient, replace=True)
        stage.unlink()
        service.publish(stage, self.setup[:32] + bytes([13]) * 32 + self.setup[64:])
        with self.assertRaisesRegex(service.Refused, "CONFLICTING_OWNER_OR_ORIGINAL"):
            self.admit()
        choice = self.root / "issuer/enrollment" / service.READER_FILE
        value = service.decode(choice.read_bytes())
        value["signature_hex"] = "03" * 64
        service.publish(choice, service.encode(value), replace=True)
        with self.assertRaises(subprocess.CalledProcessError):
            service.admitted_bundle(self.root, self.args, self.key, self.reader)

    def test_independent_issuer_and_instance_precede_enrollment(self):
        descriptor = service.encode({"schema": service.INSTALLATION_SCHEMA, "instance_id_hex": "ac" * 32,
                                     "admission_public_key": self.issuer})
        service.publish(self.root / "public-retained/installation.json", descriptor)
        wrong = SimpleNamespace(selection_sha256=service.digest(descriptor).hex(),
                                instance_id="ba" * 32, issuer_public_key=self.issuer)
        with self.assertRaisesRegex(service.Refused, "INDEPENDENT_ISSUER_OR_INSTANCE_MISMATCH"):
            service.trusted_selection(self.root, wrong)
        wrong.instance_id, wrong.issuer_public_key = "ac" * 32, "bf" * 32
        with self.assertRaisesRegex(service.Refused, "INDEPENDENT_ISSUER_OR_INSTANCE_MISMATCH"):
            service.trusted_selection(self.root, wrong)
        fresh_process = subprocess.check_output([sys.executable, "-B", "-c", """
import importlib
from pathlib import Path
import sys
worker = importlib.import_module('wallet-installed-services')
print(worker.issuer_init(Path(sys.argv[1])))
""", str(self.root)], cwd=Path(__file__).resolve().parent, text=True)
        self.assertEqual(fresh_process.strip(), self.issuer)
        self.assertFalse(os.path.lexists(self.root / "admission/signature"))


class AtomicPublicationTests(unittest.TestCase):
    def test_abrupt_exit_during_publish_has_exact_retry(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            bundle = {"sidecar": b"selected bytes", "signature": b"complete proof"}
            for target, boundary in (("signature", "after"), ("enrollment", "before"),
                                     ("successor", "after")):
                stop = subprocess.run([sys.executable, "-B", "-c", """
import importlib
import os
from pathlib import Path
import sys
issuer = importlib.import_module('wallet-installed-services')
path, target, boundary = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
original = issuer.rename_noreplace
def cut(directory, source, name):
    is_selected_cut = name == target and (target != 'signature' or source.startswith('.new-'))
    if is_selected_cut and boundary == 'before':
        os._exit(71)
    original(directory, source, name)
    if is_selected_cut:
        os._exit(71)
issuer.rename_noreplace = cut
if target == 'signature':
    issuer.publish(path / target, b'complete proof')
else:
    issuer.store_bundle(path / target, {'sidecar': b'selected bytes', 'signature': b'complete proof'})
""", str(root), target, boundary], cwd=Path(__file__).resolve().parent, check=False)
                self.assertEqual(stop.returncode, 71)
                path = root / target
                if target == "signature":
                    self.assertEqual(path.stat().st_nlink, 1)
                    service.retain(path, b"complete proof")
                    self.assertEqual(service.owner_file(path), b"complete proof")
                elif boundary == "before":
                    self.assertFalse(path.exists())
                    self.assertTrue(any(item.name.startswith(".enrollment-") for item in root.iterdir()))
                    service.store_bundle(path, bundle)
                    self.assertEqual(service.read_bundle(path, bundle), bundle)
                else:
                    self.assertEqual(service.read_bundle(path, bundle), bundle)
                    with self.assertRaises(FileExistsError):
                        service.store_bundle(path, {"other": b"must not replace"})
                    self.assertEqual(service.read_bundle(path, bundle), bundle)


class ProviderProjectionTests(unittest.TestCase):
    def test_funding_evidence_matches_staged_original_and_current_provider_records(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for path in ("w", "w/q", "q"):
                (root / path).mkdir(mode=0o700)
            original = bytes([5]) * 160
            evidence = b"PNDRW09EV1example-private-projection"
            records = {
                "w/q/original": original,
                "q/enrollment": b"provider enrollment",
                "q/original-recovery-kit": b"provider kit",
                "q/receiver-endpoint-evidence-v1": evidence,
                "q/sender-original": b"PNDRS17RK\x01" + bytes(256),
            }
            for name, value in records.items():
                service.publish(root / name, value)
            facts = {
                "schema": service.FUNDING_SCHEMA, "original_sha256": service.digest(original).hex(),
                "enrollment_sha256": service.digest(records["q/enrollment"]).hex(),
                "service_kit_sha256": service.digest(records["q/original-recovery-kit"]).hex(),
                "receiver_evidence_sha256": service.digest(evidence).hex(),
                "origin": 2000, "funded_until": 600000, "prepaid": [10, 10],
            }
            with (patch.object(service, "worker", return_value=Path("/exact/provider-reader")),
                  patch.object(service.subprocess, "run", return_value=SimpleNamespace(stdout=service.encode(facts)))):
                self.assertEqual(service.evidence_projection(root, {}), (evidence, facts))
                for name in ("w/q/original", "q/enrollment", "q/original-recovery-kit"):
                    selected = records[name]
                    service.publish(root / name, b"x" * len(selected), replace=True)
                    with self.assertRaisesRegex(service.Refused, "RECEIVER_FUNDING_EVIDENCE_CHANGED"):
                        service.evidence_projection(root, {})
                    service.publish(root / name, selected, replace=True)

    def test_projection_reuses_exact_sockets_and_excludes_provider_storage(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for path in ("w", "w/p", "w/r", "public-view", "public-view/w", "provider-view",
                         "provider-view/q", "q", "q/routes", "q/sa", "q/sb", "q/ra", "q/rb"):
                (root / path).mkdir(mode=0o700)
            for role in ("p", "r"):
                cipher = role.encode()
                service.publish(root / "w" / role / "receive-key.cipher", cipher)
                route = root / "q/routes" / service.digest(cipher).hex()
                route.mkdir(mode=0o700)
                service.publish(route / "enrollment", b"test route")
            for name in service.SERVICES:
                service.publish(root / "q" / name, name.encode())
            service.publish(root / "q/sa/seed", b"provider-only fake key")
            service.publish(root / "q/sa/config", b"provider-only fake config")
            service.publish(root / "q/original-recovery-kit", b"provider-only fake kit")
            sockets = []
            try:
                for name in service.SOCKETS:
                    endpoint = socket.socket(socket.AF_UNIX)
                    sockets.append(endpoint)
                    endpoint.bind(str(root / "q" / name))
                    (root / "q" / name).chmod(0o600)
                linked = {}
                service.project_provider(root, linked)
                self.assertEqual(len(linked), len(service.SOCKETS))
                for name in service.SOCKETS:
                    self.assertEqual(linked[root / "provider-view/q" / name],
                                     service.socket_identity(root / "q" / name))
                self.assertFalse((root / "provider-view/q/sa/seed").exists())
                self.assertFalse((root / "provider-view/q/sa/config").exists())
                self.assertFalse((root / "provider-view/q/original-recovery-kit").exists())
                self.assertFalse((root / "public-view/w/q").exists())
                with self.assertRaises(FileExistsError):
                    service.project_provider(root, {})
                service.publish(root / "provider-view/q/sa/config", b"leftover capability fixture")
                with self.assertRaisesRegex(service.Refused, "UNSAFE_RETAINED_PROVIDER_PROJECTION"):
                    service.project_provider(root, {})
            finally:
                for endpoint in sockets:
                    endpoint.close()


if __name__ == "__main__":
    unittest.main()
