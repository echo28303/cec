"""Synthetic adapter regressions; no lab initializer, native service or key use."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import cec_host_validator as host


def encoded(value):
    return json.dumps(value, sort_keys=True).encode()


class Fixture:
    def __init__(self, root):
        self.root = root
        self.manifest = {"validators": [], "immutable_files_sha256": {}, "binaries": {},
                         "native_signing_guard_version": 1, "guarded_engine": {},
                         "pndr_local_authorization": "pndr-local-authorization.json"}
        self.configs = []
        self.state = {"height": 4, "private_journal": {"bytes": 128, "sha256": "synthetic"}}
        self.preflights = 0
        self.write("engine-genesis.json", b"{}")
        self.write("pndr-local-authorization.json", b"{}")
        for name in ("crypto-profile.json", "crypto-lock.json", "verification-key.bin", "Cargo.lock"):
            self.write("profile/" + name, name.encode())
        for name in ("node", "engine_guard", "helper"):
            path = self.write("bin/" + name, name.encode())
            self.manifest["binaries"][name] = {"file": str(path.relative_to(root)),
                                                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        generated = []
        for i in range(4):
            own = f"v{i:03}"
            base = root / "validators" / own
            base.mkdir(parents=True, mode=0o700)
            os.chmod(base, 0o700)
            for directory in ("cec-data", "identity", "comet-home/data", "native-guard"):
                path = base / directory
                path.mkdir(parents=True, mode=0o700)
                os.chmod(path, 0o700)
            native = {"priv_key": {"value": base64.b64encode(bytes([i+1])*64).decode()}}
            self.write(f"validators/{own}/comet-home/config/priv_validator_key.json", encoded(native), private=True)
            native_transport = {"priv_key": {"value": base64.b64encode(bytes([i+30])*64).decode()}}
            self.write(f"validators/{own}/comet-home/config/node_key.json", encoded(native_transport), private=True)
            self.write(f"validators/{own}/comet-home/config/genesis.json", b"{}")
            self.write(f"validators/{own}/comet-home/config/config.toml",
                       f'[p2p]\nladdr = "tcp://127.0.0.1:{42003+i*5}"\n'.encode())
            self.write(f"validators/{own}/transport-key.bin", b"\x08\x01\x12\x40" + bytes([i+10])*64, private=True, pin=False)
            self.write(f"validators/{own}/metrics-token", b"a"*64, private=True, pin=False)
            self.write(f"validators/{own}/identity/cec-signing-key.bin", bytes([i+20])*32, private=True, pin=False)
            config = {"database": str(base / "cec-data"), "identity": str(base / "identity"),
                      "transport_key": str(base / "transport-key.bin"), "metrics_token": str(base / "metrics-token"),
                      "engine_genesis": str(root / "engine-genesis.json"), "native_observer": str(root / "bin/helper"),
                      "profile_dir": str(root / "profile"), "anchor_sync": {"guard_directory": str(base / "native-guard")},
                      "pndr_local_authorization": str(root / "pndr-local-authorization.json"),
                      "api_address": f"127.0.0.1:{42000+i*5}", "abci_address": f"127.0.0.1:{42001+i*5}",
                      "engine_rpc": f"127.0.0.1:{42002+i*5}",
                      "routes": [{"peer_id": f"peer-{i}", "address": f"/ip4/127.0.0.1/tcp/{42004+i*5}"}]}
            self.configs.append(config)
            self.write(f"validators/{own}/node.json", encoded(config))
            self.manifest["validators"].append({"operator_id": own, "node_config": f"validators/{own}/node.json",
                                                "engine_home": f"validators/{own}/comet-home"})
            generated.append({"operator_id": own, "libp2p_peer_id": f"peer-{i}"})
        self.write("generated-public.json", encoded({"validators": generated}))
        self.write("native-signing-guards/v000.json", encoded({"engine_may_have_signed": False,
                   "event": "observed_owned_host_stop", "state": self.state}), private=True, pin=False)
        self.commit_manifest()
        fixture = self

        class Run:
            def __init__(self, path):
                self.path = path
                self.manifest = copy.deepcopy(fixture.manifest)
                self.manifest_hash = fixture.digest(path / "manifest.json")

            def binary(self, name):
                return str(self.path / self.manifest["binaries"][name]["file"])

            def binary_sha256(self, name):
                return self.manifest["binaries"][name]["sha256"]

            def guard_path(self, operator):
                return self.path / "native-signing-guards" / (operator["operator_id"] + ".json")

            def native_preflight(self, operator):
                previous = json.loads(self.guard_path(operator).read_bytes())
                host.need(previous["engine_may_have_signed"] or previous["state"] == fixture.state,
                          "NATIVE_STOPPED_STATE_CHANGED")
                return copy.deepcopy(fixture.state)

            def require_reference_signing(self):
                fixture.preflights += 1

            def save_native_guard(self, operator, state, active, event):
                self.guard_path(operator).write_bytes(encoded({"engine_may_have_signed": active,
                                                              "event": event, "state": state}))

            def launch_arguments(self, operator, kind):
                return [self.binary("node" if kind == "node" else "engine_guard"),
                        "--config" if kind == "node" else "start"]

        self.lab = types.SimpleNamespace(Run=Run, read_json=lambda path: json.loads(path.read_bytes()),
                                         digest=self.digest, PROFILE_FILES=("crypto-profile.json", "crypto-lock.json",
                                                                          "verification-key.bin", "Cargo.lock"))

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def write(self, relative, value, *, private=False, pin=True):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.exists():
            path.chmod(0o600)
        path.write_bytes(value)
        path.chmod(0o600 if private else 0o400)
        if pin:
            self.manifest["immutable_files_sha256"][relative] = self.digest(path)
        return path

    def commit_manifest(self):
        path = self.write("manifest.json", encoded(self.manifest), pin=False)
        self.pin = self.digest(path)

    def adapter(self):
        return host.Validator(self.root, 0, self.pin, lab=self.lab)


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fixture = Fixture(Path(self.temporary.name))

    def test_exact_run_pin_and_operator_are_required(self):
        with self.assertRaises(host.Refused):
            host.Validator(self.fixture.root, 0, "0"*64, lab=self.fixture.lab)
        for index in (-1, 4, True):
            with self.assertRaises(host.Refused):
                host.Validator(self.fixture.root, index, self.fixture.pin, lab=self.fixture.lab)

    def test_selected_runtime_is_explicitly_forwarded_and_mount_uses_effective_pin(self):
        selected = self.fixture.root / 'selected-node'
        selected.write_bytes(b'public synthetic upgraded node; never executed')
        sha256 = self.fixture.digest(selected)
        real_run = self.fixture.lab.Run
        def construct(path, **kwargs):
            self.assertEqual(kwargs, {'runtime_selection': self.fixture.root / 'selection.json',
                                      'runtime_selection_sha256': '12' * 32})
            run = real_run(path)
            original_binary = run.binary
            original_sha = run.binary_sha256
            run.binary = lambda role: str(selected) if role == 'node' else original_binary(role)
            run.binary_sha256 = lambda role: sha256 if role == 'node' else original_sha(role)
            return run
        self.fixture.lab.Run = construct
        adapter = host.Validator(self.fixture.root, 0, self.fixture.pin, lab=self.fixture.lab,
            runtime_selection=self.fixture.root / 'selection.json', runtime_selection_sha256='12' * 32)
        self.assertIn(str(selected), adapter.mounts()['readonly_files'])
        self.assertEqual(adapter.preflight_arguments()[0], str(selected))
        self.assertNotEqual(adapter.run.manifest['binaries']['node']['sha256'], sha256)

    def test_mounts_project_only_selected_private_group_and_exact_peer_configs(self):
        adapter = self.fixture.adapter()
        adapter.prepare_directories()
        mounts = adapter.mounts()
        self.assertEqual(mounts["inherited_fds"], [])
        self.assertEqual(len(mounts["writable_directories"]), 4)
        self.assertTrue(all("/validators/v000/" in p for p in mounts["writable_directories"]))
        self.assertFalse(any("wallet" in p for p in mounts["readonly_files"]))
        for index in range(1, 4):
            selected = [p for p in mounts["readonly_files"] if f"/validators/v{index:03}/" in p]
            self.assertEqual(selected, [str(self.fixture.root / f"validators/v{index:03}/comet-home/config/config.toml")])
        self.assertEqual(adapter.ports(), [42000, 42001, 42002, 42003, 42004])

    def test_config_cannot_redirect_storage_or_secret_input(self):
        for field in ("database", "identity", "transport_key", "metrics_token", "native_observer"):
            with self.subTest(field=field):
                fixture = self.fixture
                config = copy.deepcopy(fixture.configs[0])
                config[field] = str(fixture.root / "unrelated")
                fixture.write("validators/v000/node.json", encoded(config))
                fixture.commit_manifest()
                with self.assertRaisesRegex(host.Refused, "VALIDATOR_CONFIG_PATH"):
                    fixture.adapter()

    def test_missing_database_is_not_recreated(self):
        path = self.fixture.root / "validators/v000/cec-data"
        path.rmdir()
        with self.assertRaises(host.Refused):
            self.fixture.adapter().prepare_directories()
        self.assertFalse(path.exists())

    def test_private_hardlink_and_symlink_aliases_refuse(self):
        root = self.fixture.root / "validators/v000/cec-data"
        source = self.fixture.write("outside", b"fixture", private=True, pin=False)
        linked = root / "linked"
        os.link(source, linked)
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_PRIVATE_ALIAS"):
            self.fixture.adapter().prepare_directories()
        linked.unlink()
        linked.symlink_to(source)
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_PRIVATE_ALIAS"):
            self.fixture.adapter().prepare_directories()

    def test_native_secret_hardlink_refuses(self):
        source = self.fixture.root / "validators/v000/comet-home/config/priv_validator_key.json"
        os.link(source, self.fixture.root / "alias")
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_PRIVATE_INPUT"):
            self.fixture.adapter().mounts()

    def test_duplicate_cross_encoding_seeds_refuse(self):
        adapter = self.fixture.adapter()
        self.assertEqual(len(set(adapter.private_identity_fingerprints().values())), 4)
        key = self.fixture.root / "validators/v000/identity/cec-signing-key.bin"
        key.write_bytes(bytes([1])*32)
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_DUPLICATE_SIGNING_IDENTITY"):
            adapter.private_identity_fingerprints()

    def test_duplicate_native_transport_seed_refuses(self):
        native_transport = {"priv_key": {"value": base64.b64encode(bytes([1])*64).decode()}}
        self.fixture.write("validators/v000/comet-home/config/node_key.json",
                           encoded(native_transport), private=True)
        self.fixture.commit_manifest()
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_DUPLICATE_SIGNING_IDENTITY"):
            self.fixture.adapter().private_identity_fingerprints()

    def test_rejoin_uses_durable_stop_guard_across_adapter_instances(self):
        self.fixture.adapter().before_rejoin(scope_empty=lambda: True)
        self.assertEqual(self.fixture.preflights, 1)
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_REJOIN_REQUIRES_OBSERVED_STOP"):
            self.fixture.adapter().before_rejoin(scope_empty=lambda: True)

    def test_changed_retained_state_and_nonempty_scope_refuse_rejoin(self):
        self.fixture.state["height"] += 1
        with self.assertRaisesRegex(host.Refused, "NATIVE_STOPPED_STATE_CHANGED"):
            self.fixture.adapter().before_rejoin(scope_empty=lambda: True)
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_SCOPE_NOT_EMPTY"):
            self.fixture.adapter().before_start(scope_empty=lambda: False)

    def test_stop_requires_native_records_and_actual_empty_scope(self):
        adapter = self.fixture.adapter()
        records = [{"executable": adapter.run.binary(role)} for role in ("node", "engine_guard")]
        with mock.patch.object(host, "process_alive", return_value=True):
            with self.assertRaisesRegex(host.Refused, "VALIDATOR_STILL_RUNNING"):
                adapter.after_stopped(records, scope_empty=lambda: True)
        with mock.patch.object(host, "process_alive", return_value=False):
            with self.assertRaisesRegex(host.Refused, "VALIDATOR_SCOPE_NOT_EMPTY"):
                adapter.after_stopped(records, scope_empty=lambda: False)
            adapter.after_stopped(records, scope_empty=lambda: True)
        self.fixture.adapter().before_rejoin(scope_empty=lambda: True)

    def test_no_create_or_identity_in_public_status(self):
        adapter = self.fixture.adapter()
        for kind in ("node", "engine"):
            self.assertNotIn("--create", adapter.launch_arguments(kind))
        self.assertEqual(adapter.preflight_arguments()[-1], "--preflight")
        status = encoded(adapter.public_status())
        self.assertNotIn(str(self.fixture.root).encode(), status)
        self.assertNotIn(b"v000", status)

    def test_nonloopback_and_duplicate_ports_refuse(self):
        for value in ("0.0.0.0:1000", "127.0.0.1:0", "127.0.0.1:65536", "invalid"):
            with self.assertRaises(host.Refused):
                host.loopback_port(value)
        adapter = self.fixture.adapter()
        adapter.config["engine_rpc"] = adapter.config["api_address"]
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_PORT_CONFLICT"):
            adapter.ports()

    def test_private_api_mount_is_exact_and_unused_tcp_port_is_omitted(self):
        with tempfile.TemporaryDirectory() as selected:
            root = Path(selected)
            parent = root / "v000"
            parent.mkdir(mode=0o700)
            config = copy.deepcopy(self.fixture.configs[0])
            config["private_api_unix"] = str(parent / "api.sock")
            self.fixture.write("validators/v000/node.json", encoded(config))
            self.fixture.manifest["private_api_unix_root"] = str(root)
            self.fixture.commit_manifest()
            adapter = self.fixture.adapter()
            adapter.prepare_directories()
            mounts = adapter.mounts()
            self.assertEqual(mounts["writable_directories"][-1], str(parent))
            self.assertEqual(len(mounts["writable_directories"]), 5)
            self.assertEqual(adapter.ports(), [42001, 42002, 42003, 42004])
            config["private_api_unix"] = str(root / "v001/api.sock")
            self.fixture.write("validators/v000/node.json", encoded(config))
            self.fixture.commit_manifest()
            with self.assertRaisesRegex(host.Refused, "VALIDATOR_PRIVATE_API_SELECTION"):
                self.fixture.adapter()

    def test_private_api_without_manifest_selection_refuses(self):
        config = copy.deepcopy(self.fixture.configs[0])
        config["private_api_unix"] = "/unused-public-component/api.sock"
        self.fixture.write("validators/v000/node.json", encoded(config))
        self.fixture.commit_manifest()
        with self.assertRaisesRegex(host.Refused, "VALIDATOR_PRIVATE_API_SELECTION"):
            self.fixture.adapter()


class LabPrivateApiTests(unittest.TestCase):
    """Nonfinancial component checks; no native initializer or Tor is executed."""

    @classmethod
    def setUpClass(cls):
        cls.lab = host.load_lab()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "v000").mkdir(mode=0o700)
        self.endpoint = self.root / "v000/api.sock"

    def test_directory_refuses_symlink_nonprivate_parent_and_long_endpoint(self):
        self.assertEqual(self.lab.private_api_endpoint(self.root, "v000"), self.endpoint)
        self.root.chmod(0o755)
        with self.assertRaises(self.lab.LabError):
            self.lab.private_api_endpoint(self.root, "v000")
        self.root.chmod(0o700)
        link = self.root / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(self.lab.LabError):
            self.lab.private_api_directory(link)
        link.unlink()
        with self.assertRaises(self.lab.LabError):
            self.lab.private_api_endpoint(self.root, "../v000")
        long_root = self.root / ("a" * 90)
        (long_root / "v000").mkdir(parents=True, mode=0o700)
        long_root.chmod(0o700)
        with self.assertRaisesRegex(self.lab.LabError, "PRIVATE_API_PATH_LENGTH"):
            self.lab.private_api_endpoint(long_root, "v000")

    def test_exact_pinned_node_selection_and_unavailability_never_try_tcp(self):
        run_path = self.root / "run"
        config_path = run_path / "validators/v000/node.json"
        config_path.parent.mkdir(parents=True)
        config_path.write_bytes(encoded({"private_api_unix": str(self.endpoint)}))
        run = self.lab.Run.__new__(self.lab.Run)
        run.path = run_path
        run._context = None
        run.manifest = {"private_api_unix_root": str(self.root),
                        "validators": [{"operator_id": "v000", "api_address": "127.0.0.1:42000",
                                        "node_config": "validators/v000/node.json"}],
                        "immutable_files_sha256": {"validators/v000/node.json": self.lab.digest(config_path)}}
        with mock.patch.object(self.lab, "request") as direct, mock.patch.object(
                self.lab, "request_unix", side_effect=OSError()) as private:
            with self.assertRaises(OSError):
                run.public_request("127.0.0.1:42000", {"operation": "get_health"})
            private.assert_called_once_with(self.endpoint, {"operation": "get_health"}, token=None, timeout=5)
            direct.assert_not_called()
            with self.assertRaisesRegex(self.lab.LabError, "PRIVATE_API_EXACT_OPERATOR_REQUIRED"):
                run.public_request("127.0.0.1:42001", {"operation": "get_health"})
            config_path.write_bytes(b"{}")
            with self.assertRaisesRegex(self.lab.LabError, "PRIVATE_API_NODE_CONFIG_PIN"):
                run.public_request("127.0.0.1:42000", {"operation": "get_health"})
            direct.assert_not_called()

    def test_unix_http_component_round_trip_and_redirect_refusal(self):
        for status in (200, 302):
            with self.subTest(status=status):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(str(self.endpoint))
                    self.endpoint.chmod(0o600)
                    listener.listen(1)
                    listener.settimeout(2)
                    failures = []

                    def fake_peer():
                        try:
                            stream, _ = listener.accept()
                            with stream:
                                stream.settimeout(2)
                                request = b""
                                while b"\r\n\r\n" not in request:
                                    request += stream.recv(1024)
                                    self.assertLess(len(request), 4096)
                                self.assertTrue(request.startswith(b"POST /v0 HTTP/1.1\r\n"))
                                header, body = request.split(b"\r\n\r\n", 1)
                                length = int(next(line.split(b":", 1)[1] for line in header.split(b"\r\n")
                                                  if line.lower().startswith(b"content-length:")))
                                while len(body) < length:
                                    body += stream.recv(length - len(body))
                                payload = b'{"ok":true,"code":null,"data":{"component":true}}'
                                header = f"HTTP/1.1 {status} Component\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
                                stream.sendall(header + payload)
                        except BaseException as error:
                            failures.append(error)

                    worker = threading.Thread(target=fake_peer)
                    worker.start()
                    try:
                        if status == 200:
                            self.assertEqual(self.lab.request_unix(self.endpoint, {"operation": "get_health"}, timeout=2),
                                             {"component": True})
                        else:
                            with self.assertRaisesRegex(self.lab.LabError, "API_REJECTED"):
                                self.lab.request_unix(self.endpoint, {"operation": "get_health"}, timeout=2)
                    finally:
                        worker.join(3)
                        self.assertFalse(worker.is_alive())
                        self.endpoint.unlink()
                    self.assertEqual(failures, [])

    def test_unix_http_component_whole_request_deadline(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(self.endpoint))
            self.endpoint.chmod(0o600)
            listener.listen(1)
            listener.settimeout(2)

            def slow_peer():
                stream, _ = listener.accept()
                with stream:
                    time.sleep(0.08)

            worker = threading.Thread(target=slow_peer)
            worker.start()
            try:
                with self.assertRaises(TimeoutError):
                    self.lab.request_unix(self.endpoint, {"operation": "get_health"}, timeout=0.03)
            finally:
                worker.join(3)
                self.assertFalse(worker.is_alive())
                self.endpoint.unlink()


if __name__ == "__main__":
    unittest.main()
