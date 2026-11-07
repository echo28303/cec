#!/usr/bin/env python3
"""Focused manifest refusal and actual Linux observer confinement checks."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import struct
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name("wallet-w03-observer-sandbox.py")
SPEC = importlib.util.spec_from_file_location("observer_sandbox", SCRIPT)
sandbox = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sandbox)


def pin(source, destination, role):
    source = Path(source).resolve(strict=True)
    return {"source": str(source), "destination": destination, "role": role,
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}


def fixture(directory):
    root = Path(directory).resolve()
    cache = root / "viewer-private"
    cache.mkdir(mode=0o700)
    files = [pin("/usr/bin/dash", "/app/observer", "observer"),
             pin("/usr/bin/dash", "/app/probe", "probe"),
             pin("/usr/bin/true", "/app/helper", "helper")]
    libraries = {}
    # Discover dependencies only for these trusted workstation test binaries.
    # Each result is still mounted as an individually SHA-pinned regular file.
    for executable in ("/usr/bin/dash", "/usr/bin/true"):
        result = subprocess.run(["/usr/bin/ldd", executable], check=True, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for line in result.stdout.splitlines():
            for token in line.split():
                if token.startswith("/"):
                    libraries[token] = pin(token, token, "runtime")
    files.extend(libraries.values())
    for role in ("package", "recipient", "cache_key", "public"):
        path = root / role
        path.write_text(f"synthetic {role}\n")
        path.chmod(0o600)
        files.append(pin(path, "/inputs/" + role, role))
    denied = {}
    for category in ("root", "owner", "catalog", "recovery"):
        path = root / ("private-" + category)
        path.write_text("private canary\n")
        denied[category] = [str(path)]
    return {"version": 1, "bwrap_sha256": pin(sandbox.BWRAP, "/bwrap", "helper")["sha256"],
            "program": "/app/observer", "files": files,
            "cache": {"source": str(cache), "destination": "/viewer"},
            "sockets": [], "denied": denied, "timeout_seconds": 10}


@unittest.skipUnless(Path(sandbox.BWRAP).is_file() and Path("/usr/bin/dash").is_file(),
                     "requires this workstation's Linux bwrap and dash")
class ObserverSandboxTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="w03-s05-isolation-")
        self.addCleanup(self.temporary.cleanup)
        self.manifest = fixture(self.temporary.name)

    def refuse(self, change):
        manifest = copy.deepcopy(self.manifest)
        change(manifest)
        with self.assertRaises((sandbox.Refusal, OSError)):
            sandbox.check(manifest)

    def test_explicit_pins_and_no_directory_or_private_mounts(self):
        self.assertEqual(sandbox.check(self.manifest)["writable"], "/viewer")
        self.refuse(lambda m: m["files"][0].update(sha256="0" * 64))
        self.refuse(lambda m: m.update(program="/inputs/package"))
        self.refuse(lambda m: m["files"][0].update(source=self.temporary.name))
        self.refuse(lambda m: m["files"][0].update(destination="/proc/observer"))
        self.refuse(lambda m: m["files"][0].update(destination="/sockets/observer"))
        self.refuse(lambda m: m["files"][0].update(destination=m["denied"]["root"][0]))
        self.refuse(lambda m: m["files"].append(pin(m["denied"]["root"][0], "/leak", "public")))
        self.refuse(lambda m: m["cache"].update(source=self.temporary.name))
        self.refuse(lambda m: m.update(environment={"LD_PRELOAD": "/inputs/package"}))
        self.refuse(lambda m: m.update(timeout_seconds=7201))
        self.refuse(lambda m: m["denied"].pop("root"))
        self.refuse(lambda m: m.update(unexpected=True))

    def test_rejects_symlink_source_and_mutable_cache_permissions(self):
        alias = Path(self.temporary.name) / "alias"
        alias.symlink_to(self.manifest["files"][0]["source"])
        self.refuse(lambda m: m["files"][0].update(source=str(alias)))
        Path(self.manifest["cache"]["source"]).chmod(0o755)
        self.refuse(lambda m: None)

    def test_duplicate_keys_refuse(self):
        manifest = Path(self.temporary.name) / "duplicate.json"
        manifest.write_text('{"version":1,"version":1}')
        with self.assertRaises(sandbox.Refusal):
            sandbox.load_manifest(manifest)

    def test_actual_isolation_restart_fds_environment_and_cache(self):
        with mock.patch.dict(os.environ, {"W03_SANDBOX_SECRET_CANARY": "must-not-survive"}):
            result = sandbox.preflight(self.manifest)
        self.assertEqual(result["isolation"], "PASS")
        self.assertEqual(result["restart"], "PASS")
        cache = Path(self.manifest["cache"]["source"])
        self.assertEqual(list(cache.iterdir()), [])
        first = sandbox.run(self.manifest, ["-c", "printf 'retained\\n' >/viewer/state"])
        self.assertEqual(first.returncode, 0, first.stderr)
        reopened = sandbox.run(self.manifest, ["-c", "read state </viewer/state; [ \"$state\" = retained ]"])
        self.assertEqual(reopened.returncode, 0, reopened.stderr)
        self.assertEqual((cache / "state").read_text(), "retained\n")
        refused = sandbox.run(self.manifest, ["-c", "printf bad >/inputs/package"])
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(Path(self.manifest["files"][-4]["source"]).read_text(), "synthetic package\n")

    def test_private_input_and_config_control_parents_match_actual_cli_guards(self):
        self.manifest["files"].append(pin("/usr/bin/stat", "/app/stat", "helper"))
        dependencies = subprocess.run(["/usr/bin/ldd", "/usr/bin/stat"], check=True,
                                      text=True, capture_output=True)
        destinations = {row["destination"] for row in self.manifest["files"]}
        for token in dependencies.stdout.split():
            if token.startswith("/") and token not in destinations:
                self.manifest["files"].append(pin(token, token, "runtime"))
                destinations.add(token)
        for name in ("config", "control"):
            source = Path(self.temporary.name) / name
            source.write_text("synthetic private input\n")
            source.chmod(0o600)
            self.manifest["files"].append(pin(source, "/private/inputs/" + name, "public"))
        # These are the exact uid/mode/type/link predicates in the observer CLI's
        # private()/parent() guards, read through actual namespace stat syscalls.
        probe = sandbox.run(self.manifest, ["-c",
            "/app/stat -c '%u %a %F' / /inputs /private/inputs /sockets; "
            "/app/stat -c '%u %a %h %F' /inputs/package /inputs/recipient /inputs/cache_key "
            "/private/inputs/config /private/inputs/control"])
        self.assertEqual(probe.returncode, 0, probe.stderr)
        rows = probe.stdout.decode().splitlines()
        self.assertEqual(rows[:4], [f"{os.geteuid()} 700 directory"] * 4)
        self.assertEqual(rows[4:], [f"{os.geteuid()} 600 1 regular file"] * 5)

    def test_actual_individual_socket_alias_and_inode_refusal(self):
        endpoint = Path(self.temporary.name) / "provider.sock"
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(str(endpoint))
        endpoint.chmod(0o600)
        server.listen(1)
        info = endpoint.stat()
        self.manifest["sockets"] = [{"source": str(endpoint), "destination": "/sockets/domain-a",
                                     "device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
                                     "role": "receive", "domain": "a", "service": "mailbox",
                                     "public_key": "1" * 64}]
        self.assertEqual(sandbox.preflight(self.manifest)["socket_aliases"], 1)
        if Path("/usr/bin/curl").is_file():
            # Establish that a read-only individual socket bind really connects
            # across the network namespace and retains the provider's caller UID.
            self.manifest["files"].append(pin("/usr/bin/curl", "/app/socket-probe", "helper"))
            dependencies = subprocess.run(["/usr/bin/ldd", "/usr/bin/curl"], check=True,
                                          text=True, capture_output=True)
            destinations = {row["destination"] for row in self.manifest["files"]}
            for token in dependencies.stdout.split():
                if token.startswith("/") and token not in destinations:
                    self.manifest["files"].append(pin(token, token, "runtime"))
                    destinations.add(token)
            peer_uids = []
            def serve():
                server.settimeout(5)
                connection, _ = server.accept()
                with connection:
                    peer_uids.append(struct.unpack("3i", connection.getsockopt(
                        socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1])
                    connection.recv(4096)
                    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            worker = threading.Thread(target=serve)
            worker.start()
            try:
                connected = sandbox.run(self.manifest, ["-c",
                    "/app/socket-probe -q --noproxy '*' --max-time 3 --silent --show-error "
                    "--unix-socket /sockets/domain-a http://observer.test/"])
            finally:
                worker.join(6)
            self.assertEqual(connected.returncode, 0, connected.stderr)
            self.assertEqual(connected.stdout, b"ok")
            self.assertEqual(peer_uids, [os.geteuid()])
        self.refuse(lambda m: m["sockets"][0].update(inode=info.st_ino + 1))
        self.refuse(lambda m: m["sockets"][0].update(public_key="bad"))
        self.refuse(lambda m: m["sockets"][0].update(destination="/provider.sock"))
        self.refuse(lambda m: m["sockets"].append(copy.deepcopy(m["sockets"][0])))

    def test_cli_and_timeout_bound(self):
        path = Path(self.temporary.name) / "manifest.json"
        path.write_text(json.dumps(self.manifest))
        checked = subprocess.run(["/usr/bin/python3", str(SCRIPT), "check", "--manifest", str(path)],
                                 capture_output=True, check=True, text=True)
        self.assertEqual(json.loads(checked.stdout)["program"], "/app/observer")
        ran = subprocess.run(["/usr/bin/python3", str(SCRIPT), "run", "--manifest", str(path),
                              "--", "-c", "printf cli-ok"], capture_output=True, check=True)
        self.assertEqual(ran.stdout, b"cli-ok")
        with self.assertRaises(sandbox.Refusal):
            sandbox.run(self.manifest, [], timeout_seconds=11)
        with self.assertRaises(sandbox.Refusal):
            sandbox.run(self.manifest, [], input_bytes=b"x" * (sandbox.MAX_INPUT_BYTES + 1))


if __name__ == "__main__":
    unittest.main()
