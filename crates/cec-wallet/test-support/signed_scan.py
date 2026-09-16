#!/usr/bin/env python3
"""Bounded CLI scanner test using a real public signed-history fixture.

The HTTP service is an untrusted artifact fixture, not a CEC validator. This
tests wallet process composition and the real native observer; it is not A3.
Fresh wallet secrets stay inside the CLI and its ignored encrypted runtime.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import threading
import time


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def h(tag, *fields):
    tag = tag.encode("ascii")
    raw = b"CEC\0" + struct.pack("<H", len(tag)) + tag + struct.pack("<H", len(fields))
    return hashlib.sha256(raw + b"".join(struct.pack("<Q", len(f)) + f for f in fields)).digest()


def private_write(path, raw):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    workspace = args.workspace.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    parent = workspace / ".local/wallet-cli-tests"
    parent.mkdir(mode=0o700, exist_ok=True)
    runtime = parent / secrets.token_hex(12)
    runtime.mkdir(mode=0o700)
    private_write(runtime / "CEC-WALLET-TEST-SENTINEL.json", b'{"scope":"fresh-wallet-public-history-scan"}\n')
    binary = runtime / "cec-wallet"
    helper = runtime / "cec-engine-observer"
    for source, target in [(workspace / "target/release/cec-wallet", binary),
                           (workspace / ".local/bin/cec-engine-observer", helper)]:
        private_write(target, source.read_bytes())
        target.chmod(0o700)
    engine_raw = (fixture / "engine-genesis.json").read_bytes()
    app_state = json.loads(engine_raw)["app_state"]
    descriptor_raw = bytes.fromhex(app_state["network_descriptor_hex"])
    descriptor = json.loads(descriptor_raw)
    profile = (workspace / "artifacts/crypto-profile.json").read_bytes()
    assert profile == bytes.fromhex(app_state["crypto_profile_descriptor_hex"])
    assert profile == (fixture / "profile/crypto-profile.json").read_bytes()
    height = json.loads((fixture / "final-observer.json").read_text())["height"]
    assert 0 < height <= 4096
    network = h("NETWORK", bytes.fromhex(descriptor["network_nonce_hex"])).hex()
    genesis_hash = h("GENESIS", bytes.fromhex(app_state["genesis_metadata_hex"]),
                     bytes.fromhex(app_state["genesis_bundles_hex"])).hex()
    source_hashes = {}
    for n in range(1, height + 1):
        for kind in ("block", "commit"):
            path = fixture / f"final-blocks/{kind}-{n}.json"
            source_hashes[path.name] = digest(path.read_bytes())
    profile_dir = runtime / "profile"
    profile_dir.mkdir(mode=0o700)
    for source in [workspace / "artifacts/crypto-profile.json", workspace / "artifacts/crypto-lock.json",
                   workspace / "artifacts/verification-key.bin", workspace / "Cargo.lock"]:
        private_write(profile_dir / source.name, source.read_bytes())
    print(json.dumps({"snapshot": "PINNED", "runtime": str(runtime),
                      "wallet_binary_sha256": digest(binary.read_bytes()),
                      "cargo_lock_sha256": digest((profile_dir / "Cargo.lock").read_bytes())}), flush=True)
    private_write(runtime / "engine-genesis.json", engine_raw)
    public_network = {
        "network_descriptor_b64": base64.b64encode(descriptor_raw).decode(),
        "crypto_profile_b64": base64.b64encode(profile).decode(),
        "network_id_hex": network, "config_hash_hex": app_state["config_hash_hex"],
        "profile_id_hex": descriptor["profile_id_hex"], "genesis_hash_hex": genesis_hash,
        "engine_genesis_sha256_hex": digest(engine_raw), "mode": descriptor["mode"],
    }
    control = {"fault": None, "calls": []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            self.connection.settimeout(5)
            length = int(self.headers.get("Content-Length", "0"))
            if self.path != "/v0" or not 0 < length <= 1024:
                self.send_error(400)
                return
            request = json.loads(self.rfile.read(length))
            operation = request.get("operation")
            assert operation in ("get_network", "stream_checkpoints")
            assert set(request) == ({"operation"} if operation == "get_network" else
                                    {"operation", "from_height", "limit"})
            control["calls"].append(request)
            if operation == "get_network":
                data = dict(public_network)
                if control["fault"] == "network":
                    data["network_id_hex"] = "00" * 32
            else:
                n = request["from_height"]
                assert request["limit"] == 1 and 1 <= n <= height
                block = (fixture / f"final-blocks/block-{n}.json").read_bytes()
                commit = (fixture / f"final-blocks/commit-{n}.json").read_bytes()
                if control["fault"] == "signature" and n == height:
                    parsed = json.loads(commit)
                    signed = parsed.get("result", parsed)["signed_header"]["commit"]
                    sig = next(sig for sig in signed["signatures"] if sig.get("signature"))
                    sig["signature"] = base64.b64encode(bytes(64)).decode()
                    commit = json.dumps(parsed, separators=(",", ":")).encode()
                entry = {"height": n, "block_json_b64": base64.b64encode(block).decode(),
                         "commit_json_b64": base64.b64encode(commit).decode(), "replay": {}}
                if control["fault"] == "page" and n == 1:
                    entry["height"] = 2
                entries = [entry]
                if control["fault"] == "withheld" and n == 2:
                    entries = []
                data = {"checkpoints": entries, "next_height": n + 1, "tip_height": height}
            raw = json.dumps({"ok": True, "code": None, "data": data}, separators=(",", ":")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    config = {
        "schema": "cec-wallet-cli-v1", "wallet_dir": str(runtime / "wallet"),
        "keyring_dir": str(runtime / "keyring"), "api_address": f"127.0.0.1:{server.server_port}",
        "engine_genesis_file": str(runtime / "engine-genesis.json"),
        "expected_engine_sha256": digest(engine_raw), "expected_config_hash": app_state["config_hash_hex"],
        "native_observer": str(helper), "crypto_profile": str(profile_dir / "crypto-profile.json"),
        "crypto_lock": str(profile_dir / "crypto-lock.json"), "verification_key": str(profile_dir / "verification-key.bin"),
        "cargo_lock": str(profile_dir / "Cargo.lock"), "history_cache": str(runtime / "history"),
        "proof_threads": 2,
    }
    config_path = runtime / "config.json"
    private_write(config_path, json.dumps(config, sort_keys=True).encode())
    commands = []

    def command(name, tail, expected=0):
        started = time.monotonic()
        result = subprocess.run([str(binary), *tail], cwd=workspace, capture_output=True, timeout=180,
                                env={**os.environ, "RAYON_NUM_THREADS": "2"})
        record = {"name": name, "exit_code": result.returncode, "seconds": time.monotonic() - started,
                  "expected_success": expected == 0}
        commands.append(record)
        # Do not export arbitrary wallet stdout, addresses, private values or
        # upstream diagnostics. Retain only the public fixed error code suffix.
        if result.returncode:
            record["error_code"] = result.stderr.decode("utf8", errors="replace").splitlines()[-1][:128]
        assert (result.returncode == 0) == (expected == 0), name
        return json.loads(result.stdout) if result.returncode == 0 else None

    try:
        created = command("create-fresh-unfunded-wallet", ["create", "--wallet-dir", config["wallet_dir"],
                          "--keyring-dir", config["keyring_dir"], "--network-id", network,
                          "--profile-id", descriptor["profile_id_hex"]])
        assert created["state"] == "CREATED"
        common = ["--config", str(config_path)]
        result = command("trusted-genesis-only-scan", ["scan", *common, "--offline-height", "0"])
        assert result["height"] == 0
        result = command("http-complete-signed-history-scan", ["scan", *common])
        assert result["height"] == height
        assert len([c for c in control["calls"] if c["operation"] == "stream_checkpoints"]) == height
        current = digest((runtime / "wallet/wallet.age").read_bytes())
        status = command("offline-full-native-reverification", ["status", *common, "--offline-height", str(height)])
        assert status["height"] == height and not status["pending_tx_ids"]
        assert set(status["balances_atomic"].values()) == {"0"}
        assert digest((runtime / "wallet/wallet.age").read_bytes()) == current
        for fault in ("network", "page", "withheld", "signature"):
            control["fault"] = fault
            command(f"reject-{fault}-without-wallet-write", ["scan", *common], expected=1)
            assert digest((runtime / "wallet/wallet.age").read_bytes()) == current
        control["fault"] = None
        command("reject-history-rewind-without-wallet-write", ["scan", *common, "--offline-height", "1"], expected=1)
        assert digest((runtime / "wallet/wallet.age").read_bytes()) == current
        command("valid-full-redownload-after-invalid-cache", ["scan", *common])
        assert digest((runtime / "wallet/wallet.age").read_bytes()) == current
        archive = runtime / "journal.age"
        command("encrypted-current-journal-export", ["export", *common, "--kind", "journal", "--output", str(archive)])
        restored = runtime / "restored"
        command("current-journal-fresh-directory-restore", ["restore", "--kind", "journal", "--wallet-dir", str(restored),
                "--keyring-dir", config["keyring_dir"], "--archive", str(archive)])
        config["wallet_dir"] = str(restored)
        restored_config = runtime / "restored-config.json"
        private_write(restored_config, json.dumps(config).encode())
        command("restored-wallet-signed-full-rescan", ["scan", "--config", str(restored_config), "--offline-height", str(height)])
        for name, old_hash in source_hashes.items():
            assert digest((fixture / "final-blocks" / name).read_bytes()) == old_hash
        report = {
            "status": "PASS", "scope": "fresh unfunded wallet CLI; real signed history and native replay; HTTP fixture is not a validator; not A3",
            "fixture": str(fixture), "runtime": str(runtime), "height": height,
            "engine_genesis_sha256": digest(engine_raw), "config_hash": app_state["config_hash_hex"],
            "wallet_binary_sha256": digest(binary.read_bytes()), "helper_sha256": digest(helper.read_bytes()),
            "profile_id": descriptor["profile_id_hex"], "cargo_lock_sha256": digest((profile_dir / "Cargo.lock").read_bytes()),
            "commands": commands, "public_requests": len(control["calls"]),
            "source_public_files_preserved": len(source_hashes),
            "private_values_exported": False,
        }
        args.report.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"status": "PASS", "commands": len(commands), "height": height,
                          "scope": "wallet CLI with signed public history, not A3"}))
    except Exception:
        args.report.write_text(json.dumps({"status": "FAIL", "commands": commands,
                                         "runtime": str(runtime)}, indent=2) + "\n")
        raise
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
