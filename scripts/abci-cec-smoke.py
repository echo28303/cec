#!/usr/bin/env python3
"""Bounded genuine CEC/CometBFT lifecycle and independent observer experiment.

One validator is deliberately a component experiment, not network acceptance.
Private run state is retained under .local, never copied into public evidence.
Only recorded child processes are stopped. No run or signing history is deleted.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import time
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "cec-abci-p3-run-v0"


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def ports() -> list[int]:
    held = [socket.socket() for _ in range(3)]
    try:
        for sock in held:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in held]
    finally:
        for sock in held:
            sock.close()


def configure(text: str, updates: dict[tuple[str, str], str]) -> str:
    section, seen, lines = "", set(), []
    for line in text.splitlines():
        if line.startswith("["):
            section = line.strip()[1:-1]
        elif "=" in line and not line.lstrip().startswith("#"):
            key = (section, line.split("=", 1)[0].strip())
            if key in updates:
                assert key not in seen
                line = f"{key[1]} = {updates[key]}"
                seen.add(key)
        lines.append(line)
    assert seen == updates.keys(), updates.keys() - seen
    return "\n".join(lines) + "\n"


def transport_peer_id(public_key: bytes) -> str:
    # libp2p-identity 0.3.0 Ed25519 PublicKey protobuf + identity multihash.
    assert len(public_key) == 32
    encoded = b"\x00\x24\x08\x01\x12\x20" + public_key
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number, result = int.from_bytes(encoded, "big"), ""
    while number:
        number, remainder = divmod(number, 58)
        result = alphabet[remainder] + result
    return "1" * (len(encoded) - len(encoded.lstrip(b"\0"))) + result


def capture_public_replay_evidence(evidence: Path, helper: Path) -> None:
    """Retain native per-block transcript and the h -> h-1 timing comparison."""
    evidence = evidence.resolve()
    assert evidence.is_relative_to((ROOT.parent / "cec-support/evidence/p3-abci/runs").resolve())
    manifest = json.loads((evidence / "manifest.json").read_text())
    assert manifest["schema"] == "cec-abci-p3-evidence-v0" and manifest["status"] == "PASS"
    final = json.loads((evidence / "final-observer.json").read_text())
    fixture = json.loads((evidence / "fixture-public.json").read_text())
    height = final["height"]
    assert digest(helper) == json.loads((ROOT / "artifacts/abci-observer-lock.json").read_text())["binary_sha256"]
    argv = [str(helper), "--genesis", str(evidence / "engine-genesis.json"), "--genesis-sha256",
            manifest["genesis_sha256"], "--blocks", str(evidence / "final-blocks"), "--height", str(height)]
    environment = os.environ.copy()
    environment["GOMAXPROCS"] = "2"
    result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=120, env=environment, check=False)
    assert result.returncode == 0 and not result.stderr
    transcript = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(transcript) == height + 2 and transcript[-1]["verified_height"] == height
    (evidence / "native-final-transcript.jsonl").write_bytes(result.stdout)
    executed = {0: fixture["genesis_state_hash"]}
    logs = {}
    for path in sorted(evidence.glob("engine-*.log")):
        logs[path.name] = digest(path)
        for line in path.read_text().splitlines():
            match = re.search(r"executed block\s+.*height=(\d+) app_hash=([A-F0-9]+)", line)
            if match:
                number, state_hash = int(match.group(1)), match.group(2).lower()
                assert number not in executed or executed[number] == state_hash
                executed[number] = state_hash
    timing = []
    for block in transcript[1:-1]:
        number = block["height"]
        expected = executed[number - 1]
        actual = block["header_app_hash_hex"]
        assert expected == actual
        timing.append({"header_height": number, "application_result_height": number - 1,
                       "expected_from_finalize_result": expected, "signed_header_app_hash": actual, "status": "PASS"})
    assert executed[height] == final["state_hash"]
    write_json(evidence / "app-hash-timing.json", timing)
    write_json(evidence / "public-replay-capture.json", {
        "status": "PASS", "argv": argv, "exit_code": result.returncode,
        "helper_sha256": digest(helper), "native_transcript_sha256": digest(evidence / "native-final-transcript.jsonl"),
        "app_hash_timing_sha256": digest(evidence / "app-hash-timing.json"), "header_comparisons": len(timing),
        "rust_verified_final_state_hash": final["state_hash"], "engine_logs_sha256": logs,
        "scope": "native signed transcript plus observed FinalizeBlock timing; full CEC replay independently passed in final-observer.json"})
    print(json.dumps({"status": "PASS", "header_comparisons": len(timing), "evidence": str(evidence)}))


class Experiment:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        name = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:12]
        parent = ROOT / ".local/abci-cec"
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.run = parent / name
        self.run.mkdir(mode=0o700)
        self.evidence = ROOT.parent / "cec-support/evidence/p3-abci/runs" / name
        self.evidence.mkdir(parents=True)
        self.engine_home = self.run / "engine"
        self.genesis = self.engine_home / "config/genesis.json"
        self.abci_port, self.rpc_port, self.p2p_port = ports()
        self.processes: list[tuple[subprocess.Popen, dict, object]] = []
        self.records, self.commands, self.checks = [], [], []
        self.generation = 0
        self.identity = {"schema": SCHEMA, "canonical_path": str(self.run.resolve()),
                         "nonce": uuid.uuid4().hex, "mode": args.mode}
        write_json(self.run / "CEC_RUN.json", self.identity)
        self.public = {}
        self.genesis_sha = None
        self.config_sha = None
        self.manifest = {"schema": "cec-abci-p3-evidence-v0", "status": "RUNNING",
                         "scope": "one-validator genuine application lifecycle; not full network acceptance",
                         "run": str(self.run), "mode": args.mode, "checks": self.checks,
                         "commands": self.commands, "processes": self.records,
                         "private_wallet_storage": "owner-only disposable test fixture files; not P4 wallet persistence"}
        self.flush()

    def flush(self) -> None:
        write_json(self.evidence / "manifest.json", self.manifest)
        write_json(self.run / "processes.json", self.records)

    def checked_identity(self) -> None:
        assert self.run.resolve().is_relative_to((ROOT / ".local/abci-cec").resolve())
        assert json.loads((self.run / "CEC_RUN.json").read_text()) == self.identity
        if self.genesis_sha:
            assert digest(self.genesis) == self.genesis_sha
            assert digest(self.engine_home / "config/config.toml") == self.config_sha

    def command(self, name: str, argv: list[str], timeout: int = 180,
                success: bool = True) -> subprocess.CompletedProcess:
        self.checked_identity()
        started = time.monotonic()
        environment = os.environ.copy()
        environment.update(GOMAXPROCS="2", RAYON_NUM_THREADS="2")
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=timeout,
                                check=False, env=environment)
        log = self.evidence / (name + ".log")
        log.write_bytes(result.stdout + result.stderr)
        self.commands.append({"name": name, "argv": argv, "exit_code": result.returncode,
                              "seconds": time.monotonic() - started,
                              "timeout_seconds": timeout, "log_sha256": digest(log)})
        self.flush()
        if success and result.returncode != 0:
            raise RuntimeError(f"{name} exit {result.returncode}; see {log}")
        if not success and result.returncode == 0:
            raise AssertionError(f"{name} unexpectedly accepted invalid input")
        return result

    def passed(self, name: str, **evidence: object) -> None:
        self.checks.append({"name": name, "status": "PASS", **evidence})
        self.flush()

    def prepare(self) -> None:
        engine_lock = json.loads((ROOT / "artifacts/abci-engine-lock.json").read_text())
        helper_lock = json.loads((ROOT / "artifacts/abci-observer-lock.json").read_text())
        assert digest(self.args.engine) == engine_lock["engine"]["binary_sha256"]
        assert digest(self.args.helper) == helper_lock["binary_sha256"]
        self.manifest["source_binaries_sha256"] = {str(path): digest(path) for path in
            [self.args.engine, self.args.helper, self.args.node, self.args.fixture, self.args.crash]}
        # Later workspace builds may replace release binaries. Every invocation
        # in this run uses a private frozen copy of the same reviewed binary.
        binaries = self.run / "bin"
        binaries.mkdir(mode=0o700)
        helper_source = Path(__file__).with_name("cec_artifacts.py")
        spec = importlib.util.spec_from_file_location("cec_artifacts", helper_source)
        artifacts = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(artifacts)
        store = artifacts.Store()
        build_roles = {name: getattr(self.args, name)
            for name in ["engine", "helper", "node", "fixture", "crash"]}
        build_roles["artifact_helper"] = helper_source
        build_id = store.publish_build(build_roles,
            {"existing_provenance": self.manifest["source_binaries_sha256"],
             "cargo_lock_sha256": digest(ROOT / "Cargo.lock"), "driver_sha256": digest(Path(__file__))})
        self.manifest["artifact_build"] = {"store": str(store.root), "build_id": build_id}
        for name in ["engine", "helper", "node", "fixture", "crash"]:
            source = getattr(self.args, name)
            destination = binaries / source.name
            payload = store.import_file(source, self.manifest["source_binaries_sha256"][str(source)])
            store.materialize(payload, destination)
            assert digest(destination) == self.manifest["source_binaries_sha256"][str(source)]
            setattr(self.args, name, destination)
        self.manifest["binaries_sha256"] = {str(path): digest(path) for path in
            [self.args.engine, self.args.helper, self.args.node, self.args.fixture, self.args.crash]}
        sources = sorted((ROOT / "crates/cec-abci").rglob("*.rs"))
        sources += [ROOT / "Cargo.lock", Path(__file__).resolve(),
                    ROOT / "artifacts/abci-engine-lock.json", ROOT / "artifacts/abci-observer-lock.json"]
        self.manifest["source_sha256"] = {str(p.relative_to(ROOT)): digest(p) for p in sources}
        shutil.copyfile(Path(__file__), self.evidence / "driver.py")
        # The retained driver never imports today's mutable helper.
        store.materialize(store.import_file(helper_source), self.evidence / "cec_artifacts.py")
        self.manifest["source_sha256"]["scripts/cec_artifacts.py"] = digest(self.evidence / "cec_artifacts.py")
        self.command("engine-init", [str(self.args.engine), "init", "--home", str(self.engine_home)], 30)
        transport = self.run / "transport"
        (transport / "config").mkdir(mode=0o700, parents=True)
        # This command prints only a public node ID; its secret is created in
        # the separate owner-only home. Never place secret bytes in argv/logs.
        self.command("transport-identity", [str(self.args.engine), "gen-node-key", "--home", str(transport)], 30)
        transport_key = json.loads((transport / "config/node_key.json").read_text())
        private = base64.b64decode(transport_key["priv_key"]["value"], validate=True)
        assert len(private) == 64
        peer_id = transport_peer_id(private[32:])
        del private, transport_key
        genesis = json.loads(self.genesis.read_text())
        assert len(genesis["validators"]) == 1
        public_key = base64.b64decode(genesis["validators"][0]["pub_key"]["value"], validate=True)
        self.command("genuine-fixture", [str(self.args.fixture), "generate", str(self.run),
                     public_key.hex(), peer_id, self.args.mode], 300)
        self.public = json.loads((self.run / "fixture-public.json").read_text())
        self.manifest["embedded_profile_cargo_sha256"] = digest(self.run / "profile/Cargo.lock")
        genesis.update(chain_id=self.public["chain_id"], initial_height="1",
                       app_state=json.loads((self.run / "app-state.json").read_text()))
        genesis["consensus_params"]["block"]["max_bytes"] = "262144"
        genesis["consensus_params"]["block"]["max_gas"] = "-1"
        genesis["consensus_params"]["evidence"]["max_bytes"] = "8192"
        genesis["consensus_params"].setdefault("abci", {})["vote_extensions_enable_height"] = "0"
        genesis["consensus_params"].setdefault("version", {})["app"] = "0"
        write_json(self.genesis, genesis)
        config = self.engine_home / "config/config.toml"
        config.write_text(configure(config.read_text(), {
            ("", "proxy_app"): f'"tcp://127.0.0.1:{self.abci_port}"',
            ("", "moniker"): '"cec-p3-local"', ("", "log_level"): '"info"',
            ("rpc", "laddr"): f'"tcp://127.0.0.1:{self.rpc_port}"', ("rpc", "pprof_laddr"): '""',
            ("p2p", "laddr"): f'"tcp://127.0.0.1:{self.p2p_port}"',
            ("p2p", "external_address"): '""', ("p2p", "seeds"): '""',
            ("p2p", "persistent_peers"): '""', ("p2p", "pex"): "false",
            ("p2p", "max_num_inbound_peers"): "0", ("p2p", "max_num_outbound_peers"): "0",
            ("consensus", "create_empty_blocks"): "true",
            ("consensus", "create_empty_blocks_interval"): '"1s"',
            ("consensus", "timeout_commit"): '"300ms"',
            ("instrumentation", "prometheus"): "false",
        }))
        self.genesis_sha, self.config_sha = digest(self.genesis), digest(config)
        self.manifest.update(genesis_sha256=self.genesis_sha, config_sha256=self.config_sha,
                             chain_id=self.public["chain_id"], config_hash=self.public["config_hash"])
        for name in ["network-descriptor.json", "genesis-metadata.json", "genesis-bundles.bin",
                     "key-possession.json", "app-state.json", "fixture-public.json", "entry-1.bin", "entry-2.bin"]:
            shutil.copyfile(self.run / name, self.evidence / name)
        shutil.copytree(self.run / "profile", self.evidence / "profile")
        shutil.copyfile(self.genesis, self.evidence / "engine-genesis.json")
        shutil.copyfile(config, self.evidence / "engine-config.toml")
        self.passed("fresh genuine genesis, separate keys, key possession and durable votes",
                    config_hash=self.public["config_hash"])

    def node_args(self) -> list[str]:
        return ["--native-helper", str(self.args.helper), "--genesis", str(self.genesis),
                "--genesis-sha256", self.genesis_sha, "--config-hash", self.public["config_hash"],
                "--profile", str(self.run / "profile"), "--store", str(self.run / "database"),
                "--identity", str(self.run / "cec-identity"), "--listen", f"127.0.0.1:{self.abci_port}"]

    def start(self, kind: str, crash: tuple[str, str] | None = None) -> subprocess.Popen:
        self.checked_identity()
        if kind == "engine":
            args = [str(self.args.engine), "start", "--home", str(self.engine_home)]
        else:
            args = [str(self.args.crash if crash else self.args.node)]
            if crash:
                args += ["--crash-after-" + crash[0] + "-entry-sha256", crash[1], "--events",
                         str(self.evidence / f"crash-events-{self.generation}.jsonl")]
            args += self.node_args()
        log_path = self.evidence / f"{kind}-{self.generation}.log"
        log = log_path.open("wb")
        environment = os.environ.copy()
        environment.update(GOMAXPROCS="2", RAYON_NUM_THREADS="2")
        process = subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=environment)
        ticks = Path(f"/proc/{process.pid}/stat").read_text().split()[21]
        record = {"kind": kind, "generation": self.generation, "pid": process.pid,
                  "start_ticks": ticks, "argv": args, "log": str(log_path), "exit_code": None}
        self.processes.append((process, record, log))
        self.records.append(record)
        self.flush()
        return process

    def stop(self) -> None:
        self.checked_identity()
        for process, record, log in sorted(self.processes, key=lambda item: item[1]["kind"] != "engine"):
            if process.poll() is None:
                assert Path(f"/proc/{process.pid}/stat").read_text().split()[21] == record["start_ticks"]
                actual = Path(f"/proc/{process.pid}/cmdline").read_bytes().split(b"\0")
                assert actual[0].decode() == record["argv"][0]
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
            record["exit_code"] = process.returncode
            log.close()
            record["log_sha256"] = digest(Path(record["log"]))
        self.processes.clear()
        self.flush()

    def start_pair(self, crash: tuple[str, str] | None = None) -> subprocess.Popen:
        self.generation += 1
        app = self.start("application", crash)
        deadline = time.monotonic() + 90
        while True:
            if app.poll() is not None:
                raise RuntimeError(f"application startup exited {app.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", self.abci_port), timeout=0.2):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("application startup")
                time.sleep(0.1)
        self.start("engine")
        return app

    def rpc(self, method: str, **parameters: str) -> dict:
        url = f"http://127.0.0.1:{self.rpc_port}/{method}"
        if parameters:
            url += "?" + urllib.parse.urlencode(parameters)
        with urllib.request.urlopen(url, timeout=10) as response:
            value = json.load(response)
        if "error" in value:
            raise RuntimeError(f"RPC {method}: {value['error']}")
        return value["result"]

    def healthy(self) -> None:
        for process, record, _ in self.processes:
            if process.poll() is not None:
                raise RuntimeError(f"{record['kind']} exited {process.returncode}; see {record['log']}")

    def wait_height(self, height: int, timeout: int = 90) -> int:
        deadline, last = time.monotonic() + timeout, None
        while time.monotonic() < deadline:
            self.healthy()
            try:
                actual = int(self.rpc("status")["sync_info"]["latest_block_height"])
                if actual >= height:
                    return actual
            except (OSError, ValueError) as error:
                last = str(error)
            time.sleep(0.1)
        raise TimeoutError(f"height {height}: {last}")

    def state(self) -> dict:
        response = self.rpc("abci_query", path='"/cec/state"')["response"]
        assert int(response.get("code", 0)) == 0
        return json.loads(base64.b64decode(response["value"], validate=True))

    def wait_burned(self, count: int) -> dict:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            self.healthy()
            state = self.state()
            if int(state["burned_atomic"]) == count:
                assert state["tree_size"] == 2 + 2 * count
                assert int(state["issued_atomic"]) == 200
                assert state["spent_count"] == self.public["genesis_spent_count"] + 2 * count
                return state
            time.sleep(0.1)
        raise TimeoutError(f"burned count {count}")

    def broadcast(self, name: str, data: bytes, valid: bool = True) -> dict:
        response = self.rpc("broadcast_tx_sync", tx="0x" + data.hex())
        write_json(self.evidence / (name + ".json"), response)
        assert (int(response.get("code", 0)) == 0) == valid, response
        return response

    def inspect(self, name: str) -> dict:
        assert not self.processes
        result = self.command(name, [str(self.args.node), "--inspect", *self.node_args()])
        value = json.loads(result.stdout)
        write_json(self.evidence / (name + ".json"), value)
        return value

    def export(self, name: str) -> tuple[Path, int]:
        self.wait_height(1)
        state = self.state()
        height = min(state["height"], int(self.rpc("status")["sync_info"]["latest_block_height"]))
        directory = self.evidence / name
        directory.mkdir()
        for current in range(1, height + 1):
            write_json(directory / f"block-{current}.json", self.rpc("block", height=str(current)))
            write_json(directory / f"commit-{current}.json", self.rpc("commit", height=str(current)))
        return directory, height

    def frozen_export(self, name: str) -> tuple[Path, dict]:
        # Pause only this recorded engine after fetching its public blocks, then
        # ask the app directly for committed Info. This prevents a moving export
        # head from being mistaken for a replay disagreement. The engine is then
        # killed at this declared fault boundary; every restart retains its WAL.
        engine = next(p for p, r, _ in self.processes if r["kind"] == "engine")
        self.wait_height(1)
        directory, height = self.export(name)
        for attempt in range(10):
            self.checked_identity()
            record = next(r for p, r, _ in self.processes if p is engine)
            assert Path(f"/proc/{engine.pid}/stat").read_text().split()[21] == record["start_ticks"]
            engine.send_signal(signal.SIGSTOP)
            try:
                time.sleep(0.1)  # Finish any already delivered local ABCI call.
                info_height = self.direct_info_height()
                if info_height == height:
                    record["export_freeze"] = {"height": height, "attempt": attempt + 1}
                    engine.kill()
                    engine.wait(timeout=10)
                    self.stop()
                    head = self.inspect(name + "-head")
                    assert head["height"] == height
                    return directory, head
            finally:
                if engine.poll() is None:
                    engine.send_signal(signal.SIGCONT)
            latest = min(self.state()["height"], int(self.rpc("status")["sync_info"]["latest_block_height"]))
            for current in range(height + 1, latest + 1):
                write_json(directory / f"block-{current}.json", self.rpc("block", height=str(current)))
                write_json(directory / f"commit-{current}.json", self.rpc("commit", height=str(current)))
            height = latest
        raise AssertionError("could not capture a stable signed export within ten attempts")

    def direct_info_height(self) -> int:
        # Exact pinned v0_38 Request.Info (field 3), Response.Info (field 4),
        # ResponseInfo.last_block_height (field 4). No mutation or private data.
        def varint(read) -> int:
            result = 0
            for index in range(10):
                byte = read(1)
                assert len(byte) == 1
                result |= (byte[0] & 0x7f) << (7 * index)
                if byte[0] < 128:
                    return result
            raise ValueError("oversized protobuf varint")
        def fields(data: bytes) -> dict:
            import io
            source, result = io.BytesIO(data), {}
            while source.tell() < len(data):
                key = varint(source.read)
                if key & 7 == 0:
                    value = varint(source.read)
                elif key & 7 == 2:
                    length = varint(source.read)
                    assert length <= 65536
                    value = source.read(length)
                    assert len(value) == length
                else:
                    raise ValueError("unsupported Info protobuf field")
                assert key >> 3 not in result
                result[key >> 3] = value
            return result
        with socket.create_connection(("127.0.0.1", self.abci_port), timeout=10) as stream:
            stream.sendall(b"\x02\x1a\x00")
            source = stream.makefile("rb")
            length = varint(source.read)
            assert length <= 65536
            response = source.read(length)
            assert len(response) == length
            return fields(fields(response)[4]).get(4, 0)

    def replay(self, name: str, blocks: Path, height: int, *, success: bool = True,
               helper: Path | None = None, genesis: Path | None = None) -> dict | None:
        args = [str(self.args.node), "--replay", *self.node_args(), "--blocks", str(blocks), "--height", str(height)]
        if helper:
            args[args.index("--native-helper") + 1] = str(helper)
        if genesis:
            args[args.index("--genesis") + 1] = str(genesis)
        result = self.command(name, args, 180, success)
        if success:
            value = json.loads(result.stdout)
            assert value["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
            write_json(self.evidence / (name + ".json"), value)
            return value
        return None

    def negative_observer(self, blocks: Path, height: int) -> None:
        destination = self.evidence / "invalid-signature"
        shutil.copytree(blocks, destination)
        path = destination / "commit-1.json"
        value = json.loads(path.read_text())
        signature = value["signed_header"]["commit"]["signatures"][0]["signature"]
        changed = bytearray(base64.b64decode(signature, validate=True))
        changed[0] ^= 1
        value["signed_header"]["commit"]["signatures"][0]["signature"] = base64.b64encode(changed).decode()
        write_json(path, value)
        self.replay("reject-invalid-signature", destination, height, success=False)
        def changed_block(name: str, source_height: int, mutate) -> None:
            directory = self.evidence / name
            shutil.copytree(blocks, directory)
            path = directory / f"block-{source_height}.json"
            value = json.loads(path.read_text())
            mutate(value)
            write_json(path, value)
            self.replay("reject-" + name, directory, height, success=False)
        first_payment = next(current for current in range(1, height + 1)
            if json.loads((blocks / f"block-{current}.json").read_text())["block"]["data"]["txs"])
        def payload(value: dict) -> None:
            encoded = value["block"]["data"]["txs"][0]
            data = bytearray(base64.b64decode(encoded, validate=True))
            data[-1] ^= 1
            value["block"]["data"]["txs"][0] = base64.b64encode(data).decode()
        changed_block("changed-payload", first_payment, payload)
        changed_block("wrong-data-hash", first_payment,
                      lambda v: v["block"]["header"].update(data_hash="00" * 32))
        changed_block("foreign-validator-hash", 1,
                      lambda v: v["block"]["header"].update(validators_hash="00" * 32))
        changed_block("wrong-chain", 1,
                      lambda v: v["block"]["header"].update(chain_id="cec-wrong-chain"))
        changed_block("wrong-height", 1,
                      lambda v: v["block"]["header"].update(height="2"))
        missing = self.evidence / "omitted-block"
        shutil.copytree(blocks, missing, ignore=lambda _path, names: ["block-1.json"] if "block-1.json" in names else [])
        self.replay("reject-omitted-block", missing, height, success=False)
        substitute = self.evidence / "substituted-block"
        shutil.copytree(blocks, substitute)
        shutil.copyfile(blocks / "block-2.json", substitute / "block-1.json")
        self.replay("reject-same-height-substitution", substitute, height, success=False)
        changed_genesis = self.evidence / "invalid-genesis.json"
        changed_genesis.write_bytes(self.genesis.read_bytes() + b" ")
        self.replay("reject-genesis-sha", blocks, height, success=False, genesis=changed_genesis)
        fake = self.run / "untrusted-helper"
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o700)
        self.replay("reject-untrusted-helper", blocks, height, success=False, helper=fake)
        self.passed("signed observer rejects corrupt signature/payload/hash, wrong roster/chain/height, omitted/substituted block, changed genesis and verifier")

    def secret_scan(self) -> None:
        secrets = []
        for path in [self.engine_home / "config/priv_validator_key.json", self.engine_home / "config/node_key.json",
                     self.run / "transport/config/node_key.json"]:
            value = json.loads(path.read_text())
            secret = base64.b64decode(value["priv_key"]["value"], validate=True)
            secrets.extend([secret, secret[:32]])
        for path in [self.run / "cec-identity/cec-signing-key.bin", *sorted((self.run / "wallets").glob("*.key"))]:
            secrets.append(path.read_bytes())
        needles = {representation for secret in secrets for representation in
                   [secret, secret.hex().encode(), base64.b64encode(secret)] if len(representation) >= 32}
        scanned = 0
        for path in self.evidence.rglob("*"):
            if path.is_file():
                contents = path.read_bytes()
                assert not any(secret in contents for secret in needles), "secret scan failed (contents withheld)"
                scanned += 1
        self.passed("public evidence excludes all generated private keys in raw, hex and base64", files=scanned)

    def execute(self) -> None:
        self.prepare()
        initial = self.inspect("genesis-head")
        assert initial["height"] == 0 and initial["tree_size"] == 2 and not initial["signing_halted"]
        self.start_pair()
        self.wait_height(2)
        self.broadcast("reject-runtime-genesis", (self.run / "genesis-bundles.bin").read_bytes(), valid=False)
        self.broadcast("payment-1-checktx", (self.run / "entry-1.bin").read_bytes())
        first = self.wait_burned(1)
        self.passed("native InitChain, CheckTx, proposal, FinalizeBlock and Commit with genuine payment", state=first)
        before = self.state()
        idle_start = time.monotonic()
        while time.monotonic() - idle_start < 35:
            self.healthy()
            self.rpc("status")  # Native-only status leaves ABCI query/mempool idle.
            time.sleep(1)
        after = self.state()
        self.broadcast("idle-checktx-rejection", b"\0", valid=False)
        assert after["height"] > before["height"] and after["burned_atomic"] == before["burned_atomic"]
        self.passed("native query and mempool connections survive more than 30 seconds idle", idle_seconds=time.monotonic() - idle_start)
        self.stop()
        normal = self.inspect("normal-restart-before")
        self.start_pair()
        self.wait_height(normal["height"] + 1)
        assert self.wait_burned(1)["root"] == first["root"]
        self.passed("normal native/application restart preserves committed root and fee accounting")
        self.stop()

        app = self.start_pair(("stage", self.public["entries"][1]["sha256"]))
        self.wait_height(normal["height"] + 2)
        self.broadcast("payment-2-checktx", (self.run / "entry-2.bin").read_bytes())
        assert app.wait(timeout=90) == 86
        self.stop()
        staged = self.inspect("after-stage-crash")
        assert staged["prepared"] is not None and staged["prepared"]["entries"] == 1
        assert staged["prepared"]["height"] == staged["height"] + 1
        assert staged["state_hash"] != staged["prepared"]["state_hash"] and staged["root"] == first["root"]
        self.start_pair()
        self.wait_height(staged["prepared"]["height"] + 1)
        second = self.wait_burned(2)
        self.passed("crash after durable stage exposes old committed state; native replay activates once", staged=staged, replayed=second)
        blocks, head = self.frozen_export("before-respend-blocks")
        verified = self.replay("before-respend-observer", blocks, head["height"])
        assert verified["state_hash"] == head["state_hash"] and verified["burned_atomic"] == "2"
        self.negative_observer(blocks, head["height"])
        self.command("signed-history-respend", [str(self.args.fixture), "respend", str(self.run), str(self.args.helper),
                     str(self.genesis), self.genesis_sha, str(blocks), str(head["height"])], 300)
        respend = json.loads((self.run / "respending-public.json").read_text())
        for name in ["entry-3.bin", "respending-public.json"]:
            shutil.copyfile(self.run / name, self.evidence / name)
        app = self.start_pair(("commit", respend["sha256"]))
        self.wait_height(head["height"] + 1)
        self.broadcast("payment-3-checktx", (self.run / "entry-3.bin").read_bytes())
        assert app.wait(timeout=90) == 87
        self.stop()
        committed = self.inspect("after-commit-crash")
        assert committed["prepared"] is None and committed["tree_size"] == 8
        self.start_pair()
        self.wait_height(committed["height"] + 1)
        final = self.wait_burned(3)
        self.broadcast("reject-committed-replay", (self.run / "entry-3.bin").read_bytes(), valid=False)
        self.passed("received note respends from signed history; crash after Commit is not applied twice", committed=committed, recovered=final)
        final_blocks, final_head = self.frozen_export("final-blocks")
        final_replay = self.replay("final-observer", final_blocks, final_head["height"])
        assert final_replay["state_hash"] == final_head["state_hash"] and final_replay["burned_atomic"] == "3"
        self.passed("independent signed full replay equals durable app hash, root, supply and spent set", replay=final_replay)
        self.secret_scan()
        self.manifest["status"] = "PASS"
        self.flush()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", type=Path, default=ROOT / ".local/bin/cometbft-v0.38.26-cec-p0-deps")
    parser.add_argument("--helper", type=Path, default=ROOT / ".local/bin/cec-engine-observer")
    parser.add_argument("--node", type=Path, default=ROOT / "target/release/cec-abci-node")
    parser.add_argument("--fixture", type=Path, default=ROOT / "target/release/examples/p3_fixture")
    parser.add_argument("--crash", type=Path, default=ROOT / "target/release/examples/crash_node")
    parser.add_argument("--mode", choices=["cec", "bft-control"], default="cec")
    parser.add_argument("--capture-public-evidence", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.capture_public_evidence:
        capture_public_replay_evidence(args.capture_public_evidence, args.helper)
        return
    experiment = Experiment(args)
    try:
        experiment.execute()
    except BaseException as error:
        experiment.manifest.update(status="FAIL", failure_type=type(error).__name__, failure=str(error))
        experiment.stop()
        experiment.flush()
        raise
    finally:
        experiment.stop()
        print(json.dumps({"status": experiment.manifest["status"], "evidence": str(experiment.evidence)}), flush=True)


if __name__ == "__main__":
    main()
