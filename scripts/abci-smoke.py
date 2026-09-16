#!/usr/bin/env python3
"""Bounded real CometBFT/ABCI compatibility experiment, never a CEC network.

Fresh engine keys stay under .local/abci-smoke. This script never deletes runs,
copies private engine keys to evidence, or stops processes it did not create.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time
import urllib.parse
import urllib.request
import uuid


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "cec-abci-p0-probe-v0"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def available_ports() -> list[int]:
    # Hold all candidates simultaneously to avoid selecting a duplicate port.
    sockets = [socket.socket() for _ in range(3)]
    try:
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def configure(text: str, updates: dict[tuple[str, str], str]) -> str:
    section = ""
    seen = set()
    lines = []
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


class Experiment:
    def __init__(self, name: str, root: Path, evidence: Path, engine: Path, probe: Path):
        self.name = name
        self.run = root / name
        self.run.mkdir(mode=0o700)
        self.evidence = evidence / name
        self.evidence.mkdir(parents=True)
        self.engine = engine
        self.probe = probe
        self.nonce = uuid.uuid4().hex
        self.chain_id = "cec-p0-" + self.nonce
        self.engine_home = self.run / "engine"
        self.store = self.run / "application"
        self.store.mkdir(mode=0o700)
        self.abci_port, self.rpc_port, self.p2p_port = available_ports()
        self.processes: list[tuple[subprocess.Popen, dict, object]] = []
        self.records = []
        self.commands = []
        result = subprocess.run(
            [str(engine), "init", "--home", str(self.engine_home)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        (self.evidence / "engine-init.log").write_text(result.stdout + result.stderr)
        self.commands.append({"argv": result.args, "exit_code": result.returncode})
        assert result.returncode == 0
        genesis_path = self.engine_home / "config/genesis.json"
        genesis = json.loads(genesis_path.read_text())
        genesis["chain_id"] = self.chain_id
        genesis["app_state"] = {"probe": SCHEMA}
        genesis["consensus_params"]["block"]["max_bytes"] = "65536"
        genesis["consensus_params"]["evidence"]["max_bytes"] = "8192"
        genesis["consensus_params"].setdefault("abci", {})["vote_extensions_enable_height"] = "0"
        assert len(genesis["validators"]) == 1
        assert genesis["validators"][0]["power"] == "10"
        self.generated_public_key = genesis["validators"][0]["pub_key"]
        write_json(genesis_path, genesis)
        config_path = self.engine_home / "config/config.toml"
        config = configure(config_path.read_text(), {
            ("", "proxy_app"): f'"tcp://127.0.0.1:{self.abci_port}"',
            ("", "moniker"): '"cec-p0-probe"',
            ("", "log_level"): '"info"',
            ("rpc", "laddr"): f'"tcp://127.0.0.1:{self.rpc_port}"',
            ("rpc", "pprof_laddr"): '""',
            ("p2p", "laddr"): f'"tcp://127.0.0.1:{self.p2p_port}"',
            ("p2p", "external_address"): '""',
            ("p2p", "seeds"): '""',
            ("p2p", "persistent_peers"): '""',
            ("p2p", "pex"): 'false',
            ("p2p", "max_num_inbound_peers"): '0',
            ("p2p", "max_num_outbound_peers"): '0',
            ("consensus", "create_empty_blocks"): 'true',
            ("consensus", "create_empty_blocks_interval"): '"1s"',
            ("consensus", "timeout_commit"): '"300ms"',
            ("instrumentation", "prometheus"): 'false',
        })
        config_path.write_text(config)
        self.identity = {
            "schema": "cec-owned-abci-probe-run-v0", "nonce": self.nonce,
            "chain_id": self.chain_id, "canonical_path": str(self.run.resolve()),
            "genesis_sha256": digest(genesis_path), "config_sha256": digest(config_path),
            "abci_port": self.abci_port, "rpc_port": self.rpc_port, "p2p_port": self.p2p_port,
            "engine_sha256": digest(engine), "probe_sha256": digest(probe),
            "scope": "one-validator P0 compatibility; no CEC or private payments",
        }
        write_json(self.run / "CEC_RUN.json", self.identity)
        write_json(self.evidence / "run-public.json", self.identity)
        shutil.copy2(genesis_path, self.evidence / "genesis-public.json")
        shutil.copy2(config_path, self.evidence / "engine-config.toml")

    def verify_identity(self) -> None:
        assert self.run.resolve().is_relative_to((ROOT / ".local/abci-smoke").resolve())
        assert json.loads((self.run / "CEC_RUN.json").read_text()) == self.identity
        assert digest(self.engine_home / "config/genesis.json") == self.identity["genesis_sha256"]
        assert digest(self.engine_home / "config/config.toml") == self.identity["config_sha256"]

    def start(self, kind: str, generation: int, crash: str | None = None) -> subprocess.Popen:
        self.verify_identity()
        if kind == "application":
            args = [str(self.probe), "--store", str(self.store), "--listen", f"127.0.0.1:{self.abci_port}"]
            if crash:
                args += ["--crash-after-" + crash, "3"]
        else:
            args = [str(self.engine), "start", "--home", str(self.engine_home)]
        log_path = self.evidence / f"{kind}-{generation}.log"
        log = log_path.open("wb")
        environment = os.environ.copy()
        environment["GOMAXPROCS"] = "4"
        process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, env=environment)
        start_ticks = Path(f"/proc/{process.pid}/stat").read_text().split()[21]
        record = {"kind": kind, "generation": generation, "pid": process.pid,
                  "start_ticks": start_ticks, "argv": args, "log": str(log_path), "exit_code": None}
        self.processes.append((process, record, log))
        self.records.append(record)
        write_json(self.run / "processes.json", self.records)
        return process

    def stop(self) -> None:
        self.verify_identity()
        # Stop engine first; then application. Only these owned Popen handles.
        for process, record, log in sorted(self.processes, key=lambda p: p[1]["kind"] != "engine"):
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
        self.processes.clear()
        write_json(self.run / "processes.json", self.records)
        write_json(self.evidence / "processes.json", self.records)

    def rpc(self, method: str, **parameters: str) -> dict:
        url = f"http://127.0.0.1:{self.rpc_port}/{method}"
        if parameters:
            url += "?" + urllib.parse.urlencode(parameters)
        with urllib.request.urlopen(url, timeout=2) as response:
            value = json.load(response)
        assert "error" not in value, value
        return value["result"]

    def wait_height(self, minimum: int, seconds: int = 40) -> int:
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            for process, record, _ in self.processes:
                if process.poll() is not None:
                    raise RuntimeError(f"{record['kind']} unexpectedly exited {process.returncode}; see {record['log']}")
            try:
                height = int(self.rpc("status")["sync_info"]["latest_block_height"])
                if height >= minimum:
                    return height
            except (OSError, ValueError, AssertionError) as error:
                last = str(error)
            time.sleep(0.05)
        raise TimeoutError(f"height {minimum}: {last}")

    def snapshot(self) -> dict:
        return json.loads((self.store / "state.json").read_text())

    def events(self) -> list[dict]:
        return [json.loads(line) for line in (self.store / "events.jsonl").read_text().splitlines()]

    def start_pair(self, generation: int, crash: str | None = None) -> subprocess.Popen:
        application = self.start("application", generation, crash)
        deadline = time.monotonic() + 10
        while True:
            try:
                with socket.create_connection(("127.0.0.1", self.abci_port), timeout=0.2):
                    break
            except OSError:
                assert application.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.05)
        self.start("engine", generation)
        return application

    def prove_timing(self) -> list[dict]:
        snapshot = self.snapshot()
        height = min(snapshot["committed_height"], int(self.rpc("status")["sync_info"]["latest_block_height"]))
        assert height >= 3
        checks = []
        for current in range(1, height + 1):
            result = self.rpc("block", height=str(current))
            write_json(self.evidence / f"block-{current}.json", result)
            expected = snapshot["genesis_hash"] if current == 1 else snapshot["committed"][current - 2]["app_hash"]
            observed = result["block"]["header"]["app_hash"].lower()
            assert observed == bytes(expected).hex(), (current, observed, expected)
            checks.append({"header_height": current, "application_result_height": current - 1,
                           "expected": bytes(expected).hex(), "actual": observed, "status": "PASS"})
        info = self.rpc("abci_info")["response"]
        assert int(info["last_block_height"]) >= height
        write_json(self.evidence / "abci-info.json", info)
        write_json(self.evidence / "app-hash-timing.json", checks)
        return checks

    def finish(self) -> dict:
        self.stop()
        snapshot = self.snapshot()
        shutil.copy2(self.store / "state.json", self.evidence / "application-state-public.json")
        shutil.copy2(self.store / "events.jsonl", self.evidence / "application-events.jsonl")
        replay = subprocess.run([str(self.probe), "--store", str(self.store), "--verify-replay"],
                                capture_output=True, text=True, timeout=20, check=False)
        self.commands.append({"argv": replay.args, "exit_code": replay.returncode})
        (self.evidence / "independent-application-replay.log").write_text(replay.stdout + replay.stderr)
        assert replay.returncode == 0, replay.stderr
        replay_result = json.loads(replay.stdout)
        assert replay_result["verified_height"] == snapshot["committed_height"]
        assert replay_result["app_hash"] == bytes(snapshot["committed_hash"]).hex()
        assert len(snapshot["committed"]) == snapshot["committed_height"]
        assert len({r["input"]["height"] for r in snapshot["committed"]}) == len(snapshot["committed"])
        assert any(r["input"]["transactions"] for r in snapshot["committed"])
        write_json(self.evidence / "commands.json", self.commands)
        # Audit only this newly generated run's engine secrets. Values are never
        # printed, copied, or written to the report. Public keys are not secrets.
        secret_patterns = []
        for name in ("priv_validator_key.json", "node_key.json"):
            value = json.loads((self.engine_home / "config" / name).read_text())["priv_key"]["value"]
            decoded = base64.b64decode(value, validate=True)
            secret_patterns.extend([value.encode(), decoded.hex().encode(),
                                    base64.b64encode(decoded[:32]), decoded[:32].hex().encode()])
        for path in self.evidence.rglob("*"):
            if path.is_file():
                contents = path.read_bytes()
                assert not any(pattern in contents for pattern in secret_patterns), "generated engine secret in export"
        return {"scenario": self.name, "status": "PASS", "committed_height": snapshot["committed_height"],
                "app_hash": bytes(snapshot["committed_hash"]).hex(), "active_owned_processes": 0,
                "generated_engine_secret_export_check": "PASS"}

    def replay_with_fresh_observer(self) -> dict:
        """Use retained public engine databases, a new non-roster engine key,
        and an empty application directory to exercise native full replay.

        The source is cold. Only named public databases are copied; neither
        private-validator key/history nor node identity/WAL is reconstructed.
        """
        assert not self.processes
        observer = Experiment(self.name + "-observer", self.run.parent,
                              self.evidence.parent, self.engine, self.probe)
        try:
            original_genesis = self.engine_home / "config/genesis.json"
            genesis = json.loads(original_genesis.read_text())
            assert observer.generated_public_key not in [v["pub_key"] for v in genesis["validators"]]
            shutil.copy2(original_genesis, observer.engine_home / "config/genesis.json")
            for name in ("blockstore.db", "state.db"):
                source = self.engine_home / "data" / name
                assert source.is_dir()
                target = observer.engine_home / "data" / name
                assert not target.exists()
                shutil.copytree(source, target)
            observer.identity["chain_id"] = self.chain_id
            observer.identity["genesis_sha256"] = digest(original_genesis)
            observer.identity["scope"] = "fresh non-roster observer native replay from public retained block/state databases"
            write_json(observer.run / "CEC_RUN.json", observer.identity)
            write_json(observer.evidence / "run-public.json", observer.identity)
            shutil.copy2(original_genesis, observer.evidence / "genesis-public.json")
            assert not (observer.store / "state.json").exists()
            observer.start_pair(1)
            expected = self.snapshot()
            observer.wait_height(expected["committed_height"])
            deadline = time.monotonic() + 20
            while observer.snapshot()["committed_height"] != expected["committed_height"]:
                assert time.monotonic() < deadline
                time.sleep(0.05)
            reconstructed = observer.snapshot()
            assert reconstructed == expected
            events = observer.events()
            assert events[0]["method"] == "Info" and events[0]["committed_height"] == 0
            assert sum(event["method"] == "InitChain" for event in events) == 1
            finalized = [e["height"] for e in events if e["method"] == "FinalizeBlock"]
            assert finalized == list(range(1, expected["committed_height"] + 1))
            observer.prove_timing()
            result = observer.finish()
            result["fresh_non_roster_key"] = True
            result["empty_application_start"] = True
            result["native_replayed_heights"] = finalized
            result["snapshot_identical"] = True
            write_json(observer.evidence / "result.json", result)
            return result
        finally:
            observer.stop()

    def execute(self) -> dict:
        try:
            crash = None if self.name == "normal-restart" else self.name.removeprefix("crash-after-")
            application = self.start_pair(1, crash)
            self.wait_height(1)
            accepted = self.rpc("broadcast_tx_sync", tx="0x" + b"CEC-P0:first".hex())
            assert accepted["code"] == 0, accepted
            rejected = self.rpc("broadcast_tx_sync", tx="0x" + b"invalid-probe-bytes".hex())
            assert rejected["code"] != 0
            write_json(self.evidence / "admission-results.json", {"valid": accepted, "invalid": rejected})
            if crash is None:
                self.wait_height(3)
                self.stop()
                before = self.snapshot()
            else:
                expected_exit = 86 if crash == "stage" else 87
                assert application.wait(timeout=40) == expected_exit
                before = self.snapshot()
                if crash == "stage":
                    assert before["committed_height"] == 2 and before["prepared"]["input"]["height"] == 3
                else:
                    assert before["committed_height"] == 3 and before["prepared"] is None
                self.stop()
            write_json(self.evidence / "before-restart-state-public.json", before)
            previous_events = len(self.events())
            self.start_pair(2)
            self.wait_height(before["committed_height"] + 2)
            info_events = [x for x in self.events()[previous_events:] if x["method"] == "Info"]
            assert info_events and info_events[0]["committed_height"] == before["committed_height"]
            assert info_events[0]["app_hash"] == bytes(before["committed_hash"]).hex()
            if crash == "stage":
                assert info_events[0]["prepared_height"] == 3
                assert any(x["method"] == "FinalizeBlock" and x["height"] == 3 and x["replay"]
                           for x in self.events()[previous_events:])
            after = self.snapshot()
            assert after["committed"][:len(before["committed"])] == before["committed"]
            assert self.rpc("broadcast_tx_sync", tx="0x" + b"CEC-P0:after-restart".hex())["code"] == 0
            self.wait_height(after["committed_height"] + 2)
            checks = self.prove_timing()
            result = self.finish()
            result["verified_header_links"] = len(checks)
            result["restart_reported_height"] = info_events[0]["committed_height"]
            result["prepared_replay"] = crash == "stage"
            write_json(self.evidence / "result.json", result)
            return result
        finally:
            self.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    engine_lock = json.loads((ROOT / "artifacts/abci-engine-lock.json").read_text())
    selected_engine = ROOT / ".local/bin" / engine_lock["engine"]["binary_basename"]
    parser.add_argument("--engine", type=Path, default=selected_engine)
    parser.add_argument("--probe", type=Path, default=ROOT / "target/debug/cec-abci-probe")
    parser.add_argument("--evidence", type=Path, default=ROOT.parent / "cec-support/evidence/p0-abci/runs")
    args = parser.parse_args()
    if args.engine.resolve() == selected_engine.resolve():
        assert digest(args.engine) == engine_lock["engine"]["binary_sha256"], "selected engine binary checksum differs"
    os.umask(0o077)
    identifier = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:12]
    root = ROOT / ".local/abci-smoke" / identifier
    root.mkdir(parents=True, mode=0o700)
    evidence = args.evidence.resolve() / identifier
    evidence.mkdir(parents=True)
    manifest = {"id": identifier, "scope": "P0 ABCI probe only; no full CEC application",
                "engine": str(args.engine.resolve()), "engine_sha256": digest(args.engine),
                "probe": str(args.probe.resolve()), "probe_sha256": digest(args.probe),
                "cargo_lock_sha256": digest(ROOT / "Cargo.lock"), "scenarios": []}
    write_json(evidence / "manifest.json", manifest)
    print(f"Evidence: {evidence}", flush=True)
    try:
        for name in ("normal-restart", "crash-after-stage", "crash-after-commit"):
            experiment = Experiment(name, root, evidence, args.engine.resolve(), args.probe.resolve())
            result = experiment.execute()
            manifest["scenarios"].append(result)
            write_json(evidence / "manifest.json", manifest)
            print(json.dumps(result, sort_keys=True), flush=True)
            if name == "normal-restart":
                observer = experiment.replay_with_fresh_observer()
                manifest["scenarios"].append(observer)
                write_json(evidence / "manifest.json", manifest)
                print(json.dumps(observer, sort_keys=True), flush=True)
    except Exception as error:
        manifest["status"] = "FAIL"
        manifest["error"] = str(error)
        write_json(evidence / "manifest.json", manifest)
        raise
    manifest["status"] = "PASS"
    write_json(evidence / "manifest.json", manifest)
    print("PASS: real native initialization, commit, restart, replay, and next-header app hash", flush=True)


if __name__ == "__main__":
    main()
