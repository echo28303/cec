"""Offline retained-prefix comparison through the pinned native/common CEC oracle.

Capture hashes identify artifacts, not consensus equality. Authentication is a
fresh supervised execution; only this in-process session may reuse its result,
and only while all checked input, executable and source fingerprints are intact.
No serialized PASS receipt is accepted as authentication.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import time

MAX_HEIGHT = 4096
MAX_FILE = 64 * 1024**2
MAX_BYTES = 18 * 1024**3
NODES = tuple(f"v{i:03}" for i in range(9))
TRUST = ("manifest.json", "RUN-SENTINEL.json", "engine-genesis.json", "generated-public.json",
         "network-descriptor.json", "app-state.json", "profile/crypto-profile.json",
         "profile/crypto-lock.json", "profile/verification-key.bin", "profile/Cargo.lock")
HEX = re.compile(r"[0-9a-f]{64}")
IDENTITY = ("height", "block_hash_hex", "part_set_total", "part_set_hash_hex", "commit_round",
            "state_hash_hex", "data_hash_hex", "validator_hash_hex", "result_hash_hex")


SUPERVISION_ERRORS = frozenset({
    "PILOT_ABSOLUTE_PHASE_DEADLINE", "TIMER_NOT_FRESH", "OWNER_NOT_FRESH", "WHOLE_TIMEOUT", "OWNER_SIGNAL",
    "DEADLINE_CONTRACT", "CLEANUP_TIMEOUT", "PUBLICATION_TIMEOUT",
    "WORKER_FAILED", "WORKER_TIMEOUT", "WORKER_PROTOCOL", "WORKER_CLEANUP_FAILED",
    "WORKER_PARENT_NOT_SUBREAPER", "WORKER_DEADLINE", "WORKER_INTERRUPTED",
    "WORKER_PARENT_SUBREAPER", "WORKER_PARENT_DEATH_SETUP", "WORKER_PARENT_GONE",
    "WORKER_REGISTRATION", "WORKER_IDENTITY", "WORKER_RESULT_BOUND", "WORKER_TRANSPORT",
    "WORKER_EXIT", "WORKER_RESULT", "WORKER_RESULT_BINDING", "WORKER_CLEANUP_TIMEOUT",
    "WORKER_SETUP_CHANNEL_CLOSE_FAILED", "WORKER_SETUP_CLEANUP_TIMEOUT", "WORKER_CLOSE_FAILED", "WORKER_CENSUS_INCOMPLETE",
})


class Refused(RuntimeError):
    def __init__(self, code, inner_code=None):
        super().__init__(code)
        self.inner_code = inner_code if inner_code in SUPERVISION_ERRORS else "SUPERVISION_REFUSED" if inner_code else None


def need(ok, code):
    if not ok:
        raise Refused(code)


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "PREFIX_INPUT_AMBIGUOUS")
        result[key] = value
    return result


def document(raw):
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(Refused("PREFIX_INPUT_SCHEMA")))
    except (ValueError, UnicodeError, RecursionError):
        raise Refused("PREFIX_INPUT_SCHEMA") from None


def closed(value, required, optional=()):
    need(type(value) is dict and set(required) <= value.keys()
         and value.keys() <= set(required) | set(optional), "PREFIX_INPUT_SCHEMA")


def rpc(raw, kind):
    """Schema/ambiguity checks only. These do not authenticate JSON projections."""
    value = document(raw)
    need(type(value) is dict, "PREFIX_INPUT_SCHEMA")
    if "result" in value:
        closed(value, ("jsonrpc", "id", "result"), ("error",))
        need(value["jsonrpc"] == "2.0" and type(value["id"]) in (int, str, type(None))
             and value.get("error") is None, "PREFIX_INPUT_SCHEMA")
        value = value["result"]

    def block_id(row):
        closed(row, ("hash", "parts"))
        closed(row["parts"], ("total", "hash"))
        need(type(row["hash"]) is str and type(row["parts"]["hash"]) is str
             and type(row["parts"]["total"]) is int, "PREFIX_INPUT_SCHEMA")

    def header(row):
        closed(row, ("version", "chain_id", "height", "time", "last_block_id", "last_commit_hash",
                     "data_hash", "validators_hash", "next_validators_hash", "consensus_hash",
                     "app_hash", "last_results_hash", "evidence_hash", "proposer_address"))
        closed(row["version"], ("block",), ("app",))
        need(all(type(v) is str for k, v in row.items() if k not in ("version", "last_block_id"))
             and all(type(v) is str for v in row["version"].values()), "PREFIX_INPUT_SCHEMA")
        block_id(row["last_block_id"])

    def commit(row):
        closed(row, ("height", "round", "block_id", "signatures"))
        need(type(row["height"]) is str and type(row["round"]) is int
             and (row["signatures"] is None or type(row["signatures"]) is list
                  and len(row["signatures"]) <= 1024),
             "PREFIX_INPUT_SCHEMA")
        block_id(row["block_id"])
        for signature in row["signatures"] or []:
            closed(signature, ("block_id_flag", "validator_address", "timestamp", "signature"))
            need(type(signature["block_id_flag"]) is int
                 and all(type(signature[k]) is str for k in ("validator_address", "timestamp"))
                 and type(signature["signature"]) in (str, type(None)), "PREFIX_INPUT_SCHEMA")

    if kind == "commit":
        closed(value, ("signed_header", "canonical"))
        need(type(value["canonical"]) is bool, "PREFIX_INPUT_SCHEMA")
        closed(value["signed_header"], ("header", "commit"))
        header(value["signed_header"]["header"])
        commit(value["signed_header"]["commit"])
    else:
        closed(value, ("block_id", "block"))
        block_id(value["block_id"])
        block = value["block"]
        closed(block, ("header", "data", "evidence", "last_commit"))
        header(block["header"])
        commit(block["last_commit"])
        closed(block["data"], ("txs",))
        closed(block["evidence"], ("evidence",))
        need(block["data"]["txs"] is None or type(block["data"]["txs"]) is list
             and len(block["data"]["txs"]) <= 1024
             and all(type(tx) is str for tx in block["data"]["txs"]), "PREFIX_INPUT_SCHEMA")
        need(block["evidence"]["evidence"] is None or type(block["evidence"]["evidence"]) is list
             and len(block["evidence"]["evidence"]) <= 1024, "PREFIX_INPUT_SCHEMA")
    return value


class Session:
    """One finite offline oracle batch, used by startup and final accounting."""
    def __init__(self, run, generator, source_pins, supervisor, logs, deadline, manifest_sha256,
                 recorded_pins=None, overall_deadline=None):
        self.run = Path(run.path)
        self.S = supervisor
        self.logs = Path(logs)
        self.deadline = deadline
        self.overall_deadline = deadline if overall_deadline is None else overall_deadline
        need(deadline <= self.overall_deadline, "PREFIX_AUTHENTICATION_DEADLINE")
        self._cache = {}
        self._attempts = 0
        self.executions = 0
        need(type(generator) is dict and set(generator) == {"path", "sha256"}
             and HEX.fullmatch(generator["sha256"] or ""), "PREFIX_INTEGRITY_ROLE")
        need(type(source_pins) is dict and 1 <= len(source_pins) <= 1024
             and all(type(k) is str and HEX.fullmatch(v or "") for k, v in source_pins.items()),
             "PREFIX_INTEGRITY_SOURCE")
        self.generator = dict(generator)
        self.source_pins = dict(source_pins)
        recorded_pins = {} if recorded_pins is None else dict(recorded_pins)
        need(len(recorded_pins) <= 74760 and all(type(k) is str and HEX.fullmatch(v or "")
             for k, v in recorded_pins.items()), "PREFIX_INTEGRITY_CAPTURE")
        try:
            self.S.observe(self.run / "manifest.json", manifest_sha256, bound=MAX_FILE)
            self.manifest, manifest_hash = self.S.read_json(self.run / "manifest.json")
            need(manifest_hash == manifest_sha256, "PREFIX_INPUT_CHANGED")
            self.generated, generated_hash = self.S.read_json(self.run / "generated-public.json")
            need(tuple(r["operator_id"] for r in self.manifest["validators"]) == NODES
                 and tuple(r["operator_id"] for r in self.generated["validators"]) == NODES,
                 "PREFIX_COVERAGE_ROSTER")
            helper = self.manifest["binaries"]["helper"]
            need(helper["file"] == "bin/cec-engine-observer", "PREFIX_INTEGRITY_ROLE")
            self.helper = self.run / helper["file"]
            self.expected = {str(self.run / "manifest.json"): manifest_sha256,
                             str(self.helper): helper["sha256"], generator["path"]: generator["sha256"],
                             str(self.run / "RUN-SENTINEL.json"): self.manifest["sentinel_sha256"],
                             **self.source_pins}
            for name in TRUST[2:]:
                pin = self.manifest["immutable_files_sha256"].get(name)
                need(pin is not None, "PREFIX_INTEGRITY_CONTEXT")
                self.expected[str(self.run / name)] = pin
            need(generated_hash == self.expected[str(self.run / "generated-public.json")], "PREFIX_INPUT_CHANGED")
            need(self.expected[str(self.run / "engine-genesis.json")] == self.manifest["engine_genesis_sha256"],
                 "PREFIX_INTEGRITY_CONTEXT")
            for path in (Path(generator["path"]), self.helper):
                self.S.observe(path, self.expected[str(path)], bound=1024**3, executable=True)
            self.trust = self._snapshot([Path(p) for p in self.expected], "PREFIX_INTEGRITY")
            for path, sha in recorded_pins.items():
                need(Path(path).is_relative_to(self.run / "evidence"), "PREFIX_INTEGRITY_CAPTURE")
                need(path not in self.expected or self.expected[path] == sha, "PREFIX_INTEGRITY_CAPTURE")
                self.expected[path] = sha
        except Refused:
            raise
        except Exception:
            raise Refused("PREFIX_INTEGRITY") from None

    def _snapshot(self, paths, failure):
        pins = {}
        size = 0
        try:
            need(len(paths) <= 74760, "PREFIX_COVERAGE_BOUND")
            for path in paths:
                info = path.lstat()
                expected = self.expected.get(str(path))
                sha, length = self.S.observe(path, expected, bound=1024**3
                    if path in (Path(self.generator["path"]), self.helper) else MAX_FILE)
                need(self.S.signature(info) == self.S.signature(path.lstat()), failure)
                pins[str(path)] = (sha, length, self.S.signature(info))
                size += length
                need(size <= MAX_BYTES, "PREFIX_COVERAGE_BOUND")
            return pins
        except Refused:
            raise
        except Exception:
            raise Refused(failure) from None

    def _unchanged(self, pins):
        need(pins == self._snapshot([Path(p) for p in pins], "PREFIX_INPUT_CHANGED"), "PREFIX_INPUT_CHANGED")

    def _paths(self, capture):
        need(type(capture) is dict and capture.get("status") == "PASS"
             and type(capture.get("height")) is int and 1 <= capture["height"] <= MAX_HEIGHT
             and capture.get("validators") == 9 and type(capture.get("verified")) is dict,
             "PREFIX_COVERAGE_CAPTURE")
        evidence = capture.get("evidence")
        need(type(evidence) is str and evidence.startswith("evidence/")
             and not Path(evidence).is_absolute() and ".." not in Path(evidence).parts, "PREFIX_COVERAGE_PATH")
        root = self.run / evidence
        try:
            self.S.canonical(str(root))
            need({p.name for p in root.iterdir() if p.is_dir() or p.is_symlink()} == set(NODES),
                 "PREFIX_COVERAGE_ROSTER")
            need(self.S.read_json(root / "result.json")[0] == capture, "PREFIX_INTEGRITY_CAPTURE")
            paths = [root / "result.json"]
            for node in NODES:
                directory = root / node
                need({p.name for p in directory.iterdir()} == {
                    f"{kind}-{h}.json" for h in range(1, capture["height"] + 1) for kind in ("block", "commit")},
                    "PREFIX_COVERAGE_HEIGHT")
                paths.extend(directory / f"{kind}-{h}.json" for h in range(1, capture["height"] + 1)
                             for kind in ("block", "commit"))
            return root, paths
        except Refused:
            raise
        except Exception:
            raise Refused("PREFIX_COVERAGE_MISSING") from None

    def set_phase_deadline(self, deadline):
        # Only the controller advances phases. The immutable overall cap cannot renew.
        need(time.monotonic() < deadline <= self.overall_deadline, "PREFIX_AUTHENTICATION_DEADLINE")
        self.deadline = deadline

    def authenticate(self, capture):
        need(time.monotonic() < self.deadline, "PREFIX_AUTHENTICATION_DEADLINE")
        root, paths = self._paths(capture)
        key = str(root)
        self._unchanged(self.trust)
        if key in self._cache:
            previous, pins, rows = self._cache[key]
            need(previous == capture, "PREFIX_INPUT_CHANGED")
            self._unchanged(pins)
            return dict(rows)
        pins = self._snapshot(paths, "PREFIX_INTEGRITY")
        need(self._attempts < 16, "PREFIX_COVERAGE_BOUND")
        attempt = self._attempts
        self._attempts += 1
        # Prevent decoder ambiguity before either native verification or data extraction.
        for path in paths[1:]:
            try:
                fd = os.open(self.S.canonical(str(path)), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    need(self.S.signature(info) == pins[str(path)][2], "PREFIX_INPUT_CHANGED")
                    raw = stream.read(min(info.st_size, MAX_FILE) + 1)
                    need(len(raw) == info.st_size and len(raw) <= MAX_FILE
                         and self.S.signature(info) == self.S.signature(os.fstat(stream.fileno()))
                         == self.S.signature(path.lstat())
                         and hashlib.sha256(raw).hexdigest() == pins[str(path)][0], "PREFIX_INPUT_CHANGED")
                rpc(raw, path.name.split("-", 1)[0])
            except Refused:
                raise
            except Exception:
                raise Refused("PREFIX_INPUT_SCHEMA") from None
        self._unchanged(pins)
        rows = {}
        for node in NODES:
            seconds = min(300, self.deadline - time.monotonic() - 3)
            need(seconds > 0, "PREFIX_AUTHENTICATION_DEADLINE")
            logs = self.logs / f"capture-{attempt}-{node}"
            try:
                logs.mkdir(mode=0o700)
                result = self.S.isolated_supervise([self.generator["path"], "__replay_identity", str(self.run),
                    str(root / node), str(capture["height"])], self.environment(), self.run, logs,
                    seconds, 2, publication_seconds=.5,
                    whole_deadline=time.monotonic() + seconds, final_deadline=self.deadline)
                self.executions += 1
                if result["failure"] is not None:
                    raise Refused("PREFIX_AUTHENTICATION", result["failure"])
                need(result["failure"] is None and result["exit_code"] == 0
                     and result["resources_closed"] is True and result["cleanup"]["remaining_owned"] == 0
                     and result["cleanup"]["census_complete"] is True, "PREFIX_AUTHENTICATION")
                report = document(result["stdout"])
                closed(report, ("schema", "summary", "context", "blocks"))
                need(report["schema"] == "cec-authenticated-prefix-v1"
                     and report["summary"] == capture["verified"], "PREFIX_AUTHENTICATION_BINDING")
                self._report(report, root / node, capture["height"], pins)
                self.S.publish(logs / "identity.json", report)
                rows[node] = tuple(tuple(block[k] for k in IDENTITY) for block in report["blocks"])
            except Refused:
                raise
            except Exception as error:
                code = str(error) if str(error) in SUPERVISION_ERRORS else "SUPERVISION_REFUSED"
                raise Refused("PREFIX_AUTHENTICATION", code) from None
        need(all(rows[node] == rows[NODES[0]] for node in NODES), "PREFIX_IDENTITY_PEERS")
        self._unchanged(pins)
        self._unchanged(self.trust)
        # Keep value copies, so a caller cannot rewrite the cache's capture metadata.
        self._cache[key] = (json.loads(json.dumps(capture)), pins, dict(rows))
        return dict(rows)

    def _report(self, report, root, height, pins):
        expected = {"engine_genesis_sha256": self.manifest["engine_genesis_sha256"],
                    **{k: self.generated[k] for k in ("chain_id", "network_id_hex", "config_hash_hex",
                                                     "profile_id_hex", "genesis_hash_hex")}}
        need(report["context"] == expected, "PREFIX_AUTHENTICATION_CONTEXT")
        blocks = report["blocks"]
        need(type(blocks) is list and len(blocks) == height, "PREFIX_COVERAGE_HEIGHT")
        for h, row in enumerate(blocks, 1):
            closed(row, (*IDENTITY, "block_file_sha256", "commit_file_sha256"))
            need(type(row["height"]) is int and row["height"] == h
                 and type(row["commit_round"]) is int and 0 <= row["commit_round"] <= 2147483647
                 and type(row["part_set_total"]) is int and 0 < row["part_set_total"] <= 1024,
                 "PREFIX_AUTHENTICATION_BINDING")
            need(all(type(row[k]) is str and HEX.fullmatch(row[k]) for k in IDENTITY[1:]
                     if k not in ("part_set_total", "commit_round")), "PREFIX_AUTHENTICATION_BINDING")
            for kind in ("block", "commit"):
                need(row[f"{kind}_file_sha256"] == pins[str(root / f"{kind}-{h}.json")][0],
                     "PREFIX_INPUT_CHANGED")

    @staticmethod
    def environment():
        env = {k: v for k, v in os.environ.items()
               if k in {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR"}}
        env.update(RAYON_NUM_THREADS="2", GOMAXPROCS="1")
        return env

    def compare(self, before, after):
        need(type(before.get("height")) is int and type(after.get("height")) is int
             and 1 <= before["height"] <= after["height"] <= MAX_HEIGHT
             and before.get("validators") == after.get("validators") == 9, "PREFIX_COVERAGE_HEIGHT")
        old, new = self.authenticate(before), self.authenticate(after)
        for node in NODES:
            need(old[node] == new[node][:before["height"]], "PREFIX_IDENTITY_CHANGED")
        for capture in (before, after):
            self._unchanged(self._cache[str(self.run / capture["evidence"])][1])
        self._unchanged(self.trust)
        return dict(status="PASS", validators=9, retained_height=before["height"], final_height=after["height"],
                    compared_heights=9 * before["height"], compared_files=18 * before["height"],
                    contract="INDEPENDENT_AUTHENTICATION_COMMON_PREFIX")
