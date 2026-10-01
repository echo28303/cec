#!/usr/bin/env python3
"""Fixed ordinary NET-TESTS phases inside the existing namespace lifecycle.

Importing this module performs no execution. The common reviewed runner owns
daemon startup, replay, shutdown, namespaces and aggregate accounting. This
module owns only ordinary sender/recipient clients and a pinned test backup
helper. It neither invokes N02 pressure tooling nor generates invalid proofs.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import time

SELF = "crates/cec-lab/tests/a4_successor_recovery_native.py"
HELPER = "crates/cec-lab/examples/a4_successor_wallet_recovery.rs"
SCHEMA = "cec-a4-successor-recovery-native-v1"
AUTHORITY_SCHEMA = "cec-a4-successor-recovery-authority-v1"
ROLE = "a4_successor_wallet_recovery"
SCOPE = "NET_TESTS_RECOVERY_COMPONENT_ONLY_NATIVE_NOT_RUN"
MAX_JSON = 65536
NS = 10**9


class Failure(Exception):
    """Secret-safe, fixed stage errors only."""


def need(value, code):
    if not value:
        raise Failure(code)


def digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def shape(declaration):
    fields = {"schema", "run_id", "manifest_sha256", "authority",
              "wallet_binary_sha256", "sender_config", "recipient_config", "payment_request", "schedule"}
    need(type(declaration) is dict and set(declaration) == fields and declaration["schema"] == SCHEMA,
         "RECOVERY_DECLARATION_FIELDS")
    need(type(declaration["run_id"]) is str and re.fullmatch("[0-9a-f]{32}", declaration["run_id"])
         and digest(declaration["manifest_sha256"]) and digest(declaration["wallet_binary_sha256"]),
         "RECOVERY_DECLARATION_IDENTITY")
    for name in ("authority", "sender_config", "recipient_config", "payment_request"):
        ref = declaration[name]
        need(type(ref) is dict and set(ref) == {"path", "sha256"}
             and type(ref["path"]) is str and Path(ref["path"]).is_absolute()
             and ".." not in Path(ref["path"]).parts and digest(ref["sha256"]),
             "RECOVERY_REFERENCE")
    need(declaration["schedule"] == {"whole_seconds": 600, "sender_seconds": 120,
         "receive_seconds": 90, "sender_hold_seconds": 300, "disconnect_seconds": 10,
         "backup_seconds": 90, "max_history_height": 4096}, "RECOVERY_FIXED_SCHEDULE")
    return declaration


def authority_record(reference, B):
    need(type(reference) is dict and set(reference) == {"path", "sha256"}
         and type(reference["path"]) is str and digest(reference["sha256"]), "RECOVERY_AUTHORITY_REFERENCE")
    path = B.canonical(Path(reference["path"]), B.SUPPORT / "evidence")
    need(B.sha(path) == reference["sha256"], "RECOVERY_AUTHORITY_CHANGED")
    return B.read_json(path)



ARTIFACT_HELPER_SHA256 = "b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e"
CANONICAL_ARTIFACT_STORE = Path("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store")

def shared_image(path, expected, size):
    """Authenticate a shared executable; metadata readers remain single-link."""
    import types
    root = Path(__file__).resolve().parents[3]
    source_path = root / "scripts/cec_artifacts.py"
    need(source_path.resolve(strict=True) == source_path, "SHARED_HELPER_PATH")
    def version(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    fd = os.open(source_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and before.st_nlink == 1 and not before.st_mode & 0o022
             and 0 < before.st_size <= 1024**2, "SHARED_HELPER_METADATA")
        raw = stream.read(1024**2 + 1)
        need(len(raw) == before.st_size and version(before) == version(os.fstat(stream.fileno()))
             == version(source_path.lstat()) and hashlib.sha256(raw).hexdigest() == ARTIFACT_HELPER_SHA256,
             "SHARED_HELPER_SOURCE_CHANGED")
    module = types.ModuleType("cec_scoped_image_artifacts")
    module.__file__ = str(source_path)
    exec(compile(raw, str(source_path), "exec"), module.__dict__)
    store = module.Store(root=os.environ.get("CEC_ARTIFACT_STORE", str(CANONICAL_ARTIFACT_STORE)), create=False)
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "SHARED_IMAGE_PATH")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and stat.S_IMODE(before.st_mode) == 0o500 and before.st_size == size,
             "SHARED_IMAGE_METADATA")
        obj = store.verify(expected, size=size)
        need(os.path.samestat(before, obj.lstat()), "SHARED_IMAGE_CANONICAL_BINDING")
        digestor = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = os.read(fd, min(1024**2, remaining))
            need(bool(chunk), "SHARED_IMAGE_TRUNCATED")
            digestor.update(chunk); remaining -= len(chunk)
        need(digestor.hexdigest() == expected and version(before) == version(os.fstat(fd))
             == version(path.lstat()) == version(obj.lstat())
             and path.resolve(strict=True) == path, "SHARED_IMAGE_CHANGED")
    finally:
        os.close(fd)

def image(record, path, source_map, B):
    need(type(record) is dict and set(record) == {"path", "sha256", "bytes", "source"}
         and record["source"] == HELPER and digest(record["sha256"])
         and type(record["path"]) is str and Path(record["path"]).is_absolute()
         and ".." not in Path(record["path"]).parts
         and type(record["bytes"]) is int and 1 <= record["bytes"] <= 512*1024**2
         and HELPER in source_map, "RECOVERY_HELPER_ROLE")
    path = B.canonical(Path(path), B.ROOT / ".local")
    meta = path.stat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
         and meta.st_mode & 0o022 == 0 and meta.st_mode & 0o111 != 0
         and meta.st_size == record["bytes"], "RECOVERY_QUALIFIED_HELPER_CHANGED")
    if meta.st_nlink == 1:
        need(B.sha(path) == record["sha256"], "RECOVERY_QUALIFIED_HELPER_CHANGED")
    else:
        shared_image(path, record["sha256"], record["bytes"])
    return path


def validate_authority(value, plan, freezes, B, run=None):
    """Validate the reviewed compilation authority, then its fixed runtime copy."""
    fields = {"schema", "state", "source_commit", "source_sha256", "build_freeze", "driver_freeze",
              "network_freeze", "roles", "qualification", "independent_review"}
    need(type(value) is dict and set(value) == fields and value["schema"] == AUTHORITY_SCHEMA
         and value["state"] == "REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN", "RECOVERY_AUTHORITY_SCHEMA")
    need(type(value["source_commit"]) is str and re.fullmatch("[0-9a-f]{40}", value["source_commit"])
         and type(value["source_sha256"]) is dict and {SELF, HELPER} <= value["source_sha256"].keys()
         and all(type(k) is str and not Path(k).is_absolute() and ".." not in Path(k).parts and digest(v)
                 for k, v in value["source_sha256"].items())
         and value["source_sha256"] == freezes["source_sha256"], "RECOVERY_FULL_SOURCE_BINDING")
    for name in ("build_freeze", "driver_freeze", "network_freeze"):
        ref = value[name]
        need(type(ref) is dict and set(ref) == {"path", "sha256"} and type(ref["path"]) is str
             and digest(ref["sha256"]), "RECOVERY_FREEZE_REFERENCE")
    need(value["build_freeze"] == plan["input"]["build_freeze"]
         and value["driver_freeze"]["sha256"] == freezes["driver_freeze_sha256"]
         and value["network_freeze"]["sha256"] == freezes["network_freeze_sha256"], "RECOVERY_FREEZE_BINDING")
    build = authority_record(value["build_freeze"], B)
    network = authority_record(value["network_freeze"], B)
    driver, _, _ = B.resolve_driver_freeze(Path(value["driver_freeze"]["path"]), value["driver_freeze"]["sha256"])
    need(build.get("source_commit") == driver.get("git_head") == value["source_commit"]
         and build.get("source_files") == network.get("source_sha256") == value["source_sha256"],
         "RECOVERY_SOURCE_COMMIT_AND_BUILD_JOIN")
    need(type(value["roles"]) is dict and set(value["roles"]) == {ROLE}, "RECOVERY_EXACT_TEST_ONLY_ROLE")
    record = value["roles"][ROLE]
    path = image(record, record.get("path") if type(record) is dict else "", value["source_sha256"], B)
    bindings = {key: value[key] for key in ("source_commit", "source_sha256", "build_freeze", "driver_freeze", "network_freeze")}
    bindings["role_sha256"] = {ROLE: record["sha256"]}
    qualification = authority_record(value["qualification"], B)
    need(type(qualification) is dict and set(qualification) == set(bindings) | {"schema", "state", "scope", "commands"}
         and qualification["schema"] == "cec-a4-successor-recovery-component-qualification-v1"
         and qualification["state"] == "PASS" and qualification["scope"] == SCOPE
         and all(qualification[key] == expected for key, expected in bindings.items()), "RECOVERY_QUALIFICATION_BINDINGS")
    B.pinned_evidence(qualification["commands"])
    review = authority_record(value["independent_review"], B)
    need(type(review) is dict and set(review) == set(bindings) | {"schema", "state", "scope", "qualification", "findings", "review_evidence"}
         and review["schema"] == "cec-a4-successor-recovery-independent-review-v1"
         and review["state"] == "ACCEPT" and review["scope"] == SCOPE and review["findings"] == []
         and review["qualification"] == value["qualification"]
         and all(review[key] == expected for key, expected in bindings.items()), "RECOVERY_INDEPENDENT_REVIEW_BINDINGS")
    ref = review["review_evidence"]
    need(type(ref) is dict and set(ref) == {"path", "sha256"} and digest(ref["sha256"]), "RECOVERY_REVIEW_REFERENCE")
    evidence = B.canonical(Path(ref["path"]), B.SUPPORT / "evidence")
    need(B.sha(evidence) == ref["sha256"] and 1 <= evidence.stat().st_size <= 1024*1024, "RECOVERY_REVIEW_EVIDENCE_CHANGED")
    for relative in (SELF, HELPER):
        need(B.sha(B.ROOT / relative) == value["source_sha256"][relative], "RECOVERY_CONTROLLER_SOURCE_CHANGED")
    if run is not None:
        need(run.manifest["code_commit"] == value["source_commit"], "RECOVERY_RUN_SOURCE_COMMIT_JOIN")
        path = image(record, run.path / "bin" / ROLE, value["source_sha256"], B)
    return {ROLE: path}


class NativeRecoverySession:
    def __init__(self, *, S, B, C, lab, run, held, holders, net_fds, user_fd,
                 items, accounting, client, owned, launch, directory, declaration, work_deadline, freezes):
        self.S, self.B, self.C, self.lab, self.run, self.held = S, B, C, lab, run, held
        self.holder, self.net_fd, self.user_fd = holders["client"], net_fds["client"], user_fd
        self.items, self.accounting, self.client = items, accounting, client
        self.declaration = shape(declaration)
        self.authority = authority_record(declaration["authority"], B)
        paths = validate_authority(self.authority, S.PLAN, freezes, B, run)
        self.helper = {**self.authority["roles"][ROLE], "path": str(paths[ROLE])}
        self.work_deadline = work_deadline
        self.directory = Path(directory) / "a4-recovery"
        self.children = []
        self.sender = None
        self.completed = False
        self.failed = False
        self.result = {"schema": "cec-a4-successor-recovery-native-result-v1", "status": "RUNNING",
                       "scope": "ordinary native sender disappearance and fresh backup rescan; no N02 load", "stages": {}}
        self.check_sources()
        need(run.manifest["run_id"] == declaration["run_id"] and run.manifest_hash == declaration["manifest_sha256"]
             and run.manifest["mode"] == "cec" and run.manifest["binaries"]["wallet"]["sha256"] == declaration["wallet_binary_sha256"],
             "RECOVERY_RUN_BINDING")
        need(type(work_deadline) is int and S.now_ns() < work_deadline <= S.PLAN["work_deadline_ns"],
             "RECOVERY_DEADLINE")
        self.directory.mkdir(mode=0o700)
        S.private_dir(self.directory)
        for name in ("sender_config", "recipient_config"):
            ref = declaration[name]
            relative = str(Path(ref["path"]).relative_to(run.path))
            need(run.manifest["immutable_files_sha256"].get(relative) == ref["sha256"], "RECOVERY_INITIALIZER_PIN")
            self.reference(ref, MAX_JSON)
        self.reference(declaration["payment_request"], MAX_JSON)

    def reference(self, ref, maximum):
        raw = self.S.read(Path(ref["path"]), maximum)
        need(self.S.sha(raw) == ref["sha256"], "RECOVERY_REFERENCE_CHANGED")
        return raw

    def check_sources(self):
        for relative in (SELF, HELPER):
            expected = self.authority["source_sha256"][relative]
            # The primary source authority supplies the final hashes. No pin is
            # inferred from a stale last build or selected by modification time.
            raw = self.S.read(self.S.REPO / relative, self.S.SOURCE_LIMIT, False)
            need(self.S.sha(raw) == expected, "RECOVERY_SOURCE_CHANGED")
        helper = self.helper
        meta = os.stat(helper["path"], follow_symlinks=False)
        need(meta.st_size == helper["bytes"], "RECOVERY_HELPER_IDENTITY")
        if meta.st_nlink != 1:
            shared_image(Path(helper["path"]), helper["sha256"], helper["bytes"])
            return
        fd = os.open(helper["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = os.fstat(fd)
            need(os.path.samestat(meta, opened), "RECOVERY_HELPER_CHANGED")
            digestor = hashlib.sha256()
            while block := os.read(fd, 1024*1024): digestor.update(block)
            after = os.fstat(fd)
            need((opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) ==
                 (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                 and digestor.hexdigest() == helper["sha256"], "RECOVERY_HELPER_CHANGED")
        finally:
            os.close(fd)

    def continuity(self, *, live=True):
        need(not self.failed, "RECOVERY_FAILED_SESSION")
        self.held.assert_held(self.run)
        self.check_sources()
        if live:
            self.S.daemons_live(self.run, self.items)

    def until(self, seconds, *, final=False):
        need(type(seconds) is int and 1 <= seconds <= 120, "RECOVERY_STAGE_BUDGET")
        return min(self.S.PLAN["work_deadline_ns"] if final else self.work_deadline,
                   self.S.now_ns() + seconds*NS)

    def config(self, name, role):
        raw = self.reference(self.declaration[name + "_config"], MAX_JSON)
        value = self.S.parsed(raw, MAX_JSON)
        roster = {v["operator_id"]: v for v in self.run.manifest["validators"]}
        need(role in ("v001", "v002") and value.get("schema") == "cec-wallet-cli-v1"
             and value.get("expected_config_hash") == self.run.manifest["config_hash_hex"], "RECOVERY_CONFIG_CONTEXT")
        # Only routing changes. All wallet, keyring, native verifier and profile
        # paths remain exactly the initializer's source-bound configuration.
        value = {**value, "api_address": roster[role]["api_address"]}
        path = self.directory / (name + "-" + role + "-config.json")
        self.S.new_file(path, self.S.encoded(value, MAX_JSON))
        return path

    def launch_client(self, label, argv, image_sha, *, interactive=False):
        before = len(self.S.OWNED)
        try:
            item = self.S.start_exec(label, self.net_fd, self.user_fd, argv, image_sha,
                                     interactive=interactive, workers=1)
            need(len(self.S.OWNED) == before+1 and self.S.OWNED[-1] is item, "RECOVERY_RETAINED_CLIENT")
            self.children.append(item)
            if label == "a4-recovery-sender":
                self.accounting.tag(item["child"], "driver")
            return item
        except BaseException:
            for item in self.S.OWNED[before:]:
                if not any(old is item for old in self.children): self.children.append(item)
            raise

    def terminal(self, item, until):
        code = self.S.reap(item, until/NS)
        record = item["record"]
        need(code == 0 and record["reaped"] is True and record["identity_absent"] is True
             and os.fstat(item["stderr"].fileno()).st_size == 0, "RECOVERY_CLIENT_TERMINAL")
        return {key: record[key] for key in ("pid", "start_ticks", "exit_code", "reaped", "identity_absent")}

    def receive(self, config, tx, label, until):
        argv = [self.run.binary("wallet"), "receive", "--config", str(config), "--tx-id", tx,
                "--request", self.declaration["payment_request"]["path"]]
        item = self.launch_client(label, argv, self.declaration["wallet_binary_sha256"])
        identity = self.terminal(item, until)
        value = self.S.parsed(self.S.read_output(item, MAX_JSON), MAX_JSON)
        need(value.get("tx_id_hex") == tx and value.get("state") in ("CHECKPOINTED", "FINAL_NOT_YET_SPENDABLE")
             and value.get("receipt_independently_verified") is True
             and type(value.get("checkpoint_height_verified")) is int, "RECOVERY_INDEPENDENT_RECEIPT")
        return {"result": value, "child": identity, "observed_ns": self.S.now_ns(),
                "receipt_fetched_from_validator": True, "native_proof_and_receipt_verified": True,
                "final_receipt_only": value["state"] == "FINAL_NOT_YET_SPENDABLE"}

    def checkpoint_after_sender(self, config, tx, first, until):
        """Await ordinary node availability relay, within second receipt's budget.

        Every observation uses the production wallet's authenticated replay and
        exact-payment receive path. History height or an API status alone cannot
        satisfy inclusion. The owned sender remains closed throughout.
        """
        need(self.sender["record"].get("reaped") is True
             and self.sender["record"].get("identity_absent") is True,
             "RECOVERY_CHECKPOINT_SENDER_NOT_CLOSED")
        attempts = self.result["stages"]["checkpoint_inclusion_attempts"] = []
        observation = first
        with self.S.deadline_scope(until):
            for index in range(19):
                self.continuity()
                value = observation["result"]
                need(value.get("tx_id_hex") == tx
                     and value.get("receipt_independently_verified") is True
                     and value.get("state") in ("CHECKPOINTED", "FINAL_NOT_YET_SPENDABLE")
                     and type(value.get("checkpoint_height_verified")) is int
                     and 1 <= value["checkpoint_height_verified"] <= 4096,
                     "RECOVERY_CHECKPOINT_OBSERVATION")
                attempts.append(observation)
                self.S.new_file(self.directory / f"checkpoint-observation-{index:02}.json",
                                self.S.encoded(observation, MAX_JSON))
                if value["state"] == "CHECKPOINTED":
                    return observation
                need(index < 18 and self.S.now_ns() < until,
                     "RECOVERY_CHECKPOINT_INCLUSION_NOT_OBSERVED")
                time.sleep(min(5, self.S.remaining(5)))
                need(self.S.now_ns() < until, "RECOVERY_CHECKPOINT_INCLUSION_NOT_OBSERVED")
                observation = self.receive(config, tx,
                    f"a4-recovery-checkpoint-receive-{index+1:02}", until)
        raise Failure("RECOVERY_CHECKPOINT_INCLUSION_NOT_OBSERVED")

    def execute(self):
        try:
            self.continuity()
            sender_config = self.config("sender", "v001")
            first_config = self.config("recipient", "v001")
            second_config = self.config("recipient", "v002")
            job = {"schema": "cec-a4-successor-wallet-recovery-job-v1", "action": "sender_send_wait",
                   "config": str(sender_config), "private_directory": str(self.directory),
                   "history_directory": None, "height": None, "tx_id_hex": "",
                   "request": self.declaration["payment_request"]["path"],
                   "output": str(self.directory / "sender-admitted.json"), "disconnect_timeout_seconds": 300}
            job_path = self.directory / "sender-job.json"
            self.S.new_file(job_path, self.S.encoded(job, MAX_JSON))
            with self.S.deadline_scope(self.until(120)):
                self.sender = self.launch_client("a4-recovery-sender", [self.helper["path"],
                    "--input", str(job_path)], self.helper["sha256"], interactive=True)
                admitted = self.sender["line"].receive(120)
                need(admitted.get("schema") == "cec-a4-successor-sender-admitted-v1" and digest(admitted.get("tx_id_hex"))
                     and admitted.get("state") == "PENDING_UNKNOWN" and admitted.get("admission_reported") is True
                     and admitted.get("retry_exact_bytes") is True
                     and admitted.get("owned_sender_pid") == self.sender["child"].pid, "RECOVERY_SENDER_ADMISSION")
            tx = admitted["tx_id_hex"]
            self.result["stages"]["actual_sender_pending_unknown"] = admitted
            self.result["stages"]["publication_before_disconnect"] = self.receive(first_config, tx,
                "a4-recovery-first-receive", self.until(90))
            self.S.owned_identity(self.sender, True)
            # A verified PC was observed while the owned sender process lived.
            # Sender termination precedes the distinct second validator fetch.
            until = self.until(10)
            with self.S.deadline_scope(until):
                self.sender["line"].send({"schema": "cec-a4-successor-disconnect-v1", "command": "disconnect"})
                terminal = self.sender["line"].receive_terminal(10)
                need(terminal == {"schema": "cec-a4-successor-sender-disconnected-v1", "tx_id_hex": tx,
                     "outcome": "NORMAL_EXIT"}, "RECOVERY_SENDER_DISCONNECT_ACK")
                identity = self.terminal(self.sender, until)
            self.result["stages"]["sender_after_publication_closed"] = {"child": identity, "observed_ns": self.S.now_ns()}
            # The second real receipt and subsequent inclusion observations
            # share one fixed 90s stage, not an added native case allowance.
            until = self.until(90)
            second = self.receive(second_config, tx, "a4-recovery-second-receive", until)
            self.result["stages"]["receipt_after_sender_disappearance"] = second
            self.result["tx_id_hex"] = tx
            self.result["recipient_config"] = str(second_config)
            self.result["status"] = "SENDER_RECEIPT_PASS_CHECKPOINT_NOT_OBSERVED_BACKUP_NOT_RUN"
            self.S.new_file(self.directory / "receipt-before-checkpoint.json",
                            self.S.encoded(self.result, MAX_JSON))
            self.result["stages"]["checkpoint_inclusion_after_sender_disappearance"] = \
                self.checkpoint_after_sender(second_config, tx, second, until)
            self.result["tx_id_hex"] = tx
            self.result["recipient_config"] = str(second_config)
            self.result["status"] = "SENDER_RECEIPT_CHECKPOINT_PASS_BACKUP_NOT_RUN"
            self.continuity()
            return self.result
        except BaseException:
            self.failed = True
            raise

    def after_stopped(self, replay):
        """Called before begin_cleanup, after common actual signed replay/stop."""
        need(not self.failed and not self.completed and self.result.get("tx_id_hex"), "RECOVERY_BACKUP_ORDER")
        self.continuity(live=False)
        included = self.result["stages"]["checkpoint_inclusion_after_sender_disappearance"]["result"]
        need(included.get("tx_id_hex") == self.result["tx_id_hex"]
             and included.get("state") == "CHECKPOINTED"
             and included.get("receipt_independently_verified") is True,
             "RECOVERY_BACKUP_REQUIRES_CHECKPOINT_INCLUSION")
        need(all(i["record"].get("reaped") and i["record"].get("identity_absent") for i in self.items),
             "RECOVERY_NATIVE_NOT_STOPPED")
        need(type(replay) is dict and replay.get("status") == "PASS" and replay.get("validators") == 4
             and replay.get("verified", {}).get("status") == "VERIFIED_SIGNED_FULL_REPLAY"
             and type(replay.get("height")) is int and 1 <= replay["height"] <= 4096, "RECOVERY_FULL_SIGNED_REPLAY")
        need(replay["height"] >= self.result["stages"]["checkpoint_inclusion_after_sender_disappearance"]["result"]["checkpoint_height_verified"],
             "RECOVERY_SIGNED_PREFIX_BELOW_WALLET_OBSERVATION")
        relative = Path(replay["evidence"])
        need(not relative.is_absolute() and ".." not in relative.parts, "RECOVERY_REPLAY_PATH")
        source = self.run.path / relative / "v002"
        directory = self.directory / "backup-rescan"
        directory.mkdir(mode=0o700)
        history = directory / "signed-history"
        history.mkdir(mode=0o700)
        total = 0
        for height in range(1, replay["height"]+1):
            for kind, bound in (("block", 16*1024**2), ("commit", 4*1024**2)):
                self.S.remaining()
                name = f"{kind}-{height}.json"
                raw = self.S.read(source / name, bound)
                total += len(raw)
                need(total <= 64*1024**2, "RECOVERY_HISTORY_BOUND")
                self.S.new_file(history / name, raw)
        job = {"schema": "cec-a4-successor-wallet-recovery-job-v1", "action": "backup_rescan",
               "config": self.result["recipient_config"], "private_directory": str(directory),
               "history_directory": str(history), "height": replay["height"], "tx_id_hex": self.result["tx_id_hex"],
               "request": self.declaration["payment_request"]["path"], "output": str(directory / "result.json"),
               "disconnect_timeout_seconds": None}
        job_path = directory / "job.json"
        self.S.new_file(job_path, self.S.encoded(job, MAX_JSON))
        # Offline backup uses the existing common final-collection reserve;
        # live driver work cannot consume or extend this fixed 90s allowance.
        until = self.until(90, final=True)
        before = len(self.S.OWNED)
        with self.S.deadline_scope(until):
            # Offline helper: ordinary host command with its frozen image hash.
            # Its native observer child is owned/reaped by production NativeProcess.
            try:
                raw, item = self.S.command("a4-recovery-backup", [self.helper["path"], "--input", str(job_path)],
                                          self.helper["sha256"], 90, MAX_JSON, workers=1)
            finally:
                for item in self.S.OWNED[before:]:
                    if not any(old is item for old in self.children): self.children.append(item)
            value = self.S.parsed(raw, MAX_JSON)
        need(value.get("schema") == "cec-a4-successor-wallet-backup-rescan-v1" and value.get("outcome") == "PASS"
             and value.get("tx_id_hex") == self.result["tx_id_hex"] and value.get("verified_height") == replay["height"]
             and value.get("backup_mode") == "0600" and value.get("backup_plaintext_exported") is False
             and all(value.get(k) is True for k in ("fresh_wallet_directory", "full_history_from_trusted_genesis",
                 "checkpointed_payment_independently_owned", "owned_values_match", "seed_recovery_guard_preserved")),
             "RECOVERY_BACKUP_RESCAN_RESULT")
        self.result["stages"]["fresh_encrypted_secret_backup_rescan"] = {
            key: value[key] for key in ("schema", "outcome", "tx_id_hex", "fresh_wallet_directory",
                "full_history_from_trusted_genesis", "verified_height", "checkpointed_payment_independently_owned",
                "owned_values_match", "seed_recovery_guard_preserved", "backup_mode", "backup_plaintext_exported", "scope")
        }
        self.result["status"] = "PASS"
        self.completed = True
        self.S.new_file(self.directory / "result.json", self.S.encoded(self.result, MAX_JSON))
        return self.result

    def close(self, deadline):
        primary = None
        for item in self.children:
            if item["record"].get("reaped"):
                continue
            try:
                self.S.send_signal(item, signal.SIGTERM)
                self.S.reap(item, deadline/NS)
            except BaseException as error:
                if primary is None: primary = error
        if primary is not None:
            raise primary


def prepare_native(**components):
    return NativeRecoverySession(**components)
