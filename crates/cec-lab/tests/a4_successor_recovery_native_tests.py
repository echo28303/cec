#!/usr/bin/env python3
"""Focused controller lifecycle regressions; no native acceptance claim."""
import importlib.util
import copy
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import time
import types
import unittest
import tempfile

path = Path(__file__).with_name("a4_successor_recovery_native.py")
spec = importlib.util.spec_from_file_location("a4_recovery_tested", path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
input_spec=importlib.util.spec_from_file_location("a4_recovery_inputs",Path(__file__).resolve().parents[3]/"scripts/cec-a4-recovery-inputs.py")
I=importlib.util.module_from_spec(input_spec);input_spec.loader.exec_module(I)


class InputProjectionTests(unittest.TestCase):
    def case(self):
        tx="a"*64
        child={"exit_code":0,"reaped":True,"identity_absent":True}
        def receive(at):
            return {"observed_ns":at,"child":dict(child),"receipt_fetched_from_validator":True,
                "native_proof_and_receipt_verified":True,"result":{"tx_id_hex":tx,
                "receipt_independently_verified":True,"checkpoint_height_verified":3,"private_value":"PUBLIC_SUPPRESSED_FIELD"}}
        backup={"verified_height":4,"tx_id_hex":tx,"outcome":"PASS","backup_mode":"0600","backup_plaintext_exported":False,
            "fresh_wallet_directory":True,"full_history_from_trusted_genesis":True,
            "checkpointed_payment_independently_owned":True,"owned_values_match":True,"seed_recovery_guard_preserved":True,
            "backup_sha256":"b"*64}
        native={"schema":"cec-a4-successor-recovery-native-result-v1","status":"PASS","tx_id_hex":tx,
            "recipient_config":"PUBLIC_PRIVATE_PATH","stages":{"actual_sender_pending_unknown":{"state":"PENDING_UNKNOWN",
                "tx_id_hex":tx,"admission_reported":True,"retry_exact_bytes":True},
                "publication_before_disconnect":receive(10),"sender_after_publication_closed":{"observed_ns":20,"child":dict(child)},
                "receipt_after_sender_disappearance":receive(30),"fresh_encrypted_secret_backup_rescan":backup}}
        replay={"status":"PASS","validators":4,"height":4,"verified":{"status":"VERIFIED_SIGNED_FULL_REPLAY"}}
        return native,replay

    def test_projection_excludes_private_values_paths_and_backup_digest(self):
        native,replay=self.case();value=I.projection(native,replay);raw=json.dumps(value)
        self.assertEqual(value["verified_height"],4)
        self.assertEqual(value["resource_measurements"],"NOT_RUN_FOR_THIS_CASE")
        for private in ("backup_sha256","private_value","recipient_config","PUBLIC_SUPPRESSED_FIELD","PUBLIC_PRIVATE_PATH"):
            self.assertNotIn(private,raw)

    def test_projection_rejects_order_identity_tx_and_backup_replay_swaps(self):
        native,replay=self.case()
        changes=[lambda n,r:n["stages"]["sender_after_publication_closed"].update(observed_ns=5),
            lambda n,r:n["stages"]["sender_after_publication_closed"]["child"].update(reaped=False),
            lambda n,r:n["stages"]["receipt_after_sender_disappearance"]["result"].update(tx_id_hex="c"*64),
            lambda n,r:n["stages"]["fresh_encrypted_secret_backup_rescan"].update(verified_height=5),
            lambda n,r:n["stages"]["fresh_encrypted_secret_backup_rescan"].update(seed_recovery_guard_preserved=False),
            lambda n,r:r.update(validators=3)]
        for index,change in enumerate(changes):
            with self.subTest(index=index):
                n,r=copy.deepcopy(native),copy.deepcopy(replay);change(n,r)
                with self.assertRaises(I.Refused):I.projection(n,r)

    def test_public_generation_does_not_overwrite_and_binds_funded_wallet_roster(self):
        with tempfile.TemporaryDirectory() as tmp:
            original=I.ROOT;I.ROOT=Path(tmp)
            self.addCleanup(setattr,I,"ROOT",original)
            (I.ROOT/".local").mkdir(mode=0o700)
            output=I.ROOT/".local/inputs"
            value=I.public(output)
            self.assertEqual(value["required_wallet_scan_groups"],[4,1])
            self.assertFalse(value["placeholder_driver_executed"])
            self.assertEqual([w["name"] for w in I.initializer()["wallets"]],I.WALLETS)
            self.assertEqual(sum(int(a) for w in I.initializer()["wallets"] for a in w["allocations_atomic"]),200)
            before=(output/"DECLARATION.json").read_bytes()
            with self.assertRaises(I.Refused):I.public(output)
            self.assertEqual((output/"DECLARATION.json").read_bytes(),before)
            self.assertEqual({p.name for p in output.iterdir()},{"DECLARATION.json","initializer-plan.json","workload.json"})
            self.assertTrue(all(p.stat().st_mode & 0o777==0o600 for p in output.iterdir()))

    def test_only_address_command_and_typed_fixed_schedule_are_constructed(self):
        run=types.SimpleNamespace(path=Path("/PUBLIC/run"),binary=lambda _:"/PUBLIC/run/bin/cec-wallet")
        self.assertEqual(I.fixed_address_argv(run),["/PUBLIC/run/bin/cec-wallet","address","--config","/PUBLIC/run/wallet-configs/r00.json"])
        manifest={"run_id":"a"*32,"binaries":{"wallet":{"sha256":"b"*64}}}
        ref={"path":"/PUBLIC/ref","sha256":"c"*64}
        value=I.declaration(ref,manifest,"d"*64,ref,ref,ref)
        M.shape(value)
        self.assertEqual(value["schedule"],I.SCHEDULE)
        self.assertNotIn("helper",value)
        self.assertNotIn("argv",value)


class AuthorityTests(unittest.TestCase):
    """Synthetic public authority documents; no compilation/native qualification claim."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.support = self.root / "support"
        self.evidence = self.support / "evidence"
        self.evidence.mkdir(parents=True)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.source_map = {}
        for relative in (M.SELF, M.HELPER):
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"PUBLIC_UNIT_SOURCE_" + relative.encode())
            self.source_map[relative] = self.sha(path)
        image = self.repo / ".local/images" / M.ROLE
        image.parent.mkdir(parents=True)
        image.write_bytes(b"PUBLIC_SYNTHETIC_UNIT_IMAGE")
        image.chmod(0o700)
        run_path = self.repo / ".local/run"
        runtime = run_path / "bin" / M.ROLE
        runtime.parent.mkdir(parents=True)
        runtime.write_bytes(image.read_bytes())
        runtime.chmod(0o700)
        self.runtime = runtime
        commit = "a" * 40
        self.run = types.SimpleNamespace(path=run_path, manifest={"code_commit":commit})
        build = self.doc("build.json", {"source_commit":commit, "source_files":self.source_map})
        driver = self.doc("driver.json", {"git_head":commit})
        network = self.doc("network.json", {"source_sha256":self.source_map})
        self.plan = {"input":{"build_freeze":build}}
        self.freezes = {"source_sha256":self.source_map, "driver_freeze_sha256":driver["sha256"],
                        "network_freeze_sha256":network["sha256"]}
        bindings = {"source_commit":commit, "source_sha256":self.source_map,
                    "build_freeze":build, "driver_freeze":driver, "network_freeze":network,
                    "role_sha256":{M.ROLE:self.sha(image)}}
        command = self.doc("command.json", {"state":"TERMINAL", "exit_code":0, "timed_out":False})
        qualification = self.doc("qualification.json", {**bindings,
            "schema":"cec-a4-successor-recovery-component-qualification-v1", "state":"PASS", "scope":M.SCOPE,
            "commands":{command["path"]:command["sha256"]}})
        review_bytes = self.evidence / "review.txt"
        review_bytes.write_bytes(b"PUBLIC_SYNTHETIC_UNIT_REVIEW")
        review = self.doc("review.json", {**bindings, "schema":"cec-a4-successor-recovery-independent-review-v1",
            "state":"ACCEPT", "scope":M.SCOPE, "qualification":qualification, "findings":[],
            "review_evidence":{"path":str(review_bytes), "sha256":self.sha(review_bytes)}})
        self.value = {k:bindings[k] for k in ("source_commit", "source_sha256", "build_freeze", "driver_freeze", "network_freeze")}
        self.value.update(schema=M.AUTHORITY_SCHEMA, state="REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN",
            roles={M.ROLE:{"path":str(image), "sha256":self.sha(image), "bytes":image.stat().st_size, "source":M.HELPER}},
            qualification=qualification, independent_review=review)
        self.B = types.SimpleNamespace(ROOT=self.repo, SUPPORT=self.support, sha=self.sha,
            canonical=self.canonical, read_json=lambda p:json.loads(Path(p).read_bytes()),
            resolve_driver_freeze=lambda p,h:(json.loads(Path(p).read_bytes()),self.source_map,{}),
            pinned_evidence=self.pinned)

    @staticmethod
    def sha(path):
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    def doc(self, name, value):
        path = self.evidence / name
        path.write_text(json.dumps(value))
        return {"path":str(path), "sha256":self.sha(path)}

    @staticmethod
    def canonical(path, root):
        path, root = Path(path), Path(root)
        M.need(path.is_absolute() and path.resolve(strict=True) == path and path.is_relative_to(root), "UNIT_CANONICAL")
        return path

    def pinned(self, commands):
        M.need(type(commands) is dict and len(commands) > 0, "UNIT_COMMANDS")
        for path, expected in commands.items():
            M.need(self.sha(path) == expected, "UNIT_COMMAND_HASH")
            value = json.loads(Path(path).read_bytes())
            M.need(value == {"state":"TERMINAL", "exit_code":0, "timed_out":False}, "UNIT_COMMAND_PASS")

    def validate(self, value=None):
        return M.validate_authority(self.value if value is None else value, self.plan, self.freezes, self.B, self.run)

    def test_exact_authority_returns_fixed_runtime_copy(self):
        self.assertEqual(self.validate(), {M.ROLE:self.runtime})

    def test_source_commit_map_freeze_and_role_swaps_rejected(self):
        changes = [lambda v:v.update(source_commit="b"*40),
                   lambda v:v["source_sha256"].update({M.HELPER:"0"*64}),
                   lambda v:v["network_freeze"].update(sha256="0"*64),
                   lambda v:v["roles"].update(unrelated=v["roles"][M.ROLE]),
                   lambda v:v["roles"][M.ROLE].update(source=M.SELF)]
        for change in changes:
            with self.subTest(change=changes.index(change)):
                value=copy.deepcopy(self.value);change(value)
                with self.assertRaises(M.Failure):self.validate(value)

    def test_review_qualification_source_context_swap_rejected(self):
        for name in ("qualification", "independent_review"):
            with self.subTest(name=name):
                value=copy.deepcopy(self.value)
                document=json.loads(Path(value[name]["path"]).read_bytes())
                document["source_commit"]="b"*40
                value[name]=self.doc(name+"-swapped.json",document)
                with self.assertRaises(M.Failure):self.validate(value)

    def test_runtime_copy_and_run_commit_swap_rejected(self):
        self.runtime.write_bytes(b"PUBLIC_WRONG_RUNTIME_IMAGE")
        with self.assertRaises(M.Failure):self.validate()
        self.runtime.write_bytes(Path(self.value["roles"][M.ROLE]["path"]).read_bytes())
        self.run.manifest["code_commit"]="b"*40
        with self.assertRaises(M.Failure):self.validate()


class Tests(unittest.TestCase):
    def test_pre_return_launch_failure_retains_and_closes_actual_owned_child(self):
        owned = []
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time;time.sleep(30)"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: child.kill() if child.poll() is None else None)
        item = {"child": child, "record": {"reaped": False}}
        def launch(*args, **kwargs):
            owned.append(item)
            raise RuntimeError("PUBLIC_PRE_RETURN_FAILURE")
        def reap(value, until):
            value["child"].wait(timeout=max(.01, until-time.monotonic()))
            value["record"]["reaped"] = True
        session = object.__new__(M.NativeRecoverySession)
        session.S = types.SimpleNamespace(OWNED=owned, start_exec=launch,
            send_signal=lambda value, number: value["child"].send_signal(number), reap=reap)
        session.children, session.net_fd, session.user_fd = [], 10, 11
        with self.assertRaisesRegex(RuntimeError, "PUBLIC_PRE_RETURN_FAILURE"):
            session.launch_client("a4-recovery-sender", ["PUBLIC_FIXED_IMAGE"], "0"*64, interactive=True)
        self.assertEqual(session.children, [item])
        session.close(time.monotonic_ns()+2*10**9)
        self.assertTrue(item["record"]["reaped"])
        self.assertEqual(child.returncode, -signal.SIGTERM)

    def test_close_continues_after_first_owned_child_cleanup_failure(self):
        attempted = []
        first, second = ({"record": {"reaped": False}, "name": name} for name in ("first", "second"))
        def send(item, number):
            attempted.append(item["name"])
            if item is first:
                raise RuntimeError("PUBLIC_CLEANUP_FAILURE")
        session = object.__new__(M.NativeRecoverySession)
        session.children = [first, second]
        session.S = types.SimpleNamespace(send_signal=send, reap=lambda item, until: item["record"].update(reaped=True))
        with self.assertRaisesRegex(RuntimeError, "PUBLIC_CLEANUP_FAILURE"):
            session.close(time.monotonic_ns()+2*10**9)
        self.assertEqual(attempted, ["first", "second"])
        self.assertTrue(second["record"]["reaped"])


if __name__ == "__main__":
    unittest.main()
