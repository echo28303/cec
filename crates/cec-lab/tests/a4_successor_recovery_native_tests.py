#!/usr/bin/env python3
"""Focused controller lifecycle regressions; no native acceptance claim."""
import importlib.util
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import types
import unittest
from unittest import mock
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
                "receipt_independently_verified":True,"state":"FINAL_NOT_YET_SPENDABLE","checkpoint_height_verified":3,"private_value":"PUBLIC_SUPPRESSED_FIELD"}}
        backup={"verified_height":4,"tx_id_hex":tx,"outcome":"PASS","backup_mode":"0600","backup_plaintext_exported":False,
            "fresh_wallet_directory":True,"full_history_from_trusted_genesis":True,
            "checkpointed_payment_independently_owned":True,"owned_values_match":True,"seed_recovery_guard_preserved":True,
            "backup_sha256":"b"*64}
        native={"schema":"cec-a4-successor-recovery-native-result-v1","status":"PASS","tx_id_hex":tx,
            "recipient_config":"PUBLIC_PRIVATE_PATH","stages":{"actual_sender_pending_unknown":{"state":"PENDING_UNKNOWN",
                "tx_id_hex":tx,"admission_reported":True,"retry_exact_bytes":True},
                "publication_before_disconnect":receive(10),"sender_after_publication_closed":{"observed_ns":20,"child":dict(child)},
                "receipt_after_sender_disappearance":receive(30),"fresh_encrypted_secret_backup_rescan":backup}}
        included=receive(40);included["result"].update(state="CHECKPOINTED",checkpoint_height_verified=4)
        native["stages"]["checkpoint_inclusion_after_sender_disappearance"]=included
        replay={"status":"PASS","validators":4,"height":4,"verified":{"status":"VERIFIED_SIGNED_FULL_REPLAY"}}
        return native,replay

    def test_projection_excludes_private_values_paths_and_backup_digest(self):
        native,replay=self.case();value=I.projection(native,replay);raw=json.dumps(value)
        self.assertEqual(value["verified_height"],4)
        self.assertTrue(value["authenticated_checkpoint_inclusion_after_sender_disappearance"])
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
            lambda n,r:r.update(validators=3),
            lambda n,r:n["stages"]["checkpoint_inclusion_after_sender_disappearance"]["result"].update(state="FINAL_NOT_YET_SPENDABLE"),
            lambda n,r:n["stages"]["checkpoint_inclusion_after_sender_disappearance"]["result"].update(tx_id_hex="c"*64),
            lambda n,r:n["stages"]["checkpoint_inclusion_after_sender_disappearance"].update(observed_ns=25),
            lambda n,r:n["stages"]["checkpoint_inclusion_after_sender_disappearance"]["result"].update(checkpoint_height_verified=5),
            lambda n,r:n["stages"].pop("checkpoint_inclusion_after_sender_disappearance")]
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


class RecoveryCloseoutTests(unittest.TestCase):
    """Public typed component inputs only; these tests never claim native execution."""
    @staticmethod
    def case():
        process_rows=[]; retained=[]; direct=[]; cleanup=[]; terminal=[]
        for i,(kind,index) in enumerate([(k,j) for k in ('node','engine') for j in range(4)]+[('driver',None)]):
            pid,tick=1000+i,500+i
            direct.append({'pid':pid,'start_ticks':tick,'role':kind,'validator_index':index,
                'terminal':'WAIT4_REAPED','exit_code':0})
            cleanup.append({'pid':pid,'start_ticks':tick,'reaped':True,'identity_absent':True})
            terminal.append({'pid':pid,'start_ticks':tick,'identity_absent':True})
            if kind!='driver':
                process_rows.append({'operator':f'v{index:03}','kind':kind,'pid':pid,'start_ticks':str(tick),
                    'terminal':'EXIT_OBSERVED','exit_code':0})
                retained.append({'pid':pid,'start_ticks':str(tick),'kind':kind,
                    'terminal':'OWNED_CHILD_REAPED','exit_code':0})
        result={'schema':'cec-concurrent-supervisor-v1','status':'PASS','kind':'real_wallet','mode':'cec',
            'driver_exit_code':0,'performance_population':False,'scenario_actions':1,'warmup_actions':0,
            'measured_actions':0,'cleanup_failure_codes':[],
            'stopped':{'status':'STOPPED','process_records':8,'history_preserved':True,'already_stopped':False},
            'lifecycle_task_io':{'schema':'cec-lifecycle-task-io-v1','complete':True,'reason_codes':[],
                'remaining_direct_children':[],'subreaper_enabled':True,'direct_children':direct,'adopted_children':[]},
            'owned_network_children':retained,'namespace_cleanup':cleanup,'namespace_fds_closed':True,
            'namespace_lease_released':True,'namespace_census':{'identities':terminal,'identities_absent':len(terminal),
                'only_outer_and_wrapper_ancestors_live':True,'external_unit_and_cgroup_absence':'REQUIRED_AFTER_WRAPPER_EXIT'},
            'forwarders':{k:{'status':'STOPPED'} for k in ('client','v000','v001','v002','v003')}}
        return result,process_rows

    def test_recovery_terminal_actual_schema_census_and_refusals(self):
        B=I.load('scripts/cec-bench-concurrent.py','a4_recovery_closeout_component')
        result,rows=self.case()
        identities=B.recovery_terminal_identities(result,rows)
        self.assertEqual(identities,{(1000+i,500+i) for i in range(9)})
        changes=[lambda r,p:r['lifecycle_task_io'].update(complete=False),
            lambda r,p:r['lifecycle_task_io']['direct_children'][0].update(validator_index=1),
            lambda r,p:p.pop(),lambda r,p:p[0].update(operator='v999'),
            lambda r,p:r['owned_network_children'][0].update(start_ticks='9999'),
            lambda r,p:r['namespace_cleanup'][0].update(reaped=False),
            lambda r,p:r.update(namespace_fds_closed=False),lambda r,p:r.update(namespace_lease_released=False),
            lambda r,p:r['namespace_census']['identities'][0].update(identity_absent=False),
            lambda r,p:r['forwarders']['v000'].update(status='FAIL'),
            lambda r,p:r['stopped'].update(history_preserved=False),
            lambda r,p:r.update(measured_actions=1),lambda r,p:r.update(cleanup_failure_codes=['PUBLIC_FAILURE'])]
        for index,change in enumerate(changes):
            with self.subTest(index=index):
                a,b=copy.deepcopy(result),copy.deepcopy(rows);change(a,b)
                with self.assertRaises(B.Failure):B.recovery_terminal_identities(a,b)

    def test_private_backup_result_cannot_swap_tx_or_guard_flags(self):
        B=I.load('scripts/cec-bench-concurrent.py','a4_recovery_backup_join_component')
        native,_=InputProjectionTests().case()
        stage=native['stages']['fresh_encrypted_secret_backup_rescan']
        stage.pop('backup_sha256',None)  # Actual native producer strips this private digest.
        stage.update(schema='cec-a4-successor-wallet-backup-rescan-v1', scope='PUBLIC_STRUCTURAL_COMPONENT_ONLY')
        private_backup={**stage,'backup_sha256':'b'*64}
        self.assertIsNone(B.recovery_backup_result_join(native,private_backup))
        for key,value in [('tx_id_hex','c'*64),('seed_recovery_guard_preserved',False),
                ('owned_values_match',False),('backup_mode','0666'),('verified_height',5),
                ('schema','cec-unrelated-result-v1'),('scope','PUBLIC_WRONG_SCOPE'),('outcome','FAIL')]:
            with self.subTest(key=key):
                changed={**private_backup,key:value}
                with self.assertRaises(B.Failure):B.recovery_backup_result_join(native,changed)

    def test_resource_exemption_requires_exact_recovery_consumer(self):
        X=I.load('scripts/cec-concurrent-export.py','a4_recovery_closeout_consumer')
        result,_=self.case();native,replay=InputProjectionTests().case()
        result.update(run_id='public-run',manifest_sha256='a'*64,cgroup_io_mode='unavailable',a4_recovery=native)
        manifest={'run_id':'public-run','mode':'cec'}
        closeout={'schema':'cec-concurrent-closeout-v1','status':'PASS','supervisor_result_status':'PASS',
            'run_id':'public-run','cgroup_io_mode':'unavailable','lifecycle_accounting_complete':True,
            'resource_accounting_disposition':'RECOVERY_LIFECYCLE_ONLY_NO_RESOURCE_MEASUREMENT','result_sha256':'b'*64}
        X.stopped_context(result,closeout,manifest,'a'*64,'b'*64,execution='recovery')
        for execution in ('concurrent','w06','w09'):
            with self.subTest(execution=execution):
                with self.assertRaises(X.Failure):
                    X.stopped_context(result,closeout,manifest,'a'*64,'b'*64,execution=execution)
        for key,value in [('resource_accounting_disposition','MATCHING_LIFECYCLE_ACCOUNTING'),('result_sha256','c'*64)]:
            changed=copy.deepcopy(closeout);changed[key]=value
            with self.subTest(key=key):
                with self.assertRaises(X.Failure):X.stopped_context(result,changed,manifest,'a'*64,'b'*64,execution='recovery')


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
        path.chmod(0o600)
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

    def qualified_alias_fixture(self):
        """Exercise the real builder/controller with a disposable Store layout."""
        checkout = Path(__file__).resolve().parents[3]
        for relative in (M.SELF, I.SELF, "scripts/cec_artifacts.py"):
            target = self.repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((checkout / relative).read_bytes())
            target.chmod(0o600)
            self.source_map[relative] = self.sha(target)
        self.store = self.repo / ".local/unit-artifact-store"
        for relative in (".", "objects", "objects/sha256", "builds", "refs", "journals"):
            (self.store / relative).mkdir(mode=0o700, parents=True, exist_ok=True)
        self.aliases = []
        for name in ("historical", "current"):
            payload = b"PUBLIC_SYNTHETIC_UNIT_IMAGE_" + name.encode()
            digest = hashlib.sha256(payload).hexdigest()
            obj = self.store / "objects/sha256" / digest
            obj.write_bytes(payload)
            obj.chmod(0o500)
            alias = self.repo / ".local" / name / M.ROLE
            alias.parent.mkdir()
            os.link(obj, alias)
            self.aliases.append(alias)
        for patcher in (mock.patch.object(I, "ROOT", self.repo),
                        mock.patch.object(I, "CANDIDATE", self.evidence),
                        mock.patch.dict(os.environ, {"CEC_ARTIFACT_STORE":str(self.store)})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def qualified_alias_authority(self, alias):
        value = copy.deepcopy(self.value)
        value["source_sha256"] = dict(self.source_map)
        value["build_freeze"] = self.doc("alias-build.json", {
            "source_commit":value["source_commit"], "source_files":self.source_map})
        value["network_freeze"] = self.doc("alias-network.json", {"source_sha256":self.source_map})
        value["roles"][M.ROLE] = {"path":str(alias), "sha256":self.sha(alias),
                                  "bytes":alias.stat().st_size, "source":M.HELPER}
        bindings = {key:value[key] for key in ("source_commit", "source_sha256", "build_freeze",
                                               "driver_freeze", "network_freeze")}
        bindings["role_sha256"] = {M.ROLE:value["roles"][M.ROLE]["sha256"]}
        prior = json.loads(Path(self.value["qualification"]["path"]).read_bytes())
        value["qualification"] = self.doc("alias-qualification.json", {
            **bindings, "schema":prior["schema"], "state":"PASS", "scope":M.SCOPE,
            "commands":prior["commands"]})
        prior = json.loads(Path(self.value["independent_review"]["path"]).read_bytes())
        value["independent_review"] = self.doc("alias-review.json", {
            **bindings, "schema":prior["schema"], "state":"ACCEPT", "scope":M.SCOPE,
            "qualification":value["qualification"], "findings":[], "review_evidence":prior["review_evidence"]})
        return value

    def test_builder_accepts_two_independently_bound_readonly_store_aliases(self):
        self.qualified_alias_fixture()
        pins = []
        for alias in self.aliases:
            with self.subTest(alias=alias.parent.name):
                value = self.qualified_alias_authority(alias)
                authority = self.doc("alias-authority.json", value)
                self.assertEqual(I.qualified(Path(authority["path"]), self.B), value)
                self.assertEqual(alias.stat().st_mode & 0o777, 0o500)
                self.assertGreater(alias.stat().st_nlink, 1)
                pins.append(value["roles"][M.ROLE]["sha256"])
        self.assertNotEqual(*pins)

    def test_builder_rejects_wrong_role_outside_and_symlink_aliases(self):
        self.qualified_alias_fixture()
        outside = self.root / "outside-image"
        outside.write_bytes(self.aliases[0].read_bytes())
        outside.chmod(0o500)
        symlink = self.repo / ".local/symlink-image"
        symlink.symlink_to(self.aliases[0])
        for case in ("wrong-role", "outside", "symlink"):
            with self.subTest(case=case):
                value = self.qualified_alias_authority(self.aliases[0])
                if case == "wrong-role":
                    value["roles"]["unrelated"] = value["roles"].pop(M.ROLE)
                else:
                    value["roles"][M.ROLE]["path"] = str(outside if case == "outside" else symlink)
                authority = self.doc("bad-alias-authority.json", value)
                with self.assertRaises((I.Refused, M.Failure)):
                    I.qualified(Path(authority["path"]), self.B)

    def test_builder_rejects_changed_store_bytes_and_unreviewed_role_source(self):
        self.qualified_alias_fixture()
        alias = self.aliases[0]
        value = self.qualified_alias_authority(alias)
        value["roles"][M.ROLE]["source"] = M.SELF
        authority = self.doc("bad-source-authority.json", value)
        with self.assertRaisesRegex(Exception, "RECOVERY_HELPER_ROLE"):
            I.qualified(Path(authority["path"]), self.B)
        value = self.qualified_alias_authority(alias)
        authority = self.doc("changed-alias-authority.json", value)
        alias.chmod(0o700)
        alias.write_bytes(b"x" * alias.stat().st_size)
        alias.chmod(0o500)
        with self.assertRaisesRegex(Exception, "IMAGE_HASH|IMAGE_DIGEST|OBJECT|HASH|DIGEST"):
            I.qualified(Path(authority["path"]), self.B)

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


class CheckpointPrerequisiteTests(unittest.TestCase):
    """Retained public production result shape, with synthetic transaction IDs.

    FIRSTSOURCE15 produced independently verified receipt-only observations at
    height3. These regressions preserve that observation and model an ordinary
    authenticated checkpoint at height4; no native wallet/API is invoked.
    """
    def fixture(self, *, checkpoint=True):
        from contextlib import nullcontext
        from unittest.mock import patch
        tx="a"*64; clock=[30*M.NS]; launched=[]; continuity=[]
        native,_=InputProjectionTests().case()
        first=native["stages"]["receipt_after_sender_disappearance"]
        session=object.__new__(M.NativeRecoverySession)
        session.result={"stages":{}}
        session.sender={"record":{"reaped":True,"identity_absent":True}}
        session.work_deadline=220*M.NS
        session.directory=Path("/PUBLIC/PRIVATE_EVIDENCE")
        session.retained_observations=[]
        session.S=types.SimpleNamespace(now_ns=lambda:clock[0],PLAN={"work_deadline_ns":420*M.NS},
            deadline_scope=lambda until:nullcontext(),remaining=lambda cap:min(cap,(120*M.NS-clock[0])/M.NS),
            encoded=lambda value,bound:copy.deepcopy(value),
            new_file=lambda path,value:session.retained_observations.append((path,value)))
        session.continuity=lambda **kwargs:continuity.append(clock[0])
        def receive(config,observed_tx,label,until):
            self.assertEqual(observed_tx,tx);self.assertEqual(until,120*M.NS)
            launched.append(label)
            session.children.append({"label":label,"record":{"reaped":True,"identity_absent":True}})
            value=copy.deepcopy(first);value["observed_ns"]=clock[0]
            if checkpoint:value["result"].update(state="CHECKPOINTED",checkpoint_height_verified=4)
            return value
        session.children=[]
        session.receive=receive
        def sleep(seconds):clock[0]+=int(seconds*M.NS)
        return session,tx,first,clock,launched,continuity,patch.object(M.time,"sleep",sleep)

    def test_receipt_only_then_exact_checkpoint_retains_both_observations(self):
        s,tx,first,clock,launched,live,wait=self.fixture()
        with wait:included=s.checkpoint_after_sender("PUBLIC_CONFIG",tx,first,120*M.NS)
        self.assertEqual(first["result"]["state"],"FINAL_NOT_YET_SPENDABLE")
        self.assertEqual(included["result"]["state"],"CHECKPOINTED")
        self.assertEqual(included["result"]["checkpoint_height_verified"],4)
        self.assertEqual(s.result["stages"]["checkpoint_inclusion_attempts"],[first,included])
        self.assertEqual(launched,["a4-recovery-checkpoint-receive-01"])
        self.assertEqual(len(live),2)

    def test_timeout_preserves_receipt_state_and_retained_clients(self):
        s,tx,first,clock,launched,live,wait=self.fixture(checkpoint=False)
        s.children=[{"record":{"reaped":True,"identity_absent":True}}]
        children=copy.deepcopy(s.children)
        with wait,self.assertRaisesRegex(M.Failure,"RECOVERY_CHECKPOINT_INCLUSION_NOT_OBSERVED"):
            s.checkpoint_after_sender("PUBLIC_CONFIG",tx,first,120*M.NS)
        observations=s.result["stages"]["checkpoint_inclusion_attempts"]
        self.assertGreater(len(observations),1);self.assertLessEqual(len(observations),19)
        self.assertTrue(all(v["result"]["state"]=="FINAL_NOT_YET_SPENDABLE" for v in observations))
        self.assertEqual(len(s.retained_observations),len(observations))
        self.assertEqual(s.children[0],children[0])
        self.assertEqual(len(s.children),1+len(launched))
        self.assertTrue(all(v["record"]["reaped"] and v["record"]["identity_absent"] for v in s.children))
        self.assertEqual(first["result"]["checkpoint_height_verified"],3)
        self.assertLessEqual(clock[0],120*M.NS)

    def test_sender_must_remain_closed_before_inclusion_wait(self):
        s,tx,first,_,launched,_,wait=self.fixture();s.sender["record"]["identity_absent"]=False
        with wait,self.assertRaisesRegex(M.Failure,"RECOVERY_CHECKPOINT_SENDER_NOT_CLOSED"):
            s.checkpoint_after_sender("PUBLIC_CONFIG",tx,first,120*M.NS)
        self.assertEqual(launched,[])

    def test_height_alone_wrong_transaction_or_unverified_receipt_cannot_pass(self):
        for replacement in ({"tx_id_hex":"b"*64},{"receipt_independently_verified":False},
                            {"checkpoint_height_verified":True},{"state":"UNKNOWN"}):
            with self.subTest(replacement=replacement):
                s,tx,first,_,launched,_,wait=self.fixture()
                first=copy.deepcopy(first);first["result"].update(replacement)
                with wait,self.assertRaisesRegex(M.Failure,"RECOVERY_CHECKPOINT_OBSERVATION"):
                    s.checkpoint_after_sender("PUBLIC_CONFIG",tx,first,120*M.NS)
                self.assertEqual(launched,[])

    def test_final_backup_budget_uses_existing_reserve_without_extending_work(self):
        s,_,_,clock,_,_,_=self.fixture();clock[0]=210*M.NS
        self.assertEqual(s.until(90),220*M.NS)
        self.assertEqual(s.until(90,final=True),300*M.NS)
        clock[0]=410*M.NS
        self.assertEqual(s.until(90,final=True),420*M.NS)


if __name__ == "__main__":
    unittest.main()
