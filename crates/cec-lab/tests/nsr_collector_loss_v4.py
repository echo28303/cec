#!/usr/bin/env python3
"""Pure prospective receipt/prefix/owned-session regressions; no native services."""
import base64
import hashlib
import importlib.util
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
import struct
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/"scripts"/filename)
    result = importlib.util.module_from_spec(spec); spec.loader.exec_module(result); return result
F=load("loss_v3_faults", "cec-nsr-faults.py")
R=load("loss_v3_reliability", "cec-nsr-reliability.py")
N=load("loss_v3_main", "cec-nsr.py")
def framed(raw): return struct.pack("<I",len(raw))+raw

def payment_fixture(mode="cec"):
    payment=bytearray(193); payment[2:34]=b"a"*32; payment[34:66]=b"b"*32; payment[66:98]=b"c"*32
    payment[106:114]=(1).to_bytes(8,"little"); payment=bytes(payment)
    run=types.SimpleNamespace(manifest=dict(mode=mode,validators=[dict(operator_id="v"+str(i)) for i in range(9)],
        network_id_hex=(b"a"*32).hex(),config_hash_hex=(b"b"*32).hex(),profile_id_hex=(b"c"*32).hex()))
    return run,payment

class Framing(unittest.TestCase):
    def test_target_is_nested_payment_and_certificate_variation_does_not_hide_it(self):
        run,payment=payment_fixture()
        for certificates in ((b"reserve",b"publish"),(b"other-reserve",b"other-publish")):
            entry=framed(framed(payment)+framed(certificates[0])+framed(certificates[1]))
            self.assertNotEqual(entry,payment)
            self.assertEqual(F.native_entry_payment(entry,run,R),payment)
        for bad in (entry+b"x",entry[:-1],b"\xff"*4+entry[4:],framed(framed(payment)+framed(b"r")+framed(b"p")+b"x")):
            with self.assertRaises(F.Failure):F.native_entry_payment(bad,run,R)
        broken=bytearray(payment);broken[2]^=1
        with self.assertRaises(F.Failure):F.native_entry_payment(framed(framed(bytes(broken))+framed(b"r")+framed(b"p")),run,R)

    def test_bft_control_has_exact_outer_frame_without_receipt(self):
        run,payment=payment_fixture("bft-control")
        self.assertEqual(F.native_entry_payment(framed(payment),run,R),payment)
        with self.assertRaises(F.Failure):F.native_entry_payment(framed(payment)+b"trailing",run,R)
        with self.assertRaises(F.Failure):F.native_entry_payment(framed(framed(payment)+framed(b"r")+framed(b"p")),run,R)

    def test_exact_once_counts_nested_payment_in_each_authenticated_prefix(self):
        run,payment=payment_fixture();target=hashlib.sha256(payment).hexdigest()
        helper=types.SimpleNamespace(recheck_prefix=Mock())
        entry=base64.b64encode(framed(framed(payment)+framed(b"r")+framed(b"p"))).decode()
        verified=dict(height=1,evidence="evidence/prefix")
        with tempfile.TemporaryDirectory() as tmp:
            run.path=Path(tmp)
            with patch.object(N,"read",return_value={"result":{"block":{"data":{"txs":[entry]}}}}):
                result=N.signed_entry_count(run,helper,verified,target,faults=F,reliability=R)
            self.assertEqual(result["per_operator_inclusions"],[1]*9)
            for entries in ([entry,entry],[]):
                with patch.object(N,"read",return_value={"result":{"block":{"data":{"txs":entries}}}}):
                    with self.assertRaises(N.Refused):N.signed_entry_count(run,helper,verified,target,faults=F,reliability=R)

class OwnedSessions(unittest.TestCase):
    def test_unreaped_kernel_session_lease_rejects_changed_group_without_signaling(self):
        process=types.SimpleNamespace(pid=101,returncode=None)
        record=dict(pid=101,trusted_popen_session=True)
        with patch.object(N.os,'waitid',return_value=None),patch.object(N.os,'getsid',return_value=101),patch.object(N.os,'getpgid',return_value=102):
            with self.assertRaises(N.Refused):N.replay_kernel_anchor(process,record)
        process.returncode=0
        with self.assertRaises(N.Refused):N.replay_kernel_anchor(process,record)

    def lifecycle_fixture(self,folder):
        # Disposable public Python executable copies serve only lifecycle tests.
        # This is not a crypto generator, native node, wallet, or initializer.
        roles={}
        for role in ('generator','helper'):
            executable=folder/role;shutil.copyfile(sys.executable,executable);executable.chmod(0o555)
            roles[role]=dict(path=str(executable),sha256=N.sha(executable))
        script=folder/'__replay'
        script.write_text("""import json,os,signal,subprocess,sys,time
from pathlib import Path
mode,helper=sys.argv[1],sys.argv[2]
observer=\"import os,signal,subprocess,sys,time; from pathlib import Path; signal.signal(signal.SIGTERM,signal.SIG_IGN); grand=subprocess.Popen([sys.argv[1],'-c','import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(300)']); Path('grandchild.pid').write_text(str(grand.pid)); Path('observer.pid').write_text(str(os.getpid())); Path('ready').write_text('ready'); time.sleep(300)\"
if mode=='normal':
    print(json.dumps({'status':'LIFECYCLE_ONLY_NO_CRYPTO'}));sys.exit(0)
child=subprocess.Popen([helper,'-c',observer,helper])
while not Path('ready').exists():time.sleep(.01)
print(json.dumps({'status':'LIFECYCLE_ONLY_NO_CRYPTO'}),flush=True)
if mode=='early':sys.exit(0)
signal.signal(signal.SIGTERM,signal.SIG_IGN)
time.sleep(300)
""")
        script.chmod(0o600)
        commands=N.Commands(folder/'commands',folder)
        return commands,roles

    def assert_settled(self,folder,commands,previous):
        self.assertEqual(N.replay_subreaper(),previous)
        self.assertEqual(commands.active,[])
        self.assertEqual(commands.records[-1]['cleanup'],'REAPED_COMPLETE_OWNED_SESSION')
        for name in ('observer.pid','grandchild.pid'):
            path=folder/name
            if path.exists():
                pid=int(path.read_text())
                self.assertIsNone(N.replay_stat(pid))
                with self.assertRaises(ChildProcessError):os.waitpid(pid,os.WNOHANG)
        record=commands.records[-1]
        command_dir=commands.directory/record['label']
        self.assertEqual(record['stdout_sha256'],N.sha(command_dir/'stdout'))
        self.assertEqual(record['stderr_sha256'],N.sha(command_dir/'stderr'))

    def test_actual_normal_early_exit_and_ignored_term_timeout_settle_all_owned_descendants(self):
        for mode in ('normal','early','timeout'):
            with tempfile.TemporaryDirectory() as tmp:
                folder=Path(tmp);commands,roles=self.lifecycle_fixture(folder);previous=N.replay_subreaper()
                result=commands.run_replay('case',[roles['generator']['path'],'__replay',mode,roles['helper']['path'],'1'],1,roles)
                self.assert_settled(folder,commands,previous)
                self.assertEqual(result['timed_out'],mode=='timeout')
                if mode!='normal':self.assertGreaterEqual(result['descendants_reaped'],2)
                self.assertTrue(result['group_signals_closed'])

    def test_actual_persistent_post_popen_proc_error_still_settles_child_and_grandchild(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);commands,roles=self.lifecycle_fixture(folder);previous=N.replay_subreaper()
            def unavailable(_pid):
                deadline=time.monotonic()+3
                while not (folder/'ready').exists() and time.monotonic()<deadline:time.sleep(.01)
                raise N.Refused('REPLAY_PROCESS_CENSUS_UNKNOWN')
            with patch.object(N,'replay_stat',side_effect=unavailable):
                with self.assertRaises(N.Refused):commands.run_replay('case',[roles['generator']['path'],'__replay','timeout',roles['helper']['path'],'1'],1,roles)
            self.assert_settled(folder,commands,previous)
            self.assertIsNotNone(commands.records[-1]['failure_code'])

    def test_actual_cancellation_uses_the_same_settlement_and_flag_restoration(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);commands,roles=self.lifecycle_fixture(folder);previous=N.replay_subreaper()
            real_wait=N.os.waitid;interrupted=False
            def cancel(*args):
                nonlocal interrupted
                result=real_wait(*args)
                if (folder/'ready').exists() and not interrupted:
                    interrupted=True;raise KeyboardInterrupt()
                return result
            with patch.object(N.os,'waitid',side_effect=cancel):
                with self.assertRaises(KeyboardInterrupt):commands.run_replay('case',[roles['generator']['path'],'__replay','timeout',roles['helper']['path'],'1'],2,roles)
            self.assert_settled(folder,commands,previous)

    def test_actual_post_spawn_persistence_error_retains_output_and_settlement(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);commands,roles=self.lifecycle_fixture(folder);previous=N.replay_subreaper()
            original_write=N.write
            def persist(path,value,**kwargs):
                if Path(path).name=='active.json':
                    deadline=time.monotonic()+3
                    while not (folder/'ready').exists() and time.monotonic()<deadline:time.sleep(.01)
                    raise OSError('synthetic-post-spawn-persistence-error')
                return original_write(path,value,**kwargs)
            with patch.object(N,'write',side_effect=persist):
                with self.assertRaises(OSError):commands.run_replay('case',[roles['generator']['path'],'__replay','timeout',roles['helper']['path'],'1'],1,roles)
            self.assert_settled(folder,commands,previous)

    def test_post_set_readback_failure_and_cancellation_restore_prior_zero_or_one(self):
        saved=N.replay_subreaper();real_setting=N.replay_subreaper
        try:
            for prior in (0,1):
                for failure in (N.Refused('SYNTHETIC_READBACK_FAILURE'),KeyboardInterrupt()):
                    real_setting(prior)
                    with tempfile.TemporaryDirectory() as tmp:
                        folder=Path(tmp);commands,roles=self.lifecycle_fixture(folder);changed=False
                        def interrupted_setting(value=None):
                            nonlocal changed
                            answer=real_setting(value)
                            if value==1 and not changed:
                                changed=True;raise failure
                            return answer
                        with patch.object(N,'replay_subreaper',side_effect=interrupted_setting):
                            with self.assertRaises(type(failure)):commands.run_replay('case',[roles['generator']['path'],'__replay','normal',roles['helper']['path'],'1'],1,roles)
                        self.assertEqual(real_setting(),prior)
                        self.assertEqual(commands.active,[])
                        self.assertEqual(commands.records[-1]['cleanup'],'NO_CHILD_SPAWNED')
        finally:real_setting(saved)

class Authentication(unittest.TestCase):
    def fixture(self,root):
        run,payment=payment_fixture();run.path=root;run.manifest_hash='a'*64
        genesis=root/'engine-genesis.json';genesis.write_bytes(b'public-mock-genesis');genesis.chmod(0o600)
        genesis_pin=F.digest(genesis)
        run.manifest['immutable_files_sha256']={'engine-genesis.json':genesis_pin}
        run.manifest['binaries']={role:{'sha256':'a'*64} for role in ('generator','helper')}
        run.binary=lambda role:str(root/role)
        directory=root/'loss';directory.mkdir(mode=0o700)
        seeds=[];rows=[]
        for index in range(1,9):
            pairs=[dict(operator='v'+str(index),kind=kind,pid=100+index*2+j,start_ticks='1',boot_id='mock-boot')
                   for j,kind in enumerate(('engine','node'))]
            seeds.append(dict(operator_index=index,process_generations=pairs))
            folder=directory/('survivor-prefix-'+str(index));folder.mkdir(mode=0o700)
            header={'height':'1'};block={'result':{'block_id':{'hash':'b'*64},'block':{'header':header,'data':{'txs':[]}}}}
            commit={'result':{'signed_header':{'header':header,'commit':{'height':'1','block_id':{'hash':'b'*64}}}}}
            pins={name:F.write(folder/name,value) for name,value in (('block-1.json',block),('commit-1.json',commit))}
            rows.append(dict(operator_index=index,observed_height=1,started_ns=20,finished_ns=30,
                original_process_generations=[{key:value[key] for key in ('kind','pid','start_ticks','boot_id')} for value in pairs],
                evidence=str(folder.relative_to(root)),pins=pins))
        census_pin=F.write(directory/'original-survivor-census.json',dict(schema='cec-nsr-loss-original-survivor-census-v1',
            scope='BEFORE_COLLECTOR_TERMINATION',captured_ns=1,survivors=seeds))
        loss=dict(collector_index=0,collector_stopped_ns=10,original_survivor_census_sha256=census_pin,
            exact_payment_sha256=hashlib.sha256(payment).hexdigest(),tx_id_hex=R.transaction_id(payment),
            global_commit_formation_order='NOT_PROVEN',retry_phase='AFTER_CHECKPOINT',automatic_unlock=False,
            point='STRICT_RECEIPT_THEN_STOP_WITH_OBSERVED_SURVIVOR_PREFIX_EXCLUSION',survivor_prefix_observation=dict(
                schema='cec-nsr-loss-observed-survivor-prefixes-v1',status='CAPTURED_REQUIRES_QUALIFIED_SUPERVISED_STRICT_REPLAY',
                global_commit_formation_order='NOT_PROVEN',simultaneous_snapshot=False,observations=rows,
                point='AFTER_CONFIRMED_STOP_EIGHT_OBSERVED_NATIVE_PREFIXES_EXCLUDE_EXACT_PAYMENT'))
        sources={'nsr_faults':F.digest(Path(F.__file__)),'nsr_harness':N.sha(Path(N.__file__))}
        commands=types.SimpleNamespace(replay_source_sha256=lambda:sources['nsr_harness'])
        commands.run_replay=Mock(return_value=dict(exit_code=0,timed_out=False,failure_code=None,
            cleanup='REAPED_COMPLETE_OWNED_SESSION',subreaper_restoration='RESTORED_PRIOR',owner_source_sha256=sources['nsr_harness'],value=dict(
                status='VERIFIED_SIGNED_FULL_REPLAY',height=1,verified_blocks=1,native_tip_hex='b'*64,
                engine_genesis_sha256=genesis_pin)))
        return run,directory,loss,commands,payment,sources

    def test_mutable_capture_success_string_cannot_replace_genuine_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            run,directory,loss,commands,payment,sources=self.fixture(Path(tmp))
            loss['survivor_prefix_observation']['strict_replay_status']='PASS_EIGHT_STRICT_CAPTURED_PREFIXES'
            commands.run_replay.return_value['value']['status']='CALLER_FORGED_SUCCESS'
            with patch.object(F,'lifecycle_directory',side_effect=lambda _run,path:Path(path)):
                with self.assertRaises(F.Failure):F.authenticate_loss_survivor_prefixes(run,directory,loss,commands=commands,reliability=R,payment=payment,expected_source_bindings=sources)
            self.assertEqual(commands.run_replay.call_count,1)

    def test_victim_or_duplicate_survivor_census_is_rejected_before_replay(self):
        for index in (0,2):
            with tempfile.TemporaryDirectory() as tmp:
                run,directory,loss,commands,payment,sources=self.fixture(Path(tmp))
                loss['survivor_prefix_observation']['observations'][0]['operator_index']=index
                with patch.object(F,'lifecycle_directory',side_effect=lambda _run,path:Path(path)):
                    with self.assertRaises(F.Failure):F.authenticate_loss_survivor_prefixes(run,directory,loss,commands=commands,reliability=R,payment=payment,expected_source_bindings=sources)
                commands.run_replay.assert_not_called()

    def test_one_authentication_requires_eight_real_statuses_and_keeps_global_unproved(self):
        with tempfile.TemporaryDirectory() as tmp:
            run,directory,loss,commands,payment,sources=self.fixture(Path(tmp))
            with patch.object(F,'lifecycle_directory',side_effect=lambda _run,path:Path(path)):
                result=F.authenticate_loss_survivor_prefixes(run,directory,loss,commands=commands,reliability=R,payment=payment,expected_source_bindings=sources)
            self.assertEqual(commands.run_replay.call_count,8)
            self.assertEqual(result['strict_signed_replays'],8)
            self.assertEqual(result['global_commit_formation_order'],'NOT_PROVEN')
            self.assertEqual(result['retry_phase'],'AFTER_CHECKPOINT')
            # Mocked replay responses qualify contract behavior only, never native signatures.

if __name__=="__main__":unittest.main()
