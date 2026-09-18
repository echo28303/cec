#!/usr/bin/env python3
"""Public retained processes/lease; namespace and wallet-image entry substituted.

No native wallet, proof, collector, namespace isolation or gate evidence.
"""
from __future__ import annotations
import copy
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('wallet_public_fixture',ROOT/'crates/cec-lab/tests/publication_delivery_adapter.py')
D=importlib.util.module_from_spec(spec);sys.modules[spec.name]=D;spec.loader.exec_module(D)
S,E,F=D.S,D.E,D.F
W=D.load('collector_wallet_tested',ROOT/'scripts/cec-publication-collector-client.py')


def setUpModule():
    D.RESOURCES=D.resources()
    assert D.RESOURCES['cpus']==[20,21,22,23] and D.RESOURCES['memory_max_bytes']==4*1024**3
    D.BEFORE=F.checked_resources(D.RESOURCES)
    assert D.BEFORE=={'max_bytes':0,'current_bytes':0,'peak_bytes':0,'events':{'high':0,'max':0,'fail':0}}


def tearDownModule():
    assert D.BEFORE==F.checked_resources(D.RESOURCES)
    assert Path('/proc/self/task/'+str(os.getpid())+'/children').read_text().strip()==''
    print(json.dumps({'schema':'cec-collector-wallet-public-test-closeout-v1','scope':__doc__,
        'children':D.CENSUS,'swap_before':D.BEFORE,'swap_after':F.checked_resources(D.RESOURCES),
        'remaining_direct_children':[],'cgroup':D.RESOURCES['cgroup']},sort_keys=True),flush=True)


class PublicRun:
    def __init__(self,path):self.path=path
    def binary(self,kind):
        assert kind=='wallet'
        return str(self.path/'bin/cec-wallet')


class Wallet(unittest.TestCase):
    close_children=D.Adapter.close_children

    def write(self,path,value):
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        raw=value if type(value) is bytes else S.encoded(value)
        S.new_file(path,raw)
        return S.sha(raw)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-wallet-public-');self.addCleanup(self.temp.cleanup)
        self.top=Path(self.temp.name);self.directory=self.top/'controller';self.directory.mkdir(mode=0o700)
        self.run=PublicRun(self.top/'run');self.run.path.mkdir(mode=0o700)
        S.OWNED,S.STOP,S.CLEANING,S.AUXILIARY=[],False,False,False
        S.CLEANUP_UNTIL_NS=S.CALL_DEADLINE_NS=S.DRIVER_COMMON=None
        S.REPO,S.DIRECTORY,S.RUN=ROOT,self.directory,self.run
        S.MODULES={'cec-net-exec.py':E}
        S.CONTRACT=S.RuntimeContract('publication',extra_sources={k:'00'*32 for k in S.RuntimeContract.PUBLICATION_SOURCES})
        binary_sha=self.write(self.run.path/'bin/cec-wallet',b'PUBLIC_FROZEN_IMAGE_PLACEHOLDER')
        validators=[{'operator_id':'v00'+str(i),'api_address':'127.0.0.1:'+str(22000+i)}for i in range(4)]
        pins={}
        self.configs={}
        for name in ('alice','recipient'):
            config={key:'PUBLIC_PINNED_'+key for key in W.CONFIG_FIELDS}
            config.update(schema='cec-wallet-cli-v1',wallet_dir=str(self.run.path/'wallets'/name),
                keyring_dir=str(self.run.path/'keyrings'/name),history_cache=str(self.run.path/'public-history'/name),
                expected_config_hash='cc'*32,proof_threads=1,api_address=validators[0]['api_address'])
            self.configs[name]=config
            relative='wallet-configs/'+name+'.json';pins[relative]=self.write(self.run.path/relative,config)
        self.run.manifest={'run_id':'11'*16,'config_hash_hex':'cc'*32,'validators':validators,
            'immutable_files_sha256':pins,'binaries':{'wallet':{'sha256':binary_sha}}}
        self.run.manifest_hash=self.write(self.run.path/'manifest.json',self.run.manifest)
        self.write(self.run.path/'operation.lock',b'')
        self.write(self.run.path/'wallets/alice/wallet.age',b'PUBLIC_CIPHER')
        self.write(self.run.path/'keyrings/alice/current-head',b'PUBLIC_HEAD')
        self.seed={'tx_id_hex':'aa'*32,'payment_sha256':self.write(self.directory/'publication-artifacts/exact-payment.bin',b'PUBLIC_T'),
            'payment_request_sha256':self.write(self.directory/'publication-artifacts/collector-payment-request.json',{'address':'cec0:PUBLIC_ONLY','amount':40})}
        self.request_ref={'path':str(self.directory/'publication-artifacts/collector-payment-request.json'),
                          'sha256':self.seed['payment_request_sha256']}
        now=S.now_ns();S.PLAN={'input':{'run':str(self.run.path),'run_id':self.run.manifest['run_id'],
            'manifest_sha256':self.run.manifest_hash,'binary_sha256':{'wallet':binary_sha}},
            'plan_sha256':'dd'*32,'clock':S.clock(),'resources':D.RESOURCES,
            'work_deadline_ns':now+12*10**9,'stop_deadline_ns':now+20*10**9}
        self.lease=S.HeldRunLease(self.run.path,self.run.manifest['run_id'],self.run.manifest_hash,S.PLAN['work_deadline_ns'])
        self.lease.__enter__();self.addCleanup(self.close_lease)
        self.addCleanup(self.close_children)
        self.holder=S.retain('holder-client',[sys.executable,'-I','-B','-c',"import time;print('{}',flush=True);time.sleep(30)"],interactive=True)
        self.assertEqual(self.holder['line'].receive(),{})
        self.netfd=os.open('/proc/self/ns/net',os.O_RDONLY|os.O_CLOEXEC)
        self.userfd=os.open('/proc/self/ns/user',os.O_RDONLY|os.O_CLOEXEC)
        self.addCleanup(os.close,self.netfd);self.addCleanup(os.close,self.userfd)
        self.namespace_extra=False
        self.patches=[patch.object(S,'own_role',side_effect=self.role),
            patch.object(S,'_namespace_holder',side_effect=self.namespace),patch.object(S,'start_exec',side_effect=self.launch)]
        for value in self.patches:value.start();self.addCleanup(value.stop)
        self.first_state='FINAL_NOT_YET_SPENDABLE';self.behavior='normal';self.calls=[]

    def close_lease(self):
        if self.lease.fd is not None:self.lease.__exit__(None,None,None)
        self.assertIsNone(self.lease.fd);self.assertIsNone(self.lease.parent_fd)

    def role(self,role):
        self.assertEqual(role,'bridge')
        return {'public_namespace_substitute':True}

    def namespace(self,role,holder,netfd,userfd):
        self.assertEqual((role,holder,netfd,userfd),('client',self.holder,self.netfd,self.userfd))
        S.owned_identity(holder,True)
        return {'owner':{'pid':holder['child'].pid,'start_ticks':holder['record']['start_ticks']},
            'namespace':S.namespaces(),'descriptors':{kind:{'device':os.fstat(fd).st_dev,'inode':os.fstat(fd).st_ino}
              for kind,fd in [('net',netfd),('user',userfd)]},'public_changed':self.namespace_extra}

    def client(self):return W.WalletClient(S,self.run,self.lease,self.holder,self.netfd,self.userfd,self.seed,self.request_ref)
    def until(self):return S.now_ns()+2*10**9
    def mutate(self,path,raw):path.chmod(0o600);path.write_bytes(raw)

    def result(self,step):
        value={'tx_id_hex':self.seed['tx_id_hex']}
        if step in W.STEPS[:2]:value.update(state='PENDING_UNKNOWN',admission_reported=True,code=None,retry_exact_bytes=True)
        else:value.update(state='CHECKPOINTED' if step==W.STEPS[3] else self.first_state,
            receipt_independently_verified=True,checkpoint_height_verified=4)
        return value

    def launch(self,label,netfd,userfd,argv,expected_sha,workers=None):
        step=label.removeprefix('collector-wallet-');self.assertIn(step,W.STEPS)
        self.assertEqual((netfd,userfd,workers),(self.netfd,self.userfd,1))
        self.assertEqual(expected_sha,self.run.manifest['binaries']['wallet']['sha256'])
        self.assertEqual(argv[:2],[self.run.binary('wallet'),'retry' if step in W.STEPS[:2] else 'receive'])
        self.assertEqual(argv[4:6],['--tx-id',self.seed['tx_id_hex']])
        self.assertEqual(len(argv),6 if step in W.STEPS[:2] else 8)
        if len(argv)==8:self.assertEqual(argv[6:],['--request',self.request_ref['path']])
        config=S.parsed(S.read(Path(argv[3]),W.MAX_CONFIG))
        name='alice' if step in W.STEPS[:2] else 'recipient'
        expected={**self.configs[name],'api_address':'127.0.0.1:'+('22001' if step==W.STEPS[0] else '22002')}
        self.assertEqual(config,expected);self.calls.append(step)
        output=self.result(step)
        if self.behavior=='wrong-result':output['tx_id_hex']='bb'*32
        code="import sys,time;time.sleep(float(sys.argv[1]));print(sys.argv[2]);sys.exit(int(sys.argv[3]))"
        if self.behavior=='stderr':code="import sys;print('PUBLIC_ONLY',file=sys.stderr);print(sys.argv[2])"
        item=S.retain(label,[sys.executable,'-I','-B','-c',code,
            '.2' if self.behavior=='delay' else '0',json.dumps(output),'7' if self.behavior=='exit7' else '0'])
        item['record']['actual_argv']=list(argv)
        if self.behavior=='wrong-argv':item['record']['actual_argv'][-1]='bb'*32
        if self.behavior=='cipher-change':self.mutate(self.run.path/'wallets/alice/wallet.age',b'PUBLIC_CHANGED')
        if self.behavior=='head-change':self.mutate(self.run.path/'keyrings/alice/current-head',b'PUBLIC_CHANGED')
        if self.behavior=='config-change':self.mutate(Path(argv[3]),b'{}')
        if self.behavior=='cancel':raise self.original
        return item

    def assert_poisoned(self,client):
        self.assertTrue(client.failed)
        with self.assertRaises(W.Failure):client.invoke(W.STEPS[client.sequence] if client.sequence<4 else W.STEPS[0],self.until())

    def test_exact_four_steps_config_endpoints_opaque_history_and_receipt(self):
        c=self.client();before=c.retry_state()
        for step in W.STEPS:
            row=c.invoke(step,self.until())
            self.assertEqual(row['step'],step);self.assertEqual(row['result'],self.result(step))
            self.assertEqual(row['original_sender_history_unchanged'],True if step in W.STEPS[:2] else None)
        self.assertEqual(c.retry_state(),before);self.assertEqual(self.calls,list(W.STEPS))
        self.assertEqual(c.sequence,4);self.assertFalse(c.failed)

    def test_first_receive_may_already_be_checkpointed(self):
        self.first_state='CHECKPOINTED';c=self.client()
        for step in W.STEPS:self.assertEqual(c.invoke(step,self.until())['result'],self.result(step))

    def test_shapes_reject_bool_extra_wrong_tx_and_false_verification(self):
        for step in W.STEPS:
            base=self.result(step)
            mutations=[{**base,'extra':True},{**base,'tx_id_hex':'bb'*32}]
            if step in W.STEPS[:2]:mutations += [{**base,'admission_reported':False},{**base,'retry_exact_bytes':False},{**base,'code':'PUBLIC'}]
            else:mutations += [{**base,'checkpoint_height_verified':True},{**base,'receipt_independently_verified':False}]
            for value in mutations:
                with self.subTest(step=step,value=value),self.assertRaises(W.Failure):W.result_shape(value,step,self.seed['tx_id_hex'])
        with self.assertRaises(W.Failure):W.result_shape(self.result('receive-final'),'receive-checkpointed',self.seed['tx_id_hex'])

    def test_failed_sequence_preflight_consumes_client_without_launch(self):
        c=self.client()
        with self.assertRaises(W.Failure):c.invoke('replace-v002',self.until())
        self.assert_poisoned(c);self.assertEqual(self.calls,[])

    def test_invalid_deadline_preflight_poisoned(self):
        c=self.client()
        with self.assertRaises(W.Failure):c.invoke(W.STEPS[0],True)
        self.assert_poisoned(c);self.assertEqual(self.calls,[])

    def test_enclosing_deadline_cannot_be_extended(self):
        c=self.client()
        with S.deadline_scope(S.now_ns()+10**9):
            with self.assertRaises(W.Failure):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c);self.assertEqual(self.calls,[])

    def test_namespace_change_refuses_before_launch(self):
        c=self.client();self.namespace_extra=True
        with self.assertRaisesRegex(W.Failure,'NAMESPACE_CHANGED'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c);self.assertEqual(self.calls,[])

    def test_replaced_lease_lock_refuses(self):
        c=self.client();path=self.run.path/'operation.lock';old=self.run.path/'retained-old-lock'
        path.rename(old);self.write(path,b'')
        try:
            with self.assertRaisesRegex(S.Failure,'LOCK_REPLACED') as caught:c.invoke(W.STEPS[0],self.until())
            self.lease.__exit__(type(caught.exception),caught.exception,None)
            self.assertTrue(caught.exception.cec_lease_close_errors)
            self.assert_poisoned(c);self.assertEqual(self.calls,[])
        finally:path.unlink();old.rename(path)

    def test_changed_initial_config_refuses(self):
        c=self.client();self.mutate(self.run.path/'wallet-configs/alice.json',b'{}')
        with self.assertRaisesRegex(W.Failure,'INITIALIZER_PIN'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c);self.assertEqual(self.calls,[])

    def test_sender_change_between_retries_is_not_adopted(self):
        c=self.client();c.invoke(W.STEPS[0],self.until())
        self.mutate(self.run.path/'wallets/alice/wallet.age',b'PUBLIC_CHANGED_BETWEEN_COMMANDS')
        with self.assertRaisesRegex(W.Failure,'RETRY_MUTATED_HISTORY'):c.invoke(W.STEPS[1],self.until())
        self.assert_poisoned(c);self.assertEqual(self.calls,[W.STEPS[0]])

    def test_retry_cipher_changed_refuses(self):
        c=self.client();self.behavior='cipher-change'
        with self.assertRaisesRegex(W.Failure,'RETRY_MUTATED_HISTORY'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c)

    def test_retry_head_changed_refuses(self):
        c=self.client();self.behavior='head-change'
        with self.assertRaisesRegex(W.Failure,'RETRY_MUTATED_HISTORY'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c)

    def test_wrong_actual_argv_refuses(self):
        c=self.client();self.behavior='wrong-argv'
        with self.assertRaisesRegex(W.Failure,'COMMAND_CHANGED'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c)

    def test_changed_derived_config_refuses(self):
        c=self.client();self.behavior='config-change'
        with self.assertRaisesRegex(W.Failure,'COMMAND_CHANGED'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c)

    def test_nonzero_exit_refuses(self):
        c=self.client();self.behavior='exit7'
        with self.assertRaisesRegex(W.Failure,'WALLET_EXIT'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c)

    def test_stderr_refuses(self):
        c=self.client();self.behavior='stderr'
        with self.assertRaisesRegex(W.Failure,'WALLET_EXIT'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c)

    def test_launch_cancellation_after_retention_preserves_primary_and_reaps(self):
        c=self.client();self.behavior='cancel';self.original=KeyboardInterrupt('PUBLIC_CANCELLATION')
        with self.assertRaises(KeyboardInterrupt)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,self.original);self.assert_poisoned(c)
        self.assertTrue(S.OWNED[-1]['record']['reaped']);self.assertTrue(S.OWNED[-1]['record']['identity_absent'])

    def test_launch_save_failure_after_retention_keeps_cleanup_authority(self):
        c=self.client();original=OSError('PUBLIC_SAVE');save=S.save
        def broken(name,value):
            if name.startswith('process-'):raise original
            return save(name,value)
        with patch.object(S,'save',side_effect=broken),self.assertRaises(OSError)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assert_poisoned(c)
        self.assertEqual(len(S.OWNED),2);self.assertTrue(S.OWNED[-1]['record']['reaped'])

    def test_partial_retention_before_pidfd_failure_remains_owned(self):
        c=self.client();original=OSError('PUBLIC_PIDFD')
        with patch.object(S.os,'pidfd_open',side_effect=original),self.assertRaises(OSError)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assert_poisoned(c)
        self.assertEqual(len(S.OWNED),2);self.assertTrue(S.OWNED[-1]['record']['reaped'])

    def final_fd(self,fd):
        return (os.readlink('/proc/self/fd/'+str(fd)).endswith('-result.json')
                and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_WRONLY)

    def test_final_write_failure_poisoned_and_preserves_primary(self):
        c=self.client();original=OSError('PUBLIC_FINAL_WRITE');write=os.write
        def broken(fd,raw):
            if self.final_fd(fd):raise original
            return write(fd,raw)
        before=set(os.listdir('/proc/self/fd'))
        with patch.object(W.os,'write',side_effect=broken),self.assertRaises(OSError)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assert_poisoned(c)
        self.assertFalse((c.directory/(W.STEPS[0]+'-result.json')).exists())
        # Only the retained child's stderr/stdout/pidfd await coordinator close.
        self.assertEqual(len(set(os.listdir('/proc/self/fd'))-before),3)

    def test_late_final_write_cannot_return_success(self):
        c=self.client();fsync=os.fsync;until=S.now_ns()+100_000_000
        def slow(fd):
            if self.final_fd(fd):time.sleep(.12)
            return fsync(fd)
        with patch.object(W.os,'fsync',side_effect=slow),self.assertRaises(Exception):c.invoke(W.STEPS[0],until)
        self.assert_poisoned(c);self.assertFalse((c.directory/(W.STEPS[0]+'-result.json')).exists())

    def test_close_failure_after_receipt_write_preserves_error_and_rolls_back(self):
        c=self.client();close=os.close;original=OSError('PUBLIC_CLOSE');seen=[]
        def broken(fd):
            final=self.final_fd(fd)
            close(fd)
            if final:seen.append(fd);raise original
        with patch.object(W.os,'close',side_effect=broken),self.assertRaises(OSError)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assertEqual(len(seen),1)
        self.assert_poisoned(c);self.assertFalse((c.directory/(W.STEPS[0]+'-result.json')).exists())

    def test_primary_write_failure_survives_secondary_close_error(self):
        c=self.client();write=os.write;close=os.close;original=OSError('PUBLIC_WRITE');secondary=OSError('PUBLIC_CLOSE')
        def badwrite(fd,raw):
            if self.final_fd(fd):raise original
            return write(fd,raw)
        def badclose(fd):
            final=self.final_fd(fd);close(fd)
            if final:raise secondary
        with patch.object(W.os,'write',side_effect=badwrite),patch.object(W.os,'close',side_effect=badclose),self.assertRaises(OSError)as caught:
            c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assertIn(secondary,original.cec_secondary_errors)
        self.assert_poisoned(c);self.assertFalse((c.directory/(W.STEPS[0]+'-result.json')).exists())

    def test_late_outer_completion_rolls_back_already_written_receipt(self):
        c=self.client();publish=c.publish_result;until=S.now_ns()+100_000_000
        def slow(step,raw):publish(step,raw);time.sleep(.12)
        with patch.object(c,'publish_result',side_effect=slow),self.assertRaises(S.Failure):c.invoke(W.STEPS[0],until)
        self.assert_poisoned(c);self.assertFalse((c.directory/(W.STEPS[0]+'-result.json')).exists())

    def test_result_creation_failure_closes_partial_directory_handle(self):
        c=self.client();opened=os.open;original=OSError('PUBLIC_OPEN');before=set(os.listdir('/proc/self/fd'))
        def broken(path,flags,*a,**kw):
            if str(path).endswith('-result.json') and flags&os.O_CREAT:raise original
            return opened(path,flags,*a,**kw)
        with patch.object(W.os,'open',side_effect=broken),self.assertRaises(OSError)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assert_poisoned(c)
        self.assertEqual(len(set(os.listdir('/proc/self/fd'))-before),3)

    def test_cancellation_after_actual_result_write_preserves_primary_and_rolls_back(self):
        c=self.client();write=os.write;original=KeyboardInterrupt('PUBLIC_CANCELLATION')
        def cancelled(fd,raw):
            result=write(fd,raw)
            if self.final_fd(fd):raise original
            return result
        with patch.object(W.os,'write',side_effect=cancelled),self.assertRaises(KeyboardInterrupt)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assert_poisoned(c)
        self.assertFalse((c.directory/(W.STEPS[0]+'-result.json')).exists())

    def test_preexisting_foreign_result_is_never_removed(self):
        c=self.client();path=c.directory/(W.STEPS[0]+'-result.json');self.write(path,b'PUBLIC_FOREIGN')
        with self.assertRaises(FileExistsError):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c);self.assertEqual(path.read_bytes(),b'PUBLIC_FOREIGN')

    def test_result_replacement_during_failed_write_preserves_foreign_inode(self):
        c=self.client();path=c.directory/(W.STEPS[0]+'-result.json');fsync=os.fsync;original=OSError('PUBLIC_WRITE');fired=[]
        def replaced(fd):
            if self.final_fd(fd) and not fired:
                fired.append(True)
                path.rename(c.directory/'retained-failed-result.json')
                self.write(path,b'PUBLIC_FOREIGN')
                raise original
            return fsync(fd)
        with patch.object(W.os,'fsync',side_effect=replaced),self.assertRaises(OSError)as caught:c.invoke(W.STEPS[0],self.until())
        self.assertIs(caught.exception,original);self.assertTrue(original.cec_secondary_errors)
        self.assert_poisoned(c);self.assertEqual(path.read_bytes(),b'PUBLIC_FOREIGN')

    def test_fake_lease_and_foreign_plan_run_refused(self):
        class FakeLease:
            path=self.run.path
            def assert_held(self,run):pass
        with self.assertRaisesRegex(W.Failure,'RUNTIME'):
            W.WalletClient(S,self.run,FakeLease(),self.holder,self.netfd,self.userfd,self.seed,self.request_ref)
        S.PLAN['input']['run_id']='ff'*16
        with self.assertRaisesRegex(W.Failure,'RUN_CONTEXT'):self.client()
        self.assertEqual(self.calls,[])

    def test_pinned_but_malformed_config_and_duplicate_roster_rejected(self):
        path=self.run.path/'wallet-configs/alice.json';key='wallet-configs/alice.json'
        for field,value in [('extra',True),('proof_threads',True),('wallet_dir',str(self.top/'foreign')),('api_address','127.0.0.1:22001')]:
            config={**self.configs['alice'],field:value};raw=S.encoded(config);self.mutate(path,raw)
            self.run.manifest['immutable_files_sha256'][key]=S.sha(raw)
            with self.subTest(field=field),self.assertRaises(W.Failure):W.config_for(S,self.run,W.STEPS[0])
        raw=S.encoded(self.configs['alice']);self.mutate(path,raw)
        self.run.manifest['immutable_files_sha256'][key]=S.sha(raw)
        self.run.manifest['validators'].append(copy.deepcopy(self.run.manifest['validators'][0]))
        with self.assertRaisesRegex(W.Failure,'N4_ROSTER'):W.config_for(S,self.run,W.STEPS[0])

    def test_private_request_symlink_is_refused(self):
        path=Path(self.request_ref['path']);other=path.with_name('public-other-request.json')
        path.rename(other);path.symlink_to(other)
        with self.assertRaisesRegex(S.Failure,'CANONICAL_FILE'):self.client()
        self.assertEqual(self.calls,[])

    def test_wrong_wallet_result_refuses(self):
        c=self.client();self.behavior='wrong-result'
        with self.assertRaisesRegex(W.Failure,'ADMISSION_ONLY'):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c)

    def test_replaced_output_directory_refuses_before_launch(self):
        c=self.client();original=c.directory;old=self.directory/'retained-wallet-dir';original.rename(old);original.mkdir(mode=0o700)
        with self.assertRaises(W.Failure):c.invoke(W.STEPS[0],self.until())
        self.assert_poisoned(c);self.assertEqual(self.calls,[])


if __name__=='__main__':unittest.main(verbosity=2)
