#!/usr/bin/env python3
"""Public structural component tests. Mocked HTTP/context are NOT native evidence.

Run only under scripts/cec-ram-only.py. No sockets, keys, signing, node state or
private runs are used. Every temporary byte is an explicitly synthetic fixture.
"""
import copy
import importlib.util
import os
from pathlib import Path
import tempfile
import sys
import subprocess
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('formed_client', ROOT/'scripts/cec-formed-withholding-client.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
H = lambda n: f'{n:064x}'


def seal(path, raw):
    with path.open('xb') as f:
        f.write(raw)
    path.chmod(0o400)


class Fixture:
    def __init__(self, directory):
        self.root = Path(directory)
        (self.root/'ledger').mkdir(mode=0o700)
        (self.root/'ledger/lease').touch(mode=0o600)
        self.u = b'EXPLICIT PUBLIC SYNTHETIC U; NOT A NATIVE PAYMENT'
        seal(self.root/'u.bin', self.u)
        self.p = {'schema':'cec-formed-withholding-client-plan-v2', 'run_id':'ab'*16,
            'manifest_sha256':H(1), 'config_hash_hex':H(2), 'profile_id_hex':H(3), 'genesis_sha256':H(4),
            'runtime_plan_sha256':H(5), 'client_sha256':H(6), 'interpreter_sha256':H(7),
            'parent':{'pid':123, 'start_ticks':456, 'argv_sha256':H(8),
                'source_path':'/public/ironwood-formed-withholding.py', 'source_sha256':H(9),
                'image':{'path':'/public/python3','sha256':H(7),'bytes':100,'device':1,'inode':2}},
            'namespace':{'net':11, 'user':12}, 'host_namespace':{'net':21, 'user':22},
            'clock':{'boot_id':'12345678-1234-1234-1234-123456789abc', 'time_namespace':31},
            'cgroup':'/user.slice/user-1000.slice/user@1000.service/app.slice/cec-ram-formed-withholding-public.service',
            'arm_ns':100*C.NS, 'work_deadline_ns':1000*C.NS,
            'roster':[{'operator_id':role, 'api':f'127.0.0.1:{20000+i}', 'native_rpc':f'127.0.0.1:{21000+i}'}
                for i, role in enumerate(C.ROLES)],
            't':{'tx_id_hex':H(10), 'payment_sha256':H(11)},
            'u':{'tx_id_hex':C.tx_id(self.u), 'payment_sha256':C.sha(self.u)},
            'formation':{k:H(i+40) for i, k in enumerate(('job_sha256','result_sha256','receipt_sha256',
                'completion_sha256','helper_sha256','observer_sha256','rc_sha256'))}}
        self.p['formation']['vote_sha256'] = [H(51), H(52), H(53)]
        self.p['formation']['publish_signers'] = [0, 1, 2]
        self.p['formation']['tracer']={'path':'/public/strace','sha256':H(54),'bytes':100}
        root_stat, ledger_stat, lease_stat = [path.stat() for path in (self.root, self.root/'ledger', self.root/'ledger/lease')]
        self.p['directory'] = {'path':str(self.root), 'device':root_stat.st_dev, 'inode':root_stat.st_ino,
            'ledger_device':ledger_stat.st_dev, 'ledger_inode':ledger_stat.st_ino,
            'lease_device':lease_stat.st_dev, 'lease_inode':lease_stat.st_ino}
        self.requests = []

    def former(self, change_result=None, change_completion=None):
        p, f = self.p, self.p['formation']
        receipt = b'PUBLIC SYNTHETIC RECEIPT; NOT CRYPTOGRAPHIC EVIDENCE'
        f['receipt_sha256'] = C.sha(receipt)
        job = {'schema':'cec-offline-formed-receipt-job-v1', 'run_id':p['run_id'], 'run_path':'/public/fresh-run',
            'config_hash_hex':p['config_hash_hex'], 'profile_id_hex':p['profile_id_hex'],
            'input_directory':'/public/former-input', 'manifest_sha256':p['manifest_sha256'],
            'genesis_sha256':p['genesis_sha256'], 'helper_sha256':f['helper_sha256'],
            'observer':{'path':'/public/observer', 'sha256':f['observer_sha256'], 'bytes':100},
            'payment_sha256':p['t']['payment_sha256'], 'rc_sha256':f['rc_sha256'],
            'publish_votes':[{'file':f'vote-{i}.bin','sha256':h} for i,h in enumerate(f['vote_sha256'])],
            'output_directory':'/public/former-output'}
        job_raw = C.encoded(job)
        f['job_sha256'] = C.sha(job_raw)
        result = {'schema':'cec-offline-formed-receipt-result-v1', 'status':'PASS_FORMATION_ONLY',
            'job_sha256':f['job_sha256'], 'run_id':p['run_id'], 'manifest_sha256':p['manifest_sha256'],
            'engine_genesis_sha256':p['genesis_sha256'], 'config_hash_hex':p['config_hash_hex'],
            'profile_id_hex':p['profile_id_hex'], 'helper_sha256':f['helper_sha256'],
            'observer_sha256':f['observer_sha256'], 'payment_sha256':p['t']['payment_sha256'],
            'rc_sha256':f['rc_sha256'], 'publish_vote_sha256':f['vote_sha256'], 'publish_signers':list(f['publish_signers']),
            'tx_id_hex':p['t']['tx_id_hex'], 'receipt_sha256':f['receipt_sha256'], 'receipt_bytes':len(receipt),
            'genesis_anchor_only':True, 'native_contract':C.FORMER_NATIVE, 'scope':C.FORMER_SCOPE}
        if change_result:
            change_result(result)
        result_raw = C.encoded(result)
        f['result_sha256'] = C.sha(result_raw)
        complete = {'schema':'cec-formed-withholding-formation-completion-v1', 'parent':p['parent'],
            'run_id':p['run_id'], 'runtime_plan_sha256':p['runtime_plan_sha256'], 'clock':p['clock'],
            'cgroup':p['cgroup'], 'started_ns':p['arm_ns']+160*C.NS, 'finished_ns':p['arm_ns']+180*C.NS,
            'job_sha256':f['job_sha256'], 'result_sha256':f['result_sha256'], 'receipt_sha256':f['receipt_sha256'],
            'observer_trace_sha256':H(99), 'former':{'pid':987654321, 'start_ticks':1,
                'parent_pid':987654322, 'image_path':'/public/former', 'image_sha256':f['helper_sha256'],
                'job_path':'/public/former-job.json', 'argv':['/public/former','--job','/public/former-job.json',
                    '--job-sha256',f['job_sha256']], 'exit_code':0, 'identity_absent':True,
                'terminal_source':'process_trace','observed_ns':p['arm_ns']+170*C.NS,
                'identity_observation_sha256':H(100),'exec_record_sha256':H(101),'exit_record_sha256':H(102)}}
        complete['tracer']={'pid':987654322,'start_ticks':1,'parent_pid':p['parent']['pid'],
            'image_path':f['tracer']['path'],'image_sha256':f['tracer']['sha256'],
            'argv':[f['tracer']['path'],'-ff','-q','-a','0','-s','4096','-e','trace=process','-o',
                    p['directory']['path']+'/former-trace/process',*complete['former']['argv']],
            'exit_code':0,'reaped':True,'identity_absent':True}
        if change_completion:
            change_completion(complete)
        complete_raw = C.encoded(complete)
        f['completion_sha256'] = C.sha(complete_raw)
        for name, raw in (('former-job.json',job_raw), ('former-result.json',result_raw),
                          ('formation-completion.json',complete_raw), ('receipt.bin',receipt)):
            seal(self.root/name, raw)
        return receipt

    def plan(self):
        raw = C.encoded(self.p)
        seal(self.root/'plan.json', raw)
        self.psha = C.sha(raw)

    def http(self, address, path, body, deadline):
        self.requests.append((address,path,body,deadline))
        if path == '/v0':
            return C.encoded({'ok':True,'code':None,'data':{'tx_id_hex':self.p['u']['tx_id_hex'],'status':'PENDING_UNKNOWN'}})
        return C.encoded({'jsonrpc':'2.0','id':1,'result':{'code':0,'data':'','log':'','codespace':'','hash':'A'*64}})

    def invoke(self, step, offset=0, post=None, context=None):
        now = self.p['arm_ns']+C.SLOTS[C.STEPS.index(step)]*C.NS+offset
        launch_path = self.root/'ledger'/(step+'.launch.json')
        if not launch_path.exists():
            launch = {'schema':'cec-formed-withholding-launch-v1','plan_sha256':self.psha,
                'step':step,'parent':self.p['parent'],
                'created_ns':self.p['arm_ns']+C.SLOTS[C.STEPS.index(step)]*C.NS,
                'argv':C.action_argv(self.p,self.psha,step)}
            seal(launch_path,C.encoded(launch))
        child = {'pid':987654400+C.STEPS.index(step),'start_ticks':1}
        with mock.patch.object(C, 'context', side_effect=context), mock.patch.object(C.time, 'monotonic_ns', return_value=now), \
             mock.patch.object(C, 'own_child', return_value=child), \
             mock.patch.object(C, 'post', side_effect=post or self.http):
            result = C.run(str(self.root), self.psha, step)
        # Explicit public fake parent evidence, never asserted as process history.
        if step != 'release':
            completion = {'schema':'cec-formed-withholding-child-completion-v1', 'plan_sha256':self.psha,
                'step':step, 'result_sha256':C.sha(C.encoded(result)), 'parent':self.p['parent'],
                'launch_sha256':C.sha(launch_path.read_bytes()),
                'completed_ns':now, 'child':{**child,
                    'parent_pid':self.p['parent']['pid'], 'client_sha256':self.p['client_sha256'],
                    'interpreter_sha256':self.p['interpreter_sha256'],
                    'argv':['/public/python3','-B',str(C.SELF),'--directory',str(self.root),
                            '--plan-sha256',self.psha,'--step',step],
                    'exit_code':0,'reaped':True,'identity_absent':True}}
            seal(self.root/'ledger'/(step+'.completion.json'), C.encoded(completion))
        return result

    def four(self):
        for step in C.STEPS[:4]:
            self.invoke(step)


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cec-public-formed-client-')
        self.addCleanup(self.tmp.cleanup)
        self.f = Fixture(self.tmp.name)

    def reject(self, code, function):
        with self.assertRaisesRegex(C.Failure, '^'+code+'$'):
            function()

    def test_public_five_action_sequence_exact_wire(self):
        receipt = self.f.former(); self.f.plan(); self.f.four()
        result = self.f.invoke('release')
        self.assertEqual(result['status'], 'CHECKTX_ADMITTED_ONLY')
        self.assertEqual(len(self.f.requests), 5)
        for i, row in enumerate(self.f.requests[:4]):
            self.assertEqual(row[:2], (self.f.p['roster'][i]['api'],'/v0'))
            self.assertEqual(C.parsed(row[2]), {'operation':'submit_payment','payment_b64':C.base64.b64encode(self.f.u).decode()})
        release = self.f.requests[4]
        self.assertEqual(release[:2], (self.f.p['roster'][2]['native_rpc'],'/'))
        wire = C.base64.b64decode(C.parsed(release[2])['params']['tx'])
        self.assertEqual(wire, len(receipt).to_bytes(4,'little')+receipt)
        self.assertEqual(len(list((self.f.root/'ledger').iterdir())), 25)

    def test_withhold_never_opens_former_or_receipt(self):
        # Deliberately missing former files. U still admits; no accidental reads.
        self.f.plan(); self.f.four()
        self.assertEqual(len(self.f.requests), 4)

    def test_early_and_late_slot_refused_without_packet(self):
        for offset in (-1, C.NS+1):
            with tempfile.TemporaryDirectory(prefix='cec-public-slot-') as tmp:
                f=Fixture(tmp);f.plan()
                self.reject('ACTION_SLOT', lambda: f.invoke('u-0', offset))
                self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE', lambda:f.invoke('u-0'))
                self.assertEqual(f.requests, [])

    def test_skipped_ordinal_refused(self):
        self.f.plan()
        with self.assertRaises(FileNotFoundError): self.f.invoke('u-1')
        self.assertEqual(self.f.requests, [])

    def test_duplicate_ordinal_is_consumed(self):
        self.f.plan(); self.f.invoke('u-0')
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE', lambda: self.f.invoke('u-0'))
        self.assertEqual(len(self.f.requests), 1)

    def test_failed_attempt_poison_survives_restart(self):
        self.f.plan()
        with self.assertRaises(TimeoutError): self.f.invoke('u-0', post=lambda *args: (_ for _ in ()).throw(TimeoutError()))
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE', lambda: self.f.invoke('u-0'))
        with self.assertRaises(FileNotFoundError): self.f.invoke('u-1')
        self.assertTrue((self.f.root/'ledger/u-0.claim.json').exists())

    def test_u_refusal_retained_no_success(self):
        self.f.plan()
        self.reject('U_ADMISSION_REFUSED', lambda: self.f.invoke('u-0', post=lambda *args: C.encoded({'ok':False,'code':'BUSY','data':None})))
        self.assertTrue((self.f.root/'ledger/u-0.response.json').exists())
        self.assertFalse((self.f.root/'ledger/u-0.result.json').exists())

    def test_release_requires_four_admissions(self):
        self.f.former(); self.f.plan(); self.f.invoke('u-0')
        with self.assertRaises(FileNotFoundError): self.f.invoke('release')
        self.assertEqual(len(self.f.requests), 1)

    def test_release_missing_formation_is_consumed(self):
        self.f.plan(); self.f.four()
        with self.assertRaises(FileNotFoundError): self.f.invoke('release')
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE', lambda: self.f.invoke('release'))
        self.assertEqual(len(self.f.requests), 4)

    def test_release_ordinary_exit_required(self):
        self.f.former(change_completion=lambda c:c['former'].update(exit_code=1)); self.f.plan(); self.f.four()
        self.reject('FORMER_TRACE_TERMINAL', lambda:self.f.invoke('release'))

    def test_release_formation_deadline_required(self):
        self.f.former(change_completion=lambda c:c.update(finished_ns=c['finished_ns']+1)); self.f.plan(); self.f.four()
        self.reject('FORMER_COMPLETION_CONTEXT', lambda:self.f.invoke('release'))

    def test_release_wrong_former_context_rejected_even_when_rehashed(self):
        self.f.former(change_result=lambda r:r.update(config_hash_hex=H(999))); self.f.plan(); self.f.four()
        self.reject('FORMER_RESULT_CONTEXT', lambda:self.f.invoke('release'))

    def test_release_duplicate_and_boolean_signer_rejected(self):
        for signers in ([0,0,2], [False,1,2]):
            with self.subTest(signers=signers), tempfile.TemporaryDirectory(prefix='cec-public-signers-') as tmp:
                f = Fixture(tmp); f.former(change_result=lambda r:r.update(publish_signers=signers)); f.plan(); f.four()
                self.reject('FORMER_RESULT_CONTEXT', lambda:f.invoke('release'))

    def test_release_exact_selected_three_of_four_quorum(self):
        for signers in ([0,1,2], [0,1,3], [0,2,3], [1,2,3]):
            with self.subTest(signers=signers), tempfile.TemporaryDirectory(prefix='cec-public-quorum-') as tmp:
                f = Fixture(tmp); f.p['formation']['publish_signers'] = signers
                f.former(); f.plan(); f.four()
                self.assertEqual(f.invoke('release')['status'], 'CHECKTX_ADMITTED_ONLY')
                self.assertEqual(len(f.requests), 5)

    def test_result_quorum_must_match_sealed_plan_even_when_rehashed(self):
        self.f.p['formation']['publish_signers'] = [1,2,3]
        self.f.former(change_result=lambda r:r.update(publish_signers=[0,1,2]))
        self.f.plan(); self.f.four()
        self.reject('FORMER_RESULT_CONTEXT', lambda:self.f.invoke('release'))
        self.assertEqual(len(self.f.requests), 4)
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE', lambda:self.f.invoke('release'))

    def test_plan_requires_exact_sorted_distinct_integer_quorum(self):
        for signers in ([], [0,1], [0,1,2,3], [0,0,2], [0,2,1], [False,1,2], [0.0,1,2], [-1,1,2], [0,1,4], '012'):
            with self.subTest(signers=signers):
                plan = copy.deepcopy(self.f.p); plan['formation']['publish_signers'] = signers
                self.reject('FORMATION_SIGNERS', lambda:C.plan_shape(plan))
        plan = copy.deepcopy(self.f.p); del plan['formation']['publish_signers']
        self.reject('FIELDS', lambda:C.plan_shape(plan))

    def test_legacy_plan_is_not_an_implicit_signer_fallback(self):
        plan = copy.deepcopy(self.f.p); plan['schema'] = 'cec-formed-withholding-client-plan-v1'
        self.reject('PLAN_TAG_RUN', lambda:C.plan_shape(plan))

    def test_receipt_drift_rejected(self):
        self.f.former(); self.f.plan(); self.f.four()
        path = self.f.root/'receipt.bin'; path.chmod(0o600); path.write_bytes(b'changed'); path.chmod(0o400)
        self.reject('FORMATION_HASH_JOIN', lambda:self.f.invoke('release'))

    def test_prior_result_drift_rejected(self):
        self.f.former(); self.f.plan(); self.f.four()
        path = self.f.root/'ledger/u-2.result.json'
        row = C.parsed(path.read_bytes()); row['plan_sha256'] = H(200)
        path.chmod(0o600); path.write_bytes(C.encoded(row)); path.chmod(0o400)
        self.reject('RESULT_CONTEXT', lambda:self.f.invoke('release'))

    def test_prior_response_drift_rejected(self):
        self.f.former(); self.f.plan(); self.f.four()
        path = self.f.root/'ledger/u-2.response.json'
        path.chmod(0o600); path.write_bytes(b'{}'); path.chmod(0o400)
        self.reject('PRIOR_RESPONSE_JOIN', lambda:self.f.invoke('release'))

    def test_u_hash_and_transaction_id_both_required(self):
        self.f.p['u']['tx_id_hex'] = H(300); self.f.plan()
        self.reject('EXACT_U', lambda:self.f.invoke('u-0'))
        self.assertEqual(self.f.requests, [])

    def test_mixed_tags_unknown_fields_and_paths_rejected(self):
        mutations = [(lambda p:p.update(schema='cec-collector-loss-client-plan-v1'),'PLAN_TAG_RUN'),
            (lambda p:p.update(method='anything'),'FIELDS'),
            (lambda p:p['roster'][0].update(api='example.com:80'),'LOOPBACK_ENDPOINT'),
            (lambda p:p['roster'][1].update(operator_id='v000'),'ROSTER_ROLE'),
            (lambda p:p.update(namespace=p['host_namespace']),'HOST_NAMESPACE'),
            (lambda p:p['parent'].update(source_path='/public/../ironwood-formed-withholding.py'),'ABSOLUTE_PATH'),
            (lambda p:p['parent'].update(source_path='/public/ironwood-publication-namespace.py'),'PARENT_SOURCE_NAME'),
            (lambda p:p['parent']['image'].update(sha256=H(999)),'PARENT_IMAGE_AUTHORITY'),
            (lambda p:p.update(work_deadline_ns=p['arm_ns']+1001*C.NS),'WORK_BOUND')]
        for mutate, code in mutations:
            p = copy.deepcopy(self.f.p); mutate(p)
            self.reject(code, lambda:C.plan_shape(p))

    def test_duplicate_json_fields_rejected(self):
        self.reject('DUPLICATE_FIELD', lambda:C.parsed(b'{"schema":1,"schema":2}'))

    def test_symlink_and_unsealed_inputs_refused(self):
        self.f.plan()
        path = self.f.root/'u.bin'; path.unlink(); path.symlink_to('/etc/passwd')
        with self.assertRaises(OSError): self.f.invoke('u-0')
        self.assertEqual(self.f.requests, [])

    def test_hardlinked_input_refused(self):
        self.f.plan(); os.link(self.f.root/'u.bin', self.f.root/'other.bin')
        self.reject('SEALED_FILE', lambda:self.f.invoke('u-0'))

    def test_existing_result_never_overwritten(self):
        self.f.plan(); self.f.invoke('u-0')
        raw = (self.f.root/'ledger/u-0.result.json').read_bytes()
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE', lambda:self.f.invoke('u-0'))
        self.assertEqual((self.f.root/'ledger/u-0.result.json').read_bytes(), raw)

    def test_parent_identity_checked_before_io(self):
        self.reject('PARENT_IDENTITY', lambda:C.context(self.f.p))

    def test_checktx_nonzero_is_not_success(self):
        self.f.former(); self.f.plan(); self.f.four()
        self.reject('RELEASE_CHECKTX_REFUSED', lambda:self.f.invoke('release', post=lambda *a:C.encoded({'jsonrpc':'2.0','id':1,'result':{'code':1}})))
        self.assertFalse((self.f.root/'ledger/release.result.json').exists())

    def test_ledger_replacement_cannot_reset_consumed_attempt(self):
        self.f.plan(); self.f.invoke('u-0')
        (self.f.root/'ledger').rename(self.f.root/'retained-ledger')
        (self.f.root/'ledger').mkdir(mode=0o700)
        (self.f.root/'ledger/lease').touch(mode=0o600)
        self.reject('DIRECTORY_IDENTITY', lambda:self.f.invoke('u-0'))
        self.assertEqual(len(self.f.requests), 1)

    def test_context_source_namespace_cgroup_swap_guards(self):
        # Pure public proc projection, not actual namespace or cgroup success.
        p = self.f.p
        argv = b'python3\0-B\0'+p['parent']['source_path'].encode()+b'\0'
        p['parent']['argv_sha256'] = C.sha(argv)
        values = {
            '/proc/123/cmdline':argv,
            '/proc/self/exe':'/public/python3',
            '/proc/self/ns/net':p['namespace']['net'], '/proc/self/ns/user':p['namespace']['user'],
            '/proc/self/ns/time':p['clock']['time_namespace'],
            '/proc/sys/kernel/random/boot_id':p['clock']['boot_id'],
            '/proc/self/cgroup':'0::'+p['cgroup']+'\n', '/proc/123/cgroup':'0::'+p['cgroup']+'\n',
            '/proc/self/uid_map':f'{os.getuid()} {os.getuid()} 1',
            '/proc/self/gid_map':f'{os.getgid()} {os.getgid()} 1'}
        for name in ('max','current','peak'):
            values['/sys/fs/cgroup'+p['cgroup']+'/memory.swap.'+name] = '0'
        class PublicPath:
            def __init__(self, path): self.path = str(path)
            def __truediv__(self, name): return PublicPath(self.path+'/'+name)
            def read_text(self): return values[self.path]
            def read_bytes(self): return values[self.path]
            def stat(self): return SimpleNamespace(st_ino=values[self.path])
            def resolve(self, strict=False): return values[self.path]
        pins = {p['parent']['source_path']:p['parent']['source_sha256'], str(C.SELF):p['client_sha256'],
                '/public/python3':p['interpreter_sha256']}
        with mock.patch.object(C,'Path',PublicPath), mock.patch.object(C,'process',return_value={
                'pid':123,'start_ticks':456,'state':'S','ppid':1}), \
             mock.patch.object(C,'file_hash',side_effect=lambda path,*a,**k:pins[path]), \
             mock.patch.object(C.time,'monotonic_ns',return_value=p['arm_ns']):
            C.context(p)
            for path, bad, code in (('/proc/self/ns/net',999,'NAMESPACE_CLOCK'),
                    ('/proc/self/ns/time',999,'NAMESPACE_CLOCK'),
                    ('/proc/self/cgroup','0::/foreign\n','CGROUP_IDENTITY'),
                    ('/sys/fs/cgroup'+p['cgroup']+'/memory.swap.max','max','ZERO_SWAP'),
                    ('/sys/fs/cgroup'+p['cgroup']+'/memory.swap.current','1','ZERO_SWAP'),
                    ('/sys/fs/cgroup'+p['cgroup']+'/memory.swap.peak','1','ZERO_SWAP')):
                old = values[path]; values[path] = bad
                self.reject(code, lambda:C.context(p)); values[path] = old
            pins[str(C.SELF)] = H(1000)
            self.reject('SOURCE_PIN', lambda:C.context(p))

    def test_cancellation_after_send_leaves_consumed_attempt(self):
        self.f.plan()
        def cancelled(*args):
            self.f.http(*args)
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.f.invoke('u-0', post=cancelled)
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE', lambda:self.f.invoke('u-0'))
        self.assertEqual(len(self.f.requests), 1)

    def test_prior_child_nonzero_cannot_authorize_next_action(self):
        self.f.plan(); self.f.invoke('u-0')
        path = self.f.root/'ledger/u-0.completion.json'
        row = C.parsed(path.read_bytes()); row['child']['exit_code'] = 1
        path.chmod(0o600); path.write_bytes(C.encoded(row)); path.chmod(0o400)
        self.reject('U_ORDINARY_EXIT', lambda:self.f.invoke('u-1'))
        self.assertEqual(len(self.f.requests), 1)

    def test_prior_missing_parent_completion_cannot_authorize_next_action(self):
        self.f.plan(); self.f.invoke('u-0')
        (self.f.root/'ledger/u-0.completion.json').unlink()
        with self.assertRaises(FileNotFoundError): self.f.invoke('u-1')
        self.assertEqual(len(self.f.requests), 1)

    def change_row(self, name, change):
        path=self.f.root/'ledger'/name
        row=C.parsed(path.read_bytes());change(row)
        path.chmod(0o600);path.write_bytes(C.encoded(row));path.chmod(0o400)
        return row

    def test_context_failure_consumes_claim_before_stage_work(self):
        self.f.plan()
        def refused(_):raise C.Failure('PARENT_IDENTITY')
        self.reject('PARENT_IDENTITY',lambda:self.f.invoke('u-0',context=refused))
        self.assertTrue((self.f.root/'ledger/u-0.claim.json').exists())
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE',lambda:self.f.invoke('u-0'))
        self.assertEqual(self.f.requests,[])

    def test_actual_controller_launch_required(self):
        self.f.plan()
        with self.assertRaises(FileNotFoundError):
            C.run(str(self.f.root),self.f.psha,'u-0')
        self.assertEqual(self.f.requests,[])

    def test_changed_launch_is_consumed_before_context(self):
        self.f.plan()
        launch={'schema':'cec-formed-withholding-launch-v1','plan_sha256':self.f.psha,
            'step':'u-0','parent':self.f.p['parent'],'created_ns':self.f.p['arm_ns']+185*C.NS,
            'argv':['/arbitrary']}
        seal(self.f.root/'ledger/u-0.launch.json',C.encoded(launch))
        self.reject('LAUNCH_CONTEXT',lambda:self.f.invoke('u-0'))
        self.reject('CONSUMED_OR_INCOMPLETE_SEQUENCE',lambda:self.f.invoke('u-0'))
        self.assertEqual(self.f.requests,[])

    def test_prior_request_hash_must_be_exact_even_with_matching_completion(self):
        self.f.former();self.f.plan();self.f.four()
        row=self.change_row('u-2.result.json',lambda r:r.update(request_sha256=H(999)))
        self.change_row('u-2.completion.json',lambda r:r.update(result_sha256=C.sha(C.encoded(row))))
        self.reject('PRIOR_REQUEST_JOIN',lambda:self.f.invoke('release'))
        self.assertEqual(len(self.f.requests),4)

    def test_completion_must_match_child_authored_identity(self):
        self.f.plan();self.f.invoke('u-0')
        self.change_row('u-0.completion.json',lambda r:r['child'].update(start_ticks=2))
        self.reject('U_ORDINARY_EXIT',lambda:self.f.invoke('u-1'))
        self.assertEqual(len(self.f.requests),1)

    def test_duplicate_ordinary_child_identity_rejected_even_when_all_hashes_join(self):
        self.f.former();self.f.plan();self.f.four()
        first=C.parsed((self.f.root/'ledger/u-0.claim.json').read_bytes())['child']
        claim=self.change_row('u-1.claim.json',lambda r:r.update(child=first))
        row=self.change_row('u-1.result.json',lambda r:r.update(child=first,claim_sha256=C.sha(C.encoded(claim))))
        def completion(r):
            r['child'].update(first);r['result_sha256']=C.sha(C.encoded(row))
        self.change_row('u-1.completion.json',completion)
        self.reject('DUPLICATE_CHILD_IDENTITY',lambda:self.f.invoke('release'))
        self.assertEqual(len(self.f.requests),4)

    def test_former_identity_cannot_reuse_an_ordinary_u_child(self):
        self.f.former(change_completion=lambda r:r['former'].update(pid=987654400,start_ticks=1))
        self.f.plan();self.f.four()
        self.reject('DUPLICATE_CHILD_IDENTITY',lambda:self.f.invoke('release'))
        self.assertEqual(len(self.f.requests),4)

    def test_prior_launch_drift_rejected_even_when_completion_is_rehashed(self):
        self.f.plan();self.f.invoke('u-0')
        self.change_row('u-0.launch.json',lambda r:r.update(created_ns=r['created_ns']+1))
        self.reject('CLAIM_LAUNCH',lambda:self.f.invoke('u-1'))
        self.assertEqual(len(self.f.requests),1)

    def test_formation_graph_refuses_false_direct_reap_unobserved_and_substituted_processes(self):
        mutations=[
            (lambda r:r['former'].update(reaped=True),'FIELDS'),
            (lambda r:r['former'].update(parent_pid=self.f.p['parent']['pid']),'FORMER_TRACE_TERMINAL'),
            (lambda r:r['former'].update(observed_ns=0),'FORMER_TRACE_TERMINAL'),
            (lambda r:r['former'].update(identity_observation_sha256=None),'FORMER_TRACE_TERMINAL'),
            (lambda r:r['former'].update(terminal_source='controller_waitpid'),'FORMER_TRACE_TERMINAL'),
            (lambda r:r['tracer'].update(reaped=False),'TRACER_ORDINARY_EXIT'),
            (lambda r:r['tracer'].update(exit_code=1),'TRACER_ORDINARY_EXIT'),
            (lambda r:r['tracer'].update(argv=['/public/strace','-e','trace=all']),'TRACER_COMMAND'),
            (lambda r:r['tracer'].update(image_sha256=H(999)),'TRACER_ORDINARY_EXIT'),
            (lambda r:r['former'].update(pid=r['tracer']['pid']),'FORMER_TRACE_TERMINAL'),
        ]
        for mutate,code in mutations:
            with self.subTest(code=code),tempfile.TemporaryDirectory(prefix='cec-public-formation-graph-') as tmp:
                f=Fixture(tmp);f.former(change_completion=mutate);f.plan();f.four()
                self.reject(code,lambda:f.invoke('release'))
                self.assertEqual(len(f.requests),4)


def staged_client(root):
    global C
    spec=importlib.util.spec_from_file_location('public_sealed_client',Path(root)/'cec-formed-withholding-client.py')
    C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)


def native_context_child(plan_path):
    """Actual dropped leaf: no HTTP, node, wallet, proof, or mocked context."""
    if sys.stdin.buffer.readline(4) != b'go\n':
        raise RuntimeError('PUBLIC_PARENT_HANDSHAKE')
    staged_client(Path(plan_path).parent)
    p=C.parsed(Path(plan_path).read_bytes(),True)
    C.plan_shape(p)
    status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    caps={k:status[k].strip() for k in ('CapInh','CapPrm','CapEff','CapAmb','NoNewPrivs')}
    if any(caps[k]!='0000000000000000' for k in ('CapInh','CapPrm','CapEff','CapAmb')) or caps['NoNewPrivs']!='1':
        raise RuntimeError('PUBLIC_CAPABILITIES_NOT_DROPPED')
    # Characterize the original exact disputed operation; never fall back from
    # a production context failure. This observation belongs only to the test.
    try:
        old_parent_exe=str(Path(f'/proc/{os.getppid()}/exe').resolve(strict=True))
        old={'state':'ACCESSIBLE','matches':old_parent_exe==p['parent']['image']['path']}
    except PermissionError:
        old={'state':'PERMISSION_DENIED'}
    C.context(p)
    print(C.encoded({'state':'PASS_CONTEXT_ONLY','child':C.own_child(),
        'parent':{'pid':p['parent']['pid'],'start_ticks':p['parent']['start_ticks']},
        'namespace':p['namespace'],'clock':p['clock'],'caps':caps,'original_parent_exe':old}).decode(),end='',flush=True)
    return 0


def native_context_parent(root_path, host_net, host_user):
    """Retained-capability coordinator launched only by the public test."""
    root=Path(root_path)
    staged_client(root)
    f=Fixture(root)
    parent=C.process(os.getpid());image=Path('/proc/self/exe').resolve(strict=True);st=image.stat()
    source=root/'ironwood-formed-withholding.py'
    f.p['parent']={'pid':parent['pid'],'start_ticks':parent['start_ticks'],
        'argv_sha256':C.sha(Path('/proc/self/cmdline').read_bytes()),'source_path':str(source),
        'source_sha256':C.file_hash(str(source)),
        'image':{'path':str(image),'sha256':C.file_hash(str(image)),'bytes':st.st_size,'device':st.st_dev,'inode':st.st_ino}}
    f.p['interpreter_sha256']=f.p['parent']['image']['sha256']
    f.p['client_sha256']=C.file_hash(str(C.SELF))
    f.p['namespace']={k:Path('/proc/self/ns/'+k).stat().st_ino for k in ('net','user')}
    f.p['host_namespace']={'net':int(host_net),'user':int(host_user)}
    f.p['clock']={'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'time_namespace':Path('/proc/self/ns/time').stat().st_ino}
    f.p['cgroup']=Path('/proc/self/cgroup').read_text().strip().removeprefix('0::')
    f.p['arm_ns']=time.monotonic_ns();f.p['work_deadline_ns']=f.p['arm_ns']+900*C.NS
    C.plan_shape(f.p);f.plan()
    spec=importlib.util.spec_from_file_location('public_actual_exec',ROOT/'scripts/cec-net-exec.py')
    adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
    net=os.open('/proc/self/ns/net',os.O_RDONLY|os.O_CLOEXEC)
    user=os.open('/proc/self/ns/user',os.O_RDONLY|os.O_CLOEXEC)
    launch=None;child=None;record=None
    try:
        argv=[str(image),'-I','-B',str(Path(__file__).resolve()),'--native-context-child',str(root/'plan.json')]
        launch=adapter.NamespaceLaunch(net,user,argv,f.p['interpreter_sha256'],f.p['cgroup'])
        child=subprocess.Popen(launch.argv,pass_fds=launch.pass_fds,stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'})
        # Ownership is retained immediately; cleanup never signals another PID.
        record=C.process(child.pid)
        seal(root/'public-owned-child.json',C.encoded(record))
        ready=launch.wait_exec(child,timeout=5)
        raw,err=child.communicate(b'go\n',timeout=5)
        if len(raw)>16384 or len(err)>16384 or child.returncode!=0:
            print(C.encoded({'public_child_failure':{'identity':record,'exit_code':child.returncode,
                'stdout':raw[:16384].decode(errors='replace'),'stderr':err[:16384].decode(errors='replace')}}).decode(),end='',flush=True)
            raise RuntimeError('PUBLIC_CONTEXT_CHILD_FAILED')
        row=C.parsed(raw,True)
        if row['child']!={'pid':child.pid,'start_ticks':ready['start_ticks']} or ready['start_ticks']!=record['start_ticks']:
            raise RuntimeError('PUBLIC_CHILD_IDENTITY_CHANGED')
        try:after=C.process(child.pid)
        except FileNotFoundError:after=None
        if after is not None and after['start_ticks']==record['start_ticks']:
            raise RuntimeError('PUBLIC_CHILD_STILL_PRESENT')
        caps=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
        result={'schema':'cec-formed-client-public-context-v1','state':'PASS_CONTEXT_ONLY',
            'parent':{'pid':parent['pid'],'start_ticks':parent['start_ticks'],
                      'permitted_caps':caps['CapPrm'].strip(),'effective_caps':caps['CapEff'].strip()},
            'child':row,'exec_handshake':ready,'exit_code':child.returncode,'reaped':True,'identity_absent':True}
        seal(root/'public-context-result.json',C.encoded(result))
        print(C.encoded(result).decode(),end='',flush=True)
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:child.wait(timeout=2)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=2)
        if child is not None and record is not None:
            try:after=C.process(child.pid)
            except FileNotFoundError:after=None
            seal(root/'public-child-terminal.json',C.encoded({'identity':record,'exit_code':child.returncode,
                'reaped':child.returncode is not None,'identity_absent':after is None or after['start_ticks']!=record['start_ticks']}))
        if launch is not None:launch.close()
        os.close(user);os.close(net)


class ActualContextTests(unittest.TestCase):
    def test_actual_namespace_adapter_dropped_context(self):
        # This case must run under a wrapper label formed-withholding-... so
        # the actual cgroup matches the production client's closed authority.
        # A refused unshare/adapter is a retained failure, never a skipped test.
        with tempfile.TemporaryDirectory(prefix='cec-public-formed-context-') as temporary:
            root=Path(temporary)
            seal(root/'cec-formed-withholding-client.py',C.SELF.read_bytes())
            image=root/'python3';image.write_bytes(Path(sys.executable).resolve(strict=True).read_bytes());image.chmod(0o500)
            source=root/'ironwood-formed-withholding.py'
            text=('import importlib.util\n'
                's=importlib.util.spec_from_file_location("public_context_test",'+repr(str(Path(__file__).resolve()))+')\n'
                'm=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n'
                'm.native_context_parent('+repr(str(root))+','+
                str(Path('/proc/self/ns/net').stat().st_ino)+','+str(Path('/proc/self/ns/user').stat().st_ino)+')\n')
            seal(source,text.encode())
            argv=['/usr/bin/unshare','--user','--map-current-user','--keep-caps','--net',str(image),'-I','-B',str(source)]
            child=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/bin:/bin','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'})
            record=None
            try:
                record=C.process(child.pid)
                raw,err=child.communicate(timeout=20)
                self.assertLessEqual(len(raw),32768);self.assertLessEqual(len(err),32768)
                if child.returncode!=0:
                    print(C.encoded({'public_coordinator_failure':{'identity':record,'exit_code':child.returncode,
                        'stdout':raw.decode(errors='replace'),'stderr':err.decode(errors='replace'),
                        'child_terminal':C.parsed((root/'public-child-terminal.json').read_bytes(),True)
                            if (root/'public-child-terminal.json').exists() else None}}).decode(),end='',flush=True)
                self.assertEqual(child.returncode,0,'PUBLIC_CONTEXT_COORDINATOR_REFUSED')
                row=C.parsed(raw,True)
                self.assertEqual(row['state'],'PASS_CONTEXT_ONLY')
                self.assertEqual(row['parent']['pid'],child.pid)
                self.assertEqual(row['parent']['start_ticks'],record['start_ticks'])
                self.assertNotEqual(int(row['parent']['permitted_caps'],16),0)
                self.assertTrue(row['reaped'] and row['identity_absent'])
                try:after=C.process(child.pid)
                except FileNotFoundError:after=None
                self.assertTrue(after is None or after['start_ticks']!=record['start_ticks'])
                # Public fixed fields retain the genuine permission observation,
                # exact handshake/identity/capabilities, and all ordinary exits.
                print(C.encoded({'public_actual_context':row,'coordinator_exit':child.returncode,
                    'coordinator_reaped':True,'coordinator_identity_absent':True}).decode(),end='',flush=True)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=2)
                    except subprocess.TimeoutExpired:child.kill();child.wait(timeout=2)


if __name__ == '__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--native-context-child':
        raise SystemExit(native_context_child(sys.argv[2]))
    if sys.argv[1:]==['--actual-context']:
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ActualContextTests))
        raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
    if sys.argv[1:] == ['--counterexample-consumed-attempt']:
        with tempfile.TemporaryDirectory(prefix='cec-public-counterexample-') as tmp:
            f = Fixture(tmp); f.plan()
            try:
                f.invoke('u-0', post=lambda *a:(_ for _ in ()).throw(TimeoutError()))
            except TimeoutError:
                pass
            try:
                f.invoke('u-0')
            except C.Failure as error:
                print('PUBLIC_STRUCTURAL_COUNTEREXAMPLE_REJECTED:'+str(error))
                raise SystemExit(1)
            raise SystemExit('UNEXPECTED_RETRY_ADMISSION')
    assert not sys.argv[1:]
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ClientTests)
    assert suite.countTestCases() == 42
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
