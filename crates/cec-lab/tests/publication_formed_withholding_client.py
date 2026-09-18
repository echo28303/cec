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
        self.p = {'schema':'cec-formed-withholding-client-plan-v1', 'run_id':'ab'*16,
            'manifest_sha256':H(1), 'config_hash_hex':H(2), 'profile_id_hex':H(3), 'genesis_sha256':H(4),
            'runtime_plan_sha256':H(5), 'client_sha256':H(6), 'interpreter_sha256':H(7),
            'parent':{'pid':123, 'start_ticks':456, 'argv_sha256':H(8),
                'source_path':'/public/ironwood-publication-namespace.py', 'source_sha256':H(9)},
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
            'rc_sha256':f['rc_sha256'], 'publish_vote_sha256':f['vote_sha256'], 'publish_signers':[0,1,2],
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
            'observer_trace_sha256':H(99), 'child':{'pid':987654321, 'start_ticks':1,
                'parent_pid':p['parent']['pid'], 'image_path':'/public/former', 'image_sha256':f['helper_sha256'],
                'job_path':'/public/former-job.json', 'argv':['/public/former','--job','/public/former-job.json',
                    '--job-sha256',f['job_sha256']], 'exit_code':0, 'reaped':True, 'identity_absent':True}}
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

    def invoke(self, step, offset=0, post=None):
        now = self.p['arm_ns']+C.SLOTS[C.STEPS.index(step)]*C.NS+offset
        with mock.patch.object(C, 'context'), mock.patch.object(C.time, 'monotonic_ns', return_value=now), \
             mock.patch.object(C, 'post', side_effect=post or self.http):
            result = C.run(str(self.root), self.psha, step)
        # Explicit public fake parent evidence, never asserted as process history.
        if step != 'release':
            completion = {'schema':'cec-formed-withholding-child-completion-v1', 'plan_sha256':self.psha,
                'step':step, 'result_sha256':C.sha(C.encoded(result)), 'parent':self.p['parent'],
                'completed_ns':now, 'child':{'pid':987654320, 'start_ticks':1,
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
        self.assertEqual(len(list((self.f.root/'ledger').iterdir())), 20)

    def test_withhold_never_opens_former_or_receipt(self):
        # Deliberately missing former files. U still admits; no accidental reads.
        self.f.plan(); self.f.four()
        self.assertEqual(len(self.f.requests), 4)

    def test_early_and_late_slot_refused_without_packet(self):
        self.f.plan()
        for offset in (-1, C.NS+1):
            self.reject('ACTION_SLOT', lambda: self.f.invoke('u-0', offset))
        self.assertEqual(self.f.requests, [])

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
        self.f.former(change_completion=lambda c:c['child'].update(exit_code=1)); self.f.plan(); self.f.four()
        self.reject('FORMER_ORDINARY_EXIT', lambda:self.f.invoke('release'))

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
            (lambda p:p['parent'].update(source_path='/public/../ironwood-publication-namespace.py'),'ABSOLUTE_PATH'),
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
            '/proc/self/exe':'/public/python3', '/proc/123/exe':'/public/python3',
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
             mock.patch.object(C,'file_hash',side_effect=lambda path,*a:pins[path]), \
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


if __name__ == '__main__':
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
    assert suite.countTestCases() == 29
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
