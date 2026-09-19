#!/usr/bin/env python3
"""Public synthetic former/trace boundary tests; no native proof or F01 run."""
import copy
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('f01_former_subject',ROOT/'scripts/ironwood-formed-withholding.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
H = lambda n:f'{n:064x}'


def trace_fixture():
    argv = ['/public/former','--job','/public/former-job.json','--job-sha256',H(1)]
    observer = ['/proc/self/fd/8','--inspect-genesis','--genesis','/proc/101/fd/7','--genesis-sha256',H(2)]
    def execute(args):
        return 'execve('+F.json.dumps(args[0])+', '+F.json.dumps(args)+', 0xabc /* 5 vars */) = 0\n'
    traces = {
        101:(execute(argv)+'clone(child_stack=NULL, flags=CLONE_VM|CLONE_VFORK|SIGCHLD) = 102\n'
             'wait4(102, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 102\n'
             'exit_group(0) = ?\n+++ exited with 0 +++\n').encode(),
        102:(execute(observer)+'clone(child_stack=0xabc, flags=CLONE_VM|CLONE_THREAD) = 103\n'
             'exit_group(0) = ?\n+++ exited with 0 +++\n').encode(),
        103:b'exit(0) = ?\n+++ exited with 0 +++\n'}
    return traces,argv


class FormerTests(unittest.TestCase):
    def reject(self,code,call):
        with self.assertRaisesRegex(F.Failure,'^'+code+'$'):call()

    def test_complete_process_thread_graph_preserves_raw_hashes(self):
        traces,argv = trace_fixture()
        traces[101] = traces[101].replace(b'wait4(102, [{',
            b'wait4(102, 0xabcd, WNOHANG, NULL) = 0\n'
            b'wait4(102, 0xabcd, 0, NULL) = -1 EINTR (Interrupted system call)\nwait4(102, [{')
        result = F.formation_trace(traces,101,argv,H(2))
        self.assertEqual(result['projection']['observer_pid'],102)
        self.assertEqual(result['projection']['files'],{str(k):F.sha(v) for k,v in traces.items()})
        self.assertEqual(result['observer_trace_sha256'],F.sha(F.encoded(result['projection'])))
        self.assertNotIn('start_ticks',str(result['projection']))

    def test_split_clone_and_wait_retain_actual_record_bytes(self):
        traces,argv = trace_fixture()
        traces[101] = traces[101].replace(
            b'clone(child_stack=NULL, flags=CLONE_VM|CLONE_VFORK|SIGCHLD) = 102\n',
            b'clone(child_stack=NULL, flags=CLONE_VM|CLONE_VFORK|SIGCHLD <unfinished ...>\n'
            b'<... clone resumed>) = 102\n').replace(
            b'wait4(102, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 102\n',
            b'wait4(102,  <unfinished ...>\n'
            b'--- SIGCHLD {si_signo=SIGCHLD, si_pid=102} ---\n'
            b'<... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 102\n')
        F.formation_trace(traces,101,argv,H(2))

    def test_observer_runtime_preemption_binds_both_thread_group_members(self):
        traces,argv = trace_fixture()
        traces[102] = traces[102].replace(b'exit_group(0)',
            b'tgkill(102, 103, SIGURG) = 0\nexit_group(0)')
        traces[103] = b'tgkill(102, 102, SIGURG) = 0\n'+traces[103]
        result = F.formation_trace(traces,101,argv,H(2))
        self.assertEqual(result['projection']['files'],{str(k):F.sha(v) for k,v in traces.items()})

    def test_preemption_accepts_threads_created_by_other_observer_threads(self):
        traces,argv = trace_fixture()
        traces[103] = (b'clone(child_stack=0xabc, flags=CLONE_VM|CLONE_THREAD) = 104\n'
                       b'tgkill(102, 104, SIGURG) = 0\n'+traces[103])
        traces[104] = b'tgkill(102, 103, SIGURG) = 0\nexit(0) = ?\n+++ exited with 0 +++\n'
        F.formation_trace(traces,101,argv,H(2))

    def test_preemption_rejects_wrong_signal_return_or_unobserved_members(self):
        for extra in (b'tgkill(102, 103, SIGUSR1) = 0\n',
                      b'tgkill(102, 103, SIGKILL) = 0\n',
                      b'tgkill(102, 103, SIGURG) = -1 EPERM (Operation not permitted)\n',
                      b'tgkill(102, 999, SIGURG) = 0\n',
                      b'tgkill(999, 103, SIGURG) = 0\n',
                      b'tgkill(103, 103, SIGURG) = 0\n',
                      b'tgkill(101, 101, SIGURG) = 0\n'):
            traces,argv = trace_fixture();traces[103] = extra+traces[103]
            with self.subTest(extra=extra),self.assertRaises(F.Failure):
                F.formation_trace(traces,101,argv,H(2))

    def test_preemption_cannot_cross_former_observer_process_boundary(self):
        traces,argv = trace_fixture()
        traces[101] = traces[101].replace(b'exit_group(0)',
            b'tgkill(102, 103, SIGURG) = 0\nexit_group(0)')
        with self.assertRaises(F.Failure):F.formation_trace(traces,101,argv,H(2))
        traces,argv = trace_fixture()
        traces[103] = b'tgkill(102, 101, SIGURG) = 0\n'+traces[103]
        with self.assertRaises(F.Failure):F.formation_trace(traces,101,argv,H(2))

    def test_unknown_or_failed_exec_is_not_an_observer(self):
        for old,new in ((b'/proc/self/fd/8',b'/public/not-observer'),(b') = 0\n',b') = -1 EACCES (Permission denied)\n')):
            traces,argv = trace_fixture();traces[102] = traces[102].replace(old,new,1)
            with self.subTest(new=new),self.assertRaises(F.Failure):F.formation_trace(traces,101,argv,H(2))

    def test_wrong_genesis_or_former_fd_namespace_rejected(self):
        for old,new in ((H(2).encode(),H(3).encode()),(b'/proc/101/fd/7',b'/proc/999/fd/7')):
            traces,argv = trace_fixture();traces[102] = traces[102].replace(old,new)
            self.reject('F01_TRACE_OBSERVER_LINEAGE',lambda:F.formation_trace(traces,101,argv,H(2)))

    def test_unrecognized_wait_record_cannot_hide_beside_valid_wait(self):
        for extra in (b'wait4(unrecognized) = invented\n',b'waitid(unrecognized) = invented\n'):
            traces,argv = trace_fixture();traces[101] = traces[101].replace(b'exit_group(0)',extra+b'exit_group(0)')
            with self.subTest(extra=extra),self.assertRaises(F.Failure):F.formation_trace(traces,101,argv,H(2))

    def test_wait_in_unrelated_thread_is_not_parent_wait(self):
        traces,argv = trace_fixture()
        wait = b'wait4(102, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 102\n'
        traces[101] = traces[101].replace(wait,b'');traces[103] = wait+traces[103]
        self.reject('F01_TRACE_OBSERVER_WAIT',lambda:F.formation_trace(traces,101,argv,H(2)))

    def test_missing_duplicate_or_nonzero_wait_rejected(self):
        for replacement in (b'',b'wait4(102, [{WIFEXITED(s) && WEXITSTATUS(s) == 1}], 0, NULL) = 102\n',
                b'wait4(102, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 102\n'*2):
            traces,argv = trace_fixture();traces[101] = traces[101].replace(
                b'wait4(102, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 102\n',replacement)
            self.reject('F01_TRACE_OBSERVER_WAIT',lambda:F.formation_trace(traces,101,argv,H(2)))

    def test_unobserved_trace_pid_cannot_create_a_cleanup_handle(self):
        traces,argv = trace_fixture()
        with mock.patch.object(F.os,'pidfd_open',side_effect=AssertionError('trace is not signal authority')):
            F.formation_trace(traces,101,argv,H(2))

    def test_orphan_missing_duplicate_or_extra_process_rejected(self):
        mutations = [lambda t:t.update({104:b'exit(0) = ?\n+++ exited with 0 +++\n'}),
            lambda t:t.pop(103),
            lambda t:t.update({102:t[102].replace(b'CLONE_VM|CLONE_THREAD',b'SIGCHLD')}),
            lambda t:t.update({102:t[102].replace(b' = 103\n',b' = 102\n')})]
        for mutate in mutations:
            traces,argv = trace_fixture();mutate(traces)
            with self.subTest(mutate=mutate),self.assertRaises(F.Failure):F.formation_trace(traces,101,argv,H(2))

    def test_nonzero_killed_missing_duplicate_terminal_rejected(self):
        for terminal in (b'+++ exited with 1 +++\n',b'+++ killed by SIGKILL +++\n',b'',b'+++ exited with 0 +++\n'*2):
            traces,argv = trace_fixture();traces[103] = traces[103].replace(b'+++ exited with 0 +++\n',terminal)
            with self.subTest(terminal=terminal),self.assertRaises(F.Failure):F.formation_trace(traces,101,argv,H(2))

    def test_incomplete_trace_or_unrelated_syscall_rejected(self):
        for raw in (b'clone( <unfinished ...>\n',b'<... clone resumed>) = 1\n',
                    b'openat(1, "private", 0) = 3\n',b'exit(0) = ?'):
            traces,argv = trace_fixture();traces[103] = raw
            with self.subTest(raw=raw),self.assertRaises(F.Failure):F.formation_trace(traces,101,argv,H(2))

    def test_exact_tracer_flags_and_job_pin(self):
        freeze = {'former_image':{'path':'/public/former'},'tracer_image':{'path':'/public/strace'},'formation_job_sha256':H(1)}
        argv,tracer = F.former_argv(freeze,Path('/public/client'))
        self.assertEqual(argv,['/public/former','--job','/public/client/former-job.json','--job-sha256',H(1)])
        self.assertEqual(tracer,['/public/strace','-ff','-q','-a','0','-s','4096','-e','trace=process',
            '-o','/public/client/former-trace/process',*argv])

    def test_actual_tracer_retains_required_exit_records(self):
        # A real owned child catches quiet-mode semantics that synthetic traces
        # cannot establish. No native payment or private run is involved.
        image = os.environ.get('CEC_FORMER_TRACER_IMAGE', '/usr/bin/strace')
        with tempfile.TemporaryDirectory(prefix='cec-public-former-trace-') as directory:
            root = Path(directory)
            (root/'former-trace').mkdir()
            freeze = {'former_image':{'path':'/usr/bin/true'},
                      'tracer_image':{'path':image},'formation_job_sha256':H(1)}
            _, tracer = F.former_argv(freeze,root)
            result = subprocess.run(tracer,capture_output=True,timeout=5)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b'',b''))
            files = list((root/'former-trace').glob('process.*'))
            self.assertEqual(len(files),1)
            records = F.trace_records(files[0].read_bytes())
            self.assertEqual(records[-1][0],'+++ exited with 0 +++')
            self.assertIn('exit_group(0) = ?',[line for line,_ in records])
            self.assertEqual(F.trace_exec(records[0][0])[0],'/usr/bin/true')
            self.assertFalse(Path('/proc',files[0].suffix[1:]).exists())
            # The original double-quiet configuration must remain a failing
            # evidence source; do not invent or normalize its missing terminal.
            old = list(tracer);old[2] = '-qq'
            old[old.index('-o')+1] = str(root/'former-trace/old')
            result = subprocess.run(old,capture_output=True,timeout=5)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b'',b''))
            files = list((root/'former-trace').glob('old.*'))
            self.assertEqual(len(files),1)
            self.assertNotIn(b'+++ exited with 0 +++',files[0].read_bytes())
            self.assertFalse(Path('/proc',files[0].suffix[1:]).exists())
            padded = list(tracer)
            index = padded.index('-a');del padded[index:index+2]
            padded[padded.index('-o')+1] = str(root/'former-trace/padded')
            result = subprocess.run(padded,capture_output=True,timeout=5)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b'',b''))
            files = list((root/'former-trace').glob('padded.*'))
            self.assertEqual(len(files),1)
            self.assertNotIn(b'exit_group(0) = ?\n',files[0].read_bytes())
            self.assertFalse(Path('/proc',files[0].suffix[1:]).exists())

    def test_pidfd_cleanup_never_calls_pid_kill_or_wait4(self):
        value = F.ObservedDescendants(SimpleNamespace(),{})
        value.handles = {102:{'fd':9,'signals':[]}}
        with mock.patch.object(F.signal,'pidfd_send_signal') as send,mock.patch.object(F.os,'close') as close, \
             mock.patch.object(F.os,'kill',side_effect=AssertionError),mock.patch.object(F.os,'wait4',side_effect=AssertionError):
            self.assertEqual(value.close(True),[])
            send.assert_called_once_with(9,signal.SIGKILL);close.assert_called_once_with(9)
            self.assertEqual(value.close(True),[])

    def test_success_only_closes_cleanup_descriptors(self):
        value = F.ObservedDescendants(SimpleNamespace(),{});value.handles = {102:{'fd':9,'signals':[]}}
        with mock.patch.object(F.signal,'pidfd_send_signal',side_effect=AssertionError),mock.patch.object(F.os,'close') as close:
            self.assertEqual(value.close(False),[]);close.assert_called_once_with(9)

    def test_close_marks_closed_first_and_attempts_all_descriptors(self):
        value = F.ObservedDescendants(SimpleNamespace(),{})
        value.handles = {102:{'fd':9,'signals':[]},103:{'fd':10,'signals':[]}}
        def fail(fd):
            self.assertTrue(value.closed);raise OSError('private detail')
        with mock.patch.object(F.os,'close',side_effect=fail) as close:
            self.assertEqual(value.close(False),['DESCENDANT_DESCRIPTOR_CLOSE_FAILED']*2)
            self.assertEqual(close.call_count,2)
        self.reject('F01_DESCENDANT_CLOSED',value.scan)

    def test_attempt_stays_consumed_on_preflight_error_and_primary_survives(self):
        value = object.__new__(F.RetainedFormation)
        value.used = False;value.complete = None;value.tracer = None;value.descendants = None
        value.freeze = {'formation_job_sha256':H(1),'runtime_plan_sha256':H(2)};value.owner = {'pid':101}
        value.S = SimpleNamespace(now_ns=lambda:1,DIRECTORY=Path('/public'),new_file=mock.Mock())
        original = F.Failure('PUBLIC_PREFLIGHT_REFUSED');value.preflight = mock.Mock(side_effect=original)
        with mock.patch.object(F,'former_new_file') as placed:
            with self.assertRaises(F.Failure) as raised:value.invoke()
            self.assertIs(raised.exception,original);placed.assert_called_once()
            self.assertEqual(placed.call_args.args[1].name,'formed-former-attempt.json')
            self.assertTrue(value.used);self.assertIsNone(value.complete)
            self.reject('F01_FORMER_ONCE',value.invoke)

    def ancestry_fixture(self,change=None):
        parent = {'pid':100,'start_ticks':10,'parent_pid':99,'state':'S'}
        child = {'pid':102,'start_ticks':11,'parent_pid':100,'state':'S'}
        if change:change(child)
        def small(path,bound):
            if path.endswith('/children'):return b'102 '
            if path.endswith('/cgroup'):return b'0::/public-unit\n'
            raise AssertionError('unexpected kernel path')
        runtime = SimpleNamespace(owned_identity=lambda item:parent,
            process=lambda pid:dict(parent if pid==100 else child),
            mod=lambda name:SimpleNamespace(small=small),now_ns=lambda:123,
            PLAN={'resources':{'cgroup':'/public-unit'}},DIRECTORY=Path('/public'),clock=lambda:{'public':True})
        return F.ObservedDescendants(runtime,{}),runtime

    def test_cleanup_authority_requires_actual_live_ancestry_and_cgroup(self):
        value,_ = self.ancestry_fixture()
        with mock.patch.object(F.os,'listdir',return_value=['100']),mock.patch.object(F.os,'pidfd_open',return_value=9) as opened, \
             mock.patch.object(F,'former_new_file') as persisted:
            value.scan()
        persisted.assert_called_once()
        opened.assert_called_once_with(102)
        self.assertEqual(value.handles[102]['identity']['start_ticks'],11)
        with mock.patch.object(F.os,'close'):value.close(False)
        for change,zombie in ((lambda c:c.update(parent_pid=999),False),(lambda c:c.update(state='Z'),True)):
            value,_ = self.ancestry_fixture(change)
            with mock.patch.object(F.os,'listdir',return_value=['100']),mock.patch.object(F.os,'pidfd_open',side_effect=AssertionError):
                if zombie:value.scan()
                else:
                    self.reject('F01_DESCENDANT_ANCESTRY',value.scan)
                self.assertEqual(value.handles,{})

    def test_changed_start_after_pidfd_acquisition_closes_without_adoption(self):
        value,runtime = self.ancestry_fixture()
        original = runtime.process;count = 0
        def process(pid):
            nonlocal count
            row = original(pid)
            if pid == 102:
                count += 1
                if count == 2:row['start_ticks'] += 1
            return row
        runtime.process = process
        with mock.patch.object(F.os,'listdir',return_value=['100']),mock.patch.object(F.os,'pidfd_open',return_value=9), \
             mock.patch.object(F.os,'close') as closed:
            self.reject('F01_DESCENDANT_CHANGED',value.scan)
            closed.assert_called_once_with(9);self.assertEqual(value.handles,{})

    def test_foreign_cgroup_never_gains_pidfd_authority(self):
        value,runtime = self.ancestry_fixture()
        runtime.mod = lambda name:SimpleNamespace(small=lambda path,bound:
            b'102 ' if path.endswith('/children') else b'0::/foreign-unit\n')
        with mock.patch.object(F.os,'listdir',return_value=['100']),mock.patch.object(F.os,'pidfd_open',side_effect=AssertionError):
            self.reject('F01_DESCENDANT_CGROUP',value.scan)
            self.assertEqual(value.handles,{})

    def test_pidfd_cleanup_failures_preserve_stage_error(self):
        value = object.__new__(F.RetainedFormation)
        value.used = False;value.complete = None;value.tracer = None
        value.freeze = {'formation_job_sha256':H(1),'runtime_plan_sha256':H(2)};value.owner = {'pid':101}
        value.S = SimpleNamespace(now_ns=lambda:1,DIRECTORY=Path('/public'),new_file=mock.Mock())
        value.descendants = F.ObservedDescendants(SimpleNamespace(),{})
        value.descendants.handles = {102:{'fd':9,'signals':[]}}
        original = F.Failure('PUBLIC_PRIMARY');value.preflight = mock.Mock(side_effect=original)
        with mock.patch.object(F,'former_new_file'),mock.patch.object(F.signal,'pidfd_send_signal',side_effect=OSError('private')), \
             mock.patch.object(F.os,'close',side_effect=OSError('private')):
            with self.assertRaises(F.Failure) as raised:value.invoke()
            self.assertIs(raised.exception,original)
        report = F.json.loads(value.S.new_file.call_args.args[1])
        self.assertEqual(report['secondary_failures'],['DESCENDANT_SIGNAL_FAILED','DESCENDANT_DESCRIPTOR_CLOSE_FAILED'])
        self.assertTrue(report['whole_service_stop_and_census_required'])


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(FormerTests)
    assert suite.countTestCases() == 25
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
