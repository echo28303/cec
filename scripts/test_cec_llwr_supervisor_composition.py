"""Real-process isolated worker composition, no validators or wallet work.

Finite plan: ten cases, each <=12 seconds, one suite <=100 seconds. These are
supervision components; the controller/prefix integration matrix is separate.
"""
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SPEC = importlib.util.spec_from_file_location('worker_supervisor', Path(__file__).with_name('cec-llwr-owned-supervisor.py'))
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)


class Composition(unittest.TestCase):
    def run_case(self, name):
        done = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--case', name],
                              capture_output=True, timeout=12, env=dict(os.environ))
        self.assertEqual(done.returncode, 0, done.stderr.decode()[-1500:])

    def test_real_pre_repair_timer_and_owner_refusals(self): self.run_case('guards')
    def test_service_and_parent_timer_survive_success(self): self.run_case('success')
    def test_hung_worker_keeps_phase_timeout_and_reaps(self): self.run_case('alarm')
    def test_worker_sigkill_is_failure_and_reaps_registered_child(self): self.run_case('worker-death')
    def test_worker_sigkill_reaps_authenticated_escaped_descendant(self): self.run_case('escaped')
    def test_controller_sigterm_cancels_worker_then_parent_reaps_service(self): self.run_case('termination')
    def test_parent_death_cancels_worker_and_actor(self): self.run_case('parent-death')
    def test_unobserved_orphan_is_unknown_until_parent_cleanup(self): self.run_case('unobserved')
    def test_expired_budget_refuses_before_actor(self): self.run_case('expired')
    def test_short_lived_churn_preserves_service_timer_and_complete_census(self): self.run_case('churn')


def exercise(name):
    with tempfile.TemporaryDirectory(prefix='llwr-composition-') as folder:
        root = Path(folder)
        owner = S.Owner()
        service = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
        owner.acquire(service.pid)
        handler = lambda *_: (_ for _ in ()).throw(S.DeadlineExpired('PHASE_TIMEOUT'))
        signal.signal(signal.SIGALRM, handler)
        signal.setitimer(signal.ITIMER_REAL, 5)
        def invoke(code='print("checked")', seconds=2, callback=None):
            end = time.monotonic() + seconds
            return S.isolated_supervise([sys.executable, '-c', code], dict(os.environ), root, root,
                    seconds, 1, publication_seconds=.15, whole_deadline=end,
                    final_deadline=end+1.5, after_spawn=callback)
        try:
            if name == 'guards':
                try:
                    S.supervise([], {}, root, root, 1, 1, publication_seconds=.15)
                    raise AssertionError('timer accepted')
                except S.Refused as exc:
                    assert str(exc) == 'TIMER_NOT_FRESH'
                signal.setitimer(signal.ITIMER_REAL, 0)
                got = S.supervise([], {}, root, root, 1, 1, publication_seconds=.15)
                assert got['primary_failure'] == 'OWNER_NOT_FRESH', got
                assert service.poll() is None
            elif name == 'success':
                got = invoke()
                assert got['failure'] is None and got['exit_code'] == 0, got
                assert got['stdout'] == b'checked\n'
                assert got['worker']['remaining_authenticated'] == 0
                assert service.poll() is None
                remaining = signal.getitimer(signal.ITIMER_REAL)[0]
                assert 0 < remaining < 5
                assert signal.getsignal(signal.SIGALRM) is handler
            elif name == 'churn':
                # Actual descendants exit/reap while both maintained watchers
                # enumerate the subtree. Counts describe real waits, not a
                # claim every short-lived identity was observed by a watcher.
                code = '''import os
completed=0
for batch in range(32):
    children=[]
    for index in range(16):
        pid=os.fork()
        if pid==0: os._exit(0)
        children.append(pid)
    for pid in children:
        got,status=os.waitpid(pid,0)
        assert got==pid and status==0
        completed+=1
print('PUBLIC_CHURN_COMPLETED='+str(completed),flush=True)
'''
                got = invoke(code)
                assert got['failure'] is None and got['exit_code'] == 0, got
                assert got['stdout'] == b'PUBLIC_CHURN_COMPLETED=512\n', got
                assert got['cleanup']['remaining_owned'] == 0
                assert got['cleanup']['census_complete'] is True
                assert got['resources_closed'] is True
                assert got['worker']['remaining_authenticated'] == 0
                assert got['worker']['census_complete'] is True
                assert service.poll() is None
                assert 0 < signal.getitimer(signal.ITIMER_REAL)[0] < 5
                assert signal.getsignal(signal.SIGALRM) is handler
            elif name == 'alarm':
                signal.setitimer(signal.ITIMER_REAL, .25)
                got = invoke('import time; time.sleep(60)')
                assert got['primary_failure'] == 'PHASE_TIMEOUT', got
                assert got['worker']['remaining_authenticated'] == 0, got
                assert service.poll() is None
                assert signal.getitimer(signal.ITIMER_REAL) == (0., 0.)
                assert signal.getsignal(signal.SIGALRM) is handler
            elif name == 'worker-death':
                def kill_registered(_child):
                    os.kill(os.getpid(), signal.SIGKILL)
                got = invoke('import time; time.sleep(60)', callback=kill_registered)
                assert got['primary_failure'] == 'WORKER_EXIT', got
                assert got['worker']['remaining_authenticated'] == 0, got
                assert service.poll() is None
            elif name == 'escaped':
                def escaped_then_kill(_child):
                    escaped = os.fork()
                    if escaped == 0:
                        os.setsid()
                        time.sleep(60)
                        os._exit(0)
                    # Controlled acquisition barrier, never a guessed delay:
                    # wait until the parent's scoped watcher has a live pidfd
                    # for this escaped process before killing the worker.
                    end = time.monotonic()+1
                    while time.monotonic() < end:
                        found = False
                        for info in Path(f'/proc/{os.getppid()}/fdinfo').iterdir():
                            try:
                                found = found or f'Pid:\t{escaped}\n' in info.read_text()
                            except FileNotFoundError:
                                pass
                        if found:
                            os.kill(os.getpid(), signal.SIGKILL)
                        time.sleep(.01)
                    raise S.Refused('TEST_ACQUISITION_BARRIER')
                got = invoke('import time; time.sleep(60)', callback=escaped_then_kill)
                assert got['primary_failure'] == 'WORKER_EXIT', got
                assert got['worker']['remaining_authenticated'] == 0, got
                assert service.poll() is None
            elif name == 'unobserved':
                def unseen_then_die(_child):
                    parent = os.getppid()
                    os.kill(parent, signal.SIGSTOP)
                    barrier = time.monotonic()+1
                    while time.monotonic() < barrier:
                        if S.proc(parent)['state'] == 'T':
                            break
                        time.sleep(.005)
                    assert S.proc(parent)['state'] == 'T'
                    escaped = os.fork()
                    if escaped == 0:
                        os.setsid()
                        worker = os.getppid()
                        while os.getppid() == worker:
                            time.sleep(.005)
                        os.kill(parent, signal.SIGCONT)
                        time.sleep(60)
                        os._exit(0)
                    (root/'unknown-pid').write_text(str(escaped))
                    os.kill(os.getpid(), signal.SIGKILL)
                got = invoke('import time; time.sleep(60)', callback=unseen_then_die)
                assert got['primary_failure'] == 'WORKER_EXIT', got
                assert got['cleanup_failure'] == 'WORKER_CENSUS_INCOMPLETE', got
                assert got['worker']['remaining_authenticated'] is None, got
                assert got['worker']['census_complete'] is False, got
                assert got['worker']['unattributed_direct_children'] == 1, got
                assert S.proc(int((root/'unknown-pid').read_text()))['state'] != 'Z'
                assert service.poll() is None
            elif name == 'termination':
                def interrupted(*_): raise RuntimeError('controller-termination')
                signal.signal(signal.SIGTERM, interrupted)
                def terminate_parent(_child): os.kill(os.getppid(), signal.SIGTERM)
                try:
                    invoke('import time; time.sleep(60)', callback=terminate_parent)
                    raise AssertionError('termination swallowed')
                except RuntimeError as exc:
                    assert str(exc) == 'controller-termination'
                assert service.poll() is None
            elif name == 'parent-death':
                controller = subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()),
                    '--death-controller', str(root)])
                owner.acquire(controller.pid)
                assert controller.wait(timeout=4) == -signal.SIGKILL
                worker_pid, actor_pid = map(int, (root/'death-marker').read_text().split())
                end = time.monotonic()+3
                while time.monotonic() < end:
                    rows = [S.proc(worker_pid), S.proc(actor_pid)]
                    if all(row is None or row['state'] == 'Z' for row in rows):
                        break
                    time.sleep(.01)
                assert all(row is None or row['state'] == 'Z' for row in rows), rows
                assert service.poll() is None
            elif name == 'expired':
                try:
                    S.isolated_supervise([sys.executable, '-c', 'raise AssertionError()'], {}, root, root,
                        1, 1, publication_seconds=.15, whole_deadline=time.monotonic()-1,
                        final_deadline=time.monotonic()+1)
                    raise AssertionError('expired accepted')
                except S.Refused as exc:
                    assert str(exc) == 'DEADLINE_CONTRACT'
                assert not (root/'stdout').exists()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            owner.sweep()
            got = S.cleanup(owner, service, time.monotonic()+2)
            owner.close()
            assert got['remaining_owned'] == 0 and got['census_complete'], got
            assert not S.direct_children(os.getpid())


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--case': exercise(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == '--death-controller':
        root = Path(sys.argv[2])
        def die_after_registration(child):
            (root/'death-marker').write_text(f'{os.getpid()} {child.pid}')
            os.kill(os.getppid(), signal.SIGKILL)
        end = time.monotonic()+2
        S.isolated_supervise([sys.executable, '-c', 'import time; time.sleep(60)'],
            dict(os.environ), root, root, 2, 1, publication_seconds=.15,
            whole_deadline=end, final_deadline=end+1.5, after_spawn=die_after_registration)
    else: unittest.main()
