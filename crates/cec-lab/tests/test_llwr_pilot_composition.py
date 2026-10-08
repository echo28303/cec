"""Real timer/process/controller composition with explicit offline public fixtures.

The component Run supplies saved captures, never starts validators or opens wallets.
Every test executes in a separate process with a 180 second outer deadline.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def put(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    path.chmod(0o600)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def case(name, area):
    os.umask(0o077)
    plan = json.loads(Path(os.environ['CEC_LLWR_PREFIX_TEST_PLAN']).read_bytes())
    T = load(ROOT / 'scripts/cec-llwr-two-payment-pilot.py', 'composition_pilot')
    S = load(ROOT / 'scripts/cec-llwr-owned-supervisor.py', 'composition_supervisor')
    F = load(ROOT / 'scripts/cec-llwr-native-finalizer.py', 'composition_finalizer')
    runpath = Path(plan['run_directory'])
    fixture = Path(plan['fixture_directory'])
    generator = plan['generator']
    source_pins = {str(ROOT / p): sha(ROOT / p) for p in plan['source_files']}
    summaries = {}
    for height in (1, 2, 3):
        logs = area / ('bootstrap-' + str(height)); logs.mkdir()
        receipt = S.supervise([generator['path'], '__replay_identity', str(runpath),
            str(fixture / 'nine'), str(height)], T.environment(), ROOT, logs, 20, 2, publication_seconds=.5)
        assert receipt['failure'] is None and receipt['exit_code'] == 0
        summaries[height] = json.loads(receipt['stdout'])['summary']

    def capture(height, label, variant='nine'):
        path = Path(tempfile.mkdtemp(prefix='composition-' + label + '-', dir=runpath / 'evidence'))
        for node in T.PREFIX.NODES:
            (path / node).mkdir()
            for h in range(1, height + 1):
                for kind in ('block', 'commit'):
                    dest = path / node / f'{kind}-{h}.json'
                    shutil.copyfile(fixture / variant / dest.name, dest); dest.chmod(0o600)
        row = dict(status='PASS', height=height, validators=9,
            evidence=str(path.relative_to(runpath)), verified=summaries[height])
        put(path / 'result.json', row)
        return row

    before, startup, final = (capture(h, f'{name}-{h}') for h in (1, 2, 3))
    public_run = SimpleNamespace(path=runpath, manifest_hash=plan['manifest_sha256'])
    marker = area / 'actor-marker'
    if name in ('timer_regression', 'owner_regression'):
        # Literal pre-repair Session call order, with a tap that records only the
        # finite real supervisor refusal before the old outer wrapper discards it.
        oldfile = Path(os.environ['CEC_LLWR_COMPOSITION_OLD_PREFIX'])
        old = load(oldfile, 'composition_original_prefix')
        observed = []
        class Tap:
            def __getattr__(self, key): return getattr(S, key)
            def supervise(self, *args, **kwargs):
                try:
                    result = S.supervise(*args, **kwargs)
                    observed.append(result['failure'])
                    return result
                except S.Refused as error:
                    observed.append(str(error)); raise
        logs = area / 'before'; logs.mkdir()
        session = old.Session(public_run, generator, source_pins, Tap(), logs,
            time.monotonic()+30, public_run.manifest_hash)
        owner = S.Owner()
        service = None
        old_handler = signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(AssertionError('PHASE_EXPIRED')))
        if name == 'timer_regression': signal.setitimer(signal.ITIMER_REAL, 25)
        else: service = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(60)']); owner.acquire(service.pid)
        try:
            try: session.authenticate(before)
            except old.Refused as error: outer = str(error)
            else: raise AssertionError('ORIGINAL_CONFLICT_NOT_REPRODUCED')
            expected = 'TIMER_NOT_FRESH' if name == 'timer_regression' else 'OWNER_NOT_FRESH'
            assert outer == 'PREFIX_AUTHENTICATION' and observed == [expected], (outer, observed)
            if service: assert service.poll() is None
            signal.setitimer(signal.ITIMER_REAL, 25)
            remaining = signal.getitimer(signal.ITIMER_REAL)[0]
            logs = area / 'after'; logs.mkdir()
            repaired = T.prefix_session(public_run, generator, S, logs, time.monotonic()+20, source_pins)
            assert len(repaired.authenticate(before)) == 9
            assert 0 < signal.getitimer(signal.ITIMER_REAL)[0] < remaining
            if service: assert service.poll() is None
            put(area / 'regression.json', dict(outer=outer, inner=observed[0], repaired_executions=repaired.executions))
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0); signal.signal(signal.SIGALRM, old_handler)
            cleaned = S.cleanup(owner, service, time.monotonic()+5)
            owner.close()
            assert cleaned['remaining_owned'] == 0
        return

    owner = S.Owner()
    services = []
    verification_count = 0
    class Run:
        path = runpath
        manifest_hash = plan['manifest_sha256']
        def start(self):
            child = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(150)'])
            owner.acquire(child.pid); services.append(child)
        def verify(self):
            nonlocal verification_count
            verification_count += 1
            assert services[0].poll() is None, 'PARENT_SERVICE_DISTURBED'
            return startup if verification_count == 1 else final
    run = Run()
    phases = dict(T.PHASES, startup_authentication_seconds=35, driver_seconds=8,
        driver_supervision_cleanup_seconds=4, live_finalization_seconds=35,
        native_cleanup_seconds=5, controller_seconds=100, publication_seconds=2)
    if name == 'invalid': startup = capture(2, name, 'invalid-extra-signature')
    if name == 'missing':
        (runpath / startup['evidence'] / 'v008' / 'commit-2.json').unlink()
    if name == 'exhausted':
        phases.update(controller_seconds=6, startup_authentication_seconds=1)
    if name == 'phase_expired':
        # A pinned component launcher delays the genuine oracle. It emits no PASS.
        # The real phase alarm cancels its process before any actor can launch.
        wrapper = area / 'slow-oracle'
        wrapper.write_text('#!/usr/bin/python3\nimport os,time,sys,hashlib\n'
            + f'p={generator["path"]!r}\nassert hashlib.sha256(open(p,"rb").read()).hexdigest()=={generator["sha256"]!r}\n'
            + 'time.sleep(10)\nos.execv(p,[p,*sys.argv[1:]])\n')
        wrapper.chmod(0o500)
        generator = dict(path=str(wrapper), sha256=sha(wrapper))
        phases.update(startup_authentication_seconds=4, live_finalization_seconds=4,
                      controller_seconds=17)
    class Store:
        def verify(self, digest, size):
            assert digest == generator['sha256'] and sha(generator['path']) == digest
            return Path(generator['path'])
        def materialize(self, digest, path, size):
            path.write_text('component actor path'); path.chmod(0o500)
    candidate = {'roles': {'generator': dict(sha256=generator['sha256'], bytes=Path(generator['path']).stat().st_size),
                          T.ROLE: dict(sha256='0'*64, bytes=0)}}
    value = dict(output_directory=str(area), historical_capture=before,
        source_sha256={str(Path(p).relative_to(ROOT)): h for p,h in source_pins.items()})
    put(area / 'result.json', dict(status='RUNNING', cleanup='PENDING'))
    def stop_owned(_run, _common, deadline):
        if services:assert services[0].poll() is None, 'SUBORDINATE_REAPED_PARENT_SERVICE'
        # The production controller Owner must perform actual final reaping.
        return []
    actor = ('from pathlib import Path;import sys;'
             f'Path({str(marker)!r}).write_text("COMPONENT_ACTOR_ONLY");'
             f'sys.exit({7 if name == "workload_failure" else 0})')
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGALRM,signal.SIGTERM,signal.SIGINT)}
    start = time.monotonic()
    with patch.object(T, 'runtime_argv', return_value=[sys.executable, '-c', actor]), \
         patch.object(T.C, 'stop_owned', side_effect=stop_owned):
        exit_code = T.controller_phases(value, run, Store(), candidate, S, phases=phases)
    owner.close()
    assert time.monotonic()-start < phases['controller_seconds']+2
    assert exit_code == 1  # Component captures do not contain financial evidence.
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0,0.0)
    assert saved == {sig: signal.getsignal(sig) for sig in saved}
    assert not S.direct_children(os.getpid())
    result = json.loads((area / 'result.json').read_bytes())
    assert result['cleanup'] == 'STOPPED_REAPED'
    if name in ('invalid','missing','phase_expired','exhausted'):
        assert not marker.exists()
        assert result['failure_code']
        if name=='invalid': assert result['failure_code']=='PREFIX_AUTHENTICATION'
        if name=='missing': assert result['failure_code']=='PREFIX_COVERAGE_HEIGHT'
        if name=='phase_expired':
            assert result['failure_code']=='PREFIX_AUTHENTICATION'
            assert result['prefix_inner_code']=='WHOLE_TIMEOUT'
        if name=='exhausted': assert result['failure_code']=='PILOT_ABSOLUTE_PHASE_DEADLINE'
    else:
        assert marker.read_text() == 'COMPONENT_ACTOR_ONLY'
        assert result['driver_exit_code'] == (7 if name == 'workload_failure' else 0)
        assert len(list((area/'prefix-authentication').glob('*/identity.json'))) == 27
        assert result['census_failure_code']  # Missing wallet evidence remains incomplete.
        if name == 'workload_failure': assert result['failure_code'] == 'PILOT_RUNTIME_LIFECYCLE_FAILED'
        else: assert 'failure_code' not in result
    if name == 'sequence':
        # Independent finalization creates its own fresh Session, after startup's
        # deadline has been consumed, and reaches the genuine cursor helper path.
        control = area / 'offline-control'; control.mkdir()
        driver_plan=control/'public-component-plan.json'
        put(driver_plan, {'scope':'PUBLIC_CURSOR_COMPONENT_ONLY'})
        scenario = dict(value, driver_plan={'path':str(driver_plan)})
        # These are synthetic public cursor claims, never opened wallet state.
        for output in (area,control):
            runtime=output/'runtime'; runtime.mkdir()
            names=[*(f"initial-{i}.json" for i in range(3)),*(f"baseline-{i}.json" for i in range(3)),
                   *(f"held-inventory-{i}.json" for i in range(2)),*(f"recipient-{i}.json" for i in range(2)),
                   *(f"final-wallet-{i}.json" for i in range(3))]
            for filename in names:
                put(runtime/filename,dict(verified_height=1,private_scan_height=1,
                    state_hash_hex=summaries[1]['state_hash_hex']))
        put(control/'scenario.json', scenario)
        native = dict(result, schema=T.RESULT, attempt_id='COMPONENT_ONLY',
            manifest_sha256=run.manifest_hash, plan_sha256=sha(control/'scenario.json'))
        put(control/'result.json',native)
        config = dict(recipe='two_payment_pilot',context='COMPONENT_ONLY',replay_seconds=60,
            run_id='OFFLINE_COMPONENT',run_directory=str(runpath),controller_output_directory=str(control),
            controller={'path':str(ROOT/'scripts/cec-llwr-two-payment-pilot.py')},
            scenario={'path':str(control/'scenario.json'),'sha256':sha(control/'scenario.json')},
            immutable_roles={'generator':generator},source_pins=[{'path':p,'sha256':h} for p,h in source_pins.items()])
        put(control/'config.json',config)
        try:
            with patch.object(F,'configuration',return_value=config):
                F.finalize(control/'config.json',control/'consumer')
        except Exception:
            # Report absence only after independently completed signed replay.
            assert (control/'consumer/signed-replay-complete.json').exists()
            assert not (control/'consumer/result.json').exists()
            assert json.loads((control/'consumer/wallet-cursors.json').read_bytes())['status']=='PASS'
            assert len(list((control/'consumer').glob('wallet-prefix-*/stdout')))==1
        else: raise AssertionError('ABSENT_WALLET_EVIDENCE_ACCEPTED')
        assert len(list((control/'consumer/prefix-authentication').glob('*/identity.json'))) == 27
    put(area/'composition.json',dict(case=name,status='PASS_COMPONENT',actor_launched=marker.exists(),
        owned_children_remaining=0,timer_remaining=signal.getitimer(signal.ITIMER_REAL)[0],
        controller_result=result['status'],controller_failure=result.get('failure_code'),
        census_failure=result.get('census_failure_code'),native_debit=0))


class Composition(unittest.TestCase):
    def execute_case(self, name):
        if not os.environ.get('CEC_LLWR_PREFIX_TEST_PLAN'):
            self.skipTest('explicit offline public fixture plan required')
        base = Path(os.environ['CEC_LLWR_COMPOSITION_OUTPUT'])
        area = Path(tempfile.mkdtemp(prefix=name+'-', dir=base))
        with (area/'case.stdout').open('wb') as out, (area/'case.stderr').open('wb') as err:
            result = subprocess.run([sys.executable,'-B',__file__,'--case',name,str(area)],
                stdout=out,stderr=err,timeout=180)
        self.assertEqual(result.returncode,0,f'{name}: see controlled case.stderr')
    def test_01_real_armed_timer_regression(self): self.execute_case('timer_regression')
    def test_02_existing_parent_child_regression(self): self.execute_case('owner_regression')
    def test_03_sequence_and_independent_finalization(self): self.execute_case('sequence')
    def test_04_invalid_authentication_blocks_actor(self): self.execute_case('invalid')
    def test_05_missing_capture_blocks_actor(self): self.execute_case('missing')
    def test_06_phase_expiration_in_oracle(self): self.execute_case('phase_expired')
    def test_07_overall_exhaustion_blocks_actor(self): self.execute_case('exhausted')
    def test_08_workload_failure_survives_finalization(self): self.execute_case('workload_failure')


if __name__ == '__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--case': case(sys.argv[2],Path(sys.argv[3]))
    else: unittest.main()
