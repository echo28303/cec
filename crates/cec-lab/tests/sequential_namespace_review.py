"""Independent public sequential dispatch/cleanup review at 36486c9.

Run only through the canonical RAM-only recorder. Each integration worker uses
actual coordinator execution, direct plan preparation, shared supervisor,
retained Python children, lease, wait4 accounting, and strict trace validation.
Native images/topology, network counters, and storage telemetry are explicitly
public fixture seams. Nothing here is native-network, crypto, or A5 evidence.
"""
import contextlib
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


K = load('independent_sequential_coordinator', 'scripts/ironwood-concurrent-namespace.py')
F = load('independent_sequential_join', 'crates/cec-lab/tests/namespace_lifecycle_accounting.py')
Q = load('independent_sequential_contract', 'crates/cec-lab/tests/sequential_namespace_adapter.py')
G = load('independent_sequential_drain_contract', 'crates/cec-lab/tests/sequential_drain.py')


def worker(directory, case):
    """Public fixture substitutions cannot claim native qualification."""
    directory = Path(directory)
    join = F.PublicJoin(directory)
    A, S, C, V, J = join.A, join.S, join.C, Q.V, Q.F.summary
    drain_case = case.startswith('v2-')
    mode = 'bft-control' if case.startswith(('bft-', 'v2-bft-')) else 'cec'
    template = Q.F.bft_fallback_fixture() if case == 'bft-replay-first' else Q.F.fixture(mode)
    manifest, _, _, trace, _, build = copy.deepcopy(template)
    pending = drain_case and case not in ('v2-cec-pass', 'v2-bft-pass')
    if pending:
        last = trace['actions'][-1]
        last.update(outcome='TIMED_OUT', failure_code='OBSERVATION_DEADLINE', checkpoint=None)
        last['offsets_ns']['checkpoint_inclusion_verified'] = None
        last['offsets_ns']['target_notes_spendable'] = None
        trace['state'] = 'INCOMPLETE'
        Q.F.refresh(trace)
    resources = {**C.EXPECTED_RESOURCES, 'max_pending': 4}
    manifest['resources'] = resources
    trace['bounds']['declared_resources'] = {name: resources[name] for name in J.TRACE_RESOURCE_NAMES}
    run_path = directory / 'public-run'
    run_path.mkdir(mode=0o700)
    (run_path / 'evidence').mkdir(mode=0o700)
    (run_path / 'wallet-configs').mkdir(mode=0o700)
    for name in ('warm', 'warm-receiver', 'a', 'b', 'c'):
        path = run_path / 'wallet-configs' / (name + '.json')
        path.write_bytes(b'{"scope":"PUBLIC_NO_WALLET"}')
        path.chmod(0o600)
    manifest['immutable_files_sha256'] = {
        str(path.relative_to(run_path)): A.sha(path) for path in (run_path / 'wallet-configs').iterdir()}
    raw = S.encoded(manifest)
    (run_path / 'manifest.json').write_bytes(raw)
    (run_path / 'manifest.json').chmod(0o600)
    (run_path / 'operation.lock').touch(mode=0o600)
    digest = S.sha(raw)
    trace['run_manifest_sha256'] = digest
    S.PLAN.update(input={'run': str(run_path), 'run_id': manifest['run_id'],
        'manifest_sha256': digest, 'mode': mode, 'binary_sha256': {'wallet': 'a' * 64},
        'tool_images': {'python': {'path': sys.executable, 'sha256': A.PYTHON_EXECUTABLE_SHA}}},
        plan_sha256='2' * 64, routes={'scope': 'PUBLIC_NO_ROUTES'})
    S.PLAN['work_deadline_ns'] = time.monotonic_ns() + 400 * 10**9
    S.PLAN['stop_deadline_ns'] = S.PLAN['work_deadline_ns'] + 30 * 10**9
    (run_path / 'generated-public.json').write_bytes(b'{"scope":"PUBLIC_NO_NATIVE_NETWORK"}')
    workload = directory / 'public-workload.json'
    workload_value = Q.workload()
    if drain_case:
        workload_value.update(schema='cec-closed-loop-workload-v1', drain_seconds=1)
    workload.write_bytes(S.encoded(workload_value))
    workload.chmod(0o600)
    driver = directory / 'public-driver.py'
    public_trace = directory / 'public-trace.json'
    public_trace.write_bytes(S.encoded(trace))
    public_trace.chmod(0o600)
    time_image = directory / 'public-time-image'
    shutil.copyfile('/usr/bin/time', time_image)
    time_image.chmod(0o500)
    drain_code = ''
    if drain_case:
        drain_fixture = G.fixture(mode, pending)
        if case == 'v2-drain-failure':
            G.observed(drain_fixture, 'failure')
        public_drain = directory / 'public-drain.json'
        public_drain.write_bytes(S.encoded(drain_fixture[0]))
        public_drain.chmod(0o600)
        drain_code = (
            'import hashlib\n'
            f'd=json.loads(Path({str(public_drain)!r}).read_bytes())\n'
            'd.update(clock=t["clock"],run_id=t["run_id"],run_manifest_sha256=t["run_manifest_sha256"],'
            'provenance=t["provenance"],original_trace_state=t["state"],'
            'original_plan_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),'
            'original_trace_sha256=hashlib.sha256((out/"trace.json").read_bytes()).hexdigest(),'
            'poll_interval_ms=v["poll_interval_ms"],max_observation_rounds=1,observation_rounds=1)\n'
            'for a,o in zip(d["actions"],t["actions"]):a["original_deadline_ns"]=o["deadline_ns"]\n'
            '(out/"drain.json").write_text(json.dumps(d));(out/"drain.json").chmod(0o600)\n')
        if case == 'v2-corrupt-hash':
            drain_code += 'd["original_plan_sha256"]="f"*64;(out/"drain.json").write_text(json.dumps(d))\n'
        if case == 'v2-missing-drain':
            drain_code += '(out/"drain.json").unlink()\n'
        if case == 'v2-partial-drain':
            drain_code += (
                'd.update(state="RUNNING",finished_ns=None,overrun_ns=None,unresolved_at_cutoff=None,in_flight_action=2)\n'
                'for pop in d["populations"]:pop["unresolved_at_cutoff"]=None\n'
                'd["populations"][1]["disposition"]="OBSERVING"\n'
                '(out/"drain.json").write_text(json.dumps(d))\n')
        drain_code += 'time.sleep(.05)\nsys.exit(' + str(0 if not pending or case == 'v2-false-zero' else 1) + ')\n'
    driver.write_text('#!' + sys.executable + ' -I\n' +
        'import json,sys,time\nfrom pathlib import Path\n'
        'assert sys.argv[1] == "--plan" and len(sys.argv) == 3\n'
        'p=Path(sys.argv[2]);v=json.loads(p.read_bytes())\n'
        f'assert v["schema"] == "cec-wallet-end-to-end-plan-v{2 if drain_case else 1}"\n'
        'assert [a["depends_on"] for a in v["actions"]] == [None,None,1]\n'
        'assert [a["sample"] for a in v["actions"]] == ["warmup","measured","measured"]\n'
        'assert [json.loads(Path(a["request_file"]).read_bytes())["amount"] for a in v["actions"]] == [2,10,4]\n'
        f't=json.loads(Path({str(public_trace)!r}).read_bytes())\n'
        't["bounds"].update({k:v[k] for k in ("poll_interval_ms","max_polls_per_action","artifact_timeout_ms","max_exact_retries")})\n'
        't["bounds"]["action_deadlines_seconds"]=[a["deadline_seconds"] for a in v["actions"]]\n'
        'for a in t["actions"]:a["deadline_ns"]=a["started_ns"]+120*10**9\n'
        'out=Path(v["output_directory"]);out.mkdir(mode=0o700)\n'
        '(out/"trace.json").write_text(json.dumps(t));(out/"trace.json").chmod(0o600)\n'
        + (drain_code if drain_case else 'time.sleep(.05)\n'))
    driver.chmod(0o700)
    value = {'schema': 'cec-ironwood-sequential-namespace-benchmark-v1',
        'execution': 'sequential', 'name': 'public-review', 'run_id': manifest['run_id'],
        'manifest_sha256': digest, 'kind': 'real_wallet', 'cgroup_io_mode': 'unavailable',
        'workload': str(workload), 'workload_sha256': A.sha(workload), 'driver': str(driver),
        'driver_sha256': A.sha(driver), 'driver_freeze': str(directory / 'public-build.json'),
        'driver_freeze_sha256': '3' * 64, 'network_freeze': str(directory / 'public-network.json'),
        'network_freeze_sha256': '4' * 64, 'time_image': {'path': str(time_image),
            'sha256': A.sha(time_image), 'bytes': time_image.stat().st_size}}
    for key in ('driver_freeze', 'network_freeze'):
        Path(value[key]).write_bytes(b'{"scope":"PUBLIC_FREEZE_SEAM"}')
        value[key + '_sha256'] = A.sha(Path(value[key]))
    expected = copy.deepcopy(trace['provenance'])
    expected['executing_binary_sha256'] = value['driver_sha256']
    trace['provenance'] = copy.deepcopy(expected)
    public_trace.write_bytes(S.encoded(trace))
    build['binary_sha256'] = value['driver_sha256']
    freezes = {'driver_sha256': value['driver_sha256'],
        'driver_freeze_sha256': value['driver_freeze_sha256'],
        'network_freeze_sha256': value['network_freeze_sha256'],
        'expected_trace_provenance': expected, 'sequential_build': build,
        'binary_sha256': {'scope': 'PUBLIC_NO_NATIVE_IMAGES'}}
    records, calls, daemon_items, descriptors = [], [], [], []
    run = SimpleNamespace(path=run_path, manifest=manifest, manifest_hash=digest,
        binary=lambda name: '/public/unused-wallet-image', processes=lambda: records,
        check_process=lambda row: row in records,
        save_processes=lambda rows: records.__setitem__(slice(None), rows),
        verify=lambda: {'status': 'PUBLIC_SIGNED_REPLAY_NOT_PERFORMED'})
    lab = ModuleType('public_sequential_lab')
    lab.encoded, lab.LabError = S.encoded, ValueError
    lab.new_directory = lambda path: path.mkdir(mode=0o700)
    lab.write_new = lambda path, raw: path.write_bytes(raw)
    lab.atomic_json = lambda path, value: path.write_bytes(S.encoded(value))
    lab.RunContext, lab.Run = lambda ops: ops, lambda path, context: run
    original_mod, original_supervise = S.mod, A.supervise
    original_failure = K.checked_failure
    original_affinity = frozenset(os.sched_getaffinity(0))
    original_popen = subprocess.Popen
    samplers = []
    outcome = {'case': case, 'fixture_scope': 'PUBLIC_PYTHON_COMPONENT_ONLY'}

    def checked_failure(error):
        outcome.setdefault('public_fixture_errors', []).append({
            'type': type(error).__name__, 'message': str(error),
            'traceback': traceback.format_exception(error)})
        return original_failure(error)

    def command(label, argv, expected_hash, seconds):
        calls.append({'operation': 'address', 'argv': argv})
        code = ('import json;print(json.dumps({"address":"PUBLIC_SYNTHETIC_ADDRESS"}))')
        if case in ('helper-failure', 'helper-cancel'):
            code = 'import time;time.sleep(5)'
        item, _ = join.child(label, code)
        if case == 'helper-failure':
            raise S.Failure('PUBLIC_ADDRESS_FAILURE_AFTER_ACQUISITION')
        if case == 'helper-cancel':
            os.kill(os.getpid(), signal.SIGTERM)
        S.reap(item, time.monotonic() + 3)
        return S.read_output(item, 65536), item

    def topology(holders, owned_descriptors):
        calls.append({'operation': 'topology'})
        net = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        user = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
        owned_descriptors.extend((net, user)); descriptors.extend((net, user))
        item, _ = join.child('public-holder',
            'import signal,time;signal.signal(signal.SIGTERM,lambda *_:exit(0));time.sleep(30)')
        holders['client'] = item
        return {name: net for name in ('client', 'v000', 'v001', 'v002', 'v003')}, user

    def start_daemon(run, operator, kind, net_fd, user_fd, items):
        code = ('import signal,time;signal.signal(signal.SIGTERM,lambda *_:exit(0));time.sleep(30)')
        item, _ = join.child(operator['operator_id'] + '-' + kind, code)
        record = item['record']
        item['native_record'] = {'pid': record['pid'], 'start_ticks': str(record['start_ticks']),
            'kind': kind, 'operator': operator['operator_id'], 'terminal': None,
            'boot_id': record['boot_id'], 'argv': record['argv'],
            'executable_sha256': A.PYTHON_EXECUTABLE_SHA,
            'executable': str(Path(sys.executable).resolve())}
        items.append(item); daemon_items.append(item); records.append(item['native_record'])
        return item

    def stop_daemons(run, items, strict):
        for item in items:
            S.send_signal(item, signal.SIGTERM)
        for item in items:
            code = S.reap(item, time.monotonic() + 3)
            item['native_record'].update(terminal='EXIT_OBSERVED', exit_code=code)

    class Client:
        def __init__(self, *args): pass
        def sample_request(self, *args): raise AssertionError('NO_PUBLIC_FIXTURE_NETWORK')

    class PublicLaunch:
        def __init__(self, *args, **kwargs): self.children = []
        def close(self): calls.append({'operation': 'launch-close'})

    class Counter:
        def __init__(self, *args): pass
        def namespaces(self): return {'scope': 'PUBLIC_NO_NAMESPACES_CREATED'}
        def collect(self, *args): raise AssertionError('NO_PUBLIC_FIXTURE_COUNTERS')
        def check(self, *args): pass

    class Producer:
        def __init__(self, *args, **kwargs): pass
        def close(self): calls.append({'operation': 'producer-close'})

    class Hook:
        def __init__(self, *args, **kwargs): pass
        def close(self, error=None):
            calls.append({'operation': 'hook-close', 'primary': None if error is None else str(error)})

    class Sampler:
        def __init__(self, _lab, _run, origin, **kwargs):
            self.origin, self.clock = origin, {}
            self.value = {'driver_started_ns': None, 'driver_finished_ns': None, 'failure_codes': []}
            samplers.append(self)
        def offset(self): return str(time.monotonic_ns() - self.origin)
        def sample(self, phase, **kwargs):
            return {'elapsed_ns': self.offset(), 'sample_finished_elapsed_ns': int(self.offset()), 'nodes': []}, False

    class NativeSampler:
        def __init__(self, *args, **kwargs): self.clock, self.value = {}, {'samples': []}
        def sample(self, phase, **kwargs):
            self.value['samples'].append({'finished_ns': samplers[0].offset()})
            return False

    telemetry = SimpleNamespace(Sampler=Sampler, NativeSampler=NativeSampler,
        PERIOD_NS=5 * 10**9, SWEEP_NS=30 * 10**9, FINAL_GRACE_NS=32 * 10**9,
        SCOPE='PUBLIC_NO_STORAGE_MEASUREMENT', NATIVE_SCOPE='PUBLIC_NO_NATIVE_STORAGE')

    def resource_contract(unit, **kwargs):
        return {'unit': unit, 'relative_path': S.PLAN['resources']['cgroup'],
            'sample': {}, 'cgroup_io': {}, 'swap': A.load_ram_only().zero_swap_snapshot()}

    def supervise(common, facade, owned, output, executable, plan, unit, cgroup, io_mode,
                  network_context, **kwargs):
        calls.append({'operation': 'supervise', 'executable': str(executable), 'plan': str(plan),
            'plan_schema': A.read_json(plan, private=True)['schema'],
            'same_observer': kwargs['child_observer'].__self__ is owned,
            'has_hook': kwargs['network_hook'] is not None,
            'has_launch': kwargs['launch_context'] is not None})
        if case == 'driver-cancel':
            saved_retain = C.owned_child
            @contextlib.contextmanager
            def cancel_owned(argv, stdout, stderr):
                with saved_retain(argv, stdout, stderr) as child:
                    owned.accounting.tag(child, 'driver')
                    os.kill(os.getpid(), signal.SIGTERM)
                    yield child
            with patch.object(C, 'owned_child', cancel_owned):
                return original_supervise(common, lab, owned, output, executable, plan, unit,
                    cgroup, io_mode, child_observer=owned.observe)
        code = original_supervise(common, lab, owned, output, executable, plan, unit,
            cgroup, io_mode, child_observer=owned.observe)
        # This explicit public seam represents network collection only, and is
        # never exported or described as real counters. Actual process/resource
        # records from supervise are retained, not replaced.
        rp = output / 'resources.json'
        rv = A.read_json(rp, A.MAX_RESOURCE_JSON, True)
        rv['network_accounting'] = {'status': 'COMPLETE', 'scope': 'PUBLIC_COUNTER_FIXTURE_ONLY'}
        lab.atomic_json(rp, rv)
        tp = output / 'driver/trace.json'
        t = A.read_json(tp, private=True)
        if case == 'trace-source-mismatch':
            t['provenance']['embedded_source_sha256']['cec-wallet/src/lib.rs'] = 'f' * 64
        elif case == 'trace-profile-mismatch':
            t['provenance']['embedded_source_sha256']['crypto-profile.json'] = 'f' * 64
        elif case == 'trace-dependency-mismatch':
            t['actions'][2]['depends_on'] = None
        elif case == 'trace-sample-mismatch':
            t['actions'][1]['sample'] = 'warmup'
        elif case == 'trace-count-mismatch':
            t['actions'].pop()
        elif case == 'trace-concurrent-schema':
            t['schema'] = 'cec-concurrent-wallet-load-trace-v1'
        elif case == 'trace-incomplete-exit-zero':
            t['actions'][2]['offsets_ns']['target_notes_spendable'] = None
            t['actions'][2]['outcome'] = 'POLL_LIMIT'
            t['actions'][2]['failure_code'] = 'OBSERVATION_POLL_LIMIT'
            t['state'] = 'INCOMPLETE'
            Q.F.refresh(t)
        elif case == 'trace-false-pass':
            t['actions'][2]['offsets_ns']['target_notes_spendable'] = None
            Q.F.refresh(t)
        elif case == 'trace-extra-field':
            t['private_surprise'] = 'PUBLIC_SYNTHETIC_CANARY'
        elif case == 'plan-mismatch':
            with plan.open('ab') as stream: stream.write(b' ')
        # V2 drain binds the actual child's exact trace bytes. There is no
        # v2 trace mutation in this fixture; re-encoding would invalidate it.
        if not drain_case:
            lab.atomic_json(tp, t)
        return 7 if case == 'driver-nonzero-pass-trace' else code

    public_modules = (
        (K, 'S', S), (K, 'B', A), (K, 'C', C), (K, 'V', V), (K, 'J', J), (K, 'D', G.D),
        (K, 'T', SimpleNamespace(Client=Client, LabFacade=lambda lab, client: lab)),
        (K, 'N', SimpleNamespace(expected_binding=lambda *a: {}, expected_processes=lambda *a: [])),
        (K, 'P', SimpleNamespace(Producer=Producer)), (K, 'H', SimpleNamespace(NetworkHook=Hook)),
        (K, 'CounterOwner', Counter),
        (K, 'checked_failure', checked_failure),
        (K, 'operations', lambda held: SimpleNamespace(client=None)), (K, 'topology', topology),
        (K, 'offloads_all', lambda holders: {}), (K, 'snapshot_all', lambda holders: {}),
        (K, 'pre_engine', lambda *a: []),
        (S, 'mod', lambda name: lab if name == 'lab' else original_mod(name)),
        (S, 'fresh_run', lambda run: None), (S, 'command', command),
        (S, 'forwarders_start', lambda *a: {}), (S, 'start_daemon', start_daemon),
        (S, 'signed_h2', lambda *a, **k: []), (S, 'daemon_stop', stop_daemons),
        (S, 'call', lambda item, *a: (S.send_signal(item, signal.SIGTERM), {'status': 'STOPPED'})[1]),
        (A, 'ALL_CPUS', original_affinity), (A, 'NETWORK_CPUS', original_affinity),
        (A, 'DRIVER_CPUS', original_affinity), (A, 'topology', lambda: {'scope': 'PUBLIC_CPU_CONTEXT'}),
        (A, 'host_ram_headroom', lambda: {'scope': 'PUBLIC_4_GIB_CONTEXT'}),
        (A, 'resource_contract', resource_contract), (A, 'canonical', lambda path, *a: path),
        (A, 'RetainedNamespaceLaunch', PublicLaunch), (A, 'supervise', supervise),
        (A, 'load_storage_sampler', lambda: telemetry), (C, 'storage_snapshot', lambda run: []),
        (V, 'load_freezes', lambda *a: (driver, freezes)),
    )
    with contextlib.ExitStack() as patches:
        for obj, name, replacement in public_modules:
            patches.enter_context(patch.object(obj, name, replacement))
        accounting = A.LifecycleAccounting()
        try:
            with accounting, S.driver_signal_policy(C):
                outcome['execute_exit'] = K.execute(value, accounting)
        finally:
            target = run_path / 'evidence/sequential-public-review/result.json'
            outcome['persisted'] = A.read_json(target, private=True)
            outcome['calls'] = calls
            outcome['pre_rescue'] = {'children': sorted(A.direct_children()),
                'descriptors': [fd for fd in descriptors if Path(f'/proc/self/fd/{fd}').exists()],
                'rows': copy.deepcopy(accounting.rows), 'complete': accounting.finished['complete'],
                'reasons': accounting.finished['reason_codes'],
                'concurrent_directory_exists': (run_path / 'evidence/concurrent-public-review').exists()}
            # Cancellation can propagate after HeldRunLease._close_retained
            # consumed both descriptors, so a false success flag is not a live
            # lock. Check the actual released flock instead of inferring it.
            lock_fd = os.open(run_path / 'operation.lock', os.O_RDONLY | os.O_CLOEXEC)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                outcome['pre_rescue']['lease_reacquirable'] = True
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
            # Only the external service-manager state is a declared fixture;
            # exact recorded PID/start identities are checked against /proc by
            # the real sequential closeout verifier after actual cleanup.
            args = SimpleNamespace(run_dir=run_path, name=value['name'],
                cgroup_io_mode=value['cgroup_io_mode'], **{name: Path(value[name]) if name in
                    ('driver_freeze', 'network_freeze') else value[name] for name in
                    ('driver_sha256', 'driver_freeze', 'driver_freeze_sha256',
                     'network_freeze', 'network_freeze_sha256')})
            with patch.object(A, 'load_reviewed_run', return_value=(lab, run)), \
                    patch.object(A, 'systemd_properties', return_value={}), \
                    patch.object(A, 'stopped_unit', return_value={
                        'populated': False, 'scope': 'PUBLIC_SERVICE_CONTEXT_NOT_EXTERNAL_CLOSEOUT'}):
                outcome['closeout_exit'] = A.verify_stopped(None, args, execution='sequential')
                outcome['closeout'] = A.read_json(target.parent / 'closeout.json', private=True)
                changed = copy.deepcopy(outcome['persisted'])
                changed['schema'] = 'cec-concurrent-supervisor-v1'
                lab.atomic_json(target, changed)
                try:
                    A.verify_stopped(None, args, execution='sequential')
                except A.Failure as error:
                    outcome['wrong_result_schema_error'] = str(error)
                finally:
                    lab.atomic_json(target, outcome['persisted'])
            # Preserve observations before bounded rescue of this worker's own
            # retained handles. No process inferred from another run is signalled.
            rows = join.cleanup()
            for fd in descriptors:
                if Path(f'/proc/self/fd/{fd}').exists(): os.close(fd)
            outcome['rescue'] = {'all_absent': all(row['reaped'] and row['identity_absent'] for row in rows),
                'remaining': sorted(A.direct_children()), 'popen_restored': subprocess.Popen is original_popen,
                'subreaper_restored': A.subreaper() == 0}
    return outcome


class SequentialNamespaceReview(unittest.TestCase):
    def exercise(self, case):
        with tempfile.TemporaryDirectory(prefix='cec-sequential-review-public-') as directory:
            completed = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                '--worker', directory, case], capture_output=True, timeout=18)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            value = json.loads(completed.stdout.decode().splitlines()[-1])
            print('PUBLIC_SEQUENTIAL_REVIEW ' + json.dumps(value, sort_keys=True), flush=True)
            self.assertEqual(value['rescue'], {'all_absent': True, 'remaining': [],
                'popen_restored': True, 'subreaper_restored': True})
            self.assertEqual(value['pre_rescue']['children'], [])
            self.assertEqual(value['pre_rescue']['descriptors'], [])
            if case == 'driver-cancel':
                # /usr/bin/time may spawn its workload before cancellation.
                # An adopted branch has no retained start authority and must
                # remain honestly INCOMPLETE even when every identity is gone.
                adopted = value['persisted']['lifecycle_task_io']['adopted_children']
                if adopted:
                    self.assertFalse(value['pre_rescue']['complete'])
                    self.assertIn('ACCOUNTING_UNKNOWN_ADOPTED_CHILD', value['pre_rescue']['reasons'])
                else:
                    self.assertTrue(value['pre_rescue']['complete'], value['pre_rescue']['reasons'])
            else:
                self.assertTrue(value['pre_rescue']['complete'], value['pre_rescue']['reasons'])
            self.assertFalse(value['pre_rescue']['concurrent_directory_exists'])
            self.assertEqual(value['persisted']['schema'], 'cec-sequential-namespace-supervisor-v1')
            self.assertTrue(value['pre_rescue']['lease_reacquirable'])
            if case not in ('helper-cancel', 'driver-cancel'):
                self.assertTrue(value['persisted']['namespace_lease_released'])
            else:
                self.assertFalse(value['persisted']['namespace_lease_released'])
                self.assertIn('EXTERNAL_TERMINATION', value['persisted']['cleanup_failure_codes'])
            self.assertEqual(value['closeout_exit'], 0)
            self.assertEqual(value['closeout']['schema'], 'cec-sequential-closeout-v1')
            self.assertEqual(value['closeout']['supervisor_result_status'], value['persisted']['status'])
            self.assertEqual(value['wrong_result_schema_error'], 'CLOSEOUT_RUN_IDENTITY')
            return value

    def accepted(self, case):
        value = self.exercise(case)
        self.assertEqual(value['execute_exit'], 0, value['persisted'].get('failure_code'))
        self.assertEqual(value['persisted']['status'], 'PASS')
        self.assertEqual(value['persisted']['driver']['schema'], 'cec-sequential-driver-observation-v1')
        self.assertEqual(value['persisted']['driver']['state'], 'PASS')
        self.assertEqual([value['persisted'][key] for key in
            ('planned_actions', 'warmup_actions', 'measured_actions')], [3, 1, 2])
        launches = [row for row in value['calls'] if row['operation'] == 'supervise']
        self.assertEqual(len(launches), 1)
        self.assertEqual(launches[0]['plan_schema'], 'cec-wallet-end-to-end-plan-v1')
        self.assertTrue(launches[0]['same_observer'] and launches[0]['has_hook'] and launches[0]['has_launch'])
        self.assertTrue(launches[0]['executable'].endswith('/public-driver.py'))
        self.assertTrue(launches[0]['plan'].endswith('/private/driver-plan.json'))
        return value

    def rejected(self, case, code):
        value = self.exercise(case)
        self.assertEqual(value['execute_exit'], 1)
        self.assertEqual(value['persisted']['status'], 'FAIL')
        self.assertEqual(value['persisted']['failure_code'], code)
        return value

    def test_cec_direct_plan_dispatch_and_cleanup(self): self.accepted('cec-pass')
    def test_bft_receive_first_is_accepted(self): self.accepted('bft-receive-first')
    def test_bft_replay_first_is_accepted(self): self.accepted('bft-replay-first')

    def test_v2_actual_child_and_collection_exit_are_separate(self):
        for case in ('v2-cec-pass', 'v2-bft-pass', 'v2-original-timeout', 'v2-drain-failure'):
            with self.subTest(case=case):
                value = self.exercise(case)
                result = value['persisted']
                self.assertEqual(value['execute_exit'], 0, result.get('failure_code'))
                self.assertEqual(result['status'], 'PASS')
                self.assertEqual(result['driver']['schema'], 'cec-sequential-driver-observation-v2')
                code = 0 if case.endswith('-pass') else 1
                self.assertEqual(result['driver_exit_code'], code)
                row = next(r for r in value['pre_rescue']['rows'] if r['role'] == 'driver')
                self.assertEqual(row['exit_code'], code)
                self.assertEqual(result['driver']['state'], 'PASS' if code == 0 else 'INCOMPLETE')
                self.assertEqual(result['driver']['drain']['collection_state'],
                                 'INCOMPLETE' if case == 'v2-drain-failure' else 'COLLECTION_COMPLETE')

    def test_v2_false_zero_and_corrupt_evidence_refuse_after_actual_wait(self):
        self.rejected('v2-false-zero', 'SEQUENTIAL_DRAIN_DRIVER_EXIT')
        self.rejected('v2-corrupt-hash', 'DRAIN_CONTEXT')
        value = self.exercise('v2-missing-drain')
        self.assertEqual(value['execute_exit'], 1)
        self.assertEqual(value['persisted']['status'], 'FAIL')
        self.assertEqual(value['persisted']['driver_exit_code'], 1)

    def test_v2_partial_drain_cannot_claim_complete_collection(self):
        self.rejected('v2-partial-drain', 'SEQUENTIAL_DRAIN_NOT_TERMINAL')
    def test_trace_source_mismatch_is_fail_closed(self): self.rejected('trace-source-mismatch', 'SEQUENTIAL_TRACE_PROVENANCE')
    def test_trace_profile_mismatch_is_fail_closed(self): self.rejected('trace-profile-mismatch', 'SEQUENTIAL_TRACE_PROVENANCE')
    def test_dependency_identity_survives_dispatch(self): self.rejected('trace-dependency-mismatch', 'SEQUENTIAL_TRACE_PLAN_ACTION')
    def test_sample_identity_survives_dispatch(self): self.rejected('trace-sample-mismatch', 'SEQUENTIAL_TRACE_PLAN_ACTION')
    def test_trace_count_is_bound_to_actual_plan(self): self.rejected('trace-count-mismatch', 'SEQUENTIAL_TRACE_PLAN_COUNT')
    def test_concurrent_trace_cannot_be_reinterpreted(self): self.rejected('trace-concurrent-schema', 'TRACE_CLOCK_SCHEMA')
    def test_plan_change_after_launch_cannot_pass(self): self.rejected('plan-mismatch', 'SEQUENTIAL_PLAN_CHANGED')
    def test_trace_unknown_field_is_rejected(self): self.rejected('trace-extra-field', 'OBJECT_FIELDS')
    def test_pass_without_spendable_milestone_is_rejected(self): self.rejected('trace-false-pass', 'PASS_WITHOUT_NATIVE_MILESTONES')
    def test_zero_exit_incomplete_trace_does_not_pass(self): self.rejected('trace-incomplete-exit-zero', 'SEQUENTIAL_DRIVER_FALSE_PASS')

    def test_nonzero_exit_pass_trace_remains_failed(self):
        value = self.exercise('driver-nonzero-pass-trace')
        self.assertEqual(value['execute_exit'], 1)
        self.assertEqual(value['persisted']['status'], 'FAIL')
        self.assertEqual(value['persisted']['driver_exit_code'], 7)
        self.assertEqual(value['persisted']['driver']['state'], 'PASS')

    def test_helper_failure_after_acquisition_closes_child(self):
        value = self.rejected('helper-failure', 'PUBLIC_ADDRESS_FAILURE_AFTER_ACQUISITION')
        self.assertEqual([row['operation'] for row in value['calls']], ['address'])
        self.assertEqual(len(value['pre_rescue']['rows']), 1)

    def test_helper_signal_after_acquisition_closes_child(self):
        value = self.rejected('helper-cancel', 'EXTERNAL_TERMINATION')
        self.assertEqual([row['operation'] for row in value['calls']], ['address'])
        self.assertEqual(value['persisted']['termination_signal'], signal.SIGTERM)

    def test_driver_signal_after_acquisition_closes_all_children(self):
        value = self.rejected('driver-cancel', 'EXTERNAL_TERMINATION')
        self.assertEqual(value['persisted']['termination_signal'], signal.SIGTERM)
        self.assertEqual(sum(row['role'] == 'driver' for row in value['pre_rescue']['rows']), 1)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--worker':
        print(json.dumps(worker(sys.argv[2], sys.argv[3]), sort_keys=True), flush=True)
    else:
        print('PUBLIC_REVIEW_SOURCE_SHA256 ' + hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), flush=True)
        unittest.main()
