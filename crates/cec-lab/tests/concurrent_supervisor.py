"""Finite supervisor checks; no service, HTTP, proof or wallet runs.

All process/kernel/build data below is an explicit public fixture. These tests
exercise the orchestration boundary, never native monetary correctness. The
LifecycleIO class additionally runs bounded disposable Python fsync/fork children
on this CEC mount: <=8 MiB and <=30 seconds per case, no daemon or network.
"""
import contextlib
import copy
import fcntl
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('cec_concurrent_supervisor_test', ROOT / 'scripts/cec-bench-concurrent.py')
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)

PUBLIC_HASH = '1' * 64
ROLES = ['scheduler', 'issuer', 'history', 'recipient']


def workload():
    return {'schema': 'cec-closed-loop-workload-v0', 'actions': [
        {'sample': 'warmup' if i == 0 else 'measured', 'sender': f'sender{i}',
        'recipient': f'recipient{i}', 'amount': 40, 'depends_on': None} for i in range(13)]}


def w05_workload():
    return {'schema': 'cec-sustained-admission-workload-v1',
        'schedule': {'arrival_interval_ms': 500, 'offered_interval_ms': 30000, 'drain_seconds': 120},
        'layout': 'unique_senders_shared_measured_recipient-v1',
        'actions': [{'sample': 'warmup' if i == 0 else 'measured', 'sender': f's{i:02}',
            'recipient': 'r00' if i == 0 else 'r-measured', 'amount': 40, 'depends_on': None}
            for i in range(61)]}


def setup_actions(count):
    offsets = ['pending_journal_complete', 'admission_reported', 'rc_strictly_verified',
        'pc_strictly_verified', 'native_recipient_verified', 'final_verified',
        'checkpoint_inclusion_verified', 'target_notes_spendable', 'dependent_input_consumption_verified']
    sizes = ['payment', 'reserve_certificate', 'publish_certificate', 'receipt']
    measured = lambda: {'sample': 'measured', 'depends_on': None, 'started_ns': None,
        'deadline_ns': None, 'finished_ns': None, 'outcome': 'NOT_STARTED', 'failure_code': None,
        'tx_id_hex': None, 'attempted': False, 'exact_retries': 0, 'poll_count': 0,
        'in_flight_command': None, 'offsets_ns': dict.fromkeys(offsets), 'commands': [], 'polls': [],
        'artifact_sha256': {}, 'artifact_bytes': dict.fromkeys(sizes), 'checkpoint': None}
    warmup = measured()
    warmup.update(sample='warmup', started_ns=10, finished_ns=20, deadline_ns=30, outcome='PASS',
        tx_id_hex='1' * 64, attempted=True, poll_count=1, commands=[{'public': True}],
        polls=[{'public': True}], artifact_sha256={'payment': PUBLIC_HASH}, checkpoint={'public': True})
    warmup['offsets_ns'].update({name: 15 for name in offsets if name != 'dependent_input_consumption_verified'})
    warmup['artifact_bytes']['payment'] = 1
    return [warmup, *(measured() for _ in range(count))]


def empty_closeout_accounting():
    # Explicit structural closeout fixture, never claimed as a measured run.
    return {'schema': 'cec-lifecycle-task-io-v1', 'complete': False,
            'direct_children': [], 'adopted_children': []}


class Fixtures(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='concurrent-supervisor-public-test-', dir=ROOT / '.local')
        self.base = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.put('RUN-SENTINEL.json', {'schema': 'public-synthetic-supervisor-fixtures-v1', 'runtime_secrets': False})

    def put(self, relative, value, mode=0o600):
        path = self.base / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw = (json.dumps(value, sort_keys=True) + '\n').encode() if isinstance(value, (dict, list)) else str(value).encode()
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def expect(self, code, function, *args, **kwargs):
        with self.assertRaisesRegex(load.Failure, '^' + code + '$'):
            function(*args, **kwargs)

    def kernel(self):
        unit = 'cec-bench-concurrent-public-fixture.service'
        group = '/user.slice/user-1000.slice/user@1000.service/app.slice/' + unit
        root = self.base / 'cgroups'
        leaf = root / group.lstrip('/')
        self.put('proc/777/cgroup', '0::' + group + '\n')
        for name, value in {'memory.max': load.MEMORY, 'pids.max': load.TASKS, 'cpu.max': '1200000 100000',
                'cpu.stat': 'usage_usec 10', 'memory.current': 1024, 'memory.peak': 2048,
                'memory.events': 'oom 0\noom_kill 0', 'io.stat': '', 'pids.current': 1}.items():
            self.put(leaf.relative_to(self.base) / name, value)
        for name, value in {'memory.swap.max': '0', 'memory.swap.current': '0',
                'memory.swap.peak': '0', 'memory.swap.events': 'high 0\nmax 0\nfail 0'}.items():
            self.put(leaf.relative_to(self.base) / name, value)
        for name in ['cgroup.controllers', 'cgroup.subtree_control']:
            self.put(leaf.parent.relative_to(self.base) / name, 'cpu io memory pids')
        properties = {'Id': unit, 'ActiveState': 'active', 'SubState': 'running', 'MainPID': '777',
            'ControlGroup': group, 'InvocationID': 'a' * 32, 'MemoryMax': str(load.MEMORY),
            'TasksMax': str(load.TASKS), 'MemorySwapMax': '0', 'RuntimeMaxUSec': '20min 50s', 'TimeoutStopUSec': '45s',
            'CPUQuotaPerSecUSec': '12s', 'KillMode': 'control-group', 'SendSIGKILL': 'yes',
            'CPUAccounting': 'yes', 'MemoryAccounting': 'yes', 'IOAccounting': 'yes'}
        args = {'properties': properties, 'proc': self.base / 'proc', 'cgroups': root, 'pid': 777, 'invocation': 'a' * 32}
        return unit, group, root, leaf, args

    def proc(self, pid=777, ticks=54321, mask='8-11', state='S', group='/public.service'):
        self.put(f'proc/{pid}/stat', f'{pid} (public synthetic process) ' + ' '.join([state] + ['0'] * 18 + [str(ticks)]))
        self.put(f'proc/{pid}/cgroup', '0::' + group)
        self.put(f'proc/{pid}/task/{pid}/status', 'Name:\tpublic\nCpus_allowed_list:\t' + mask)
        self.put(f'proc/{pid}/task/{pid + 1}/status', 'Cpus_allowed_list:\t' + mask)
        return self.base / 'proc'


class InputsAndResources(Fixtures):
    def test_absolute_driver_deadline_only_shortens_the_existing_bound(self):
        origin = 123456789
        self.assertEqual(load.driver_deadline(origin), origin + 1000 * 10**9)
        self.assertEqual(load.driver_deadline(origin, origin + 1), origin + 1)
        self.assertEqual(load.driver_deadline(origin, origin + 1000 * 10**9), origin + 1000 * 10**9)
        for value in (True, 1.5, '100', origin - 1, origin, origin + 1000 * 10**9 + 1):
            with self.subTest(value=value):
                self.expect('DRIVER_WORK_DEADLINE_INVALID', load.driver_deadline, origin, value)
        for value in (True, -1, 2**64 - 1):
            self.expect('DRIVER_WORK_DEADLINE_INVALID', load.driver_deadline, value)

    def test_real_sampler_decimal_markers_are_checked_before_absolute_conversion(self):
        self.assertEqual(load.absolute_driver_marker(100, '234'), 334)
        self.assertEqual(load.absolute_driver_marker(100, '0'), 100)
        self.assertEqual(load.absolute_driver_marker(100, 234), 334)
        for value in (None, True, 1.5, '-1', '+1', '01', ' 1', '1 ', '1e2', '-0', -1,
                      str(2**64), 2**64):
            with self.subTest(value=value):
                self.expect('DRIVER_MARKER_INVALID', load.absolute_driver_marker, 100, value)
        self.expect('DRIVER_MARKER_INVALID', load.absolute_driver_marker, 2**64 - 1, '1')

    def test_first_operational_exception_retains_distinct_secondary_errors(self):
        first, second = RuntimeError('public-first'), OSError('public-second')
        self.assertIs(load.remember_failure(None, first), first)
        self.assertIs(load.remember_failure(first, first), first)
        self.assertFalse(hasattr(first, 'cec_secondary_errors'))
        self.assertIs(load.remember_failure(first, second), first)
        self.assertEqual(first.cec_secondary_errors, (second,))

    def test_network_loader_executes_exact_held_bytes_after_path_replacement(self):
        raw = "ROUTING_SHA256 = '" + load.NETWORK_ROUTING_SHA + "'\nPUBLIC_VALUE = 1\n"
        path = self.put('scripts/cec-bench-network.py', raw)
        wanted = load.sha(path)
        reader = load.reviewed_source
        def replace_after_read(source, expected):
            held = reader(source, expected)
            self.put('replacement.py', "raise RuntimeError('PUBLIC_UNREVIEWED_SOURCE')\n").replace(source)
            return held
        with patch.object(load, 'SOURCE_DIRECTORY', self.base / 'scripts'), patch.object(load, 'NETWORK_ACCOUNTING_SHA', wanted), \
             patch.object(load, 'reviewed_source', replace_after_read):
            self.assertEqual(load.load_network_accounting().PUBLIC_VALUE, 1)
        self.assertNotEqual(load.sha(path), wanted)

    def test_reviewed_source_refuses_links_fifo_hash_change_and_read_replacement(self):
        path = self.put('source.py', 'PUBLIC_VALUE = 1\n')
        wanted = load.sha(path)
        self.assertEqual(load.reviewed_source(path, wanted), path.read_bytes())
        self.expect('REVIEWED_SOURCE_CHANGED', load.reviewed_source, path, '0' * 64)
        link = self.base / 'link.py'
        link.symlink_to(path)
        with self.assertRaises(OSError):
            load.reviewed_source(link, wanted)
        directory_link = self.base / 'linked'
        directory_link.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(OSError):
            load.reviewed_source(directory_link / 'source.py', wanted)
        fifo = self.base / 'fifo.py'
        os.mkfifo(fifo, 0o600)
        self.expect('REVIEWED_SOURCE_FILE', load.reviewed_source, fifo, wanted)
        real_read = os.read
        replaced = False
        def replace_while_reading(fd, maximum):
            nonlocal replaced
            raw = real_read(fd, maximum)
            if raw and not replaced:
                replaced = True
                self.put('new.py', 'PUBLIC_VALUE = 2\n').replace(path)
            return raw
        with patch.object(load.os, 'read', replace_while_reading):
            self.expect('REVIEWED_SOURCE_CHANGED', load.reviewed_source, path, wanted)

    def test_available_ram_requires_the_full_cap_plus_host_headroom(self):
        boundary = (load.MEMORY + 16 * 1024**3) // 1024
        path = self.put('meminfo', f'MemAvailable: {boundary} kB\n')
        self.assertEqual(load.host_ram_headroom(path), {
            'available_bytes': boundary * 1024, 'workload_limit_bytes': load.MEMORY,
            'required_headroom_bytes': 16 * 1024**3})
        path.write_text(f'MemAvailable: {boundary - 1} kB\n')
        self.expect('HOST_AVAILABLE_RAM_HEADROOM', load.host_ram_headroom, path)

    def test_available_ram_missing_duplicate_and_overflow_fail_closed(self):
        for value in ['', 'MemAvailable: 64 GB\n',
                      'MemAvailable: 100000000 kB\nMemAvailable: 100000000 kB\n']:
            path = self.put('meminfo', value)
            self.expect('HOST_AVAILABLE_RAM_UNAVAILABLE', load.host_ram_headroom, path)
        path.write_text(f'MemAvailable: {2**64} kB\n')
        self.expect('HOST_AVAILABLE_RAM_HEADROOM', load.host_ram_headroom, path)

    def test_swap_property_and_effective_kernel_control_are_both_required(self):
        unit, _, _, leaf, args = self.kernel()
        args['properties']['MemorySwapMax'] = 'infinity'
        self.expect('SERVICE_RESOURCE_SETTINGS', load.resource_contract, unit, **args)
        args['properties']['MemorySwapMax'] = '0'
        for name in ['memory.swap.max', 'memory.swap.current', 'memory.swap.peak']:
            path = leaf / name
            path.write_text('4096')
            self.expect('RAM_ONLY_KERNEL_CONTRACT', load.resource_contract, unit, **args)
            path.write_text('0')
        (leaf / 'memory.swap.max').unlink()
        self.expect('RAM_ONLY_KERNEL_CONTRACT', load.resource_contract, unit, **args)

    def test_swap_denial_events_remain_distinct_from_swap_usage(self):
        unit, _, _, leaf, args = self.kernel()
        (leaf / 'memory.swap.events').write_text('high 0\nmax 7\nfail 2')
        swap = load.resource_contract(unit, **args)['swap']
        self.assertEqual(swap, {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
            'events': {'high': 0, 'max': 7, 'fail': 2}})
        (leaf / 'memory.swap.peak').unlink()
        self.assertIsNone(load.resource_contract(unit, **args)['swap']['peak_bytes'])
        (leaf / 'memory.swap.events').write_text('high 0\nmax 18446744073709551616\nfail 0')
        self.expect('RAM_ONLY_KERNEL_CONTRACT', load.resource_contract, unit, **args)

    def test_distinct_independent_workload_and_private_fixed_failures(self):
        value = workload()
        original = copy.deepcopy(value)
        load.validate_workload(value)
        self.assertEqual(value, original)
        for change in ['duplicate', 'dependency', 'boolean', 'zero', 'overflow', 'unknown', 'extra']:
            value = workload()
            if change == 'duplicate':
                value['actions'][1]['sender'] = value['actions'][0]['recipient']
            elif change == 'dependency':
                value['actions'][1]['depends_on'] = 0
            elif change in ['boolean', 'zero', 'overflow']:
                value['actions'][1]['amount'] = {'boolean': True, 'zero': 0, 'overflow': 2**63}[change]
            elif change == 'unknown':
                value['actions'][1]['unexpected'] = 'PUBLIC_SYNTHETIC_PRIVATE_SHAPED_CANARY'
            else:
                value['actions'].append(value['actions'][1])
            with self.subTest(change=change), self.assertRaises(load.Failure) as caught:
                load.validate_workload(value)
            self.assertNotIn('PUBLIC_SYNTHETIC', str(caught.exception))

    def test_duplicate_nonfinite_oversized_and_nonprivate_inputs_reject(self):
        path = self.put('input.json', '{"x":1,"x":2}')
        self.expect('DUPLICATE_JSON_FIELD', load.read_json, path)
        path.write_text('{"x":NaN}')
        self.expect('JSON_NUMBER', load.read_json, path)
        self.expect('JSON_INPUT_LIMIT', load.read_json, path, maximum=2)
        path.chmod(0o644)
        self.expect('OWNER_ONLY_FILE_REQUIRED', load.read_json, path, private=True)

    def test_adjustable_workload_keeps_independent_wallets_and_strict_bounds(self):
        value = workload()
        value.update(schema='cec-concurrent-workload-v1', schedule={'arrival_interval_ms': 100, 'drain_seconds': 2})
        value['actions'] = value['actions'][:4]
        self.assertEqual(load.validate_workload(value), {'schema': 'cec-concurrent-load-plan-v2',
            'measured_actions': 3, 'arrival_interval_ms': 100, 'drain_seconds': 2})
        for field, invalid in [('arrival_interval_ms', 0), ('arrival_interval_ms', 5001),
                               ('drain_seconds', 0), ('drain_seconds', 121), ('drain_seconds', True)]:
            changed = copy.deepcopy(value)
            changed['schedule'][field] = invalid
            with self.subTest(field=field, value=invalid), self.assertRaises(load.Failure):
                load.validate_workload(changed)
        for changed in [dict(value, actions=value['actions'][:1]),
                        dict(value, actions=value['actions'] * 5)]:
            self.expect('CONCURRENT_EXPERIMENT_PLAN', load.validate_workload, changed)
        value['actions'][1]['depends_on'] = 0
        self.expect('INDEPENDENT_WORKLOAD_REQUIRED', load.validate_workload, value)

    def test_versioned_plan_schema_and_runtime_agree_on_bounded_inputs(self):
        from jsonschema import Draft202012Validator
        schema = json.loads((ROOT / 'crates/cec-wallet/examples/concurrent_driver/plan-v2.schema.json').read_text())
        validator = Draft202012Validator(schema)
        original = {'schema': 'cec-concurrent-load-plan-v2', 'reference_plan_file': '/public/reference.json',
            'kind': 'real_wallet', 'measured_actions': 3, 'arrival_interval_ms': 100, 'drain_seconds': 2,
            'artifact_poll_interval_ms': 1000, 'history_poll_interval_ms': 1000, 'observer_roles': 2, 'retry_rounds': 2}
        cases = [(original, True)]
        for name, values in {'measured_actions': [0, 1, 15, 16, True], 'arrival_interval_ms': [0, 1, 5000, 5001],
                             'drain_seconds': [0, 1, 120, 121], 'reference_plan_file': ['/', 'relative'],
                             'kind': ['consensus_only', 'unknown'], 'retry_rounds': [True, 3]}.items():
            for value in values:
                changed = dict(original, **{name: value})
                cases.append((changed, validator.is_valid(changed)))
        cases.append((dict(original, unknown=True), False))
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(validator.is_valid(value), expected)
                if expected:
                    load.validate_concurrent_plan(value)
                else:
                    with self.assertRaises(load.Failure):
                        load.validate_concurrent_plan(value)
        legacy = dict(original, schema='cec-concurrent-load-plan-v1', measured_actions=12,
                      arrival_interval_ms=5000, drain_seconds=120)
        self.assertEqual(load.validate_concurrent_plan(legacy)['measured_actions'], 12)
        self.expect('CONCURRENT_CALIBRATION_PLAN', load.validate_concurrent_plan,
                    dict(legacy, measured_actions=3))

    def test_w05_public_workload_is_exact_but_generic_v3_count_reaches_61(self):
        value = w05_workload()
        original = copy.deepcopy(value)
        self.assertEqual(load.validate_workload(value), {'schema': 'cec-concurrent-load-plan-v3',
            'measured_actions': 60, 'arrival_interval_ms': 500, 'offered_interval_ms': 30000,
            'drain_seconds': 120})
        self.assertEqual(value, original)
        for count in (1, 59, 60, 61):
            self.assertEqual(load.concurrent_schedule('cec-concurrent-load-plan-v3', count, 500, 120,
                count * 500)['measured_actions'], count)
        for count in (0, 62):
            self.expect('CONCURRENT_SUSTAINED_PLAN', load.concurrent_schedule,
                'cec-concurrent-load-plan-v3', count, 500, 120, count * 500)
        self.expect('CONCURRENT_SUSTAINED_PLAN', load.concurrent_schedule,
            'cec-concurrent-load-plan-v3', 60, 500, 120, 29999)
        mutations = []
        changed = copy.deepcopy(value); changed['actions'] = changed['actions'][:-1]; mutations.append(changed)
        changed = copy.deepcopy(value); changed['actions'][2]['sender'] = 's01'; mutations.append(changed)
        changed = copy.deepcopy(value); changed['actions'][2]['recipient'] = 'r-other'; mutations.append(changed)
        changed = copy.deepcopy(value); changed['actions'][2]['amount'] = 39; mutations.append(changed)
        changed = copy.deepcopy(value); changed['layout'] = 'unknown'; mutations.append(changed)
        changed = copy.deepcopy(value); changed['schedule']['offered_interval_ms'] = 29999; mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed):
                with self.assertRaises(load.Failure):
                    load.validate_workload(changed)

    def test_v3_plan_json_schema_and_runtime_share_fields_and_bounds(self):
        from jsonschema import Draft202012Validator
        schema = json.loads((ROOT / 'crates/cec-wallet/examples/concurrent_driver/plan-v3.schema.json').read_text())
        validator = Draft202012Validator(schema)
        original = {'schema': 'cec-concurrent-load-plan-v3', 'reference_plan_file': '/public/reference.json',
            'kind': 'real_wallet', 'measured_actions': 60, 'arrival_interval_ms': 500,
            'offered_interval_ms': 30000, 'drain_seconds': 120, 'artifact_poll_interval_ms': 1000,
            'history_poll_interval_ms': 1000, 'observer_roles': 2, 'retry_rounds': 2}
        cases = [(original, True, True), (dict(original, measured_actions=61, offered_interval_ms=30500), True, True),
            (dict(original, measured_actions=1, offered_interval_ms=500), True, True),
            (dict(original, measured_actions=62, offered_interval_ms=31000), False, False),
            (dict(original, offered_interval_ms=29999), True, False),
            (dict(original, unknown=True), False, False)]
        for value, schema_expected, runtime_expected in cases:
            with self.subTest(value=value):
                schema_valid = validator.is_valid(value)
                runtime_valid = True
                try:
                    load.validate_concurrent_plan(value)
                except load.Failure:
                    runtime_valid = False
                self.assertEqual(schema_valid, schema_expected)
                self.assertEqual(runtime_valid, runtime_expected)

    def test_symlink_and_noncanonical_inputs_reject(self):
        path = self.put('input.json', {})
        link = self.base / 'alias.json'
        link.symlink_to(path)
        self.expect('REGULAR_OWNED_FILE_REQUIRED', load.read_json, link)
        self.expect('CANONICAL_LOCAL_PATH_REQUIRED', load.canonical, link, self.base)
        self.expect('CANONICAL_LOCAL_PATH_REQUIRED', load.canonical, Path('input.json'), self.base)

    def test_helper_is_pinned_before_import(self):
        root = self.base / 'repository'
        helper = self.put('repository/.local/run/bin/cec-lab-driver.py', 'UNREVIEWED_PUBLIC_TEST_SOURCE')
        common = SimpleNamespace(load_lab=Mock())
        with patch.object(load, 'ROOT', root):
            self.expect('REVIEWED_LAB_DRIVER_CHANGED', load.load_reviewed_run, common, helper.parents[1])
        common.load_lab.assert_not_called()

    def test_changed_lifecycle_is_rejected_before_execution(self):
        self.put('scripts/cec-bench-closed-loop.py', 'raise RuntimeError("UNREVIEWED_SOURCE_EXECUTED")')
        with patch.object(load, 'ROOT', self.base):
            self.expect('REVIEWED_HELPER_CHANGED', load.load_lifecycle)

    def test_cpu_encoding_and_actual_topology(self):
        self.assertEqual(load.cpu_list('0-3,8,10-11'), {0, 1, 2, 3, 8, 10, 11})
        for bad in ['', '1-0', '0,0', '0-4096', '0 1', '-1', '1,']:
            with self.subTest(value=bad), self.assertRaises(load.Failure):
                load.cpu_list(bad)
        self.put('sys/online', '0-31')
        for cpu in range(12):
            for name, value in [('core_id', cpu), ('physical_package_id', 0), ('thread_siblings_list', f'{cpu},{cpu + 16}')]:
                self.put(f'sys/cpu{cpu}/topology/{name}', value)
        actual = load.topology(self.base / 'sys', load.ALL_CPUS)
        self.assertEqual(len(actual['selected']), 12)
        self.assertFalse(actual['exclusive_reservation'])
        self.expect('OUTER_CPU_MASK_REQUIRED', load.topology, self.base / 'sys', set(range(32)))
        self.put('sys/cpu1/topology/core_id', 0)
        self.expect('PHYSICAL_CORE_PARTITION_CHANGED', load.topology, self.base / 'sys', load.ALL_CPUS)

    def test_effective_quota_memory_and_tasks_do_not_assume_cpuset(self):
        unit, group, root, leaf, args = self.kernel()
        self.assertFalse((leaf / 'cpuset.cpus.effective').exists())
        result = load.resource_contract(unit, **args)
        self.assertEqual(result['relative_path'], group)
        self.assertIn('no cpuset delegation assumed', result['cpu_enforcement'])
        self.assertEqual(result['controllers_enabled_by_parent'], ['cpu', 'io', 'memory', 'pids'])

    def test_service_identity_watchdog_and_kill_guarantees_are_required(self):
        unit, _, _, _, args = self.kernel()
        for field, value, code in [('MainPID', '778', 'USER_SERVICE_IDENTITY'),
                ('InvocationID', 'b' * 32, 'SERVICE_INVOCATION_IDENTITY'),
                ('RuntimeMaxUSec', '30min', 'SERVICE_RESOURCE_SETTINGS'),
                ('TimeoutStopUSec', 'infinity', 'SERVICE_DURATION_ENCODING'),
                ('SendSIGKILL', 'no', 'SERVICE_RESOURCE_SETTINGS'),
                ('KillMode', 'process', 'SERVICE_RESOURCE_SETTINGS'),
                ('CPUQuotaPerSecUSec', '10s', 'SERVICE_RESOURCE_SETTINGS')]:
            changed = copy.deepcopy(args)
            changed['properties'][field] = value
            with self.subTest(field=field):
                self.expect(code, load.resource_contract, unit, **changed)

    def test_missing_delegation_or_ineffective_limits_reject(self):
        unit, _, _, leaf, args = self.kernel()
        for name, value, code in [('cgroup.subtree_control', 'cpu memory pids', 'CGROUP_CONTROLLERS_NOT_DELEGATED'),
                ('cpu.max', 'max 100000', 'CPU_QUOTA_NOT_EFFECTIVE'),
                ('memory.max', 'max', 'CGROUP_LIMITS_NOT_EFFECTIVE'),
                ('pids.max', 'max', 'CGROUP_LIMITS_NOT_EFFECTIVE')]:
            path = (leaf.parent if name == 'cgroup.subtree_control' else leaf) / name
            original = path.read_text()
            path.write_text(value)
            with self.subTest(field=name):
                self.expect(code, load.resource_contract, unit, **args)
            path.write_text(original)

    def test_explicit_io_unavailable_preserves_null_and_strict_mode_still_refuses(self):
        unit, _, _, leaf, args = self.kernel()
        for name in ['cgroup.controllers', 'cgroup.subtree_control']:
            (leaf.parent / name).write_text('cpu memory pids')
        (leaf / 'io.stat').unlink()
        self.expect('CGROUP_CONTROLLERS_NOT_DELEGATED', load.resource_contract, unit, **args)
        value = load.resource_contract(unit, **args, io_mode='unavailable')
        self.assertIsNone(value['sample']['io.stat'])
        self.assertEqual(value['cgroup_io'], {'mode': 'unavailable', 'status': 'UNAVAILABLE',
            'reason': 'IO_CONTROLLER_NOT_DELEGATED_AND_IO_STAT_ABSENT',
            'parent_available': False, 'parent_enabled': False, 'io_stat_exists': False})
        self.assertEqual(value['properties']['IOAccounting'], 'yes')
        self.assertEqual(value['sample']['memory.current'], '1024')

    def test_io_unavailable_cannot_hide_available_or_partial_accounting(self):
        unit, _, _, leaf, args = self.kernel()
        self.expect('CGROUP_IO_UNAVAILABLE_DECLARATION_MISMATCH', load.resource_contract, unit, **args, io_mode='unavailable')
        (leaf.parent / 'cgroup.subtree_control').write_text('cpu memory pids')
        self.expect('CGROUP_IO_UNAVAILABLE_DECLARATION_MISMATCH', load.resource_contract, unit, **args, io_mode='unavailable')
        (leaf / 'io.stat').unlink()
        (leaf.parent / 'cgroup.subtree_control').write_text('cpu io memory pids')
        self.expect('CGROUP_IO_UNAVAILABLE_DECLARATION_MISMATCH', load.resource_contract, unit, **args, io_mode='unavailable')
        self.expect('CGROUP_IO_STAT_REQUIRED', load.resource_contract, unit, **args)
        self.expect('CGROUP_IO_MODE_REQUIRED', load.resource_contract, unit, **args, io_mode='infer')

    def test_io_unavailable_never_changes_cpu_memory_pid_or_watchdog_requirements(self):
        unit, _, _, leaf, args = self.kernel()
        (leaf.parent / 'cgroup.controllers').write_text('cpu memory pids')
        (leaf.parent / 'cgroup.subtree_control').write_text('cpu memory pids')
        (leaf / 'io.stat').unlink()
        for name, value, code in [('cpu.max', 'max 100000', 'CPU_QUOTA_NOT_EFFECTIVE'),
                ('memory.max', 'max', 'CGROUP_LIMITS_NOT_EFFECTIVE'), ('pids.max', 'max', 'CGROUP_LIMITS_NOT_EFFECTIVE')]:
            path = leaf / name; original = path.read_text(); path.write_text(value)
            with self.subTest(name=name):
                self.expect(code, load.resource_contract, unit, **args, io_mode='unavailable')
            path.write_text(original)
        (leaf.parent / 'cgroup.subtree_control').write_text('memory pids')
        self.expect('CGROUP_CONTROLLERS_NOT_DELEGATED', load.resource_contract, unit, **args, io_mode='unavailable')
        (leaf.parent / 'cgroup.subtree_control').write_text('cpu memory pids')
        changed = copy.deepcopy(args); changed['properties']['TimeoutStopUSec'] = '120s'
        self.expect('SERVICE_RESOURCE_SETTINGS', load.resource_contract, unit, **changed, io_mode='unavailable')

    def test_cli_requires_io_declaration_before_resource_or_run_access(self):
        common = SimpleNamespace(request_termination=lambda *_: None)
        argv = ['cec-bench-concurrent.py', '--run-dir', '/public', '--workload', '/public', '--driver', '/public',
            '--driver-freeze', '/public', '--network-freeze', '/public', '--driver-sha256', PUBLIC_HASH,
            '--driver-freeze-sha256', PUBLIC_HASH, '--network-freeze-sha256', PUBLIC_HASH,
            '--name', 'public', '--kind', 'real_wallet']
        with patch('sys.argv', argv), patch('sys.stderr', new_callable=io.StringIO), \
             patch.object(load, 'load_lifecycle', return_value=common), patch.object(load.signal, 'signal'), \
             patch.object(load, 'topology') as topology, patch.object(load, 'load_reviewed_run') as run:
            with self.assertRaises(SystemExit) as caught:
                load.main()
            self.assertEqual(caught.exception.code, 2)
            topology.assert_not_called()
            run.assert_not_called()

    def test_tighter_ancestor_or_changed_usage_rejects(self):
        unit, _, root, leaf, args = self.kernel()
        for name, value, code in [('memory.max', str(load.MEMORY - 1), 'ANCESTOR_LIMIT_TIGHTER_THAN_PLAN'),
                ('pids.max', '255', 'ANCESTOR_LIMIT_TIGHTER_THAN_PLAN'),
                ('cpu.max', '1100000 100000', 'ANCESTOR_CPU_QUOTA_TIGHTER_THAN_PLAN')]:
            path = self.put((root / name).relative_to(self.base), value)
            with self.subTest(field=name):
                self.expect(code, load.resource_contract, unit, **args)
            path.unlink()
        (leaf / 'pids.current').write_text('257')
        self.expect('EFFECTIVE_RESOURCE_STOP', load.resource_contract, unit, **args)

    def test_all_threads_checked_and_pid_reuse_cgroup_escape_reject(self):
        proc = self.proc()
        observed = load.thread_affinities(777, 54321, load.DRIVER_CPUS, '/public.service', proc=proc)
        self.assertEqual(len(observed['threads']), 2)
        self.expect('AFFINITY_PID_REUSED', load.thread_affinities, 777, 1, load.DRIVER_CPUS, '/public.service', proc=proc)
        self.expect('DESCENDANT_CGROUP_ESCAPE', load.thread_affinities, 777, 54321, load.DRIVER_CPUS, '/other.service', proc=proc)
        self.put('proc/777/task/778/status', 'Cpus_allowed_list:\t0-11')
        self.expect('DESCENDANT_AFFINITY_ESCAPE', load.thread_affinities, 777, 54321, load.DRIVER_CPUS, '/public.service', proc=proc)

    def test_launch_mask_is_restored_after_start_failure(self):
        actual, calls = [load.DRIVER_CPUS], []
        def setter(pid, mask):
            self.assertEqual(pid, 0)
            actual[0] = frozenset(mask)
            calls.append(actual[0])
        with patch.object(load.os, 'sched_setaffinity', setter), patch.object(load.os, 'sched_getaffinity', lambda _: actual[0]):
            with self.assertRaisesRegex(RuntimeError, 'PUBLIC_START_FAILURE'):
                with load.launch_affinity(load.NETWORK_CPUS):
                    self.assertEqual(actual[0], load.NETWORK_CPUS)
                    raise RuntimeError('PUBLIC_START_FAILURE')
        self.assertEqual(calls, [load.NETWORK_CPUS, load.DRIVER_CPUS])

    def test_preparer_uses_new_fixed_schema_and_private_finite_requests(self):
        path = self.base / 'run'
        directory = path / 'evidence/public-fixture'
        directory.mkdir(parents=True, mode=0o700)
        immutable = {}
        for action in workload()['actions']:
            for role in ['sender', 'recipient']:
                config = self.put('run/wallet-configs/' + action[role] + '.json', {'public_fixture': True})
                immutable[str(config.relative_to(path))] = load.sha(config)
        run = SimpleNamespace(path=path, manifest_hash=PUBLIC_HASH,
            manifest={'run_id': 'public-run', 'immutable_files_sha256': immutable}, binary=lambda _: '/never/executed')
        def write_new(path, value):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(value)
        def address(_, argv, stdout, stderr, timeout):
            self.assertEqual(argv[1], 'address')
            self.assertEqual(timeout, 120)
            write_new(stdout, b'{"address":"PUBLIC_SYNTHETIC_ADDRESS"}\n')
            write_new(stderr, b'')
            return 0
        lab = SimpleNamespace(new_directory=lambda path: path.mkdir(mode=0o700),
            write_new=write_new, encoded=lambda value: json.dumps(value).encode())
        wrapper, hashes = load.prepare(SimpleNamespace(command_record=address), lab, run, directory, workload(), 'real_wallet')
        value = load.read_json(wrapper, private=True)
        reference = load.read_json(Path(value['reference_plan_file']), private=True)
        self.assertEqual(value['schema'], 'cec-concurrent-load-plan-v1')
        self.assertEqual(value['arrival_interval_ms'], 5000)
        self.assertEqual(value['retry_rounds'], 2)
        self.assertEqual(reference['poll_interval_ms'], 1000)
        self.assertEqual(reference['max_exact_retries'], 2)
        self.assertEqual(reference['max_polls_per_action'], 120)
        self.assertEqual(len(reference['actions']), 13)
        self.assertEqual(hashes['wrapper_sha256'], load.sha(wrapper))
        self.assertTrue(all(action['deadline_seconds'] == 120 and action['depends_on'] is None for action in reference['actions']))
        for action in reference['actions']:
            self.assertEqual(load.read_json(Path(action['request_file']), private=True)['address'], 'PUBLIC_SYNTHETIC_ADDRESS')

    def test_w05_preparer_deduplicates_shared_recipient_and_writes_v3(self):
        path = self.base / 'w05-run'
        directory = path / 'evidence/public-fixture'
        directory.mkdir(parents=True, mode=0o700)
        immutable = {}
        value = w05_workload()
        for name in [*(f's{i:02}' for i in range(61)), 'r00', 'r-measured']:
            config = self.put('w05-run/wallet-configs/' + name + '.json', {'public_fixture': True})
            immutable[str(config.relative_to(path))] = load.sha(config)
        run = SimpleNamespace(path=path, manifest_hash=PUBLIC_HASH,
            manifest={'run_id': 'public-run', 'immutable_files_sha256': immutable}, binary=lambda _: '/never/executed')
        def write_new(path, raw):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(raw)
        calls = []
        def address(_, argv, stdout, stderr, timeout):
            calls.append(Path(argv[-1]).name)
            write_new(stdout, ('{"address":"PUBLIC_' + Path(argv[-1]).stem + '"}\n').encode())
            write_new(stderr, b'')
            return 0
        lab = SimpleNamespace(new_directory=lambda path: path.mkdir(mode=0o700), write_new=write_new,
            encoded=lambda value: json.dumps(value).encode())
        wrapper, hashes = load.prepare(SimpleNamespace(command_record=address), lab, run, directory, value, 'real_wallet')
        plan = load.read_json(wrapper, private=True)
        reference = load.read_json(Path(plan['reference_plan_file']), private=True)
        self.assertEqual(calls, ['r00.json', 'r-measured.json'])
        self.assertEqual(plan['schema'], 'cec-concurrent-load-plan-v3')
        self.assertEqual(plan['offered_interval_ms'], 30000)
        self.assertEqual(reference['schema'], 'cec-wallet-end-to-end-plan-v3')
        self.assertEqual(reference['drain_seconds'], 120)
        self.assertEqual(len(reference['actions']), 61)
        self.assertEqual(len({row['sender_config'] for row in reference['actions']}), 61)
        self.assertEqual(len({row['recipient_config'] for row in reference['actions']}), 2)
        self.assertEqual(hashes, {'wrapper_sha256': load.sha(wrapper),
            'reference_sha256': load.sha(Path(plan['reference_plan_file']))})
        for index, action in enumerate(reference['actions']):
            request = load.read_json(Path(action['request_file']), private=True)
            self.assertEqual(request['amount'], 40)
            self.assertEqual(request['address'], 'PUBLIC_r00' if index == 0 else 'PUBLIC_r-measured')
        provenance = {'executing_binary_sha256': PUBLIC_HASH, 'embedded_source_sha256': {},
            'compiler_and_features': 'public', 'concurrent_module_sha256': PUBLIC_HASH}
        setup = {'schema': 'cec-concurrent-load-setup-v2', 'state': 'PASS',
            'clock': 'single-process-Instant-origin-nanoseconds', 'run_id': 'public-run',
            'run_manifest_sha256': PUBLIC_HASH, 'mode': 'cec', 'provenance': {
                'executing_binary_sha256': PUBLIC_HASH, 'embedded_source_sha256': {},
                'compiler_and_features': 'public'},
            'bounds': {'warmup': 1, 'measured': 60, 'setup_is_measured': False}, 'setup_commands': [],
            'recipient_empty_checks': [
                {'phase': 'before_warmup', 'representative_index': 0},
                {'phase': 'before_warmup', 'representative_index': 1},
                {'phase': 'after_warmup', 'representative_index': 1}],
            'actions': setup_actions(60),
            'summary': None}
        self.put('w05-run/evidence/public-fixture/driver/setup/trace.json', setup)
        checked = load.validate_v3_inputs(directory, plan, load.validate_concurrent_plan(plan),
            'public-run', PUBLIC_HASH, 'cec', provenance)
        self.assertEqual(checked['reference_sha256'], hashes['reference_sha256'])
        changed = copy.deepcopy(setup); changed['recipient_empty_checks'][2]['representative_index'] = 2
        self.put('changed-setup.json', changed)
        setup_path = directory / 'driver/setup/trace.json'
        setup_path.write_bytes((json.dumps(changed) + '\n').encode())
        self.expect('CONCURRENT_SETUP_V2', load.validate_v3_inputs, directory, plan,
            load.validate_concurrent_plan(plan), 'public-run', PUBLIC_HASH, 'cec', provenance)

    def test_resource_v8_binds_common_clock_and_periodic_sequence(self):
        bridge = {'clock_name': 'CLOCK_MONOTONIC', 'boot_id': 'public-boot', 'time_namespace_inode': 7,
            'rust_relative_marker_ns': 100, 'monotonic_before_ns': 1000, 'monotonic_after_ns': 1002,
            'bracket_width_ns': 2}
        base = {'elapsed_ns': 10, 'nodes': [], 'sample_finished_elapsed_ns': 20}
        periodic = [
            {'elapsed_ns': 30, 'nodes': [], 'sample_finished_elapsed_ns': 40, 'sequence': 1,
             'scheduled_elapsed_ns': 25},
            {'elapsed_ns': 5_000_000_050, 'nodes': [], 'sample_finished_elapsed_ns': 5_000_000_060,
             'sequence': 2, 'scheduled_elapsed_ns': 5_000_000_040}]
        resource = {'schema': 'cec-concurrent-resource-observations-v8', 'cgroup_io_mode': 'required',
            'run_id': 'public-run', 'scope': 'public', 'process_observations': [],
            'node_metric_observations': [base, *periodic, dict(base, elapsed_ns=6_000_000_000,
                sample_finished_elapsed_ns=6_000_000_010)], 'storage_observations': {},
            'native_storage_observations': {}, 'network_accounting': None, 'clock_ticks_per_second': 100,
            'storage_before': [], 'limitations': [], 'boot_id': 'public-boot',
            'time_namespace_inode': 7, 'monotonic_origin_ns': 500}
        path = self.put('v8/resources.json', resource)
        result = load.validate_v3_resource(path.parent, bridge, 'public-run')
        self.assertEqual(result['periodic_samples'], 2)
        for mutate, code in [('identity', 'RESOURCE_V8_IDENTITY'), ('sequence', 'RESOURCE_V8_PERIODIC_SEQUENCE'),
                             ('cadence', 'RESOURCE_V8_PERIODIC_CADENCE'), ('boundary', 'RESOURCE_V8_SAMPLE_POPULATION')]:
            changed = copy.deepcopy(resource)
            if mutate == 'identity':
                changed['boot_id'] = 'other'
            elif mutate == 'sequence':
                changed['node_metric_observations'][2]['sequence'] = 3
            elif mutate == 'cadence':
                changed['node_metric_observations'][2]['scheduled_elapsed_ns'] += 1
            else:
                changed['node_metric_observations'].pop()
            path.write_bytes((json.dumps(changed) + '\n').encode())
            with self.subTest(mutate=mutate):
                self.expect(code, load.validate_v3_resource, path.parent, bridge, 'public-run')
        path.write_bytes((json.dumps(resource) + '\n').encode())

    def test_v3_census_preserves_all_four_disjoint_populations(self):
        def action(index, enqueue, dequeued, prepared, outcome, native=False):
            receipt_phases = [{'kind': name, 'code': 'VERIFIED'} for name in
                ('strict_receipt_certificates_and_exact_bytes', 'native_receipt_verify_and_encrypted_sync')]
            return {'index': index, 'enqueue_bracket': [index, index + 1, enqueue],
                'dequeued_ns': None if not enqueue else index + 2, 'prepared': {'bytes': 1} if prepared else None,
                'deadline_ns': 100, 'outcome': outcome, 'finished_ns': index + 9,
                'observer_turns': [] if dequeued in (None, 100) else [{'poll': 1}],
                'marks': {'native_recipient_verified': index + 8} if native else {},
                'artifacts': ({name: {'bytes': 1} for name in
                    ('receipt', 'receipt_reserve_certificate', 'receipt_publish_certificate')} if native else {}),
                'phases': receipt_phases if native else []}
        actions = [action(1, False, None, False, 'CLIENT_QUEUE_FULL'),
            action(2, True, None, False, 'LOCAL_REJECTED'),
            action(3, True, 100, True, 'TIMED_OUT'), action(4, True, 50, True, 'PASS', True)]
        observations = {1: {'observation_queue_intent_ns': None,
                'observation_enqueue_bracket': None, 'observation_dequeued_ns': None},
            2: {'observation_queue_intent_ns': None,
                'observation_enqueue_bracket': None, 'observation_dequeued_ns': None},
            3: {'observation_queue_intent_ns': 3,
                'observation_enqueue_bracket': [3, 4, True], 'observation_dequeued_ns': 100},
            4: {'observation_queue_intent_ns': 4,
                'observation_enqueue_bracket': [4, 5, True], 'observation_dequeued_ns': 50}}
        owners = {'opened': {0: 1}, 'applied': {0: [(1, 1)]},
            'closed': {0: {'activated_indices': [4], 'receipts_retained': [4]}}}
        census = {'assigned_indices': [1, 2, 3, 4], 'scheduler_rejected': [1],
            'issuer_terminal_without_task': [2], 'task_received_indices': [3, 4],
            'task_received_late_nonactivated': [3], 'activated_indices': [4],
            'task_received_activated_terminal': [4]}
        reference = {'actions': [{}, *[{'recipient_config': '/private/r-measured.json'} for _ in range(4)]]}
        counts = load.validate_v3_census(census, actions, copy.deepcopy(census),
            {'observations': observations, 'owners': owners}, 'cec', reference)
        self.assertEqual(counts['assigned_indices'], 4)
        self.assertEqual(counts['activated_indices'], 1)
        for name in ('scheduler_rejected', 'issuer_terminal_without_task',
                     'task_received_late_nonactivated', 'task_received_activated_terminal'):
            changed = copy.deepcopy(census); changed[name] = []
            with self.subTest(name=name):
                self.expect('CONCURRENT_ACTION_CENSUS', load.validate_v3_census, changed, actions,
                    changed, {'observations': observations, 'owners': owners}, 'cec', reference)
        changed_observations = copy.deepcopy(observations)
        changed_observations[3]['observation_enqueue_bracket'][2] = False
        self.expect('CONCURRENT_ACTION_CENSUS', load.validate_v3_census, census, actions, census,
            {'observations': changed_observations, 'owners': owners}, 'cec', reference)
        changed_actions = copy.deepcopy(actions); changed_actions[2]['observer_turns'] = [{'poll': 1}]
        self.expect('CONCURRENT_ACTION_CENSUS', load.validate_v3_census, census, changed_actions, census,
            {'observations': observations, 'owners': owners}, 'cec', reference)
        missing_receipt = copy.deepcopy(actions); del missing_receipt[3]['artifacts']['receipt_publish_certificate']
        self.expect('RECIPIENT_OWNER_CENSUS', load.validate_v3_census, census, missing_receipt, census,
            {'observations': observations, 'owners': owners}, 'cec', reference)
        bft_actions = copy.deepcopy(actions)
        bft_actions[3]['marks'] = {}; bft_actions[3]['artifacts'] = {}; bft_actions[3]['phases'] = []
        bft_owners = copy.deepcopy(owners); bft_owners['closed'][0]['receipts_retained'] = []
        load.validate_v3_census(census, bft_actions, census,
            {'observations': observations, 'owners': bft_owners}, 'bft-control', reference)


class FinalAccountingPersistence(Fixtures):
    def fixture(self):
        directory = self.base / 'private-result'
        original = {'schema': 'cec-concurrent-resource-observations-v5', 'process_observations': []}
        path = self.put(directory / 'resources.json', original)
        observed = {'schema': 'PUBLIC_STRUCTURAL_SIZE_FIXTURE', 'complete': True,
                    'direct_children': [{'public_counter': 12345} for _ in range(4)]}
        lab = SimpleNamespace(encoded=load.resource_bytes,
            write_new=lambda path, value: self.put(path, value.decode('ascii')),
            atomic_json=lambda path, value: self.put(path, value))
        return directory, path, original, observed, lab

    def test_augmented_resource_bound_keeps_original_bytes_and_records_failure(self):
        directory, path, original, observed, lab = self.fixture()
        before = path.read_bytes()
        full = lab.encoded({**original, 'lifecycle_task_io': observed})
        result = {'status': 'PASS'}
        with patch.object(load, 'MAX_RESOURCE_JSON', len(full) - 1):
            load.persist_final_accounting(lab, directory, result, observed)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['failure_code'], 'RESOURCE_SNAPSHOT_BOUND')
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(result['unaugmented_resource_sha256'], load.sha(path))
        self.assertEqual(load.read_json(directory / 'result.json'), result)

    def test_exact_augmented_bound_is_allowed_without_changing_counters(self):
        directory, path, original, observed, lab = self.fixture()
        full = lab.encoded({**original, 'lifecycle_task_io': observed})
        result = {'status': 'PASS'}
        with patch.object(load, 'MAX_RESOURCE_JSON', len(full)):
            load.persist_final_accounting(lab, directory, result, observed)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(path.read_bytes(), full)


class BuildFreezes(Fixtures):
    def freezes(self):
        root, support = self.base / 'repo', self.base / 'support'
        source_names = ['scripts/cec-bench-concurrent.py', load.NETWORK_ACCOUNTING_SOURCE,
            load.NETWORK_ROUTING_SOURCE, load.OWNERSHIP_SOURCE, 'crates/cec-wallet/examples/concurrent_load.rs',
            'crates/cec-wallet/examples/end_to_end.rs', 'Cargo.toml', 'crates/cec-wallet/Cargo.toml']
        source_names += ['crates/cec-wallet/examples/concurrent_driver/' + name for name in ['mod.rs', 'records.rs', 'workers.rs', 'plan.schema.json', 'tests.rs']]
        source_names += ['crates/' + name for name in ['cec-wallet/src/lib.rs', 'cec-wallet/src/cli.rs', 'cec-wallet/src/timings.rs',
            'cec-wallet/src/secret_store.rs', 'cec-crypto/src/lib.rs', 'cec-crypto/src/timings.rs', 'cec-ledger/src/lib.rs',
            'cec-core/src/certificate.rs', 'cec-abci/src/genesis.rs', 'cec-abci/src/observer.rs', 'cec-api/src/http.rs']]
        sources = {name: load.sha(self.put('repo/' + name, 'PUBLIC_SOURCE_' + name)) for name in source_names}
        profile = {}
        for name in ['Cargo.lock', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json', 'artifacts/verification-key.bin']:
            value = 'PUBLIC_PROFILE_' + name
            profile[name] = load.sha(self.put('repo/' + name, value))
            self.put('repo/.local/run/profile/' + Path(name).name, value)
        driver = self.put('repo/.local/frozen/driver', 'PUBLIC_NONEXECUTABLE_DRIVER_FIXTURE', 0o700)
        binaries = {}
        for name in ['node', 'wallet', 'generator', 'engine', 'helper', 'engine_guard', 'driver']:
            path = self.put('repo/.local/frozen/lab-' + name, 'PUBLIC_LAB_SOURCE' if name == 'driver' else 'PUBLIC_NONEXECUTABLE_' + name, 0o700)
            binaries[name] = {'path': str(path), 'sha256': load.sha(path)}
            self.put('repo/.local/run/bin/' + name, path.read_text(), 0o700)
        self.put('repo/.local/run/bin/cec-lab-driver.py', 'PUBLIC_LAB_SOURCE')
        evidence = {}
        for label in ['failure-precedence-after-01', 'clippy-02', 'build-02']:
            log = self.put('support/evidence/freeze/' + label + '.log', 'PUBLIC_SUCCESSFUL_COMMAND_FIXTURE')
            path = self.put('support/evidence/freeze/' + label + '.json', {'state': 'TERMINAL', 'exit_code': 0,
                'timed_out': False, 'log_sha256': load.sha(log)})
            evidence[label] = {'sha256': load.sha(path)}
        keys = ['schema', 'recorded_utc', 'state', 'git_head', 'source_review_sha256', 'source_sha256', 'binaries',
            'profile', 'compiler', 'cargo', 'feature_scope', 'build_resources', 'runtime_resource_review', 'results',
            'evidence', 'owned_processes', 'private_scratch_remaining', 'supersedes_for_native_use', 'fix_scope', 'original_source_copy_verified',
            'required_evidence_sha256']
        driver_value = dict.fromkeys(keys)
        driver_value.update(schema='cec-concurrent-load-build-review-v2', state='COMPONENT_PASS_NATIVE_NOT_RUN',
            source_sha256={name: value for name, value in sources.items() if '/examples/' in name},
            binaries={'driver': {'path': str(driver), 'sha256': load.sha(driver)}}, profile={**profile,
                'Cargo.toml': sources['Cargo.toml'], 'crates/cec-wallet/Cargo.toml': sources['crates/cec-wallet/Cargo.toml']},
            results={'pure_tests': {'passed': 24, 'failed': 0}, 'clippy': 'PASS', 'release_link': 'PASS'}, evidence=evidence,
            required_evidence_sha256={str(support / 'evidence/freeze' / (label + '.json')): item['sha256']
                for label, item in evidence.items()})
        network_value = {'schema': 'cec-concurrent-network-freeze-v2', 'guard_candidate_sha256': load.GUARD_CANDIDATE_SHA,
            'state': 'REVIEWED_LOCAL_BUILD', 'binaries': binaries,
            'profile': profile, 'source_sha256': sources, 'build_evidence_sha256': {
                str(support / 'evidence/freeze/build-02.json'): evidence['build-02']['sha256']}}
        driver_path = self.put('support/evidence/freeze/driver.json', driver_value)
        network_path = self.put('support/evidence/freeze/network.json', network_value)
        args = SimpleNamespace(driver=driver, driver_sha256=load.sha(driver), driver_freeze=driver_path,
            driver_freeze_sha256=load.sha(driver_path), network_freeze=network_path, network_freeze_sha256=load.sha(network_path))
        run = SimpleNamespace(path=root / '.local/run', manifest={'binaries': binaries,
            'guarded_engine': {'candidate_lock_sha256': load.GUARD_CANDIDATE_SHA}}, binary=lambda name: str(root / '.local/run/bin' / name))
        return root, support, args, run, network_value

    @contextlib.contextmanager
    def environment(self, root, support):
        with patch.object(load, 'ROOT', root), patch.object(load, 'SUPPORT', support), \
             patch.object(load, '__file__', str(root / 'scripts/cec-bench-concurrent.py')), \
             patch.object(load, 'OWNERSHIP_SHA', load.sha(root / load.OWNERSHIP_SOURCE)), \
             patch.object(load, 'NETWORK_ACCOUNTING_SHA', load.sha(root / load.NETWORK_ACCOUNTING_SOURCE)), \
             patch.object(load, 'NETWORK_ROUTING_SHA', load.sha(root / load.NETWORK_ROUTING_SOURCE)), \
             patch.object(load, 'GUARD_BINARY_SHA', load.sha(root / '.local/run/bin/engine_guard')), \
             patch.object(load, 'LAB_SHA', load.sha(root / '.local/run/bin/cec-lab-driver.py')):
            yield

    def test_actual_source_log_binary_and_profile_maps_bind_trace(self):
        root, support, args, run, _ = self.freezes()
        with self.environment(root, support):
            executable, value = load.load_freezes(args, run)
        self.assertEqual(executable, args.driver)
        self.assertEqual(value['expected_trace_provenance']['executing_binary_sha256'], args.driver_sha256)
        self.assertEqual(len(value['expected_trace_provenance']['embedded_source_sha256']), 17)

    def test_changed_binary_source_profile_log_and_freeze_are_rejected(self):
        root, support, args, run, _ = self.freezes()
        cases = [(args.network_freeze, 'BUILD_FREEZE_CHANGED'), (args.driver, 'DRIVER_BUILD_IDENTITY'),
            (root / '.local/run/bin/node', 'NETWORK_BINARY_BUILD_MISMATCH'),
            (root / 'crates/cec-wallet/src/lib.rs', 'FROZEN_SOURCE_CHANGED'),
            (root / '.local/run/profile/Cargo.lock', 'FROZEN_PROFILE_MISMATCH'),
            (support / 'evidence/freeze/build-02.log', 'BUILD_LOG_CHANGED')]
        with self.environment(root, support):
            for path, code in cases:
                original = path.read_bytes()
                path.write_bytes(original + b'PUBLIC_CHANGED')
                with self.subTest(code=code):
                    self.expect(code, load.load_freezes, args, run)
                path.write_bytes(original)

    def test_unknown_schema_missing_dependency_source_or_profile_reject(self):
        root, support, args, run, original = self.freezes()
        for change, code in [('unknown', 'NETWORK_FREEZE_SCHEMA'), ('source', 'TRACE_SOURCE_FREEZE_MISMATCH'),
                             ('profile', 'NETWORK_PROFILE_FIELDS')]:
            value = copy.deepcopy(original)
            if change == 'unknown':
                value['extra'] = 'PUBLIC'
            elif change == 'source':
                del value['source_sha256']['crates/cec-api/src/http.rs']
            else:
                del value['profile']['Cargo.lock']
            self.put(args.network_freeze.relative_to(self.base), value)
            args.network_freeze_sha256 = load.sha(args.network_freeze)
            with self.environment(root, support), self.subTest(change=change):
                self.expect(code, load.load_freezes, args, run)

    def test_old_freezes_guard_identity_and_missing_current_evidence_refuse(self):
        root, support, args, run, network = self.freezes()
        driver = load.read_json(args.driver_freeze)
        for target, mutate, code in [
                ('driver', lambda value: value.update(schema='cec-concurrent-load-build-review-v1'), 'CORRECTED_DRIVER_BUILD_REQUIRED'),
                ('driver', lambda value: value.pop('required_evidence_sha256'), 'CORRECTED_DRIVER_BUILD_REQUIRED'),
                ('driver', lambda value: value.update(required_evidence_sha256={}), 'BUILD_EVIDENCE_REQUIRED'),
                ('network', lambda value: value.update(schema='cec-concurrent-network-freeze-v1'), 'NETWORK_FREEZE_SCHEMA'),
                ('network', lambda value: value.update(guard_candidate_sha256='0' * 64), 'NETWORK_FREEZE_SCHEMA'),
                ('network', lambda value: value['binaries'].pop('engine_guard'), 'NETWORK_FREEZE_SCHEMA'),
                ('network', lambda value: value['binaries'].pop('driver'), 'NETWORK_FREEZE_SCHEMA')]:
            self.put(args.driver_freeze, driver); self.put(args.network_freeze, network)
            value = copy.deepcopy(driver if target == 'driver' else network); mutate(value)
            self.put(getattr(args, target + '_freeze'), value)
            args.driver_freeze_sha256, args.network_freeze_sha256 = load.sha(args.driver_freeze), load.sha(args.network_freeze)
            with self.environment(root, support), self.subTest(target=target, code=code):
                self.expect(code, load.load_freezes, args, run)
        self.put(args.driver_freeze, driver); self.put(args.network_freeze, network)
        args.driver_freeze_sha256, args.network_freeze_sha256 = load.sha(args.driver_freeze), load.sha(args.network_freeze)
        run.manifest['guarded_engine']['candidate_lock_sha256'] = '0' * 64
        with self.environment(root, support):
            self.expect('NETWORK_SYNC_GUARD_CONTEXT', load.load_freezes, args, run)

    def test_current_driver_evidence_must_be_terminal_success_with_matching_log(self):
        root, support, args, run, _ = self.freezes()
        driver = load.read_json(args.driver_freeze)
        path = support / 'evidence/freeze/current-public-command.json'
        log = self.put(path.with_suffix('.log'), 'PUBLIC_RESULT')
        for changes in [{'state': 'RUNNING'}, {'exit_code': 1}, {'timed_out': True}, {'exit_code': False}]:
            value = {'state': 'TERMINAL', 'exit_code': 0, 'timed_out': False, 'log_sha256': load.sha(log), **changes}
            self.put(path, value)
            driver['required_evidence_sha256'] = {str(path): load.sha(path)}
            self.put(args.driver_freeze, driver); args.driver_freeze_sha256 = load.sha(args.driver_freeze)
            with self.environment(root, support), self.subTest(changes=changes):
                self.expect('BUILD_COMMAND_NOT_PASS', load.load_freezes, args, run)


class DriverReuse(Fixtures):
    """Source-only reuse fixtures: <=20 methods, <=32 variants per method.

    Every source, command record and binary-shaped file contains public fixture
    text. The 0500 files are deliberately not executable formats and are never
    launched. Archive limits are tested with smaller patched caps, not large
    allocations. These cases need no native process, service, wallet or socket.
    """
    OPERATIONAL = {
        'scripts/cec-lab', 'scripts/cec-bench-storage.py',
        'scripts/cec-bench-concurrent.py', 'scripts/cec-concurrent-export.py',
        'crates/cec-lab/tests/concurrent_supervisor.py',
        'crates/cec-lab/tests/concurrent_export.py',
    }

    def reuse_fixture(self):
        root, support, args, run, network = BuildFreezes.freezes(self)
        parent_path = args.driver_freeze
        parent = load.read_json(parent_path)
        sources = {**network['source_sha256'], **parent['profile']}
        schema = 'crates/cec-wallet/examples/concurrent_driver/plan-v2.schema.json'
        sources[schema] = load.sha(self.put(root / schema, 'PUBLIC_V2_PLAN_SCHEMA'))
        for name in self.OPERATIONAL:
            sources[name] = load.sha(self.put(root / name, 'PUBLIC_COMPILED_OPERATIONAL_' + name))
        parent['source_sha256'] = sources
        parent['original_source_copy_verified'] = True
        args.driver.chmod(0o500)
        harness = self.put(root / '.local/frozen/test_harness', 'PUBLIC_NONEXECUTABLE_TEST_HARNESS_FIXTURE', 0o500)
        parent['binaries'] = {name: {'path': str(path), 'sha256': load.sha(path), 'bytes': path.stat().st_size}
            for name, path in [('driver', args.driver), ('test_harness', harness)]}
        archive = args.driver.parent / 'source'
        for name in sources:
            self.put(archive / name, (root / name).read_text(), 0o400)
        self.put(parent_path, parent)
        replacements = {name: load.sha(self.put(root / name, 'PUBLIC_CURRENT_OPERATIONAL_' + name))
            for name in self.OPERATIONAL}
        network['source_sha256'] = {**sources, **replacements}
        # The freshly frozen operational lab and the run copy have the current
        # source bytes; the separately named Rust driver remains unchanged.
        lab_source = (root / 'scripts/cec-lab').read_text()
        for path in [Path(network['binaries']['driver']['path']),
                     run.path / 'bin/driver', run.path / 'bin/cec-lab-driver.py']:
            self.put(path, lab_source, 0o500)
        network['binaries']['driver']['sha256'] = load.sha(root / 'scripts/cec-lab')
        self.put(args.network_freeze, network)
        args.network_freeze_sha256 = load.sha(args.network_freeze)
        log = self.put(support / 'evidence/freeze/operational.log', 'PUBLIC_OPERATIONAL_COMPONENT_PASS')
        command = self.put(support / 'evidence/freeze/operational.json', {
            'state': 'TERMINAL', 'exit_code': 0, 'timed_out': False, 'log_sha256': load.sha(log)})
        descriptor = {'schema': 'cec-concurrent-driver-reuse-v1',
            'state': 'REVIEWED_OPERATIONAL_REUSE_NATIVE_NOT_RUN',
            'compiled_build': {'path': str(parent_path), 'sha256': load.sha(parent_path)},
            'compiled_source_archive': {'path': str(archive)},
            'operational_source_sha256': replacements,
            'required_evidence_sha256': {str(command): load.sha(command)}}
        reuse_path = self.put(support / 'evidence/freeze/reuse.json', descriptor)
        args.driver_freeze, args.driver_freeze_sha256 = reuse_path, load.sha(reuse_path)
        return SimpleNamespace(root=root, support=support, args=args, run=run, network=network,
            parent=parent, parent_path=parent_path, parent_sha256=load.sha(parent_path), archive=archive,
            descriptor=descriptor, reuse_path=reuse_path, replacements=replacements, command=command, log=log)

    @contextlib.contextmanager
    def reuse_environment(self, fixture):
        with BuildFreezes.environment(self, fixture.root, fixture.support), \
             patch.object(load, 'DRIVER_REUSE_PARENT_SHA', fixture.parent_sha256):
            yield

    def save_descriptor(self, fixture, value):
        self.put(fixture.reuse_path, value)
        fixture.args.driver_freeze_sha256 = load.sha(fixture.reuse_path)

    def save_parent(self, fixture, value):
        self.put(fixture.parent_path, value)
        fixture.parent_sha256 = load.sha(fixture.parent_path)
        fixture.descriptor['compiled_build']['sha256'] = fixture.parent_sha256
        self.save_descriptor(fixture, fixture.descriptor)

    def save_network(self, fixture, value):
        self.put(fixture.args.network_freeze, value)
        fixture.args.network_freeze_sha256 = load.sha(fixture.args.network_freeze)

    def test_reuse_returns_original_build_and_only_six_effective_replacements(self):
        fixture = self.reuse_fixture()
        original_parent = fixture.parent_path.read_bytes()
        original_archive = {name: (fixture.archive / name).read_bytes() for name in fixture.parent['source_sha256']}
        with self.reuse_environment(fixture), patch.object(load.subprocess, 'Popen') as popen, \
             patch.object(load.subprocess, 'run') as run:
            original, effective, replacements = load.resolve_driver_freeze(
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
        self.assertEqual(original, fixture.parent)
        self.assertEqual(replacements, fixture.replacements)
        self.assertEqual(effective, {**fixture.parent['source_sha256'], **fixture.replacements})
        self.assertEqual(set(replacements), self.OPERATIONAL)
        self.assertEqual(fixture.parent_path.read_bytes(), original_parent)
        self.assertEqual({name: (fixture.archive / name).read_bytes() for name in original_archive}, original_archive)
        popen.assert_not_called()
        run.assert_not_called()

    def test_reuse_keeps_original_rust_provenance_for_both_plan_versions(self):
        fixture = self.reuse_fixture()
        with self.reuse_environment(fixture):
            for version in ['cec-concurrent-load-plan-v1', 'cec-concurrent-load-plan-v2']:
                with self.subTest(version=version):
                    executable, value = load.load_freezes(fixture.args, fixture.run, version)
                    self.assertEqual(executable, fixture.args.driver)
                    self.assertEqual(value['driver_freeze_sha256'], fixture.args.driver_freeze_sha256)
                    self.assertEqual(value['expected_trace_provenance'],
                        load.expected_provenance(fixture.parent, fixture.network, version))
                    self.assertEqual(value['expected_trace_provenance']['executing_binary_sha256'],
                        fixture.parent['binaries']['driver']['sha256'])

    def test_legacy_resolver_preserves_source_map_and_rejects_current_source_change(self):
        root, support, args, run, _ = BuildFreezes.freezes(self)
        parent = load.read_json(args.driver_freeze)
        with BuildFreezes.environment(self, root, support):
            original, effective, replacements = load.resolve_driver_freeze(args.driver_freeze, args.driver_freeze_sha256)
            self.assertEqual(original, parent)
            self.assertEqual(effective, parent['source_sha256'])
            self.assertEqual(replacements, {})
            self.put(root / 'crates/cec-wallet/examples/concurrent_load.rs', 'PUBLIC_CHANGED_RUST_ENTRY')
            self.expect('FROZEN_SOURCE_CHANGED', load.load_freezes, args, run)

    def test_descriptor_exact_schema_and_hash_are_required(self):
        fixture = self.reuse_fixture()
        cases = [dict(fixture.descriptor, unexpected='PUBLIC_EXTRA'),
            dict(fixture.descriptor, state='PASS'),
            dict(fixture.descriptor, compiled_build=[]),
            dict(fixture.descriptor, compiled_build={**fixture.descriptor['compiled_build'], 'extra': True}),
            dict(fixture.descriptor, compiled_source_archive={**fixture.descriptor['compiled_source_archive'], 'extra': True})]
        missing = copy.deepcopy(fixture.descriptor)
        del missing['required_evidence_sha256']
        cases.append(missing)
        with self.reuse_environment(fixture):
            self.expect('BUILD_FREEZE_CHANGED', load.resolve_driver_freeze, fixture.reuse_path, '0' * 64)
            for index, value in enumerate(cases):
                with self.subTest(index=index):
                    self.save_descriptor(fixture, value)
                    self.expect('DRIVER_REUSE_SCHEMA', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_parent_pin_self_reference_and_descriptor_chains_reject(self):
        fixture = self.reuse_fixture()
        original = fixture.parent_path.read_bytes()
        with self.reuse_environment(fixture):
            fixture.parent_path.write_bytes(original + b' ')
            self.expect('DRIVER_REUSE_PARENT_CHANGED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            fixture.parent_path.write_bytes(original)
            changed = copy.deepcopy(fixture.descriptor)
            changed['compiled_build']['sha256'] = '0' * 64
            self.save_descriptor(fixture, changed)
            self.expect('DRIVER_REUSE_PARENT_CHANGED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            changed['compiled_build']['path'] = str(fixture.reuse_path)
            self.save_descriptor(fixture, changed)
            self.expect('DRIVER_REUSE_PARENT_CHANGED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            nested = self.put(fixture.support / 'evidence/freeze/nested.json', fixture.descriptor)
            changed['compiled_build'] = {'path': str(nested), 'sha256': load.sha(nested)}
            self.save_descriptor(fixture, changed)
            # Pinning a public fixture parent is not permission for another
            # descriptor hop: its schema must still be a real compiled build.
            with patch.object(load, 'DRIVER_REUSE_PARENT_SHA', load.sha(nested)):
                self.expect('CORRECTED_DRIVER_BUILD_REQUIRED', load.resolve_driver_freeze,
                    fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_exact_six_replacements_cannot_include_rust_profile_or_schema(self):
        fixture = self.reuse_fixture()
        cases = []
        for forbidden in ['crates/cec-wallet/examples/concurrent_load.rs', 'Cargo.lock',
                          'crates/cec-wallet/examples/concurrent_driver/plan-v2.schema.json']:
            cases.append({**fixture.replacements, forbidden: fixture.parent['source_sha256'][forbidden]})
        missing = dict(fixture.replacements)
        del missing['scripts/cec-lab']
        cases.extend([missing, []])
        with self.reuse_environment(fixture):
            for index, replacements in enumerate(cases):
                with self.subTest(index=index):
                    self.save_descriptor(fixture, dict(fixture.descriptor, operational_source_sha256=replacements))
                    self.expect('DRIVER_REUSE_REPLACEMENTS', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_each_current_replacement_and_unchanged_rust_must_match(self):
        fixture = self.reuse_fixture()
        names = sorted(self.OPERATIONAL) + ['crates/cec-wallet/examples/concurrent_load.rs']
        with self.reuse_environment(fixture):
            for name in names:
                path = fixture.root / name
                original = path.read_bytes()
                path.write_bytes(original + b'PUBLIC_CURRENT_CHANGE')
                with self.subTest(name=name):
                    self.expect('FROZEN_SOURCE_CHANGED', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)
                path.write_bytes(original)

    def test_archive_and_descriptor_paths_are_canonical_and_derived(self):
        fixture = self.reuse_fixture()
        wrong = fixture.args.driver.parent / 'other-source'
        wrong.mkdir(mode=0o700)
        alias = fixture.args.driver.parent / 'source-alias'
        alias.symlink_to(fixture.archive, target_is_directory=True)
        cases = [(wrong, 'DRIVER_REUSE_ARCHIVE_PATH'), (alias, 'CANONICAL_LOCAL_PATH_REQUIRED'),
                 (fixture.archive / '..' / 'source', 'CANONICAL_LOCAL_PATH_REQUIRED')]
        with self.reuse_environment(fixture):
            for path, code in cases:
                with self.subTest(code=code):
                    self.save_descriptor(fixture, dict(fixture.descriptor, compiled_source_archive={'path': str(path)}))
                    self.expect(code, load.resolve_driver_freeze, fixture.reuse_path, fixture.args.driver_freeze_sha256)
            self.save_descriptor(fixture, fixture.descriptor)
            descriptor_alias = fixture.support / 'evidence/freeze/reuse-alias.json'
            descriptor_alias.symlink_to(fixture.reuse_path)
            self.expect('CANONICAL_LOCAL_PATH_REQUIRED', load.resolve_driver_freeze,
                descriptor_alias, fixture.args.driver_freeze_sha256)

    def test_archive_files_reject_content_mode_hardlink_and_symlink_changes(self):
        fixture = self.reuse_fixture()
        path = fixture.archive / 'crates/cec-wallet/examples/concurrent_load.rs'
        original = path.read_bytes()
        with self.reuse_environment(fixture):
            path.chmod(0o600)
            path.write_bytes(original + b'PUBLIC_ARCHIVE_CHANGE')
            path.chmod(0o400)
            self.expect('DRIVER_REUSE_ARCHIVE_CHANGED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            path.chmod(0o600)
            path.write_bytes(original)
            self.expect('REUSE_IMMUTABLE_FILE_REQUIRED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            path.chmod(0o400)
            linked = fixture.root / '.local/archive-hardlink'
            os.link(path, linked)
            self.expect('REUSE_IMMUTABLE_FILE_REQUIRED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            linked.unlink()
            path.unlink()
            path.symlink_to(fixture.root / 'crates/cec-wallet/examples/concurrent_load.rs')
            self.expect('CANONICAL_LOCAL_PATH_REQUIRED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_archive_directories_remain_owner_only_through_build_root(self):
        fixture = self.reuse_fixture()
        paths = [fixture.archive, fixture.archive / 'crates/cec-wallet', fixture.args.driver.parent]
        with self.reuse_environment(fixture):
            for path in paths:
                path.chmod(0o711)
                with self.subTest(path=path.name):
                    self.expect('DRIVER_REUSE_PRIVATE_DIRECTORY', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)
                path.chmod(0o700)

    def test_missing_archive_and_binary_files_never_resolve(self):
        fixture = self.reuse_fixture()
        targets = [fixture.archive / 'Cargo.lock', Path(fixture.parent['binaries']['test_harness']['path'])]
        with self.reuse_environment(fixture), patch.object(load.subprocess, 'Popen') as popen:
            for path in targets:
                raw, mode = path.read_bytes(), path.stat().st_mode & 0o777
                path.unlink()
                with self.subTest(path=path.name), self.assertRaises(FileNotFoundError):
                    load.resolve_driver_freeze(fixture.reuse_path, fixture.args.driver_freeze_sha256)
                self.put(path, raw.decode('ascii'), mode)
        popen.assert_not_called()

    def test_reuse_binary_shape_and_original_copy_claim_are_strict(self):
        fixture = self.reuse_fixture()
        mutations = [
            (lambda value: value.update(original_source_copy_verified=False), 'DRIVER_REUSE_COMPILED_BUILD'),
            (lambda value: value.update(original_source_copy_verified=1), 'DRIVER_REUSE_COMPILED_BUILD'),
            (lambda value: value['binaries'].pop('test_harness'), 'DRIVER_REUSE_COMPILED_BUILD'),
            (lambda value: value['binaries'].update(extra=value['binaries']['driver']), 'DRIVER_REUSE_COMPILED_BUILD'),
            (lambda value: value['binaries']['driver'].update(extra=True), 'DRIVER_REUSE_BINARY_FIELDS'),
            (lambda value: value['binaries']['test_harness'].update(bytes=True), 'DRIVER_REUSE_BINARY_FIELDS'),
            (lambda value: value['binaries']['driver'].update(bytes=0), 'DRIVER_REUSE_BINARY_FIELDS'),
            (lambda value: value['binaries']['driver'].update(bytes=value['binaries']['driver']['bytes'] + 1),
                'DRIVER_REUSE_BINARY_CHANGED')]
        for index, (mutate, code) in enumerate(mutations):
            value = copy.deepcopy(fixture.parent)
            mutate(value)
            self.save_parent(fixture, value)
            with self.reuse_environment(fixture), self.subTest(index=index):
                self.expect(code, load.resolve_driver_freeze, fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_both_binary_contents_modes_and_link_identity_are_bound(self):
        fixture = self.reuse_fixture()
        with self.reuse_environment(fixture):
            for role, item in fixture.parent['binaries'].items():
                path = Path(item['path'])
                original = path.read_bytes()
                path.chmod(0o600)
                path.write_bytes(original + b'PUBLIC_BINARY_CHANGE')
                path.chmod(0o500)
                with self.subTest(role=role, change='bytes'):
                    self.expect('DRIVER_REUSE_BINARY_CHANGED', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)
                path.chmod(0o600)
                path.write_bytes(original)
                path.chmod(0o700)
                with self.subTest(role=role, change='mode'):
                    self.expect('REUSE_IMMUTABLE_FILE_REQUIRED', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)
                path.chmod(0o500)
                linked = path.with_name(role + '-hardlink')
                os.link(path, linked)
                with self.subTest(role=role, change='hardlink'):
                    self.expect('REUSE_IMMUTABLE_FILE_REQUIRED', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)
                linked.unlink()

    def test_profile_shape_original_source_and_current_bytes_must_agree(self):
        fixture = self.reuse_fixture()
        for field in sorted(fixture.parent['profile']):
            path = fixture.root / field
            original = path.read_bytes()
            path.write_bytes(original + b'PUBLIC_PROFILE_CHANGE')
            with self.reuse_environment(fixture), self.subTest(field=field):
                self.expect('DRIVER_REUSE_PROFILE_CHANGED', load.resolve_driver_freeze,
                    fixture.reuse_path, fixture.args.driver_freeze_sha256)
            path.write_bytes(original)
        for change, code in [('missing', 'DRIVER_REUSE_PROFILE_FIELDS'), ('extra', 'DRIVER_REUSE_PROFILE_FIELDS'),
                             ('source-mismatch', 'DRIVER_REUSE_PROFILE_CHANGED')]:
            value = copy.deepcopy(fixture.parent)
            if change == 'missing':
                del value['profile']['Cargo.lock']
            elif change == 'extra':
                value['profile']['extra'] = PUBLIC_HASH
            else:
                value['profile']['Cargo.lock'] = PUBLIC_HASH
            self.save_parent(fixture, value)
            with self.reuse_environment(fixture), self.subTest(change=change):
                self.expect(code, load.resolve_driver_freeze, fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_parent_source_paths_cannot_change_normalization_or_private_scope(self):
        fixture = self.reuse_fixture()
        for name in ['scripts//public.py', 'scripts/./public.py', '../public.py', '/public.py', '.local/private.py']:
            value = copy.deepcopy(fixture.parent)
            value['source_sha256'][name] = PUBLIC_HASH
            self.save_parent(fixture, value)
            with self.reuse_environment(fixture), self.subTest(name=name):
                self.expect('SOURCE_MAP_PATH', load.resolve_driver_freeze, fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_operational_and_original_command_records_remain_bound(self):
        fixture = self.reuse_fixture()
        with self.reuse_environment(fixture):
            self.save_descriptor(fixture, dict(fixture.descriptor, required_evidence_sha256={}))
            self.expect('BUILD_EVIDENCE_REQUIRED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            self.save_descriptor(fixture, dict(fixture.descriptor,
                required_evidence_sha256={str(fixture.command): '0' * 64}))
            self.expect('BUILD_EVIDENCE_CHANGED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
            original = load.read_json(fixture.command)
            for change in [{'state': 'RUNNING'}, {'exit_code': 1}, {'exit_code': False}, {'timed_out': True}]:
                self.put(fixture.command, {**original, **change})
                self.save_descriptor(fixture, dict(fixture.descriptor,
                    required_evidence_sha256={str(fixture.command): load.sha(fixture.command)}))
                with self.subTest(change=change):
                    self.expect('BUILD_COMMAND_NOT_PASS', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)
            self.put(fixture.command, original)
            self.save_descriptor(fixture, fixture.descriptor)
            for path in [fixture.log, fixture.support / 'evidence/freeze/build-02.log']:
                original_log = path.read_bytes()
                path.write_bytes(original_log + b'PUBLIC_LOG_CHANGE')
                with self.subTest(log=path.name):
                    self.expect('BUILD_LOG_CHANGED', load.resolve_driver_freeze,
                        fixture.reuse_path, fixture.args.driver_freeze_sha256)
                path.write_bytes(original_log)

    def test_exact_archive_byte_limits_and_overflow_use_small_real_files(self):
        fixture = self.reuse_fixture()
        sizes = [(fixture.archive / name).stat().st_size for name in fixture.parent['source_sha256']]
        with self.reuse_environment(fixture), \
             patch.object(load, 'REUSE_SOURCE_FILE_BYTES', max(sizes)), \
             patch.object(load, 'REUSE_SOURCE_TOTAL_BYTES', sum(sizes)):
            load.resolve_driver_freeze(fixture.reuse_path, fixture.args.driver_freeze_sha256)
            with patch.object(load, 'REUSE_SOURCE_FILE_BYTES', max(sizes) - 1):
                self.expect('REUSE_IMMUTABLE_FILE_REQUIRED', load.resolve_driver_freeze,
                    fixture.reuse_path, fixture.args.driver_freeze_sha256)
            with patch.object(load, 'REUSE_SOURCE_TOTAL_BYTES', sum(sizes) - 1):
                self.expect('DRIVER_REUSE_ARCHIVE_BOUND', load.resolve_driver_freeze,
                    fixture.reuse_path, fixture.args.driver_freeze_sha256)

    def test_growth_between_archive_prestat_and_verified_read_cannot_exceed_total(self):
        fixture = self.reuse_fixture()
        name = max(fixture.parent['source_sha256'])  # JSON source maps are sorted.
        path = fixture.archive / name
        original = path.read_text()
        expanded = original + 'PUBLIC_GROWTH'
        # The claimed archived hash is deliberately that of the later content,
        # so an old pre-stat charge alone would incorrectly accept this fixture.
        future = self.put(fixture.root / '.local/public-expanded-source', expanded)
        value = copy.deepcopy(fixture.parent)
        value['source_sha256'][name] = load.sha(future)
        self.save_parent(fixture, value)
        total = sum((fixture.archive / item).stat().st_size for item in fixture.parent['source_sha256'])
        immutable = load.immutable_build_file
        grew = []
        def replace_before_open(candidate, maximum, mode):
            if candidate == path:
                path.chmod(0o600)
                path.write_text(expanded)
                path.chmod(0o400)
                grew.append(True)
            return immutable(candidate, maximum, mode)
        with self.reuse_environment(fixture), patch.object(load, 'REUSE_SOURCE_TOTAL_BYTES', total), \
             patch.object(load, 'immutable_build_file', side_effect=replace_before_open):
            self.expect('REUSE_IMMUTABLE_FILE_REQUIRED', load.resolve_driver_freeze,
                fixture.reuse_path, fixture.args.driver_freeze_sha256)
        self.assertEqual(grew, [True])

    def test_every_network_replacement_is_required_and_must_match_current(self):
        fixture = self.reuse_fixture()
        with self.reuse_environment(fixture):
            for name in sorted(self.OPERATIONAL):
                for change, code in [('missing', 'DRIVER_REUSE_NETWORK_SOURCE_MISMATCH'),
                                     ('changed', 'FROZEN_SOURCE_CHANGED')]:
                    network = copy.deepcopy(fixture.network)
                    if change == 'missing':
                        del network['source_sha256'][name]
                    else:
                        network['source_sha256'][name] = '0' * 64
                    self.save_network(fixture, network)
                    with self.subTest(name=name, change=change):
                        self.expect(code, load.load_freezes, fixture.args, fixture.run)


class TraceAndCleanup(Fixtures):
    def trace(self, censored=False, bounded=None):
        count, spacing_ms, drain_seconds = (12, 5000, 120) if bounded is None else bounded
        version = 'v1' if bounded is None else 'v2'
        start, spacing, drain = 1000, spacing_ms * 1000000, drain_seconds * 1000000000
        stop = start + count * spacing + drain
        finished = stop if bounded is None else stop + 10
        plan = {'schema': 'cec-concurrent-load-plan-' + version,
            'reference_plan_file': str(self.base / 'result/private/reference-plan.json'),
            'kind': 'consensus_only', 'measured_actions': count,
            'arrival_interval_ms': spacing_ms, 'drain_seconds': drain_seconds,
            'artifact_poll_interval_ms': 1000, 'history_poll_interval_ms': 1000,
            'observer_roles': 2, 'retry_rounds': 2}
        wrapper = self.put('result/private/concurrent-plan.json', plan)
        plan_hash = load.sha(wrapper)
        journal = {role: [] for role in ROLES}
        def emit(role, at, event):
            journal[role].append({'role': role, 'sequence': len(journal[role]) + 1, 'recorded_ns': at, 'event': event})
        actions = []
        for index in range(1, count + 1):
            scheduled = start + (index - 1) * spacing
            deadline = min(scheduled + 120000000000, stop)
            done = censored and index == count
            action = {'index': index, 'scheduled_ns': scheduled, 'deadline_ns': deadline,
                'offered_ns': scheduled, 'enqueue_bracket': [scheduled, scheduled + 1, True], 'dequeued_ns': scheduled + 2,
                'command_in_flight': False, 'commands': [], 'direct_http_intents': {}, 'http': {}, 'tx_id_hex': None,
                'prepared': None, 'marks': {}, 'outcome': 'TIMED_OUT' if done else 'PASS',
                'failure_code': None, 'finished_ns': deadline + 1 if done else scheduled + 7,
                'outcome_observations': []}
            emit('scheduler', scheduled, {'event': 'offered', 'index': index, 'scheduled_ns': scheduled})
            emit('scheduler', scheduled + 1, {'event': 'enqueued', 'index': index, 'started_ns': scheduled, 'finished_ns': scheduled + 1, 'accepted': True})
            emit('issuer', scheduled + 2, {'event': 'dequeued', 'index': index})
            http = {'attempt': 0, 'started_ns': scheduled + 3, 'finished_ns': scheduled + 4, 'admitted': True, 'code': None, 'invalid_evidence': False}
            tx = f'{index:064x}'
            emit('issuer', scheduled + 3, {'event': 'http_intent', 'index': index, 'attempt': 0})
            emit('issuer', scheduled + 4, {'event': 'http_finished', 'index': index, 'observation': http})
            emit('issuer', scheduled + 5, {'event': 'prepared', 'index': index, 'tx': tx, 'bytes': 9000, 'sha256': PUBLIC_HASH})
            action.update(tx_id_hex=tx, prepared={'bytes': 9000, 'sha256': PUBLIC_HASH, 'readback_complete_ns': scheduled + 5},
                          http={'0': http}, marks={'admission_reported': scheduled + 4})
            for mark in ['rc_strictly_verified', 'pc_strictly_verified', 'native_recipient_verified', 'final_verified',
                         'checkpoint_inclusion_verified', 'target_notes_spendable']:
                if not done:
                    emit('recipient', scheduled + 6, {'event': 'mark', 'index': index, 'kind': mark, 'at_ns': scheduled + 6})
                    action['marks'][mark] = scheduled + 6
            emit('recipient', action['finished_ns'], {'event': 'outcome', 'index': index,
                'outcome': action['outcome'], 'code': None})
            action['outcome_observations'].append({'role': 'recipient', 'outcome': action['outcome'],
                'code': None, 'recorded_ns': action['finished_ns']})
            actions.append(action)
        for role in ROLES:
            emit(role, finished - 2, {'event': 'complete'})
        deliveries = [{key: value for key, value in record.items() if key != 'event'} |
            {'persisted_ns': record['recorded_ns'] + 1, 'reducer_received_ns': record['recorded_ns'] + 2}
            for values in journal.values() for record in values]
        deliveries.sort(key=lambda value: value['reducer_received_ns'])
        trace = {'schema': 'cec-concurrent-load-trace-' + version, 'state': 'PASS', 'clock': 'single-process-Instant-origin-nanoseconds',
            'run_id': 'public-run', 'run_manifest_sha256': PUBLIC_HASH, 'mode': 'cec', 'kind': 'consensus_only',
            'plan_sha256': plan_hash, 'provenance': {'public_fixture': True}, 'finished_ns': finished,
            'bounds': {'calibration_only': version == 'v1', 'measured_actions': count,
                'spacing_ns': spacing, 'per_action_limit_ns': 120000000000,
                'drain_limit_ns': drain, 'arrival_queue': count, 'observation_queue': count + 1,
                'issuer_census_grace_ns': 0 if bounded is None else 120000000000,
                'issuer_census_deadline_ns': stop + (0 if bounded is None else 120000000000)},
            'history': [], 'role_phases': [],
            'role_sequences': {role: len(values) for role, values in journal.items()}, 'completed_roles': ROLES,
            'role_recorded_ns': {role: values[-1]['recorded_ns'] for role, values in journal.items()},
            'journal_event_count': len(deliveries), 'journal_deliveries': deliveries, 'failures': [],
            'arrival_start_ns': start, 'arrival_window_end_ns': start + count * spacing,
            'global_drain_deadline_ns': stop, 'actions': actions}
        complete = count - int(censored)
        summary = {'schema': 'cec-concurrent-load-summary-' + version, 'state': 'PASS', 'kind': 'consensus_only', 'planned': count,
            'warmup': 1, 'submission_event_census_complete': True, 'offers_recorded': count, 'enqueues_recorded': count,
            'issuer_dequeues_recorded': count, 'known_logical_submissions': count, 'known_http_attempts': count, 'known_retry_attempts': 0,
            'reserved': complete, 'pc_observed': complete, 'final': complete, 'checkpointed': complete, 'spendable': complete,
            'invalid_evidence': 0, 'locally_rejected': 0, 'timed_out': int(censored), 'stalled_poll_limit': 0,
            'known_unresolved_submitted': int(censored)}
        self.put('result/driver/trace.json', trace)
        self.put('result/driver/summary.json', summary)
        for role, records in journal.items():
            self.put('result/driver/' + role + '.jsonl', ''.join(json.dumps(record) + '\n' for record in records))
        args = [self.base / 'result', 'public-run', PUBLIC_HASH, 'cec', 'consensus_only', plan_hash, {'public_fixture': True}]
        return args, trace, summary

    def v3_trace(self):
        args, trace, summary = self.trace(bounded=(3, 100, 2))
        directory = self.base / 'result'
        plan_path = directory / 'private/concurrent-plan.json'
        plan = load.read_json(plan_path, private=True)
        plan.update(schema='cec-concurrent-load-plan-v3', offered_interval_ms=300)
        run_directory = self.base / 'run-directory'
        reference_actions = []
        for index in range(4):
            sender = self.put(f'run-directory/wallet-configs/s{index:02}.json', {'public': True})
            recipient = self.put('run-directory/wallet-configs/' + ('r00.json' if index == 0 else 'r-measured.json'),
                                 {'public': True})
            request = self.put(f'result/private/request-{index}.json', {'address': f'PUBLIC-{index}', 'amount': 40})
            reference_actions.append({'sample': 'warmup' if index == 0 else 'measured',
                'sender_config': str(sender), 'recipient_config': str(recipient), 'request_file': str(request),
                'deadline_seconds': 120, 'depends_on': None})
        reference = {'schema': 'cec-wallet-end-to-end-plan-v3', 'run_directory': str(run_directory),
            'run_id': 'public-run', 'run_manifest_sha256': PUBLIC_HASH,
            'output_directory': str(directory / 'driver'), 'poll_interval_ms': 1000,
            'max_polls_per_action': 120, 'artifact_timeout_ms': 2000, 'max_exact_retries': 2,
            'drain_seconds': 2, 'actions': reference_actions}
        self.put('result/private/reference-plan.json', reference)
        self.put('result/private/concurrent-plan.json', plan)
        plan_hash = load.sha(plan_path)
        provenance = {'executing_binary_sha256': PUBLIC_HASH, 'embedded_source_sha256': {},
            'compiler_and_features': 'public', 'concurrent_module_sha256': PUBLIC_HASH}
        setup = {'schema': 'cec-concurrent-load-setup-v2', 'state': 'PASS',
            'clock': 'single-process-Instant-origin-nanoseconds', 'run_id': 'public-run',
            'run_manifest_sha256': PUBLIC_HASH, 'mode': 'cec',
            'provenance': {key: provenance[key] for key in
                ('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features')},
            'bounds': {'warmup': 1, 'measured': 3, 'setup_is_measured': False}, 'setup_commands': [],
            'recipient_empty_checks': [{'phase': 'before_warmup', 'representative_index': 0},
                {'phase': 'before_warmup', 'representative_index': 1},
                {'phase': 'after_warmup', 'representative_index': 1}],
            'actions': setup_actions(3),
            'summary': None}
        self.put('result/driver/setup/trace.json', setup)
        records = {role: [json.loads(raw) for raw in
            (directory / f'driver/{role}.jsonl').read_text().splitlines()] for role in ROLES}
        for action in trace['actions']:
            at = action['scheduled_ns'] + 5
            records['issuer'].extend([
                {'role': 'issuer', 'sequence': 0, 'recorded_ns': at,
                 'event': {'event': 'observation_queue_intent', 'index': action['index'],
                     'tx_id_hex': action['tx_id_hex']}},
                {'role': 'issuer', 'sequence': 0, 'recorded_ns': at,
                 'event': {'event': 'observation_enqueued', 'index': action['index'],
                     'tx_id_hex': action['tx_id_hex'], 'started_ns': at, 'finished_ns': at,
                     'accepted': True}}])
            records['recipient'].append({'role': 'recipient', 'sequence': 0, 'recorded_ns': at,
                'event': {'event': 'observation_dequeued', 'index': action['index'],
                    'tx_id_hex': action['tx_id_hex']}})
            action.update(observation_queue_intent_ns=at, observation_enqueue_bracket=[at, at, True],
                observation_dequeued_ns=at, observer_turns=[], next_observer_due_ns=None,
                phases=[{'role': 'recipient', 'kind': kind, 'started_ns': at, 'finished_ns': at,
                    'code': 'VERIFIED'} for kind in ('strict_receipt_certificates_and_exact_bytes',
                        'native_receipt_verify_and_encrypted_sync')],
                artifacts={name: {'bytes': 1, 'sha256': PUBLIC_HASH} for name in
                    ('receipt', 'receipt_reserve_certificate', 'receipt_publish_certificate')},
                checkpoint=None)
        records['recipient'].extend([
            {'role': 'recipient', 'sequence': 0, 'recorded_ns': trace['arrival_start_ns'] - 10,
             'event': {'event': 'recipient_owner_opened', 'owner': 0, 'representative_index': 1}},
            {'role': 'recipient', 'sequence': 0, 'recorded_ns': trace['arrival_start_ns'] - 9,
             'event': {'event': 'recipient_snapshot_applied', 'owner': 0, 'height': 1,
                 'verified_ns': trace['arrival_start_ns'] - 20}},
            {'role': 'recipient', 'sequence': 0, 'recorded_ns': trace['finished_ns'] - 3,
             'event': {'event': 'recipient_owner_closed', 'owner': 0,
                 'activated_indices': [1, 2, 3], 'receipts_retained': [1, 2, 3]}}])
        deliveries = []
        for role in ROLES:
            records[role].sort(key=lambda value: value['recorded_ns'])
            for sequence, record in enumerate(records[role], 1):
                record['sequence'] = sequence
                deliveries.append({key: value for key, value in record.items() if key != 'event'} |
                    {'persisted_ns': record['recorded_ns'] + 1,
                     'reducer_received_ns': record['recorded_ns'] + 2})
            self.put(f'result/driver/{role}.jsonl', ''.join(json.dumps(record) + '\n' for record in records[role]))
        deliveries.sort(key=lambda value: value['reducer_received_ns'])
        census = {'assigned_indices': [1, 2, 3], 'scheduler_rejected': [],
            'issuer_terminal_without_task': [], 'task_received_indices': [1, 2, 3],
            'task_received_late_nonactivated': [], 'activated_indices': [1, 2, 3],
            'task_received_activated_terminal': [1, 2, 3]}
        trace.update(schema='cec-concurrent-load-trace-v3', plan_sha256=plan_hash, provenance=provenance,
            journal_deliveries=deliveries, journal_event_count=len(deliveries),
            role_sequences={role: len(records[role]) for role in ROLES},
            role_recorded_ns={role: records[role][-1]['recorded_ns'] for role in ROLES},
            producer_recipient_census=census,
            clock_bridge={'clock_name': 'CLOCK_MONOTONIC', 'boot_id': 'public-boot',
                'time_namespace_inode': 7, 'rust_relative_marker_ns': 100,
                'monotonic_before_ns': 1000, 'monotonic_after_ns': 1002, 'bracket_width_ns': 2})
        trace['bounds'].update(observer_roles=2, issuer_roles=1, arrival_roles=1, reducer_roles=1,
            rayon_threads=2, history_helpers_from_history_role=1, native_helper_go_threads=2,
            whole_descendant_cpu_enforcement='public fixture', max_polls_per_action=120,
            max_history_polls=240, artifact_poll_interval_ms=1000, history_poll_interval_ms=1000,
            max_retained_snapshots=2, event_queue=8, role_journal_max_bytes=4 * 1024**2,
            event_max_bytes=65536, trace_max_bytes=8 * 1024**2, history_max_height=1000,
            history_max_bytes=1024, status_is_finality=False, capacity_or_steady_state_claim=False,
            artifact_timeout_ms=2000, initial_shared_history={'height': 1})
        summary.update(schema='cec-concurrent-load-summary-v3', producer_recipient_census=census)
        resource = {'schema': 'cec-concurrent-resource-observations-v8', 'cgroup_io_mode': 'required',
            'run_id': 'public-run', 'scope': 'public', 'process_observations': [],
            'node_metric_observations': [
                {'elapsed_ns': 10, 'nodes': [], 'sample_finished_elapsed_ns': 20},
                {'elapsed_ns': 30, 'nodes': [], 'sample_finished_elapsed_ns': 40,
                 'sequence': 1, 'scheduled_elapsed_ns': 25},
                {'elapsed_ns': 50, 'nodes': [], 'sample_finished_elapsed_ns': 60}],
            'storage_observations': {}, 'native_storage_observations': {}, 'network_accounting': None,
            'clock_ticks_per_second': 100, 'storage_before': [], 'limitations': [],
            'boot_id': 'public-boot', 'time_namespace_inode': 7, 'monotonic_origin_ns': 500}
        self.put('result/resources.json', resource)
        self.put('result/driver/trace.json', trace)
        self.put('result/driver/summary.json', summary)
        return [directory, 'public-run', PUBLIC_HASH, 'cec', 'consensus_only', plan_hash, provenance]

    def test_v3_trace_binds_plan_setup_census_clock_and_resource_shapes(self):
        args = self.v3_trace()
        result = load.validate_trace(*args)
        self.assertTrue(result['all_measured_complete'])
        self.assertEqual(result['v3']['periodic_samples'], 1)
        self.assertEqual(result['v3']['producer_recipient_counts']['activated_indices'], 3)
        journal = self.base / 'result/driver/issuer.jsonl'
        records = [json.loads(raw) for raw in journal.read_text().splitlines()]
        event = next(record['event'] for record in records if record['event']['event'] == 'observation_enqueued')
        event['tx_id_hex'] = '2' * 64
        journal.write_text(''.join(json.dumps(record) + '\n' for record in records))
        self.expect('OBSERVATION_QUEUE_CENSUS', load.validate_trace, *args)

    def test_v2_observation_events_keep_tx_identity_field_omitted(self):
        _, trace, _ = self.trace(bounded=(3, 100, 2))
        records = [json.loads(raw) for role in ROLES for raw in
            (self.base / f'result/driver/{role}.jsonl').read_text().splitlines()]
        for action in trace['actions']:
            at = action['scheduled_ns'] + 5
            records.extend([
                {'role': 'issuer', 'sequence': 0, 'recorded_ns': at,
                 'event': {'event': 'observation_queue_intent', 'index': action['index']}},
                {'role': 'issuer', 'sequence': 0, 'recorded_ns': at,
                 'event': {'event': 'observation_enqueued', 'index': action['index'],
                     'started_ns': at, 'finished_ns': at, 'accepted': True}},
                {'role': 'recipient', 'sequence': 0, 'recorded_ns': at,
                 'event': {'event': 'observation_dequeued', 'index': action['index']}}])
        records.sort(key=lambda record: record['recorded_ns'])
        load.journal_census(records, trace['actions'], trace['finished_ns'], 'v2')
        changed = copy.deepcopy(records)
        next(record['event'] for record in changed
            if record['event']['event'] == 'observation_queue_intent')['tx_id_hex'] = '1' * 64
        self.expect('OBSERVATION_QUEUE_CENSUS', load.journal_census,
            changed, trace['actions'], trace['finished_ns'], 'v2')

    def test_bounded_schedule_and_censored_census_bind_actual_plan(self):
        args, trace, _ = self.trace(censored=True, bounded=(3, 100, 2))
        result = load.validate_trace(*args)
        self.assertFalse(result['all_measured_complete'])
        self.assertEqual(result['counts']['known_logical_submissions'], 3)
        self.assertEqual(result['counts']['final'], 2)
        self.assertEqual(result['counts']['timed_out'], 1)
        self.assertEqual(trace['arrival_window_end_ns'], 300001000)
        self.assertEqual(trace['global_drain_deadline_ns'], 2300001000)
        self.assertEqual({action['deadline_ns'] for action in trace['actions']}, {2300001000})
        wrapper = self.base / 'result/private/concurrent-plan.json'
        changed = load.read_json(wrapper)
        changed['drain_seconds'] = 3
        self.put(wrapper, changed)
        self.expect('CONCURRENT_PLAN_BINDING', load.validate_trace, *args)

    def test_bounded_trace_cannot_forge_deadline_or_declaration(self):
        args, trace, _ = self.trace(bounded=(3, 100, 2))
        trace['bounds']['measured_actions'] = 12
        self.put('result/driver/trace.json', trace)
        self.expect('TRACE_PLAN_BOUNDS', load.validate_trace, *args)
        args, trace, _ = self.trace(bounded=(3, 100, 2))
        trace['actions'][0]['deadline_ns'] += 1
        self.put('result/driver/trace.json', trace)
        self.expect('ACTION_CENSUS_OR_DEADLINE', load.validate_trace, *args)

    def test_census_grace_is_explicit_and_cannot_redefine_the_observation_window(self):
        for field in ('issuer_census_grace_ns', 'issuer_census_deadline_ns'):
            args, trace, _ = self.trace(censored=True, bounded=(3, 100, 2))
            self.assertEqual(load.validate_trace(*args)['counts']['final'], 2)
            trace['bounds'][field] += 1
            self.put('result/driver/trace.json', trace)
            self.expect('TRACE_CENSUS_BOUND', load.validate_trace, *args)

    def insert_record(self, trace, role, at, event):
        path = self.base / f'result/driver/{role}.jsonl'
        records = [json.loads(raw) for raw in path.read_text().splitlines()]
        records.append({'role': role, 'sequence': 0, 'recorded_ns': at, 'event': event})
        records.sort(key=lambda value: value['recorded_ns'])
        trace['journal_deliveries'] = [v for v in trace['journal_deliveries'] if v['role'] != role]
        for sequence, record in enumerate(records, 1):
            record['sequence'] = sequence
            trace['journal_deliveries'].append({key: value for key, value in record.items() if key != 'event'} |
                {'persisted_ns': record['recorded_ns'] + 1, 'reducer_received_ns': record['recorded_ns'] + 2})
        trace['journal_deliveries'].sort(key=lambda value: value['reducer_received_ns'])
        trace['journal_event_count'] = len(trace['journal_deliveries'])
        trace['role_sequences'][role] = len(records)
        trace['role_recorded_ns'][role] = records[-1]['recorded_ns']
        self.put(f'result/driver/{role}.jsonl', ''.join(json.dumps(record) + '\n' for record in records))
        self.put('result/driver/trace.json', trace)

    def test_raw_failure_cannot_be_erased_by_pass_trace(self):
        for index in [None, 1]:
            args, trace, _ = self.trace()
            self.insert_record(trace, 'recipient', trace['finished_ns'] - 3,
                {'event': 'failed', 'index': index, 'code': 'INVALID_ARTIFACT_EVIDENCE'})
            with self.subTest(index=index):
                self.expect('RAW_FAILURE_IN_PASS_COLLECTION', load.validate_trace, *args)

    def test_raw_outcome_cannot_be_erased_by_pass_trace(self):
        args, trace, _ = self.trace()
        self.insert_record(trace, 'recipient', trace['finished_ns'] - 3,
            {'event': 'outcome', 'index': 1, 'outcome': 'TIMED_OUT', 'code': None})
        self.expect('TRACE_JOURNAL_CENSUS_MISMATCH', load.validate_trace, *args)

    def test_raw_outcome_observations_are_not_optional(self):
        args, trace, _ = self.trace()
        trace['actions'][0]['outcome_observations'] = []
        self.put('result/driver/trace.json', trace)
        self.expect('TRACE_JOURNAL_CENSUS_MISMATCH', load.validate_trace, *args)

    def test_outcomes_follow_reducer_delivery_order_not_role_file_order(self):
        args, trace, _ = self.trace()
        at = trace['finished_ns'] - 3
        self.insert_record(trace, 'issuer', at,
            {'event': 'outcome', 'index': 1, 'outcome': 'TIMED_OUT', 'code': 'PUBLIC_SUBSTANTIVE_FAILURE'})
        action = trace['actions'][0]
        action.update(outcome='TIMED_OUT', failure_code='PUBLIC_SUBSTANTIVE_FAILURE', finished_ns=at)
        action['outcome_observations'].append({'role': 'issuer', 'outcome': 'TIMED_OUT',
            'code': 'PUBLIC_SUBSTANTIVE_FAILURE', 'recorded_ns': at})
        self.put('result/driver/trace.json', trace)
        summary = load.read_json(self.base / 'result/driver/summary.json')
        summary['timed_out'] = 1
        self.put('result/driver/summary.json', summary)
        self.assertFalse(load.validate_trace(*args)['all_measured_complete'])

    def test_delivery_reversal_and_erased_sticky_outcome_are_rejected(self):
        args, trace, _ = self.trace()
        trace['journal_deliveries'][0], trace['journal_deliveries'][1] = trace['journal_deliveries'][1], trace['journal_deliveries'][0]
        self.put('result/driver/trace.json', trace)
        self.expect('JOURNAL_DELIVERY_MISMATCH', load.validate_trace, *args)
        args, trace, _ = self.trace()
        self.insert_record(trace, 'issuer', trace['finished_ns'] - 4,
            {'event': 'outcome', 'index': 1, 'outcome': 'POLL_LIMIT', 'code': 'PUBLIC_SUBSTANTIVE_FAILURE'})
        self.insert_record(trace, 'recipient', trace['finished_ns'] - 3,
            {'event': 'outcome', 'index': 1, 'outcome': 'PASS', 'code': None})
        trace['actions'][0]['outcome_observations'].extend([
            {'role': 'issuer', 'outcome': 'POLL_LIMIT', 'code': 'PUBLIC_SUBSTANTIVE_FAILURE', 'recorded_ns': trace['finished_ns'] - 4},
            {'role': 'recipient', 'outcome': 'PASS', 'code': None, 'recorded_ns': trace['finished_ns'] - 3}])
        trace['actions'][0]['finished_ns'] = trace['finished_ns'] - 3
        self.put('result/driver/trace.json', trace)
        self.expect('TRACE_JOURNAL_CENSUS_MISMATCH', load.validate_trace, *args)

    def test_complete_and_censored_collections_remain_distinct(self):
        args, _, _ = self.trace()
        self.assertTrue(load.validate_trace(*args)['all_measured_complete'])
        args, _, _ = self.trace(censored=True)
        result = load.validate_trace(*args)
        self.assertFalse(result['all_measured_complete'])
        self.assertEqual(result['counts']['timed_out'], 1)
        self.assertEqual(result['counts']['known_unresolved_submitted'], 1)

    def test_partial_duplicate_and_post_completion_journal_records_fail(self):
        args, _, _ = self.trace()
        path = self.base / 'result/driver/scheduler.jsonl'
        original = path.read_bytes()
        path.write_bytes(original[:-1])
        self.expect('PARTIAL_ROLE_RECORD', load.validate_trace, *args)
        path.write_bytes(original + original.splitlines(keepends=True)[0])
        self.expect('ROLE_JOURNAL_ORDER', load.validate_trace, *args)
        lines = original.splitlines(keepends=True)
        path.write_bytes(lines[0] + b''.join(lines))
        self.expect('ROLE_JOURNAL_ORDER', load.validate_trace, *args)

    def test_failed_or_inflight_collection_is_not_promoted(self):
        args, original, summary = self.trace()
        for mutate, code in [('state', 'INCOMPLETE_DRIVER_CENSUS'), ('inflight', 'ACTION_CENSUS_OR_DEADLINE'),
                             ('delivery', 'JOURNAL_DELIVERY_INCOMPLETE'), ('binary', 'TRACE_COMPILED_IDENTITY')]:
            trace = copy.deepcopy(original)
            if mutate == 'state':
                trace['state'] = 'FAIL'
            elif mutate == 'inflight':
                trace['actions'][0]['command_in_flight'] = True
            elif mutate == 'delivery':
                trace['journal_deliveries'].pop()
            else:
                trace['provenance']['public_fixture'] = False
            self.put('result/driver/trace.json', trace)
            with self.subTest(case=mutate):
                self.expect(code, load.validate_trace, *args)

    def test_trace_census_must_match_actual_role_records(self):
        args, trace, _ = self.trace()
        trace['actions'][0]['offered_ns'] += 1
        self.put('result/driver/trace.json', trace)
        self.expect('TRACE_JOURNAL_CENSUS_MISMATCH', load.validate_trace, *args)

    def test_false_pass_or_summary_count_is_rejected(self):
        args, trace, summary = self.trace()
        trace['actions'][0]['marks']['target_notes_spendable'] = trace['actions'][0]['deadline_ns'] + 1
        self.put('result/driver/trace.json', trace)
        self.expect('FALSE_TARGET_PASS', load.validate_trace, *args)
        args, _, summary = self.trace()
        summary['known_http_attempts'] = 0
        self.put('result/driver/summary.json', summary)
        self.expect('SUMMARY_CENSUS_MISMATCH', load.validate_trace, *args)

    def test_child_cleanup_survives_missing_first_identity_and_timeout(self):
        for failure in ['identity', 'timeout', 'evidence']:
            directory = self.base / failure
            (directory / 'private').mkdir(parents=True, mode=0o700)
            executable = self.put(failure + '/nonexecuted-driver', 'PUBLIC_FIXTURE')
            child = SimpleNamespace(pid=888, returncode=None, cec_cleanup={})
            calls, saved = [], {}
            @contextlib.contextmanager
            def owned(*_):
                calls.append('entered')
                try:
                    yield child
                finally:
                    child.returncode = -9
                    child.cec_cleanup = {'live_members_after': [], 'errors': []}
                    calls.append('cleaned')
            common = SimpleNamespace(owned_child=owned, storage_snapshot=lambda _: [], TERMINATION_REQUESTED=None,
                proc_snapshot=lambda _: None if failure == 'identity' else {'start_ticks': 123})
            def save(path, value):
                saved[path.name] = json.loads(value) if isinstance(value, bytes) else value
            def first_save(path, value):
                if failure == 'evidence':
                    raise OSError('PUBLIC_EVIDENCE_FAILURE')
                save(path, value)
            lab = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(), write_new=first_save, atomic_json=save,
                                  LabError=RuntimeError)
            run = SimpleNamespace(processes=lambda: list(range(8)), check_process=lambda _: True, manifest={'run_id': 'public'})
            class Sampler:
                def __init__(self, *args, **kwargs):
                    self.value = {'driver_started_ns': None, 'driver_finished_ns': None}
                    self.clock = {}
                def offset(self):
                    return str((load.DRIVER_SECONDS + 1) * 1000000000)
                def sample(self, phase, **kwargs):
                    return {'elapsed_ns': 0, 'sample_finished_elapsed_ns': 0, 'nodes': []}, False
            class NativeSampler:
                def __init__(self, *args, **kwargs):
                    self.clock = {}
                    self.value = {'samples': []}
                def sample(self, phase, **kwargs):
                    self.value['samples'].append({'finished_ns': '0'})
                    return False
            telemetry = SimpleNamespace(Sampler=Sampler, NativeSampler=NativeSampler, PERIOD_NS=5000000000,
                SWEEP_NS=30000000000, FINAL_GRACE_NS=32000000000, SCOPE='public fixture', NATIVE_SCOPE='public native fixture')
            overdue = (load.DRIVER_SECONDS + 1) * 1000000000
            ticks = iter([0, overdue])
            with patch.object(load.time, 'monotonic_ns', side_effect=lambda: next(ticks, overdue)), \
                 patch.object(load, 'atomic_resource', side_effect=lambda lab, path, value, code: save(path, value)), \
                 patch.object(load, 'load_storage_sampler', return_value=telemetry):
                if failure == 'evidence':
                    with self.assertRaisesRegex(OSError, '^PUBLIC_EVIDENCE_FAILURE$'):
                        load.supervise(common, lab, run, directory, executable, directory / 'plan', 'unused.service', '/unused')
                else:
                    self.expect('DRIVER_IDENTITY_MISSING' if failure == 'identity' else 'WHOLE_DRIVER_TIMEOUT',
                        load.supervise, common, lab, run, directory, executable, directory / 'plan', 'unused.service', '/unused')
            self.assertEqual(calls, ['entered', 'cleaned'])
            self.assertEqual(saved['process.json']['state'], 'TERMINAL')
            self.assertEqual(saved['process.json']['cleanup']['live_members_after'], [])
            self.assertEqual(saved['resources.json']['process_observations'], [])

    def test_stopped_cgroup_and_retained_service_identity(self):
        unit, group, root, leaf, _ = self.kernel()
        before = {'unit': unit, 'relative_path': group, 'invocation_id': 'a' * 32}
        props = {'Id': unit, 'MainPID': '0', 'ActiveState': 'failed', 'LoadState': 'loaded', 'InvocationID': 'a' * 32}
        self.put(leaf.relative_to(self.base) / 'cgroup.procs', '')
        self.put(leaf.relative_to(self.base) / 'cgroup.events', 'populated 0\nfrozen 0')
        self.assertFalse(load.stopped_unit(props, before, cgroups=root)['populated'])
        changed = {**props, 'InvocationID': 'b' * 32}
        self.expect('STOPPED_SERVICE_REPLACED', load.stopped_unit, changed, before, cgroups=root)
        self.put(leaf.relative_to(self.base) / 'cgroup.procs', '777')
        self.expect('CALIBRATION_CGROUP_NOT_EMPTY', load.stopped_unit, props, before, cgroups=root)
        props['MainPID'] = '777'
        self.expect('CALIBRATION_SERVICE_NOT_STOPPED', load.stopped_unit, props, before, cgroups=root)

    def test_reused_pid_and_zombie_are_not_signaled_or_claimed_alive(self):
        proc = self.proc()
        self.assertTrue(load.same_identity_alive(777, 54321, proc=proc))
        self.assertFalse(load.same_identity_alive(777, 54322, proc=proc))
        self.assertFalse(load.same_identity_alive(123, 54321, proc=proc))
        self.proc(state='Z')
        self.assertFalse(load.same_identity_alive(777, 54321, proc=proc))

    def test_failed_experiment_closeout_stays_failed_and_checks_every_identity(self):
        run_path = self.base / 'run'
        directory = run_path / 'evidence/concurrent-public'
        driver_freeze = self.put('support/evidence/driver.json', {'public_driver': True})
        network_freeze = self.put('support/evidence/network.json', {'public_network': True})
        args = SimpleNamespace(run_dir=run_path, name='public', cgroup_io_mode='required', driver_sha256=PUBLIC_HASH,
            driver_freeze=driver_freeze, driver_freeze_sha256=load.sha(driver_freeze),
            network_freeze=network_freeze, network_freeze_sha256=load.sha(network_freeze))
        result = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'FAIL', 'run_id': 'public-run',
            'manifest_sha256': PUBLIC_HASH, 'cgroup_io_mode': 'required', 'failure_code': 'PUBLIC_PRESERVED_FAILURE',
            'lifecycle_task_io': empty_closeout_accounting(),
            'freezes': {key: getattr(args, key) for key in ['driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256']},
            'resource_contract_before': {'unit': 'cec-bench-concurrent-public.service'}}
        self.put('run/evidence/concurrent-public/result.json', result)
        self.put('run/evidence/concurrent-public/process.json', {'state': 'TERMINAL', 'pid': 321, 'start_ticks': 10,
            'exit_code': 1, 'cleanup': {'live_members_after': [], 'errors': []}})
        self.put('run/evidence/concurrent-public/resources.json', {'schema': 'cec-concurrent-resource-observations-v5', 'cgroup_io_mode': 'required',
            'lifecycle_task_io': empty_closeout_accounting(),
            'run_id': 'public-run', 'process_observations': [{'nodes': [{'pid': 123, 'start_ticks': 9}],
                'driver_processes': [{'pid': 322, 'start_ticks': 11}]}]})
        run = SimpleNamespace(path=run_path, manifest_hash=PUBLIC_HASH, manifest={'run_id': 'public-run'},
            processes=lambda: [{'pid': 123, 'start_ticks': 9}])
        saved, checked = {}, []
        lab = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(), write_new=lambda _, data: saved.update(json.loads(data)))
        def alive(pid, tick):
            checked.append((pid, tick))
            return False
        with patch.object(load, 'SUPPORT', self.base / 'support'), \
             patch.object(load, 'load_reviewed_run', return_value=(lab, run)), \
             patch.object(load, 'systemd_properties', return_value={}), \
             patch.object(load, 'stopped_unit', return_value={'populated': False}), \
             patch.object(load, 'same_identity_alive', side_effect=alive), patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(load.verify_stopped(None, args), 0)
            self.assertEqual(set(checked), {(123, 9), (321, 10), (322, 11)})
            self.assertEqual(saved['status'], 'PASS')
            self.assertEqual(saved['supervisor_result_status'], 'FAIL')
            self.assertEqual(load.read_json(directory / 'result.json')['failure_code'], 'PUBLIC_PRESERVED_FAILURE')
            with patch.object(load, 'same_identity_alive', return_value=True):
                self.expect('OWNED_PROCESS_REMAINS', load.verify_stopped, None, args)

    def test_v8_success_resource_is_accepted_by_actual_stopped_closeout(self):
        run_path = self.base / 'v8-run'
        directory = run_path / 'evidence/concurrent-public'
        driver = self.put('support/evidence/v8-driver.json', {'public_driver': True})
        network = self.put('support/evidence/v8-network.json', {'public_network': True})
        args = SimpleNamespace(run_dir=run_path, name='public', cgroup_io_mode='required',
            driver_sha256=PUBLIC_HASH, driver_freeze=driver, driver_freeze_sha256=load.sha(driver),
            network_freeze=network, network_freeze_sha256=load.sha(network))
        lifecycle = {**empty_closeout_accounting(), 'complete': True}
        result = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS', 'run_id': 'public-run',
            'manifest_sha256': PUBLIC_HASH, 'cgroup_io_mode': 'required', 'lifecycle_task_io': lifecycle,
            'freezes': {key: getattr(args, key) for key in
                ['driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256']},
            'resource_contract_before': {'unit': 'cec-bench-concurrent-public.service'}}
        self.put(directory / 'result.json', result)
        self.put(directory / 'process.json', {'state': 'TERMINAL', 'pid': 321, 'start_ticks': 10,
            'exit_code': 0, 'cleanup': {'live_members_after': [], 'errors': []}})
        resource = {'schema': 'cec-concurrent-resource-observations-v8', 'cgroup_io_mode': 'required',
            'run_id': 'public-run', 'scope': 'public stopped-closeout fixture',
            'process_observations': [{'nodes': [{'pid': 123, 'start_ticks': 9}],
                'driver_processes': [{'pid': 322, 'start_ticks': 11}]}],
            'node_metric_observations': [], 'storage_observations': {},
            'native_storage_observations': {}, 'network_accounting': None,
            'clock_ticks_per_second': 100, 'storage_before': [], 'limitations': [],
            'boot_id': 'public-boot', 'time_namespace_inode': 7, 'monotonic_origin_ns': 500,
            'lifecycle_task_io': lifecycle}
        self.put(directory / 'resources.json', resource)
        run = SimpleNamespace(path=run_path, manifest_hash=PUBLIC_HASH, manifest={'run_id': 'public-run'},
            processes=lambda: [{'pid': 123, 'start_ticks': 9}])
        saved, checked = {}, []
        lab = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(),
            write_new=lambda _, raw: saved.update(json.loads(raw)))
        def alive(pid, tick):
            checked.append((pid, tick))
            return False
        with patch.object(load, 'SUPPORT', self.base / 'support'), \
             patch.object(load, 'load_reviewed_run', return_value=(lab, run)), \
             patch.object(load, 'systemd_properties', return_value={}), \
             patch.object(load, 'stopped_unit', return_value={'populated': False}), \
             patch.object(load, 'same_identity_alive', side_effect=alive), \
             patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(load.verify_stopped(None, args), 0)
        self.assertEqual(set(checked), {(123, 9), (321, 10), (322, 11)})
        self.assertEqual(saved['supervisor_result_status'], 'PASS')
        self.assertTrue(saved['lifecycle_accounting_complete'])
        self.assertEqual(saved['resource_accounting_disposition'], 'MATCHING_LIFECYCLE_ACCOUNTING')

    def test_overflow_preserved_resource_has_failed_only_digest_bound_closeout(self):
        run_path = self.base / 'overflow-run'
        directory = run_path / 'evidence/concurrent-public'
        driver = self.put('support/evidence/overflow-driver.json', {})
        network = self.put('support/evidence/overflow-network.json', {})
        args = SimpleNamespace(run_dir=run_path, name='public', cgroup_io_mode='required', driver_sha256=PUBLIC_HASH,
            driver_freeze=driver, driver_freeze_sha256=load.sha(driver),
            network_freeze=network, network_freeze_sha256=load.sha(network))
        resource_path = self.put(directory / 'resources.json', {'schema': 'cec-concurrent-resource-observations-v5',
            'cgroup_io_mode': 'required', 'run_id': 'public-run', 'process_observations': []})
        result = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'FAIL', 'run_id': 'public-run',
            'manifest_sha256': PUBLIC_HASH, 'cgroup_io_mode': 'required', 'failure_code': 'RESOURCE_SNAPSHOT_BOUND',
            'resource_accounting_failure_code': 'RESOURCE_SNAPSHOT_BOUND',
            'unaugmented_resource_sha256': load.sha(resource_path), 'lifecycle_task_io': empty_closeout_accounting(),
            'freezes': {key: getattr(args, key) for key in ['driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256']},
            'resource_contract_before': {'unit': 'cec-bench-concurrent-public.service'}}
        self.put(directory / 'result.json', result)
        run = SimpleNamespace(path=run_path, manifest_hash=PUBLIC_HASH, manifest={'run_id': 'public-run'}, processes=lambda: [])
        saved = {}
        lab = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(), write_new=lambda _, raw: saved.update(json.loads(raw)))
        with patch.object(load, 'SUPPORT', self.base / 'support'), patch.object(load, 'load_reviewed_run', return_value=(lab, run)), \
             patch.object(load, 'systemd_properties', return_value={}), patch.object(load, 'stopped_unit', return_value={'populated': False}), \
             patch.object(load, 'same_identity_alive', return_value=False), patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(load.verify_stopped(None, args), 0)
            self.assertEqual(saved['supervisor_result_status'], 'FAIL')
            self.assertEqual(saved['resource_accounting_disposition'], 'PRESERVED_UNAUGMENTED_AFTER_BOUND_FAILURE')
            self.assertEqual(load.sha(resource_path), result['unaugmented_resource_sha256'])
            self.assertEqual(load.read_json(directory / 'result.json')['failure_code'], 'RESOURCE_SNAPSHOT_BOUND')
            resource_path.write_bytes(resource_path.read_bytes() + b' ')
            self.expect('RESOURCE_ACCOUNTING_CLOSEOUT_MISMATCH', load.verify_stopped, None, args)

    def test_reaped_missing_start_identity_has_explicit_failed_run_closeout(self):
        run_path = self.base / 'run'
        directory = run_path / 'evidence/concurrent-public'
        driver = self.put('support/evidence/driver.json', {'public_driver': True})
        network = self.put('support/evidence/network.json', {'public_network': True})
        args = SimpleNamespace(run_dir=run_path, name='public', cgroup_io_mode='required', driver_sha256=PUBLIC_HASH,
            driver_freeze=driver, driver_freeze_sha256=load.sha(driver),
            network_freeze=network, network_freeze_sha256=load.sha(network))
        row = {'pid': 123, 'start_ticks': None, 'kind': 'node',
            'terminal': 'OWNED_CHILD_REAPED', 'exit_code': -9}
        result = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'FAIL', 'run_id': 'public-run',
            'manifest_sha256': PUBLIC_HASH, 'cgroup_io_mode': 'required', 'failure_code': 'PUBLIC_FIRST_IDENTITY_FAILURE',
            'lifecycle_task_io': empty_closeout_accounting(),
            'freezes': {key: getattr(args, key) for key in ['driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256']},
            'resource_contract_before': {'unit': 'cec-bench-concurrent-public.service'}, 'owned_network_children': [row]}
        path = self.put('run/evidence/concurrent-public/result.json', result)
        run = SimpleNamespace(path=run_path, manifest_hash=PUBLIC_HASH, manifest={'run_id': 'public-run'},
            processes=lambda: [copy.deepcopy(row)])
        saved = {}
        lab = SimpleNamespace(encoded=lambda value: json.dumps(value).encode(), write_new=lambda _, raw: saved.update(json.loads(raw)))
        with patch.object(load, 'SUPPORT', self.base / 'support'), \
             patch.object(load, 'load_reviewed_run', return_value=(lab, run)), \
             patch.object(load, 'systemd_properties', return_value={}), \
             patch.object(load, 'stopped_unit', return_value={'populated': False}), \
             patch.object(load, 'same_identity_alive') as alive, patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(load.verify_stopped(None, args), 0)
            self.assertEqual(saved['identities_checked'], 0)
            self.assertEqual(saved['reaped_without_start_identity'], [{'pid': 123, 'kind': 'node', 'exit_code': -9,
                'disposition': 'REAPED_DIRECT_CHILD_AND_EMPTY_OWNED_CGROUP_NO_PID_IDENTITY_CLAIM'}])
            self.assertEqual(saved['supervisor_result_status'], 'FAIL')
            self.assertEqual(load.read_json(path)['failure_code'], 'PUBLIC_FIRST_IDENTITY_FAILURE')
            alive.assert_not_called()
            with patch.object(run, 'processes', return_value=[]):
                self.assertEqual(load.verify_stopped(None, args), 0)
                self.assertEqual(len(saved['reaped_without_start_identity']), 1)
                alive.assert_not_called()
            for mutation in ['missing_handle', 'missing_exit', 'wrong_exit', 'not_terminal', 'successful_run']:
                value = copy.deepcopy(result)
                if mutation == 'missing_handle':
                    value['owned_network_children'] = []
                elif mutation == 'missing_exit':
                    value['owned_network_children'][0]['exit_code'] = None
                elif mutation == 'wrong_exit':
                    value['owned_network_children'][0]['exit_code'] = -15
                elif mutation == 'not_terminal':
                    value['owned_network_children'][0]['terminal'] = None
                else:
                    value['status'] = 'PASS'
                self.put(path, value)
                with self.subTest(mutation=mutation):
                    self.expect('MISSING_START_IDENTITY_OWNERSHIP_UNCONFIRMED', load.verify_stopped, None, args)
                alive.assert_not_called()
            value = copy.deepcopy(result)
            value['owned_network_children'][0]['start_ticks'] = '456'
            self.put(path, value)
            with patch.object(run, 'processes', return_value=[]), patch.object(load, 'same_identity_alive', return_value=False) as known:
                self.assertEqual(load.verify_stopped(None, args), 0)
                self.assertEqual(saved['identities_checked'], 1)
                self.assertEqual(saved['reaped_without_start_identity'], [])
                known.assert_called_once_with(123, 456)
                known.return_value = True
                self.expect('OWNED_PROCESS_REMAINS', load.verify_stopped, None, args)


class LifecycleIO(Fixtures):
    WRITER = """import os, signal, sys
signal.alarm(8)
fd = os.open(sys.argv[1], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
try:
    for _ in range(16):
        assert os.write(fd, b'P' * 65536) == 65536
    os.fsync(fd)
finally:
    os.close(fd)
"""

    @contextlib.contextmanager
    def accounting(self):
        original = subprocess.Popen
        with load.LifecycleAccounting() as collector:
            try:
                yield collector
            finally:
                for row in collector.rows:
                    child = collector.handles[row['index']]
                    if row['terminal'] == 'LIVE' and child.poll() is None:
                        child.kill()
                        child.wait(timeout=10)
                deadline = time.monotonic() + 10
                while load.direct_children() and time.monotonic() < deadline:
                    collector.inspect_adopted()
                    time.sleep(.01)
        self.assertIs(subprocess.Popen, original)
        self.assertEqual(load.subreaper(), 0)
        self.assertEqual(load.direct_children(), set())

    def child(self, program, *args):
        return subprocess.Popen([sys.executable, '-B', '-c', program, *map(str, args)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_real_fsynced_writer_terminal_poll_and_wait_are_counted_once(self):
        with self.accounting() as collector:
            child = self.child(self.WRITER, self.base / 'writer')
            collector.tag(child, 'node', 0)
            self.assertEqual(child.wait(timeout=10), 0)
            self.assertEqual(child.poll(), 0)
            self.assertEqual(child.wait(timeout=1), 0)
            result = collector.finish()
        self.assertTrue(result['complete'], result['reason_codes'])
        self.assertEqual(len(result['direct_children']), 1)
        row = result['direct_children'][0]
        self.assertEqual(row['terminal'], 'WAIT4_REAPED')
        if row['io_at_exit'] is None:
            self.assertEqual(row['io_at_exit_unavailable_reason'], 'TERMINAL_PROC_IO_PERMISSION_DENIED')
        else:
            self.assertGreaterEqual(row['io_at_exit']['write_bytes'], 16 * 65536)
        self.assertGreaterEqual(row['rusage']['output_512b_units'] * 512, 16 * 65536)
        for key in load.USAGE_NAMES:
            delta = result['accounted_deltas']['children'][key] - result['wait4_sum'][key]
            self.assertIn(delta, [0, 1] if key.endswith('cpu_usec') else [0])
        self.assertGreaterEqual(result['whole_execution_io']['write_bytes'], 16 * 65536)
        self.project_actual(result)

    def project_actual(self, value):
        spec = importlib.util.spec_from_file_location('cec_actual_wait4_projection', ROOT / 'scripts/cec-concurrent-export.py')
        exporter = importlib.util.module_from_spec(spec); spec.loader.exec_module(exporter)
        projected = exporter.lifecycle_projection(value)
        self.assertEqual(projected, value)

    def test_real_pinned_time_wrapper_preserves_waited_writer_branch(self):
        with self.accounting() as collector:
            child = subprocess.Popen(['/usr/bin/time', '-v', '-o', str(self.base / 'time.txt'),
                sys.executable, '-B', '-c', self.WRITER, str(self.base / 'wrapped-writer')],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            collector.tag(child, 'driver')
            self.assertEqual(child.wait(timeout=12), 0)
            result = collector.finish()
        self.assertTrue(result['complete'], result['reason_codes'])
        self.assertEqual(len(result['direct_children']), 1)
        self.assertGreaterEqual(result['direct_children'][0]['rusage']['output_512b_units'] * 512, 16 * 65536)
        self.project_actual(result)

    def test_waited_grandchild_and_two_branches_do_not_double_count(self):
        program = "import signal, subprocess, sys; signal.alarm(12); subprocess.run([sys.executable, '-B', '-c', sys.argv[1], sys.argv[2]], check=True, timeout=9)"
        with self.accounting() as collector:
            first = self.child(program, self.WRITER, self.base / 'grandchild')
            second = self.child(self.WRITER, self.base / 'direct')
            collector.tag(first, 'driver')
            self.assertEqual(first.wait(timeout=15), 0)
            self.assertEqual(second.wait(timeout=10), 0)
            result = collector.finish()
        self.assertTrue(result['complete'], result['reason_codes'])
        self.assertEqual(len(result['direct_children']), 2)
        self.assertEqual(result['adopted_children'], [])
        for field in ('input_512b_units', 'output_512b_units'):
            expected = sum(row['rusage'][field] for row in result['direct_children'])
            self.assertEqual(result['accounted_deltas']['children'][field], expected)
            self.assertEqual(result['whole_execution_rusage'][field], result['accounted_deltas']['self'][field] + expected)
        # The parent already includes the waited grandchild; there is no third
        # row to add to either whole-execution total.
        self.assertGreaterEqual(result['direct_children'][0]['rusage']['output_512b_units'] * 512, 16 * 65536)
        self.assertGreaterEqual(result['whole_execution_io']['write_bytes'], 2 * 16 * 65536)

    def test_nonzero_and_signaled_owned_exits_preserve_status_and_usage(self):
        with self.accounting() as collector:
            failed = self.child('raise SystemExit(7)')
            self.assertEqual(failed.wait(timeout=10), 7)
            signaled = self.child('import os, signal; os.kill(os.getpid(), signal.SIGTERM)')
            self.assertEqual(signaled.wait(timeout=10), -signal.SIGTERM)
            result = collector.finish()
        self.assertTrue(result['complete'], result['reason_codes'])
        self.assertEqual([row['exit_code'] for row in result['direct_children']], [7, -signal.SIGTERM])
        self.assertTrue(all(row['rusage'] is not None for row in result['direct_children']))

    def test_unwaited_orphan_is_reaped_but_never_complete_or_zero(self):
        program = """import os, signal, sys, time
signal.alarm(8)
if os.fork():
    os._exit(0)
time.sleep(.1)
program, sys.argv = sys.argv[1], ['writer', sys.argv[2]]
exec(program)
"""
        with self.accounting() as collector:
            parent = self.child(program, self.WRITER, self.base / 'orphan')
            self.assertEqual(parent.wait(timeout=10), 0)
            deadline = time.monotonic() + 10
            while load.direct_children() and time.monotonic() < deadline:
                collector.inspect_adopted(); time.sleep(.01)
            result = collector.finish()
        self.assertFalse(result['complete'])
        self.assertIn('ACCOUNTING_UNKNOWN_ADOPTED_CHILD', result['reason_codes'])
        self.assertEqual(len(result['adopted_children']), 1)
        self.assertEqual(result['adopted_children'][0]['terminal'], 'WAIT4_REAPED')
        self.assertGreater(result['adopted_children'][0]['rusage']['output_512b_units'], 0)
        self.assertEqual(result['remaining_direct_children'], [])
        self.assertIsNone(result['whole_execution_io'])
        self.assertIsNone(result['whole_execution_rusage'])
        self.project_actual(result)

    def test_first_identity_failure_keeps_owned_handle_and_terminal_usage(self):
        with self.accounting() as collector:
            with patch.object(load, 'child_identity', side_effect=OSError('PUBLIC_FIRST_IDENTITY_READ')):
                child = self.child('pass')
            self.assertEqual(child.wait(timeout=10), 0)
            result = collector.finish()
        self.assertFalse(result['complete'])
        self.assertEqual(result['direct_children'][0]['terminal'], 'WAIT4_REAPED')
        self.assertIsNotNone(result['direct_children'][0]['rusage'])
        self.assertIsNone(result['direct_children'][0]['start_ticks'])
        self.assertIsNone(result['whole_execution_io'])

    def test_external_reap_never_becomes_fabricated_popen_success(self):
        with self.accounting() as collector:
            child = self.child('raise SystemExit(7)')
            # Deliberate competing reaper, confined to this exact test child.
            pid, _ = os.waitpid(child.pid, 0)
            self.assertEqual(pid, child.pid)
            self.expect('ACCOUNTING_CHILD_REAP_MISSING', child.poll)
            self.assertIsNone(child.returncode)
            result = collector.finish()
        self.assertFalse(result['complete'])
        self.assertEqual(result['direct_children'][0]['terminal'], 'MISSING_WAIT')
        self.assertIsNone(result['direct_children'][0]['rusage'])
        self.assertIsNone(result['whole_execution_rusage'])

    def test_missing_final_snapshot_retains_rows_and_null_interval(self):
        with self.accounting() as collector:
            child = self.child('pass'); self.assertEqual(child.wait(timeout=10), 0)
            with patch.object(load, 'accounting_snapshot', side_effect=OSError('PUBLIC_FINAL_COUNTER_FAILURE')):
                result = collector.finish()
        self.assertFalse(result['complete'])
        self.assertIsNone(result['after'])
        self.assertTrue(all(value is None for value in result['accounted_deltas'].values()))
        self.assertEqual(result['direct_children'][0]['terminal'], 'WAIT4_REAPED')
        self.assertIsNone(result['whole_execution_io'])

    def test_exec_failure_and_unobserved_counter_change_fail_coverage(self):
        with self.accounting() as collector:
            with self.assertRaises(FileNotFoundError):
                subprocess.Popen([str(self.base / 'does-not-exist')])
            result = collector.finish()
        self.assertFalse(result['complete'])
        self.assertIn('ACCOUNTING_SPAWN_FAILURE_UNOBSERVED', result['reason_codes'])
        with self.accounting() as collector:
            after = load.accounting_snapshot()
            after['children']['output_512b_units'] += 1
            with patch.object(load, 'accounting_snapshot', return_value=after):
                result = collector.finish()
        self.assertFalse(result['complete'])
        self.assertIn('ACCOUNTING_WAIT_TOTAL_MISMATCH', result['reason_codes'])

    def test_existing_children_subreaper_or_changed_reaper_version_refuse(self):
        child = self.child('import signal, time; signal.alarm(8); time.sleep(7)')
        try:
            self.expect('ACCOUNTING_FRESH_WAIT_CONTEXT', load.LifecycleAccounting().__enter__)
            self.assertEqual(load.subreaper(), 0)
        finally:
            child.kill(); child.wait(timeout=10)
        with self.accounting():
            self.expect('ACCOUNTING_PREEXISTING_SUBREAPER', load.LifecycleAccounting().__enter__)
        with patch.object(load, 'SUBPROCESS_SHA', '0' * 64):
            self.expect('ACCOUNTING_PYTHON_REAPER_VERSION', load.LifecycleAccounting().__enter__)
        with patch.object(load.signal, 'getsignal', return_value=signal.SIG_IGN):
            self.expect('ACCOUNTING_FRESH_WAIT_CONTEXT', load.LifecycleAccounting().__enter__)
        self.assertEqual(load.subreaper(), 0)

    def test_empty_or_missing_primary_scope_never_claims_benchmark_coverage(self):
        with self.accounting() as collector:
            collector.require_primary_roles()
            result = collector.finish()
        self.assertFalse(result['complete'])
        self.assertIn('ACCOUNTING_PRIMARY_ROLE_CENSUS_INCOMPLETE', result['reason_codes'])
        self.assertIsNone(result['whole_execution_io'])

    def test_readonly_closeout_checks_accounted_helpers_and_refuses_false_complete(self):
        value = {'schema': 'cec-lifecycle-task-io-v1', 'complete': True,
            'direct_children': [{'pid': 800, 'start_ticks': 1000}], 'adopted_children': []}
        identities, unknown = load.accounting_closeout_identities(value, 'PASS')
        self.assertEqual(identities, {(800, 1000)})
        self.assertEqual(unknown, [])
        value['complete'] = False
        self.expect('CLOSEOUT_LIFECYCLE_ACCOUNTING_REQUIRED', load.accounting_closeout_identities, value, 'PASS')
        row = {'pid': 801, 'start_ticks': None, 'terminal': 'WAIT4_REAPED', 'exit_code': 7}
        value['direct_children'].append(row)
        identities, unknown = load.accounting_closeout_identities(value, 'FAIL')
        self.assertEqual(identities, {(800, 1000)})
        self.assertEqual(unknown[0]['pid'], 801)
        row['terminal'] = 'LIVE'
        self.expect('CLOSEOUT_ACCOUNTING_IDENTITY_UNCONFIRMED', load.accounting_closeout_identities, value, 'FAIL')


class OwnershipLease(Fixtures):
    def test_persisted_initializer_resources_reach_generic_runtime_guard(self):
        common_spec = importlib.util.spec_from_file_location('resource_guard_common', ROOT / 'scripts/cec-bench-closed-loop.py')
        common = importlib.util.module_from_spec(common_spec)
        common_spec.loader.exec_module(common)
        inputs = ROOT / 'scripts/qualification/native-validation/inputs'
        cases = [('w08', 3, True), ('w08', 1, False), ('ordinary', 1, True), ('ordinary', 3, False)]
        for selected, collectors, accepted in cases:
            with self.subTest(selected=selected, collectors=collectors):
                initializer = json.loads((inputs / ('w08-initializer-plan.json'
                    if selected == 'w08' else 'cec-initializer-plan.json')).read_text())
                initializer['local']['collector_workers'] = collectors
                manifest = self.put('guard-manifest.json', {'resources': initializer['local'],
                    'mode': 'cec', 'validators': [{}]*4, 'guarded_engine': {'public_fixture': True}})
                selected_workload = (json.loads((ROOT / 'crates/cec-lab/tests/w08_workload.json').read_text())
                    if selected == 'w08' else workload())
                workload_path = self.put('guard-workload.json', selected_workload)
                stop = Mock(side_effect=load.Failure('PUBLIC_RESOURCE_GUARD_PASSED'))
                run = SimpleNamespace(manifest=json.loads(manifest.read_text()),
                    lock=lambda: contextlib.nullcontext(), begin_ownership=stop)
                args = SimpleNamespace(name='public-resource-guard', cgroup_io_mode='required',
                    run_dir=self.base, workload=workload_path)
                with patch.object(load, 'topology', return_value={}), \
                     patch.object(load, 'host_ram_headroom', return_value={}), \
                     patch.object(load, 'resource_contract', return_value={'relative_path': '/public.service'}), \
                     patch.object(load.os, 'sched_setaffinity'), patch.object(load.os, 'sched_getaffinity', return_value=load.DRIVER_CPUS), \
                     patch.object(load, 'canonical', side_effect=lambda path, *_: path), \
                     patch.object(load, 'load_reviewed_run', return_value=(None, None)), \
                     patch.object(load, 'load_ownership', return_value=None), patch.object(load, 'owned_run', return_value=run), \
                     patch.object(load, 'load_freezes', return_value=(None, None)):
                    self.expect('PUBLIC_RESOURCE_GUARD_PASSED' if accepted else 'PREDECLARED_GUARDED_N4_REQUIRED',
                        load.execute, common, args, SimpleNamespace())
                self.assertEqual(stop.call_count, int(accepted))

    def fixture(self):
        self.put('run/operation.lock', '')
        (self.base / 'run/logs').mkdir(mode=0o700, exist_ok=True)
        class LabError(Exception):
            pass
        class BaseRun:
            def __init__(self, path):
                self.path, self.stored, self.lock_events = path, [], []
                self.manifest = {'run_id': 'public-fixture', 'resources': {'engine_workers': 1, 'node_proof_threads': 1}}
            @contextlib.contextmanager
            def lock(self, exclusive=True):
                with (self.path / 'operation.lock').open('rb') as stream:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.lock_events.append('acquired')
                    try:
                        yield
                    finally:
                        self.lock_events.append('released')
            def processes(self):
                return copy.deepcopy(self.stored)
            def save_processes(self, rows):
                self.stored = copy.deepcopy(rows)
            def check_process(self, row):
                return not row.get('terminal')
            def require_reference_signing(self):
                pass
            def launch_arguments(self, operator, kind):
                return ['/public-synthetic-never-executed', kind, operator['operator_id']]
            def latest(self, rows, operator, kind):
                return next((row for row in reversed(rows) if row['operator'] == operator and row['kind'] == kind), None)
            def guard_stopped(self, record):
                record['public_guard_observed'] = True
        lab = SimpleNamespace(Run=BaseRun, LabError=LabError)
        with patch.dict(os.environ):
            owner = load.load_ownership()
        run = load.owned_run(lab, self.base / 'run', owner)
        return run, lab, owner

    def child(self, run, pid=777, kind='node'):
        class Child:
            def __init__(self, pid):
                self.pid, self.returncode, self.kills, self.waits = pid, None, 0, []
            def poll(self):
                return self.returncode
            def wait(self, timeout):
                self.waits.append(timeout)
                if self.returncode is None:
                    self.returncode = 0
                return self.returncode
            def kill(self):
                self.kills += 1
                self.returncode = -9
        process = Child(pid)
        record = {'operator': 'public-' + str(pid), 'kind': kind, 'pid': pid, 'start_ticks': '123',
            'boot_id': 'PUBLIC_BOOT', 'executable': '/public-synthetic-never-executed',
            'argv': ['/public-synthetic-never-executed', kind], 'terminal': None}
        if run.owned is not None:
            run.owned.children.append((process, record))
            run.owned.records.append(record)
            run._identities.append(load.process_identity(record))
            run.save_processes(run.owned.records)
        return process, record

    def competing_lock(self, run, blocked):
        with (run.path / 'operation.lock').open('rb') as stream:
            if blocked:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_one_actual_operation_lock_spans_nested_lifecycle_and_cleanup(self):
        run, _, _ = self.fixture()
        self.expect('OWNERSHIP_LEASE_REQUIRED', run.begin_ownership, '/public.service')
        with run.lock():
            run.begin_ownership('/public.service')
            for stage in ['prepare', 'start', 'supervise', 'verify', 'stop']:
                with self.subTest(stage=stage), run.lock():
                    self.competing_lock(run, True)
                    self.assertEqual(run.lock_events, ['acquired'])
                    self.assertEqual(run._lease_depth, 2)
            with patch.object(load.threading, 'get_ident', return_value=-1):
                with self.assertRaisesRegex(load.Failure, '^OWNERSHIP_CROSS_THREAD_LEASE$'), run.lock():
                    self.fail('PUBLIC_CROSS_THREAD_LEASE_ACCEPTED')
            self.assertEqual(run.stop()['process_records'], 0)
            self.competing_lock(run, True)
        self.assertEqual(run.lock_events, ['acquired', 'released'])
        self.competing_lock(run, False)

    def test_main_holds_same_real_lease_through_success_or_failure_cleanup(self):
        for fail_prepare in [False, True]:
            run, lab, owner = self.fixture()
            run.manifest.update(mode='cec', validators=[{}] * 4, guarded_engine={'public_fixture': True})
            run.manifest['resources']['max_pending'] = 4
            run.manifest_hash = PUBLIC_HASH
            generated = self.put(run.path / 'generated-public.json', {'schema': 'public-fixture'})
            run.manifest['immutable_files_sha256'] = {'generated-public.json': load.sha(generated)}
            private_workload = self.put('workload.json', workload())
            lab.new_directory = lambda path: path.mkdir(parents=True, mode=0o700)
            lab.encoded = lambda value: json.dumps(value).encode()
            lab.write_new = lambda path, raw: self.put(path, raw.decode())
            lab.atomic_json = lambda path, value: self.put(path, value)
            stages = []
            def stage(name):
                self.competing_lock(run, True)
                self.assertEqual(run.lock_events, ['acquired'])
                stages.append(name)
            def prepare(*_):
                stage('prepare')
                if fail_prepare:
                    raise load.Failure('PUBLIC_PREPARATION_FAILED')
                return self.base / 'plan', {'wrapper_sha256': PUBLIC_HASH}
            def start():
                with run.lock():
                    stage('start')
            def verify():
                with run.lock():
                    stage('verify')
                return {'public_fixture': True}
            def finish(_, current, directory, result):
                stage('cleanup')
                result['stopped'] = current.stop()
            common = SimpleNamespace(EXPECTED_RESOURCES={'engine_workers': 1, 'node_proof_threads': 1},
                Failure=load.Failure, Termination=type('Termination', (Exception,), {}),
                TERMINATION_REQUESTED=None, request_termination=lambda *_: None, finalize_run=finish)
            run.start, run.verify = start, verify
            run.status = lambda: {'ready': True, 'nodes': [{'health': {'reserve_count': 0, 'backlog': 0}}]}
            argv = ['cec-bench-concurrent.py', '--run-dir', str(run.path), '--workload', str(private_workload),
                '--driver', str(self.base / 'driver'), '--driver-freeze', str(self.base / 'driver-freeze'),
                '--network-freeze', str(self.base / 'network-freeze'), '--driver-sha256', PUBLIC_HASH,
                '--driver-freeze-sha256', PUBLIC_HASH, '--network-freeze-sha256', PUBLIC_HASH,
                '--name', 'public-failure' if fail_prepare else 'public-success', '--kind', 'real_wallet', '--cgroup-io-mode', 'required']
            affinity = [load.DRIVER_CPUS]
            with patch('sys.argv', argv), patch('sys.stdout', new_callable=io.StringIO), \
                 patch.object(load, 'load_lifecycle', return_value=common), \
                 patch.object(load.signal, 'signal'), patch.object(load.os, 'umask'), \
                 patch.object(load.os, 'sched_setaffinity', side_effect=lambda _, mask: affinity.__setitem__(0, mask)), \
                 patch.object(load.os, 'sched_getaffinity', side_effect=lambda _: affinity[0]), \
                 patch.multiple(load, topology=Mock(return_value={}),
                     resource_contract=Mock(return_value={'relative_path': '/public.service'}),
                     canonical=Mock(side_effect=lambda path, *_: path)), \
                 patch.object(load, 'load_reviewed_run', return_value=(lab, run)), \
                 patch.object(load, 'load_ownership', return_value=owner), patch.object(load, 'owned_run', return_value=run), \
                 patch.object(load, 'load_freezes', return_value=(self.base / 'driver', {'expected_trace_provenance': {}})), \
                 patch.object(load.os, 'statvfs', return_value=SimpleNamespace(f_bavail=load.MIN_FREE, f_frsize=1)), \
                 patch.object(load, 'prepare', side_effect=prepare), \
                 patch.object(load, 'supervise', side_effect=lambda *_, **__: stage('supervise') or 0), \
                 patch.object(load.LifecycleAccounting, 'require_primary_roles'), \
                 patch.object(load, 'validate_trace', return_value={'all_measured_complete': True}), self.subTest(fail_prepare=fail_prepare):
                self.assertEqual(load.main(), int(fail_prepare))
            self.assertEqual(stages, ['prepare', 'cleanup'] if fail_prepare else ['prepare', 'start', 'supervise', 'verify', 'cleanup'])
            self.assertEqual(run.lock_events, ['acquired', 'released'])
            self.competing_lock(run, False)

    def test_freshness_is_rechecked_under_lease_without_adopting_records(self):
        run, _, _ = self.fixture()
        self.assertEqual(run.processes(), [])
        run.stored = [{'public_competing_process': True}]
        with run.lock():
            self.expect('NEVER_STARTED_RUN_REQUIRED', run.begin_ownership, '/public.service')
        self.assertIsNone(run.owned)

    def test_foreign_or_changed_row_refuses_every_signal_before_cleanup(self):
        for change in ['foreign', 'argv', 'missing']:
            run, lab, _ = self.fixture()
            with run.lock():
                run.begin_ownership('/public.service')
                first, _ = self.child(run)
                second, _ = self.child(run, 778, 'engine')
                if change == 'foreign':
                    run.stored.append({**run.stored[0], 'pid': 900})
                elif change == 'argv':
                    run.stored[0]['argv'].append('PUBLIC_CHANGED')
                else:
                    run.stored.pop()
                with patch.object(load.signal, 'pidfd_send_signal') as send, \
                     patch.object(run.owned, 'stop') as stop, self.subTest(change=change):
                    with self.assertRaisesRegex(lab.LabError, '^FOREIGN_OR_CHANGED_PROCESS_RECORDS$'):
                        run.stop()
                    send.assert_not_called()
                    stop.assert_not_called()
                    self.assertEqual(first.kills + second.kills, 0)

    def test_service_mismatch_refuses_whole_group_before_first_signal(self):
        run, lab, _ = self.fixture()
        with run.lock():
            run.begin_ownership('/public.service')
            self.child(run)
            self.child(run, 778, 'engine')
            def group(path, maximum=65536):
                return '0::/public.service' if str(path) == '/proc/777/cgroup' else '0::/foreign.service'
            with patch.object(load, 'text', side_effect=group), \
                 patch.object(load.signal, 'pidfd_send_signal') as send, patch.object(run.owned, 'stop') as stop:
                with self.assertRaisesRegex(lab.LabError, '^OWNED_CHILD_SERVICE_MISMATCH$'):
                    run.stop()
                send.assert_not_called()
                stop.assert_not_called()

    def test_matching_record_is_not_a_direct_child_handle(self):
        run, _, _ = self.fixture()
        with run.lock():
            run.begin_ownership('/public.service')
            _, record = self.child(run)
            with patch.object(load, 'text', return_value='0::/public.service'), \
                 patch.object(load.signal, 'pidfd_send_signal') as send:
                self.expect('UNOWNED_TERMINATION_REFUSED', run.terminate, copy.deepcopy(record))
                send.assert_not_called()

    def test_owned_handles_stop_engines_first_and_reap_under_same_lease(self):
        run, _, _ = self.fixture()
        with run.lock():
            run.begin_ownership('/public.service')
            node, _ = self.child(run)
            engine, record = self.child(run, 778, 'engine')
            sent = []
            def send(fd, _):
                self.competing_lock(run, True)
                sent.append(fd)
            with patch.object(load, 'text', return_value='0::/public.service'), \
                 patch.object(load.os, 'pidfd_open', side_effect=lambda pid: pid), \
                 patch.object(load.os, 'close'), patch.object(load.signal, 'pidfd_send_signal', side_effect=send):
                result = run.stop()
            self.assertEqual(sent, [778, 777])
            self.assertEqual(result['process_records'], 2)
            self.assertEqual((node.returncode, engine.returncode), (0, 0))
            self.assertTrue(record['public_guard_observed'])
            self.assertTrue(all(value['terminal'] == 'OWNED_CHILD_REAPED' for value in run.owned_observations()))

    def test_first_identity_or_save_failure_retains_and_reaps_direct_child(self):
        for failure in ['identity', 'save']:
            run, _, owner = self.fixture()
            process, _ = self.child(run)
            original_read, original_save = Path.read_text, run.save_processes
            def read(path, *args, **kwargs):
                if str(path) == '/proc/sys/kernel/random/boot_id':
                    return 'PUBLIC_BOOT'
                if str(path) == '/proc/777/stat':
                    if failure == 'identity':
                        raise OSError('PUBLIC_FIRST_IDENTITY_FAILURE')
                    return '777 (public) S ' + ' '.join(['0'] * 18 + ['123'])
                return original_read(path, *args, **kwargs)
            saves = []
            def save(rows):
                saves.append(True)
                if failure == 'save' and len(saves) == 1:
                    raise OSError('PUBLIC_FIRST_SAVE_FAILURE')
                original_save(rows)
            with run.lock():
                run.begin_ownership('/public.service')
                startup_rows = []
                with patch.object(owner.subprocess, 'Popen', return_value=process), \
                     patch.object(Path, 'read_text', new=read), patch.object(run, 'save_processes', side_effect=save), \
                     patch.object(load, 'text', return_value='0::/public.service'), self.subTest(failure=failure):
                    with self.assertRaisesRegex(OSError, '^PUBLIC_FIRST_' + failure.upper() + '_FAILURE$'):
                        run.spawn({'operator_id': 'public'}, 'node', startup_rows)
                self.assertEqual(process.kills, 1)
                self.assertEqual(process.returncode, -9)
                self.assertEqual(len(run.owned.children), 1)
                self.assertEqual(len(startup_rows), 1)
                self.assertEqual(run.owned_observations()[0]['terminal'], 'OWNED_CHILD_REAPED_AFTER_FAILURE')
                self.assertEqual(run.stop()['process_records'], 1)
                self.competing_lock(run, True)


class StorageLifecycleWiring(Fixtures):
    """Exercise the real supervisor finally/deadline/cadence branches."""
    def exercise(self, case):
        directory = self.base / case
        (directory / 'private').mkdir(parents=True)
        executable = self.put(case + '/public-driver', 'PUBLIC_NOT_EXECUTED')
        child = SimpleNamespace(pid=888, returncode=None, cec_cleanup={})
        now, events, saved, samplers = [0], [], {}, []
        records = [{'pid': 200+i, 'start_ticks': 1000+i, 'operator': f'v{i%4:03}',
            'kind': 'node' if i < 4 else 'engine'} for i in range(8)]
        class Termination(Exception):
            pass
        common = SimpleNamespace(TERMINATION_REQUESTED=None, Termination=Termination,
            storage_snapshot=lambda _: [], descendants=lambda pid: {pid}, session_members=lambda _: [])
        @contextlib.contextmanager
        def owned(*_):
            events.append('launch'); now[0] += 10
            try:
                yield child
            finally:
                events.append('cleanup'); now[0] += 100
                child.returncode = 0
                child.cec_cleanup = {'live_members_after': [], 'errors': []}
                if case in ('cleanup-live', 'cleanup-unknown', 'cleanup-errors'):
                    child.cec_cleanup = {'live_members_after': [777] if case == 'cleanup-live' else (
                        None if case == 'cleanup-unknown' else []),
                        'errors': ['PUBLIC_SYNTHETIC_CLEANUP_ERROR'] if case == 'cleanup-errors' else []}
                    raise load.Failure('PUBLIC_EXPECTED_CLEANUP_FAILURE')
        common.owned_child = owned
        def proc(pid):
            if pid == 888:
                if case == 'primary-and-final-fail':
                    return None
                if case == 'termination':
                    common.TERMINATION_REQUESTED = signal.SIGTERM
                    raise Termination('EXTERNAL_TERMINATION')
                if case == 'late-log':
                    with (directory / 'private/driver.stdout').open('ab') as stream:
                        stream.truncate(load.MAX_PUBLIC_JSON + 1)
            return {'pid': pid, 'start_ticks': 1000 + pid - 200 if 200 <= pid < 208 else 9000,
                'cpu_ticks': 0, 'rss_bytes': 1, 'lifetime_hwm_bytes': 1, 'threads': 1, 'state': 'S',
                'io': {name: 0 for name in load.IO_NAMES}}
        common.proc_snapshot = proc
        def exited(_):
            return case != 'cadence' or events.count('periodic') >= 2
        common.child_exited = exited
        class Sampler:
            def __init__(self, *args, **kwargs):
                self.value = {'driver_started_ns': None, 'driver_finished_ns': None,
                    'failure_codes': [], 'samples': []}
                self.calls = []
                self.clock = {}
                samplers.append(self)
            def offset(self):
                return str(now[0])
            def sample(self, phase, *, deadline_ns):
                events.append(phase)
                begin = now[0]
                self.calls.append((phase, begin, deadline_ns))
                expired = begin >= deadline_ns
                if not expired:
                    now[0] += 2_000_000_000 if phase == 'periodic' else 100
                failed = expired or case == 'baseline-fail' and phase == 'before_driver' or (
                    case == 'primary-and-final-fail' and phase == 'after_driver')
                if failed:
                    self.value['failure_codes'] = ['STORAGE_COLLECTION_INVALID']
                self.value['samples'].append({'phase': phase, 'begin': begin, 'end': now[0],
                    'http_attempted': not expired})
                return {'elapsed_ns': begin, 'sample_finished_elapsed_ns': now[0], 'nodes': []}, failed
        class NativeSampler:
            def __init__(self, *args, **kwargs):
                self.value = {'samples': [], 'failure_codes': [], 'driver_started_ns': None, 'driver_finished_ns': None}
                self.clock = {'wrong': True} if case == 'native-clock-changed' else {}
                self.calls = []
                samplers[0].native = self
            def sample(self, phase, *, deadline_ns, prior_failed):
                events.append('native_' + phase)
                begin = now[0]
                self.calls.append((phase, begin, deadline_ns, prior_failed))
                failed = prior_failed or begin >= deadline_ns
                if not failed:
                    now[0] += 3_000_000_000 if phase == 'before_driver' else 100
                    if case == 'native-final-overrun' and phase == 'after_driver':
                        now[0] = deadline_ns + 1
                    failed = now[0] > deadline_ns or case == 'native-baseline-fail' and phase == 'before_driver'
                if failed:
                    self.value['failure_codes'] = ['NATIVE_STORAGE_COLLECTION_INVALID']
                self.value['samples'].append({'phase': phase, 'started_ns': str(begin), 'finished_ns': str(now[0])})
                return failed
        telemetry = SimpleNamespace(Sampler=Sampler, NativeSampler=NativeSampler, PERIOD_NS=5_000_000_000,
            SWEEP_NS=30_000_000_000, FINAL_GRACE_NS=32_000_000_000, SCOPE='PUBLIC_SYNTHETIC_WIRING',
            NATIVE_SCOPE='PUBLIC_SYNTHETIC_NATIVE_WIRING')
        def save(path, value):
            if case == 'final-grace' and path.name == 'process.json' and value['state'] == 'TERMINAL':
                now[0] += 33_000_000_000
            saved[path.name] = copy.deepcopy(value)
        lab = SimpleNamespace(LabError=RuntimeError, encoded=lambda value: json.dumps(value).encode(),
            write_new=lambda path, value: save(path, json.loads(value)), atomic_json=save)
        run = SimpleNamespace(path=directory, processes=lambda: records, check_process=lambda _: True, manifest={'run_id': 'public'})
        def contract(*args, **kwargs):
            if case == 'late-exit':
                now[0] = load.DRIVER_SECONDS * 1_000_000_000 + 1
            return {'relative_path': '/public.service', 'sample': {}, 'cgroup_io': {}, 'swap': {}}
        error = None
        with patch.object(load, 'load_storage_sampler', return_value=telemetry), \
             patch.object(load, 'atomic_resource', side_effect=lambda lab, path, value, code: save(path, value)), \
             patch.object(load.time, 'monotonic_ns', side_effect=lambda: now[0]), \
             patch.object(load.time, 'sleep', side_effect=lambda _: now.__setitem__(0, now[0] + 6_000_000_000)), \
             patch.object(load.os, 'sched_getaffinity', return_value=load.DRIVER_CPUS), \
             patch.object(load, 'thread_affinities', return_value={}), \
             patch.object(load, 'resource_contract', side_effect=contract):
            try:
                load.supervise(common, lab, run, directory, executable, directory / 'plan', 'unused.service', '/public.service')
            except (load.Failure, Termination) as caught:
                error = caught
        return error, events, saved, samplers[0]

    def test_no_final_http_when_baseline_failed_before_child_launch(self):
        error, events, saved, _ = self.exercise('baseline-fail')
        self.assertEqual(str(error), 'STORAGE_COLLECTION_INVALID')
        self.assertEqual(events, ['before_driver', 'native_before_driver'])
        self.assertNotIn('process.json', saved)
        self.assertIn('resources.json', saved)

    def test_no_final_http_after_pending_termination(self):
        error, events, saved, _ = self.exercise('termination')
        self.assertEqual(str(error), 'EXTERNAL_TERMINATION')
        self.assertEqual(events, ['before_driver', 'native_before_driver', 'launch', 'cleanup'])
        self.assertEqual(saved['process.json']['state'], 'TERMINAL')

    def test_original_failure_survives_failed_final_collection(self):
        error, events, saved, _ = self.exercise('primary-and-final-fail')
        self.assertEqual(str(error), 'DRIVER_IDENTITY_MISSING')
        self.assertEqual(events, ['before_driver', 'native_before_driver', 'launch', 'cleanup', 'after_driver', 'native_after_driver'])
        self.assertEqual(saved['resources.json']['storage_observations']['failure_codes'],
            ['STORAGE_COLLECTION_INVALID', 'STORAGE_FINAL_COLLECTION_INVALID'])

    def test_final_deadline_includes_slow_process_record_write(self):
        error, _, saved, sampler = self.exercise('final-grace')
        self.assertEqual(str(error), 'STORAGE_COLLECTION_INVALID')
        phase, begin, deadline = sampler.calls[-1]
        self.assertEqual(phase, 'after_driver')
        self.assertEqual(deadline, int(sampler.value['driver_finished_ns']) + 32_000_000_000)
        self.assertGreater(begin, deadline)
        self.assertFalse(sampler.value['samples'][-1]['http_attempted'])
        self.assertIn('STORAGE_FINAL_COLLECTION_INVALID', saved['resources.json']['storage_observations']['failure_codes'])

    def test_early_terminal_branch_checks_current_deadline_and_log_bound(self):
        for case, code in [('late-exit', 'WHOLE_DRIVER_TIMEOUT'), ('late-log', 'DRIVER_LOG_BOUND')]:
            with self.subTest(case=case):
                error, events, saved, _ = self.exercise(case)
                self.assertEqual(str(error), code)
                self.assertIn('cleanup', events)
                self.assertEqual(saved['process.json']['state'], 'TERMINAL')

    def test_periodic_sweeps_follow_actual_finish_and_final_follows_cleanup(self):
        error, events, _, sampler = self.exercise('cadence')
        self.assertIsNone(error)
        self.assertEqual(events, ['before_driver', 'native_before_driver', 'launch', 'periodic', 'periodic', 'cleanup',
            'after_driver', 'native_after_driver'])
        previous = int(sampler.native.value['samples'][0]['finished_ns'])
        for row in sampler.value['samples'][1:-1]:
            self.assertGreaterEqual(row['begin'], previous + 5_000_000_000)
            previous = row['end']
        self.assertTrue(all(deadline == min(begin + 30_000_000_000, load.DRIVER_SECONDS * 1_000_000_000)
            for phase, begin, deadline in sampler.calls
            if phase != 'after_driver'))

    def test_native_boundaries_share_cec_deadline_and_exact_driver_markers(self):
        error, _, saved, sampler = self.exercise('cadence')
        self.assertIsNone(error)
        self.assertEqual(saved['resources.json']['schema'], 'cec-concurrent-resource-observations-v7')
        self.assertIsNone(saved['resources.json']['network_accounting'])
        for marker in ('driver_started_ns', 'driver_finished_ns'):
            self.assertEqual(sampler.value[marker], sampler.native.value[marker])
        self.assertEqual([row[0] for row in sampler.native.calls], ['before_driver', 'after_driver'])
        for phase, begin, deadline, prior_failed in sampler.native.calls:
            cec = next(row for row in sampler.calls if row[0] == phase)
            self.assertEqual(deadline, cec[2])
            self.assertLessEqual(deadline, cec[1] + 30_000_000_000)
            self.assertGreaterEqual(begin, cec[1])
            self.assertFalse(prior_failed)
        self.assertLessEqual(sampler.native.calls[-1][2], int(sampler.value['driver_finished_ns']) + 32_000_000_000)

    def test_invalid_native_baseline_prevents_launch_and_retains_failed_dataset(self):
        error, events, saved, _ = self.exercise('native-baseline-fail')
        self.assertEqual(str(error), 'STORAGE_COLLECTION_INVALID')
        self.assertEqual(events, ['before_driver', 'native_before_driver'])
        self.assertNotIn('process.json', saved)
        self.assertEqual(saved['resources.json']['native_storage_observations']['failure_codes'],
            ['NATIVE_STORAGE_COLLECTION_INVALID'])

    def test_native_final_overrun_cannot_extend_original_collection_budget(self):
        error, _, saved, sampler = self.exercise('native-final-overrun')
        self.assertEqual(str(error), 'STORAGE_COLLECTION_INVALID')
        self.assertEqual(saved['process.json']['state'], 'TERMINAL')
        self.assertEqual(saved['resources.json']['native_storage_observations']['failure_codes'],
            ['NATIVE_STORAGE_COLLECTION_INVALID', 'NATIVE_STORAGE_FINAL_COLLECTION_INVALID'])
        self.assertGreater(int(sampler.native.value['samples'][-1]['finished_ns']), sampler.native.calls[-1][2])

    def test_native_clock_cannot_silently_use_another_origin(self):
        error, events, saved, _ = self.exercise('native-clock-changed')
        self.assertEqual(str(error), 'NATIVE_STORAGE_CLOCK_CONTEXT')
        self.assertEqual(events, [])
        self.assertNotIn('process.json', saved)

    def test_no_final_collection_after_leader_reap_with_unconfirmed_cleanup(self):
        for case in ('cleanup-live', 'cleanup-unknown', 'cleanup-errors'):
            with self.subTest(case=case):
                error, events, saved, sampler = self.exercise(case)
                self.assertEqual(str(error), 'PUBLIC_EXPECTED_CLEANUP_FAILURE')
                self.assertEqual(events, ['before_driver', 'native_before_driver', 'launch', 'cleanup'])
                self.assertEqual(saved['process.json']['state'], 'TERMINAL')
                self.assertEqual(saved['process.json']['exit_code'], 0)
                self.assertEqual(len(sampler.native.value['samples']), 1)
                self.assertEqual(len(sampler.value['samples']), 1)


class W07PostDriverDrain(unittest.TestCase):
    WINDOW_NS = 150_000_000_000

    def fixture(self, *, start_ns=0, measurement_start_ns=30_000_000_000,
                initial_ns=42_300_000_000, failure=None, confirmation_advance_ns=0):
        now, events, observations = [initial_ns], [], []
        live = [{'pid': 200+i, 'start_ticks': 1000+i, 'kind': 'node' if i < 3 else 'engine',
                 'operator': f'v{i:03}'} for i in range(6)]
        terminal = [{'pid': 300+i, 'start_ticks': 2000+i, 'kind': kind, 'generation': 0}
                    for i, kind in enumerate(('node', 'engine'))]
        census = {'live_records': live, 'terminal_records': terminal}

        class Generations:
            calls = 0

            def measurement_census(self, _records, _check_process):
                self.calls += 1
                events.append('census')
                if failure == 'survivor' and self.calls == 2:
                    raise load.Failure('OWNED_NODE_EXITED')
                return census

        class Hook:
            calls = 0

            def continuity(self):
                self.calls += 1
                events.append('continuity')
                if self.calls == 2:
                    now[0] += confirmation_advance_ns
                if failure == 'continuity' and self.calls == 2:
                    raise load.Failure('W07_OUTAGE_CONTINUITY')

        cap, hook = Generations(), Hook()
        cap.start_ns = measurement_start_ns
        cap.cutoff_ns = measurement_start_ns + self.WINDOW_NS

        def observe(value, began):
            events.append('sample')
            row = {'elapsed_ns': began-start_ns,
                   'sample_finished_elapsed_ns': began-start_ns,
                   'live': tuple(sorted(item['pid'] for item in value['live_records']))}
            observations.append(row)
            return row

        def fake_sleep(seconds):
            events.append('sleep')
            now[0] += int(seconds * 1_000_000_000)

        def fake_cancelled():
            return 15 if failure == 'cancel' and now[0] >= initial_ns + 1_000_000_000 else None

        return cap, hook, events, observations, now, observe, fake_sleep, fake_cancelled, start_ns

    def run_drain(self, fixture, *, deadline_ns=None):
        cap, hook, events, observations, now, observe, fake_sleep, cancelled, start_ns = fixture
        return load.w07_post_driver_drain(cap, hook, [], lambda _: True,
            start_ns=start_ns,
            work_deadline_ns=cap.cutoff_ns + 10_000_000_000 if deadline_ns is None else deadline_ns,
            observe=observe, cancelled=cancelled, now_ns=lambda: now[0], sleep=fake_sleep)

    def test_early_driver_completion_samples_ownership_through_exact_fixed_window(self):
        fixture = self.fixture()
        cutoff = self.run_drain(fixture)
        cap, _, events, rows, _, _, _, _, _ = fixture
        self.assertEqual(cutoff, cap.cutoff_ns)
        self.assertEqual(rows[0]['elapsed_ns'], 42_300_000_000)
        self.assertGreater(len(rows), 100)
        self.assertEqual(rows[-1]['sample_finished_elapsed_ns'], cap.cutoff_ns)
        self.assertEqual(rows[-1]['live'], tuple(range(200, 206)))
        self.assertGreaterEqual(events.count('continuity'), 2 * len(rows))

    def test_cutoff_confirmation_cannot_relabel_pre_cutoff_observation(self):
        fixture = self.fixture(initial_ns=180_000_000_000-5, confirmation_advance_ns=10)
        cutoff = self.run_drain(fixture)
        cap, _, events, rows, _, _, _, _, _ = fixture
        self.assertGreaterEqual(cutoff, cap.cutoff_ns)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]['sample_finished_elapsed_ns'], cap.cutoff_ns-5)
        self.assertGreaterEqual(rows[1]['sample_finished_elapsed_ns'], cap.cutoff_ns)
        self.assertNotIn('sleep', events)

    def test_survivor_exit_or_continuity_failure_blocks_cutoff(self):
        for failure, code in (('survivor', 'OWNED_NODE_EXITED'), ('continuity', 'W07_OUTAGE_CONTINUITY')):
            with self.subTest(failure=failure):
                fixture = self.fixture(failure=failure)
                with self.assertRaisesRegex(load.Failure, '^' + code + '$'):
                    self.run_drain(fixture)
                self.assertLess(fixture[4][0], fixture[0].cutoff_ns)

    def test_external_cancellation_blocks_cutoff_without_more_sampling(self):
        fixture = self.fixture(failure='cancel')
        with self.assertRaisesRegex(load.Failure, '^EXTERNAL_TERMINATION$'):
            self.run_drain(fixture)
        self.assertEqual(len(fixture[3]), 1)
        self.assertLess(fixture[4][0], fixture[0].cutoff_ns)

    def test_whole_run_deadline_blocks_cutoff(self):
        fixture = list(self.fixture(initial_ns=0))
        cap, _, _, _, now, observe, _, _, _ = fixture
        def over_deadline(value, began):
            row = observe(value, began)
            now[0] = cap.cutoff_ns + 10_000_000_001
            return row
        fixture[5] = over_deadline
        with self.assertRaisesRegex(load.Failure, '^WHOLE_DRIVER_TIMEOUT$'):
            self.run_drain(fixture)
        self.assertGreater(fixture[4][0], fixture[0].cutoff_ns + 10_000_000_000)

    def test_published_resource_must_reach_cutoff_in_monotonic_order(self):
        boundary = load.validate_w07_drain_boundary
        boundary([10, 20, 150], 100, 250)
        for finishes in ([], [10, 149], [20, 10, 150]):
            with self.subTest(finishes=finishes):
                with self.assertRaisesRegex(load.Failure, '^W07_FIXED_DRAIN_CUTOFF$'):
                    boundary(finishes, 100, 250)

if __name__ == '__main__':
    unittest.main()
