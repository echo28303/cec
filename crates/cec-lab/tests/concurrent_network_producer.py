"""Finite public-fixture producer tests; no namespace, socket or native run.

Snapshots and ownership observations below are explicitly synthetic. Files,
exclusive writes, permissions, symlinks, hardlinks, replacement and readback
are real temporary filesystem operations. A passing suite is component
coverage only, never evidence of native ownership or A5 workload execution.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


P = module('cec_network_producer_test', 'scripts/cec-bench-network-producer.py')
A = module('cec_network_producer_adapter_test', 'scripts/cec-bench-network.py')
F = module('cec_network_producer_fixture', 'crates/cec-lab/tests/net_routing.py')
PUBLIC_CODES = frozenset(('CONTROLLER_COLLECTION_FAILED', 'CONTROLLER_COLLECTION_CANCELLED',
    'CONTROLLER_OWNERSHIP_CHANGED', 'CONTROLLER_COLLECTION_DEADLINE', 'CONTROLLER_DRIVER_NOT_TERMINAL',
    'CONTROLLER_REQUEST_CHANGED', 'CONTROLLER_INPUT_INVALID', 'CONTROLLER_OUTPUT_FAILED'))


class Clock:
    def __init__(self):
        self.value = 1_000_000

    def __call__(self):
        return self.value


class Producer(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='cec-public-network-producer-')
        self.addCleanup(self.temporary.cleanup)
        self.directory, self.number = Path(self.temporary.name), 0
        context, roster, limits = F.inputs()
        self.plan = A.ROUTING.build_route_plan(context, roster, limits)
        self.before, self.after = F.snapshots(self.plan)
        self.clock = copy.deepcopy(self.before['v000']['clock'])
        self.namespaces = {name: copy.deepcopy(row['namespace']) for name, row in self.before.items()}
        self.binding = {**context, 'profile_id_hex': 'f' * 64, 'freeze_sha256': '1' * 64}
        self.processes = sorted([{'operator_id': member['operator_id'], 'kind': kind,
            'pid': 1000 + index * 2 + offset, 'start_ticks': str(2000 + index * 2 + offset),
            'boot_id': self.clock['boot_id'], 'executable_sha256': ('8' if kind == 'engine' else '6') * 64}
            for index, member in enumerate(roster) for offset, kind in enumerate(('node', 'engine'))],
            key=lambda row: (row['operator_id'], row['kind']))
        self.timer = Clock()
        self.collections, self.ownership = [], []
        self.phase = 'before_driver'

    def owned(self, phase, deadline, interval):
        self.ownership.append((phase, deadline, interval))
        self.phase = phase
        self.assertGreater(deadline, self.timer())
        return {'binding_without_route': copy.deepcopy(self.binding),
                'owned_process_roster': copy.deepcopy(self.processes), 'clock': copy.deepcopy(self.clock),
                'namespaces': copy.deepcopy(self.namespaces), 'driver_terminal': None if interval is None else True}

    def collect(self, role, deadline):
        self.collections.append((self.phase, role, deadline))
        row = copy.deepcopy((self.before if self.phase == 'before_driver' else self.after)[role])
        row['start_ns'] = self.timer()
        self.timer.value += 5
        row['end_ns'] = self.timer()
        return json.dumps(row, sort_keys=True).encode()

    def make(self, **changes):
        self.number += 1
        private = self.directory / ('case-' + str(self.number))
        private.mkdir(mode=0o700)
        options = {'adapter': A, 'route_plan': self.plan, 'binding_without_route': self.binding,
            'processes': self.processes, 'clock': self.clock, 'namespaces': self.namespaces,
            'collect': self.collect, 'check_owned': self.owned, 'whole_deadline_ns': self.timer() + 10_000_000,
            'snapshot_budget_ns': 1000, 'now_ns': self.timer}
        options.update(changes)
        value = P.Producer(private, **options)
        self.addCleanup(value.close)
        return value

    def terminal(self):
        started = self.timer() + 10
        finished = started + 20
        self.timer.value = finished + 10
        return started, finished

    def begin(self, producer):
        return A.begin(producer.private, self.binding, self.processes, self.clock,
            expected_route_plan=self.plan, expected_namespaces=self.namespaces)

    def incomplete(self, producer, code):
        value = producer.outcome()
        self.assertEqual(value['status'], 'INCOMPLETE')
        self.assertIn(code, value['failure_codes'])
        self.assertTrue(set(value['failure_codes']) <= PUBLIC_CODES)
        for name in ('interface_interval', 'whole_participant_veth', 'whole_validator_veth',
                     'client_veth', 'physical_ethernet_or_wan_bytes', 'unique_payload_bytes', 'traffic_delivery_complete'):
            self.assertIsNone(value[name])
        self.assertEqual(A.sanitize(value), value)
        return value

    def test_real_exclusive_files_feed_actual_consumer_and_projector(self):
        producer = self.make()
        before = producer.before_driver()
        self.assertEqual(before['status'], 'READY')
        request = producer.private / P.REQUEST_NAME
        raw = request.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), before['request_sha256'])
        self.assertEqual(request.stat().st_mode & 0o777, 0o400)
        self.assertEqual(request.stat().st_nlink, 1)
        value = json.loads(raw)
        self.assertEqual(set(value), {'schema', 'status', 'failure_codes', 'binding',
            'owned_process_roster', 'route_plan', 'before'})
        self.assertEqual(value['binding']['route_plan_sha256'], A.digest(self.plan))
        self.assertNotEqual(value['binding']['route_plan_sha256'],
                            hashlib.sha256(A.encoded(self.plan) + b'\n').hexdigest())
        state = self.begin(producer)
        self.assertIsNotNone(state['request'])
        times = self.terminal()
        self.assertEqual(producer.after_driver(*times)['status'], 'COMPLETE')
        response = json.loads((producer.private / P.RESPONSE_NAME).read_bytes())
        self.assertEqual(set(response), {'schema', 'status', 'failure_codes', 'request_sha256',
                                        'binding', 'owned_process_roster', 'after'})
        self.assertEqual(response['request_sha256'], before['request_sha256'])
        result = A.finish(state, producer.private, *times)
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertEqual(result['whole_validator_veth']['tx_bytes'], 1000)
        self.assertEqual(result['client_veth']['tx_bytes'], 500)
        self.assertEqual(result['whole_participant_veth']['tx_bytes'], 1500)
        self.assertIsNone(result['physical_ethernet_or_wan_bytes'])
        self.assertIsNone(result['traffic_delivery_complete'])
        self.assertEqual(A.sanitize(result), result)
        self.assertEqual(len(self.collections), 12)
        self.assertEqual(len(self.ownership), 28)
        self.assertEqual(set(path.name for path in producer.private.iterdir()), {P.REQUEST_NAME, P.RESPONSE_NAME})

    def test_original_callback_error_is_rethrown_and_partial_prefix_is_incomplete(self):
        original = RuntimeError('PUBLIC_SYNTHETIC_UPPERCASE_CANARY')
        def collect(role, deadline):
            if role == 'v002':
                raise original
            return self.collect(role, deadline)
        producer = self.make(collect=collect)
        with self.assertRaises(RuntimeError) as error:
            producer.before_driver()
        self.assertIs(error.exception, original)
        self.incomplete(producer, 'CONTROLLER_COLLECTION_FAILED')
        raw = (producer.private / P.REQUEST_NAME).read_bytes()
        value = json.loads(raw)
        self.assertEqual(value['status'], 'INCOMPLETE')
        self.assertEqual(set(value['before']), {'v000', 'v001'})
        self.assertNotIn(b'CANARY', raw)
        self.assertEqual(self.begin(producer)['result']['status'], 'INCOMPLETE')

    def test_cancelled_callback_is_retained_without_swallowing_interrupt(self):
        def stop(_role, _deadline):
            raise KeyboardInterrupt()
        producer = self.make(collect=stop)
        with self.assertRaises(KeyboardInterrupt):
            producer.before_driver()
        self.incomplete(producer, 'CONTROLLER_COLLECTION_CANCELLED')
        self.assertEqual(json.loads((producer.private / P.REQUEST_NAME).read_bytes())['before'], {})

    def test_cancel_before_and_after_request_never_collects_or_claims_complete(self):
        first = self.make()
        self.assertEqual(first.cancel()['status'], 'INCOMPLETE')
        self.assertEqual(self.collections, [])
        second = self.make()
        receipt = second.before_driver()
        state = self.begin(second)
        count = len(self.collections)
        second.cancel()
        self.assertEqual(len(self.collections), count)
        self.incomplete(second, 'CONTROLLER_COLLECTION_CANCELLED')
        value = json.loads((second.private / P.RESPONSE_NAME).read_bytes())
        self.assertEqual(value['request_sha256'], receipt['request_sha256'])
        self.assertEqual(A.finish(state, second.private, *self.terminal())['status'], 'INCOMPLETE')

    def test_snapshot_deadline_is_enforced_after_callback_and_partial_data_is_not_used(self):
        def late(role, deadline):
            raw = self.collect(role, deadline)
            self.timer.value = deadline
            return raw
        producer = self.make(collect=late)
        with self.assertRaises(P.ProducerFailure):
            producer.before_driver()
        self.incomplete(producer, 'CONTROLLER_COLLECTION_DEADLINE')
        self.assertEqual(json.loads((producer.private / P.REQUEST_NAME).read_bytes())['before'], {})

    def test_whole_deadline_prevents_late_publication_and_keeps_null_outcome(self):
        producer = self.make()
        self.timer.value = producer.whole_deadline_ns
        with self.assertRaises(P.ProducerFailure):
            producer.before_driver()
        self.incomplete(producer, 'CONTROLLER_COLLECTION_DEADLINE')
        self.assertEqual(list(producer.private.iterdir()), [])

    def test_monotonic_regression_and_owner_pid_change_refuse(self):
        def regressed(role, deadline):
            raw = self.collect(role, deadline)
            self.timer.value -= 100
            return raw
        producer = self.make(collect=regressed)
        with self.assertRaises(P.ProducerFailure):
            producer.before_driver()
        self.incomplete(producer, 'CONTROLLER_INPUT_INVALID')
        self.assertEqual(list(producer.private.iterdir()), [])
        other = self.make()
        with patch.object(P.os, 'getpid', return_value=other.owner_pid + 1):
            with self.assertRaises(P.ProducerFailure):
                other.before_driver()
        self.incomplete(other, 'CONTROLLER_OWNERSHIP_CHANGED')
        self.assertEqual(list(other.private.iterdir()), [])

    def test_ownership_deadline_and_context_drift_refuse(self):
        for field in ('binding_without_route', 'owned_process_roster', 'clock', 'namespaces', 'deadline'):
            with self.subTest(field=field):
                def owned(phase, deadline, interval):
                    value = self.owned(phase, deadline, interval)
                    if field == 'binding_without_route':
                        value[field]['config_sha256'] = '0' * 64
                    elif field == 'owned_process_roster':
                        value[field][0]['start_ticks'] = '9999'
                    elif field == 'clock':
                        value[field]['time_namespace'] += 1
                    elif field == 'namespaces':
                        value[field]['v000']['net'] += 100
                    else:
                        self.timer.value = deadline
                    return value
                producer = self.make(check_owned=owned)
                with self.assertRaises(P.ProducerFailure):
                    producer.before_driver()
                self.incomplete(producer, 'CONTROLLER_COLLECTION_DEADLINE' if field == 'deadline'
                                else 'CONTROLLER_OWNERSHIP_CHANGED')

    def test_after_collection_owner_drift_does_not_accept_collected_row(self):
        def owned(phase, deadline, interval):
            value = self.owned(phase, deadline, interval)
            if self.collections:
                value['owned_process_roster'][0]['pid'] += 9000
            return value
        producer = self.make(check_owned=owned)
        with self.assertRaises(P.ProducerFailure):
            producer.before_driver()
        self.incomplete(producer, 'CONTROLLER_OWNERSHIP_CHANGED')
        self.assertEqual(json.loads((producer.private / P.REQUEST_NAME).read_bytes())['before'], {})

    def test_after_driver_requires_actual_terminal_attestation(self):
        def owned(phase, deadline, interval):
            value = self.owned(phase, deadline, interval)
            if interval is not None:
                value['driver_terminal'] = False
            return value
        producer = self.make(check_owned=owned)
        producer.before_driver()
        with self.assertRaises(P.ProducerFailure):
            producer.after_driver(*self.terminal())
        self.incomplete(producer, 'CONTROLLER_DRIVER_NOT_TERMINAL')
        self.assertEqual(json.loads((producer.private / P.RESPONSE_NAME).read_bytes())['after'], {})

    def test_snapshot_clock_namespace_role_and_actual_collection_bracket_are_bound(self):
        for change in ('clock', 'namespace', 'start', 'end', 'extra'):
            with self.subTest(change=change):
                def collect(role, deadline):
                    row = json.loads(self.collect(role, deadline))
                    if change == 'clock':
                        row['clock']['time_namespace'] += 1
                    elif change == 'namespace':
                        row['namespace']['net'] += 100
                    elif change == 'start':
                        row['start_ns'] -= 1
                    elif change == 'end':
                        row['end_ns'] += 1
                    else:
                        row['unexpected'] = 'PUBLIC_SYNTHETIC_UPPERCASE_CANARY'
                    return json.dumps(row).encode()
                producer = self.make(collect=collect)
                with self.assertRaises((P.ProducerFailure, A.ROUTING.RoutingFailure)):
                    producer.before_driver()
                outcome = self.incomplete(producer, 'CONTROLLER_COLLECTION_FAILED' if change == 'extra'
                                          else 'CONTROLLER_INPUT_INVALID')
                self.assertNotIn('CANARY', json.dumps(outcome))
                self.assertNotIn(b'CANARY', (producer.private / P.REQUEST_NAME).read_bytes())

    def test_raw_duplicate_nonfinite_boolean_counter_eof_and_size_bounds(self):
        for change in ('duplicate', 'nan', 'float', 'boolean', 'eof', 'large'):
            with self.subTest(change=change):
                def collect(role, deadline):
                    raw = self.collect(role, deadline)
                    if change == 'duplicate':
                        return b'{"start_ns":0,' + raw[1:]
                    if change == 'eof':
                        return b''
                    if change == 'large':
                        return b' ' * (P.MAX_SNAPSHOT + 1)
                    row = json.loads(raw)
                    row['links']['lo']['counters']['rx_bytes'] = {
                        'nan': float('nan'), 'float': 1.5, 'boolean': True}[change]
                    return json.dumps(row).encode()
                producer = self.make(collect=collect)
                with self.assertRaises((P.ProducerFailure, A.ROUTING.RoutingFailure)):
                    producer.before_driver()
                self.incomplete(producer, 'CONTROLLER_COLLECTION_FAILED' if change == 'boolean'
                                else 'CONTROLLER_INPUT_INVALID')

    def test_driver_boundaries_refuse_retroactive_or_future_intervals(self):
        for change in ('before', 'backward', 'future', 'boolean'):
            with self.subTest(change=change):
                producer = self.make()
                producer.before_driver()
                started, finished = self.terminal()
                if change == 'before':
                    started = 0
                elif change == 'backward':
                    finished = started - 1
                elif change == 'future':
                    finished = self.timer() + 1
                else:
                    started = True
                with self.assertRaises(P.ProducerFailure):
                    producer.after_driver(started, finished)
                self.incomplete(producer, 'CONTROLLER_INPUT_INVALID')

    def test_replaced_request_same_bytes_new_inode_refuses(self):
        producer = self.make()
        producer.before_driver()
        request = producer.private / P.REQUEST_NAME
        original = request.read_bytes()
        replacement = producer.private / 'public-replacement.json'
        replacement.write_bytes(original)
        replacement.chmod(0o400)
        os.replace(replacement, request)
        with self.assertRaises(P.ProducerFailure):
            producer.after_driver(*self.terminal())
        self.incomplete(producer, 'CONTROLLER_REQUEST_CHANGED')
        self.assertEqual(request.read_bytes(), original)

    def test_in_place_request_content_or_mode_change_refuses(self):
        for change in ('content', 'mode'):
            with self.subTest(change=change):
                producer = self.make()
                producer.before_driver()
                request = producer.private / P.REQUEST_NAME
                request.chmod(0o600)
                if change == 'content':
                    raw = request.read_bytes().replace(b'READY', b'OTHER')
                    request.write_bytes(raw)
                    request.chmod(0o400)
                with self.assertRaises(P.ProducerFailure):
                    producer.after_driver(*self.terminal())
                self.incomplete(producer, 'CONTROLLER_REQUEST_CHANGED')

    def test_symlink_and_hardlink_request_refuse_without_following(self):
        for change in ('symlink', 'hardlink'):
            with self.subTest(change=change):
                producer = self.make()
                producer.before_driver()
                request = producer.private / P.REQUEST_NAME
                other = producer.private / 'public-other.json'
                if change == 'symlink':
                    other.write_bytes(b'PUBLIC_SYNTHETIC_UPPERCASE_CANARY')
                    request.unlink()
                    request.symlink_to(other)
                else:
                    os.link(request, other)
                with self.assertRaises((P.ProducerFailure, OSError)):
                    producer.after_driver(*self.terminal())
                self.incomplete(producer, 'CONTROLLER_REQUEST_CHANGED')
                self.assertNotIn(b'CANARY', (producer.private / P.RESPONSE_NAME).read_bytes())

    def test_replaced_parent_refuses_writing_both_old_and_new_directories(self):
        producer = self.make()
        producer.before_driver()
        former = producer.private.with_name(producer.private.name + '-retained')
        producer.private.rename(former)
        producer.private.mkdir(mode=0o700)
        with self.assertRaises(P.ProducerFailure):
            producer.after_driver(*self.terminal())
        self.incomplete(producer, 'CONTROLLER_REQUEST_CHANGED')
        self.assertFalse((former / P.RESPONSE_NAME).exists())
        self.assertEqual(list(producer.private.iterdir()), [])

    def test_symlink_parent_and_nonprivate_parent_refuse_at_construction(self):
        target = self.directory / 'public-parent'
        target.mkdir(mode=0o700)
        alias = self.directory / 'public-parent-link'
        alias.symlink_to(target, target_is_directory=True)
        with self.assertRaises(OSError):
            P.open_directory(alias)
        target.chmod(0o755)
        with self.assertRaises(P.ProducerFailure):
            P.open_directory(target)

    def test_preexisting_request_and_response_are_never_overwritten(self):
        for name in (P.REQUEST_NAME, P.RESPONSE_NAME):
            with self.subTest(name=name):
                producer = self.make()
                if name == P.RESPONSE_NAME:
                    producer.before_driver()
                path = producer.private / name
                path.write_bytes(b'PUBLIC_EXISTING_RETAINED')
                path.chmod(0o400)
                with self.assertRaises(FileExistsError):
                    if name == P.REQUEST_NAME:
                        producer.before_driver()
                    else:
                        producer.after_driver(*self.terminal())
                self.incomplete(producer, 'CONTROLLER_OUTPUT_FAILED')
                self.assertEqual(path.read_bytes(), b'PUBLIC_EXISTING_RETAINED')

    def test_actual_readback_eof_preserves_original_request(self):
        producer = self.make()
        producer.before_driver()
        request = producer.private / P.REQUEST_NAME
        original = request.read_bytes()
        with patch.object(P.os, 'read', return_value=b''):
            with self.assertRaises(P.ProducerFailure):
                producer.after_driver(*self.terminal())
        self.incomplete(producer, 'CONTROLLER_REQUEST_CHANGED')
        self.assertEqual(request.read_bytes(), original)

    def test_partial_write_is_left_in_place_and_original_io_error_rethrown(self):
        producer = self.make()
        original_write = os.write
        original = OSError('PUBLIC_SYNTHETIC_UPPERCASE_CANARY')
        count = 0
        def write(fd, value):
            nonlocal count
            count += 1
            if count == 1:
                return original_write(fd, value[:5])
            raise original
        with patch.object(P.os, 'write', side_effect=write):
            with self.assertRaises(OSError) as observed:
                producer.before_driver()
        self.assertIs(observed.exception, original)
        self.incomplete(producer, 'CONTROLLER_OUTPUT_FAILED')
        self.assertEqual((producer.private / P.REQUEST_NAME).stat().st_size, 5)
        self.assertFalse((producer.private / P.RESPONSE_NAME).exists())
        self.assertNotIn('CANARY', json.dumps(producer.outcome()))

    def test_interval_replacement_or_counter_reset_keeps_raw_failure_and_null_scope(self):
        for change in ('counter_reset', 'interface_replaced'):
            with self.subTest(change=change):
                if change == 'counter_reset':
                    self.before['v000']['links']['eth0']['counters']['rx_bytes'] = 10_000
                else:
                    self.after['v000']['links']['eth0']['identity']['mac'] = '02:ce:00:00:00:ff'
                producer = self.make()
                producer.before_driver()
                with self.assertRaises(P.ProducerFailure):
                    producer.after_driver(*self.terminal())
                self.incomplete(producer, 'CONTROLLER_INPUT_INVALID')
                self.assertEqual(len(json.loads((producer.private / P.RESPONSE_NAME).read_bytes())['after']), 6)
                self.before, self.after = F.snapshots(self.plan)

    def test_input_mutation_does_not_change_pinned_copies_and_observed_change_is_rejected(self):
        producer = self.make()
        original = copy.deepcopy(producer.plan)
        self.plan['context']['config_sha256'] = '0' * 64
        self.binding['config_sha256'] = '0' * 64
        self.assertEqual(producer.plan, original)
        with self.assertRaises(P.ProducerFailure):
            producer.before_driver()
        self.incomplete(producer, 'CONTROLLER_OWNERSHIP_CHANGED')

    def test_required_callbacks_and_exact_context_are_not_optional(self):
        for change in ('collector', 'owner', 'clock', 'namespaces', 'processes', 'binding', 'plan', 'deadline'):
            with self.subTest(change=change):
                options = {}
                if change == 'collector':
                    options['collect'] = None
                elif change == 'owner':
                    options['check_owned'] = None
                elif change == 'clock':
                    options['clock'] = {**self.clock, 'clock_name': 'OTHER'}
                elif change == 'namespaces':
                    values = copy.deepcopy(self.namespaces)
                    values['v001'] = values['v000']
                    options['namespaces'] = values
                elif change == 'processes':
                    options['processes'] = self.processes[:-1]
                elif change == 'binding':
                    options['binding_without_route'] = {**self.binding, 'profile_id_hex': 'bad'}
                elif change == 'plan':
                    value = copy.deepcopy(self.plan)
                    value['routes'].pop()
                    options['route_plan'] = value
                else:
                    options['whole_deadline_ns'] = self.timer()
                with self.assertRaises((P.ProducerFailure, A.ROUTING.RoutingFailure)):
                    self.make(**options)

    def test_phase_order_close_and_exact_output_names_refuse(self):
        producer = self.make()
        with self.assertRaises(P.ProducerFailure):
            producer.after_driver(*self.terminal())
        producer.before_driver()
        raw = (producer.private / P.REQUEST_NAME).read_bytes()
        with self.assertRaises(P.ProducerFailure):
            producer.before_driver()
        with self.assertRaises(P.ProducerFailure):
            producer._publish('../other', {})
        producer.close()
        with self.assertRaises(P.ProducerFailure):
            producer.after_driver(*self.terminal())
        self.assertEqual((producer.private / P.REQUEST_NAME).read_bytes(), raw)


if __name__ == '__main__':
    unittest.main()
