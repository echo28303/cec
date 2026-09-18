"""Pure public fixtures for the concurrent namespace-accounting seam."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = module('cec_bench_network_test', 'scripts/cec-bench-network.py')
R = module('cec_net_routing_fixture', 'scripts/cec-net-routing.py')
F = module('cec_net_routing_test_fixture', 'crates/cec-lab/tests/net_routing.py')
HASH = 'a' * 64


class Contract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='network-accounting-public-')
        self.private = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        context, roster, limits = F.inputs()
        self.plan = R.build_route_plan(context, roster, limits)
        self.before, self.after = F.snapshots(self.plan)
        manifest = {'run_id': context['run_id'], 'mode': context['mode'],
            'config_hash_hex': context['config_sha256'], 'profile_id_hex': 'f' * 64,
            'engine_genesis_sha256': context['engine_genesis_sha256']}
        self.run = SimpleNamespace(manifest=manifest, manifest_hash=context['manifest_sha256'])
        self.freezes = {'driver_freeze_sha256': '1' * 64, 'network_freeze_sha256': '2' * 64,
            'driver_sha256': '3' * 64, 'profile': {'Cargo.lock': '4' * 64},
            'source_sha256': {'scripts/cec-bench-network.py': '5' * 64},
            'binary_sha256': {'node': '6' * 64, 'engine': '7' * 64, 'engine_guard': '8' * 64}}
        base = A.expected_binding(self.run, self.freezes, context['generated_public_sha256'])
        self.binding = {**base, 'route_plan_sha256': A.digest(self.plan)}
        self.processes = []
        for index, member in enumerate(roster):
            for offset, kind in enumerate(('node', 'engine')):
                self.processes.append({'operator_id': member['operator_id'], 'kind': kind,
                    'pid': 1000 + index * 2 + offset, 'start_ticks': str(2000 + index * 2 + offset),
                    'boot_id': '12345678-1234-1234-1234-123456789abc',
                    'executable_sha256': self.freezes['binary_sha256']['engine_guard' if kind == 'engine' else kind]})
        self.processes.sort(key=lambda item: (item['operator_id'], item['kind']))

    def write(self, name, value):
        path = self.private / name
        path.write_text(json.dumps(value, sort_keys=True) + '\n')
        path.chmod(0o600)
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def request(self, **changes):
        value = {'schema': 'cec-concurrent-network-accounting-request-v1', 'status': 'READY',
            'failure_codes': [], 'binding': copy.deepcopy(self.binding), 'route_plan': copy.deepcopy(self.plan),
            'owned_process_roster': copy.deepcopy(self.processes), 'before': copy.deepcopy(self.before)}
        value.update(changes)
        request_sha = self.write(A.REQUEST_NAME, value)
        return value, request_sha

    def response(self, request_sha, **changes):
        value = {'schema': 'cec-concurrent-network-accounting-response-v1', 'status': 'COMPLETE',
            'failure_codes': [], 'request_sha256': request_sha, 'binding': copy.deepcopy(self.binding),
            'owned_process_roster': copy.deepcopy(self.processes), 'after': copy.deepcopy(self.after)}
        value.update(changes)
        self.write(A.RESPONSE_NAME, value)
        return value

    def begin(self, **changes):
        base = {key: value for key, value in self.binding.items() if key != 'route_plan_sha256'}
        expected = {'expected_route_plan': self.plan,
                    'expected_namespaces': {name: row['namespace'] for name, row in self.before.items()}}
        expected.update(changes)
        return A.begin(self.private, base, self.processes, self.before['v000']['clock'], **expected)

    def test_complete_raw_interval_preserves_scopes_and_null_physical_claims(self):
        _, request_sha = self.request()
        self.response(request_sha)
        result = A.finish(self.begin(), self.private, 50, 90)
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertEqual(result['whole_validator_veth']['tx_bytes'], 1000)
        self.assertEqual(result['client_veth']['tx_bytes'], 500)
        self.assertEqual(result['whole_participant_veth']['tx_bytes'], 1500)
        self.assertFalse(result['interface_interval']['bridge_added_to_totals'])
        self.assertIsNone(result['physical_ethernet_or_wan_bytes'])
        self.assertIsNone(result['unique_payload_bytes'])
        self.assertIsNone(result['traffic_delivery_complete'])
        self.assertEqual(A.sanitize(result), result)

    def test_absent_request_and_response_are_incomplete_null(self):
        absent = self.begin()['result']
        self.assertEqual(absent['failure_codes'], ['NETWORK_ACCOUNTING_REQUEST_ABSENT'])
        self.assertIsNone(absent['whole_participant_veth'])
        _, request_sha = self.request()
        missing = A.finish(self.begin(), self.private, 50, 90)
        self.assertEqual(missing['failure_codes'], ['NETWORK_ACCOUNTING_RESPONSE_ABSENT'])
        self.assertEqual(missing['request_sha256'], request_sha)

    def test_run_mode_config_profile_freeze_and_owned_roster_mismatch_refuse(self):
        cases = [('run_id', 'b' * 32), ('mode', 'bft-control'), ('config_sha256', 'b' * 64),
                 ('profile_id_hex', 'b' * 64), ('freeze_sha256', 'b' * 64)]
        for field, changed in cases:
            with self.subTest(field=field):
                request = {'schema': 'cec-concurrent-network-accounting-request-v1', 'status': 'READY',
                    'failure_codes': [], 'binding': {**self.binding, field: changed},
                    'route_plan': copy.deepcopy(self.plan), 'owned_process_roster': copy.deepcopy(self.processes),
                    'before': copy.deepcopy(self.before)}
                self.write(A.REQUEST_NAME, request)
                self.assertEqual(self.begin()['result']['failure_codes'], ['NETWORK_ACCOUNTING_CONTEXT_CHANGED'])
        request, _ = self.request()
        request['owned_process_roster'][0]['start_ticks'] = '999'
        self.write(A.REQUEST_NAME, request)
        self.assertEqual(self.begin()['result']['failure_codes'], ['NETWORK_ACCOUNTING_OWNED_ROSTER_CHANGED'])

    def test_missing_reset_replaced_and_duplicate_namespace_null_complete_totals(self):
        mutations = {}
        missing = copy.deepcopy(self.after); del missing['v000']; mutations['missing'] = missing
        reset = copy.deepcopy(self.after); reset['v000']['links']['eth0']['counters']['rx_bytes'] = -1; mutations['reset'] = reset
        replaced = copy.deepcopy(self.after); replaced['v000']['links']['eth0']['identity']['ifindex'] = 77; mutations['replaced'] = replaced
        duplicate = copy.deepcopy(self.after); duplicate['v001']['namespace']['net'] = duplicate['v000']['namespace']['net']; mutations['duplicate'] = duplicate
        for name, after in mutations.items():
            with self.subTest(name=name):
                _, request_sha = self.request()
                self.response(request_sha, after=after)
                result = A.finish(self.begin(), self.private, 50, 90)
                self.assertEqual(result['status'], 'INCOMPLETE')
                self.assertIn('NETWORK_ACCOUNTING_NAMESPACE_CONTEXT' if name == 'duplicate'
                              else 'NETWORK_ACCOUNTING_INTERFACE_INCOMPLETE', result['failure_codes'])
                self.assertIsNone(result['whole_participant_veth'])

    def test_request_replacement_boundaries_clock_and_controller_failure_refuse(self):
        _, request_sha = self.request()
        self.response('f' * 64)
        self.assertEqual(A.finish(self.begin(), self.private, 50, 90)['failure_codes'],
                         ['NETWORK_ACCOUNTING_REQUEST_REPLACED'])
        self.response(request_sha)
        self.assertEqual(A.finish(self.begin(), self.private, 10, 90)['failure_codes'],
                         ['NETWORK_ACCOUNTING_BEFORE_BOUNDARY'])
        changed = copy.deepcopy(self.after)
        changed['v000']['clock']['time_namespace'] = 123
        self.response(request_sha, after=changed)
        result = A.finish(self.begin(), self.private, 50, 90)
        self.assertIn('NETWORK_ACCOUNTING_CLOCK_CONTEXT', result['failure_codes'])
        self.response(request_sha, status='INCOMPLETE', failure_codes=['CONTROLLER_COLLECTION_FAILED'], after={})
        failed = A.finish(self.begin(), self.private, 50, 90)
        self.assertEqual(failed['failure_codes'], ['CONTROLLER_COLLECTION_FAILED'])
        self.assertIsNone(failed['interface_interval'])

    def accounting_result(self, *, before=None, after=None):
        _, request_sha = self.request(before=self.before if before is None else before)
        self.response(request_sha, after=self.after if after is None else after)
        return A.finish(self.begin(), self.private, 50, 90)

    def test_expected_roster_uses_actual_guard_executable(self):
        records = [{'operator': row['operator_id'], 'kind': row['kind'], 'pid': row['pid'],
                    'start_ticks': row['start_ticks'], 'boot_id': row['boot_id']} for row in self.processes]
        self.assertEqual(A.expected_processes(records, self.freezes['binary_sha256']), self.processes)
        binaries = dict(self.freezes['binary_sha256'])
        del binaries['engine_guard']
        with self.assertRaisesRegex(A.NetworkFailure, '^NETWORK_ACCOUNTING_BINARY_FREEZE$'):
            A.expected_processes(records, binaries)

    def test_arbitrary_uppercase_controller_failure_text_is_not_public(self):
        canary = 'PUBLIC_SYNTHETIC_CANARY_NOT_A_SECRET'
        self.reject_projection(A.incomplete(self.binding, canary))
        self.request(status='INCOMPLETE', failure_codes=[canary])
        self.assertEqual(self.begin()['result']['failure_codes'], ['NETWORK_ACCOUNTING_FAILURE_CODES'])
        _, request_hash = self.request()
        self.response(request_hash, status='INCOMPLETE', failure_codes=[canary], after={})
        self.assertEqual(A.finish(self.begin(), self.private, 50, 90)['failure_codes'],
                         ['NETWORK_ACCOUNTING_FAILURE_CODES'])

    def test_request_cannot_authorize_its_own_routes_or_namespace_identity(self):
        for field, changed in (('engine_node_id', '9' * 40),
                               ('cec_peer_id', '12D3KooW' + 'A' * 30 + '9'),
                               ('api', '127.0.0.1:29999')):
            with self.subTest(field=field):
                roster = copy.deepcopy(self.plan['roster'])
                roster[0][field] = changed
                substituted = R.build_route_plan(self.plan['context'], roster, self.plan['limits'])
                self.request(route_plan=substituted,
                    binding={**self.binding, 'route_plan_sha256': A.digest(substituted)})
                self.assertEqual(self.begin()['result']['failure_codes'],
                                 ['NETWORK_ACCOUNTING_EXPECTED_ROUTE_PLAN_CHANGED'])
        self.request()
        for key, code in (('expected_route_plan', 'NETWORK_ACCOUNTING_EXPECTED_ROUTE_PLAN_ABSENT'),
                          ('expected_namespaces', 'NETWORK_ACCOUNTING_EXPECTED_NAMESPACES_ABSENT')):
            self.assertEqual(self.begin(**{key: None})['result']['failure_codes'], [code])
        before = copy.deepcopy(self.before)
        before['v000']['namespace']['net'] += 10000
        self.request(before=before)
        self.assertEqual(self.begin()['result']['failure_codes'], ['NETWORK_ACCOUNTING_NAMESPACE_CONTEXT'])

    def test_replaced_or_changed_request_file_after_begin_is_rejected(self):
        for replacement in ('inode', 'content'):
            with self.subTest(replacement=replacement):
                request, request_hash = self.request()
                self.response(request_hash)
                state = self.begin()
                path = self.private / A.REQUEST_NAME
                if replacement == 'inode':
                    other = self.private / 'public-replacement.json'
                    other.write_bytes(path.read_bytes())
                    other.chmod(0o600)
                    other.replace(path)
                else:
                    request['failure_codes'] = ['PUBLIC_SYNTHETIC_CHANGE']
                    self.write(A.REQUEST_NAME, request)
                result = A.finish(state, self.private, 50, 90)
                self.assertEqual(result['failure_codes'], ['NETWORK_ACCOUNTING_REQUEST_REPLACED'])
                self.assertIsNone(result['whole_participant_veth'])

    def test_private_input_rejects_symlinks_fifo_shared_parent_and_hardlinks(self):
        self.request()
        path = self.private / A.REQUEST_NAME
        alias = self.private / 'alias.json'
        alias.symlink_to(path)
        with self.assertRaises(OSError):
            A._read(alias)
        fifo = self.private / 'fifo.json'
        os.mkfifo(fifo, 0o600)
        with self.assertRaisesRegex(A.NetworkFailure, '^NETWORK_ACCOUNTING_PRIVATE_FILE$'):
            A._read(fifo)
        linked = self.private / 'hardlink.json'
        os.link(path, linked)
        with self.assertRaisesRegex(A.NetworkFailure, '^NETWORK_ACCOUNTING_PRIVATE_FILE$'):
            A._read(path)
        linked.unlink()
        self.private.chmod(0o755)
        try:
            with self.assertRaisesRegex(A.NetworkFailure, '^NETWORK_ACCOUNTING_PRIVATE_DIRECTORY$'):
                A._read(path)
        finally:
            self.private.chmod(0o700)

    def test_private_input_rejects_replacement_during_held_read(self):
        self.request()
        path = self.private / A.REQUEST_NAME
        real_read, replaced = os.read, False
        def changing_read(fd, maximum):
            nonlocal replaced
            data = real_read(fd, maximum)
            if data and not replaced:
                replaced = True
                other = self.private / 'replacement.json'
                other.write_bytes(path.read_bytes())
                other.chmod(0o600)
                other.replace(path)
            return data
        with patch.object(A.os, 'read', changing_read):
            with self.assertRaisesRegex(A.NetworkFailure, '^NETWORK_ACCOUNTING_INPUT_CHANGED$'):
                A._read(path)

    def test_routing_loader_executes_held_verified_source_without_second_read(self):
        path = self.private / 'public-routing.py'
        raw = b'PUBLIC_VALUE = 1\n'
        path.write_bytes(raw)
        reader = A._bytes
        def replace_after_read(source, private):
            held = reader(source, private)
            path.write_bytes(b"raise RuntimeError('PUBLIC_UNREVIEWED_SOURCE')\n")
            return held
        with patch.object(A, 'ROUTING_PATH', path), \
             patch.object(A, 'ROUTING_SHA256', hashlib.sha256(raw).hexdigest()), \
             patch.object(A, '_bytes', replace_after_read):
            self.assertEqual(A._routing().PUBLIC_VALUE, 1)

    def test_sanitizer_refuses_substituted_dynamic_role_names(self):
        result = self.accounting_result()
        interval = result['interface_interval']
        for field in ('participant_intervals_ns', 'observed_participants',
                      'bridge_pair_sequential_delta_differences'):
            interval[field]['public_synthetic_canary'] = interval[field].pop('v000')
        self.reject_projection(result)

    def reject_projection(self, value):
        with self.assertRaises(A.NetworkFailure) as failure:
            A.sanitize(value)
        self.assertRegex(str(failure.exception), r'^[A-Z][A-Z0-9_]{0,95}$')
        self.assertNotIn('PUBLIC_SYNTHETIC', str(failure.exception))

    def test_sanitize_rejects_extra_nested_interval_material_reproduction(self):
        result = self.accounting_result()
        self.assertEqual(result['status'], 'COMPLETE')
        result['interface_interval']['unexpected_private_material'] = 'PUBLIC_SYNTHETIC_CANARY_NOT_A_SECRET'
        self.reject_projection(result)

    def test_sanitize_rejects_matching_invalid_top_and_nested_counter_reproduction(self):
        result = self.accounting_result()
        result['interface_interval']['whole_participant_veth']['tx_bytes'] = 'PUBLIC_SYNTHETIC_INVALID_COUNTER'
        result['whole_participant_veth']['tx_bytes'] = 'PUBLIC_SYNTHETIC_INVALID_COUNTER'
        self.reject_projection(result)

    def test_sanitize_rejects_arbitrary_incomplete_subtrees_reproduction(self):
        complete = self.accounting_result()
        result = A.incomplete(complete['binding'], 'CONTROLLER_COLLECTION_FAILED',
            request_sha256=complete['request_sha256'], route_plan_sha256=complete['route_plan_sha256'])
        self.assertEqual(A.sanitize(result), result)
        result['collection_boundaries_ns'] = {'unexpected_private_material': 'PUBLIC_SYNTHETIC_CANARY_NOT_A_SECRET'}
        result['interface_interval'] = {'unexpected_private_material': 'PUBLIC_SYNTHETIC_CANARY_NOT_A_SECRET'}
        self.reject_projection(result)

    def test_sanitize_retains_legitimate_incomplete_per_role_observations(self):
        for reason in ('missing_validator', 'missing_client', 'missing_bridge', 'missing_all',
                       'replaced', 'clock_changed', 'pair_mismatch', 'topology'):
            with self.subTest(reason=reason):
                before, after = copy.deepcopy(self.before), copy.deepcopy(self.after)
                if reason.startswith('missing_'):
                    role = {'missing_validator': 'v000', 'missing_client': 'client',
                            'missing_bridge': 'bridge'}.get(reason)
                    if role is None:
                        after.clear()
                    else:
                        del after[role]
                elif reason == 'replaced':
                    after['v000']['links']['eth0']['identity']['ifindex'] = 77
                elif reason == 'clock_changed':
                    after['v000']['clock']['time_namespace'] += 1
                elif reason == 'pair_mismatch':
                    for snapshots in (before, after):
                        snapshots['bridge']['links']['b0']['identity']['peer_ifindex'] = 9
                else:
                    for snapshots in (before, after):
                        snapshots['v001']['namespace']['net'] = snapshots['v000']['namespace']['net']
                # Exercise the projector's complete range of partial shapes
                # directly. The consumer additionally refuses some namespace
                # or clock substitutions before invoking that projector.
                interval = R.project_interval(self.plan, before, after)
                result = A.incomplete(self.binding, 'NETWORK_ACCOUNTING_INTERFACE_INCOMPLETE',
                    *sorted(set(interval['failure_codes'].values())),
                    request_sha256='1' * 64, route_plan_sha256=self.binding['route_plan_sha256'])
                result.update(interface_interval=interval,
                    collection_boundaries_ns={'driver_started_ns': 50, 'driver_finished_ns': 90})
                self.assertEqual(result['status'], 'INCOMPLETE')
                sanitized = A.sanitize(result)
                self.assertEqual(sanitized, result)
                self.assertIsNone(sanitized['whole_participant_veth'])
                self.assertIsNone(sanitized['whole_validator_veth'])
                self.assertIsNone(sanitized['client_veth'])
                interval = sanitized['interface_interval']
                if reason == 'topology':
                    self.assertIsNone(interval['observed_participant_subtotal'])
                    self.assertIsNone(interval['clock'])
                    self.assertEqual(set(interval['observed_participants']), set(before) - {'bridge'})
                elif reason == 'missing_all':
                    self.assertEqual(interval['observed_participants'], {})
                    self.assertEqual(interval['observed_participant_subtotal'], dict.fromkeys(R.COUNTERS, 0))
                elif reason != 'missing_client':
                    self.assertEqual(interval['client_veth']['tx_bytes'], 500)
                if reason == 'pair_mismatch':
                    self.assertIn('v000', interval['participant_intervals_ns'])
                    self.assertNotIn('v000', interval['observed_participants'])
                    self.assertNotIn('v000', interval['bridge_pair_sequential_delta_differences'])

    def test_sanitize_retains_null_absent_or_controller_failed_results(self):
        absent = self.begin()['result']
        self.assertEqual(A.sanitize(absent), absent)
        self.request()
        missing = A.finish(self.begin(), self.private, 50, 90)
        self.assertEqual(A.sanitize(missing), missing)
        _, request_sha = self.request()
        self.response(request_sha, status='INCOMPLETE', failure_codes=['CONTROLLER_COLLECTION_FAILED'], after={})
        failed = A.finish(self.begin(), self.private, 50, 90)
        self.assertEqual(A.sanitize(failed), failed)

    def test_sanitize_allowlists_every_nested_object_and_public_limitations(self):
        original = self.accounting_result()
        paths = [
            ('binding',), ('collection_boundaries_ns',), ('interface_interval',),
            ('interface_interval', 'context'), ('interface_interval', 'clock'),
            ('interface_interval', 'participant_intervals_ns', 'v000'),
            ('interface_interval', 'observed_participants', 'v000'),
            ('interface_interval', 'observed_participants', 'v000', 'veth'),
            ('interface_interval', 'observed_participants', 'v000', 'loopback'),
            ('interface_interval', 'observed_participant_subtotal'),
            ('interface_interval', 'whole_participant_veth'),
            ('interface_interval', 'whole_validator_veth'),
            ('interface_interval', 'client_veth'),
            ('interface_interval', 'bridge_pair_sequential_delta_differences', 'v000'),
        ]
        for path in paths:
            with self.subTest(path=path):
                result = copy.deepcopy(original)
                row = result
                for key in path:
                    row = row[key]
                row['unexpected_private_material'] = 'PUBLIC_SYNTHETIC_CANARY_NOT_A_SECRET'
                self.reject_projection(result)
        result = copy.deepcopy(original)
        result['interface_interval']['limitations'][0] = 'PUBLIC_SYNTHETIC_CANARY_NOT_A_SECRET'
        self.reject_projection(result)

    def test_sanitize_rejects_counter_types_bounds_and_self_consistent_false_totals(self):
        original = self.accounting_result()
        for invalid in (True, False, None, '123', 1.0, -1, R.MAX_COUNTER + 1):
            with self.subTest(counter=repr(invalid)):
                result = copy.deepcopy(original)
                result['interface_interval']['observed_participants']['v000']['veth']['tx_bytes'] = invalid
                self.reject_projection(result)
        for target in ('whole_participant_veth', 'whole_validator_veth', 'client_veth'):
            with self.subTest(total=target):
                result = copy.deepcopy(original)
                # The top and nested summaries agree; the actual per-role sum
                # must still reject the forged total rather than trust a join.
                changed = result[target]['tx_bytes'] + 1
                result[target]['tx_bytes'] = changed
                result['interface_interval'][target]['tx_bytes'] = changed
                self.reject_projection(result)
        result = copy.deepcopy(original)
        result['interface_interval']['observed_participant_subtotal']['tx_bytes'] += 1
        self.reject_projection(result)
        result = copy.deepcopy(original)
        result['whole_validator_veth'] = copy.deepcopy(result['whole_participant_veth'])
        result['interface_interval']['whole_validator_veth'] = copy.deepcopy(result['whole_participant_veth'])
        self.reject_projection(result)

    def test_sanitize_does_not_limit_valid_aggregate_sums_to_one_counter_width(self):
        result = self.accounting_result()
        interval = result['interface_interval']
        roles = list(interval['observed_participants'])
        for row in interval['observed_participants'].values():
            row['veth'] = dict.fromkeys(R.COUNTERS, R.MAX_COUNTER)
        participant = dict.fromkeys(R.COUNTERS, len(roles) * R.MAX_COUNTER)
        validators = dict.fromkeys(R.COUNTERS, (len(roles) - 1) * R.MAX_COUNTER)
        client = dict.fromkeys(R.COUNTERS, R.MAX_COUNTER)
        interval['observed_participant_subtotal'] = copy.deepcopy(participant)
        for name, total in (('whole_participant_veth', participant), ('whole_validator_veth', validators),
                            ('client_veth', client)):
            interval[name] = copy.deepcopy(total)
            result[name] = copy.deepcopy(total)
        self.assertGreater(participant['tx_bytes'], R.MAX_COUNTER)
        self.assertEqual(A.sanitize(result), result)

    def test_sanitize_rejects_clock_and_collection_boundary_tampering(self):
        original = self.accounting_result()
        mutations = [
            (('collection_boundaries_ns', 'driver_started_ns'), True),
            (('collection_boundaries_ns', 'driver_started_ns'), 91),
            (('collection_boundaries_ns', 'driver_finished_ns'), R.MAX_COUNTER + 1),
            (('interface_interval', 'clock', 'boot_id'), 'PUBLIC_SYNTHETIC_NOT_A_BOOT_ID'),
            (('interface_interval', 'clock', 'clock_name'), 'CLOCK_REALTIME'),
            (('interface_interval', 'clock', 'time_namespace'), True),
            (('interface_interval', 'clock', 'time_namespace'), 0),
            (('interface_interval', 'participant_intervals_ns', 'v000', 'before'), [10, 51]),
            (('interface_interval', 'participant_intervals_ns', 'client', 'after'), [89, 110]),
            (('interface_interval', 'participant_intervals_ns', 'bridge', 'after'), [100, 99]),
            (('interface_interval', 'participant_intervals_ns', 'v000', 'before'), [True, 20]),
            (('interface_interval', 'participant_intervals_ns', 'v000', 'before'), [10, 20, 30]),
        ]
        for path, changed in mutations:
            with self.subTest(path=path, changed=changed):
                result = copy.deepcopy(original)
                row = result
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = changed
                self.reject_projection(result)

    def test_sanitize_rejects_context_hash_and_status_join_tampering(self):
        original = self.accounting_result()
        for field in R.CONTEXT_KEYS:
            with self.subTest(context=field):
                result = copy.deepcopy(original)
                result['interface_interval']['context'][field] = 'bft-control' if field == 'mode' else '9' * len(result['binding'][field])
                self.reject_projection(result)
        for field in ('request_sha256', 'route_plan_sha256'):
            for invalid in (None, True, {'private': 'PUBLIC_SYNTHETIC_CANARY'}, 'not-a-hash', 'F' * 64):
                with self.subTest(hash=field, invalid=invalid):
                    result = copy.deepcopy(original)
                    result[field] = invalid
                    self.reject_projection(result)
        result = copy.deepcopy(original)
        result['route_plan_sha256'] = '9' * 64
        self.reject_projection(result)
        result = copy.deepcopy(original)
        result['binding']['route_plan_sha256'] = '9' * 64
        self.reject_projection(result)
        result = copy.deepcopy(original)
        result['interface_interval']['complete_counter_coverage'] = 1
        self.reject_projection(result)
        result = copy.deepcopy(original)
        result['interface_interval'] = None
        self.reject_projection(result)

    def test_sanitize_rejects_partial_census_forgery_and_incomplete_totals(self):
        after = copy.deepcopy(self.after)
        del after['v000']
        original = self.accounting_result(after=after)
        for mutation in ('observed_without_bracket', 'missing_failure', 'invented_topology',
                         'unknown_failure', 'failure_join', 'subtotal', 'complete_total'):
            with self.subTest(mutation=mutation):
                result = copy.deepcopy(original)
                interval = result['interface_interval']
                if mutation == 'observed_without_bracket':
                    interval['observed_participants']['v000'] = copy.deepcopy(interval['observed_participants']['v001'])
                elif mutation == 'missing_failure':
                    interval['failure_codes'].clear()
                elif mutation == 'invented_topology':
                    interval['failure_codes']['v000'] = 'INTERFACE_NAMESPACE_OR_CLOCK_CENSUS'
                elif mutation == 'unknown_failure':
                    interval['failure_codes']['v000'] = 'PUBLIC_SYNTHETIC_CANARY'
                elif mutation == 'failure_join':
                    result['failure_codes'].append('CONTROLLER_COLLECTION_FAILED')
                elif mutation == 'subtotal':
                    interval['observed_participant_subtotal']['tx_bytes'] += 1
                else:
                    result['whole_participant_veth'] = copy.deepcopy(interval['observed_participant_subtotal'])
                self.reject_projection(result)

    def test_sanitize_bounds_bridge_skew_and_never_invents_physical_or_delivery_claims(self):
        original = self.accounting_result()
        self.assertLess(original['interface_interval']['bridge_pair_sequential_delta_differences']['v000']
                        ['participant_tx_minus_bridge_rx'], 0)
        self.assertEqual(A.sanitize(original), original)
        for changed in (True, 'PUBLIC_SYNTHETIC_NOT_A_COUNTER', R.MAX_COUNTER + 1, -R.MAX_COUNTER - 1):
            result = copy.deepcopy(original)
            result['interface_interval']['bridge_pair_sequential_delta_differences']['v000']['participant_tx_minus_bridge_rx'] = changed
            self.reject_projection(result)
        for field in ('physical_ethernet_or_wan_bytes', 'unique_payload_bytes', 'traffic_delivery_complete'):
            for nested in (False, True):
                with self.subTest(field=field, nested=nested):
                    result = copy.deepcopy(original)
                    (result['interface_interval'] if nested else result)[field] = 0
                    self.reject_projection(result)
        for field in ('bridge_added_to_totals', 'simultaneous_snapshot'):
            result = copy.deepcopy(original)
            result['interface_interval'][field] = 0
            self.reject_projection(result)

    def test_sanitize_reconstructs_fresh_nested_values_without_input_aliases(self):
        result = self.accounting_result()
        pristine = copy.deepcopy(result)
        sanitized = A.sanitize(result)
        self.assertEqual(result, pristine)
        result['collection_boundaries_ns']['driver_finished_ns'] = 1
        result['interface_interval']['clock']['boot_id'] = 'PUBLIC_SYNTHETIC_CANARY'
        result['interface_interval']['observed_participants']['v000']['veth']['tx_bytes'] = 999
        result['interface_interval']['participant_intervals_ns']['v000']['before'][0] = 999
        result['interface_interval']['limitations'].append('PUBLIC_SYNTHETIC_CANARY')
        result['binding']['mode'] = 'bft-control'
        self.assertEqual(sanitized, pristine)


if __name__ == '__main__':
    unittest.main()
