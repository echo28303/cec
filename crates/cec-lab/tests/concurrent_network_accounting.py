"""Pure public fixtures for the concurrent namespace-accounting seam."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest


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
            'binary_sha256': {'node': '6' * 64, 'engine': '7' * 64}}
        base = A.expected_binding(self.run, self.freezes, context['generated_public_sha256'])
        self.binding = {**base, 'route_plan_sha256': A.digest(self.plan)}
        self.processes = []
        for index, member in enumerate(roster):
            for offset, kind in enumerate(('node', 'engine')):
                self.processes.append({'operator_id': member['operator_id'], 'kind': kind,
                    'pid': 1000 + index * 2 + offset, 'start_ticks': str(2000 + index * 2 + offset),
                    'boot_id': '12345678-1234-1234-1234-123456789abc',
                    'executable_sha256': self.freezes['binary_sha256'][kind]})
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

    def begin(self):
        base = {key: value for key, value in self.binding.items() if key != 'route_plan_sha256'}
        return A.begin(self.private, base, self.processes, self.before['v000']['clock'])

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
                self.assertIn('NETWORK_ACCOUNTING_INTERFACE_INCOMPLETE', result['failure_codes'])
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
        self.assertIn('INTERFACE_CLOCK_CHANGED', result['failure_codes'])
        self.response(request_sha, status='INCOMPLETE', failure_codes=['CONTROLLER_COLLECTION_FAILED'], after={})
        failed = A.finish(self.begin(), self.private, 50, 90)
        self.assertEqual(failed['failure_codes'], ['CONTROLLER_COLLECTION_FAILED'])
        self.assertIsNone(failed['interface_interval'])


if __name__ == '__main__':
    unittest.main()
