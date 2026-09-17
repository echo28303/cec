"""Public route/accounting fixtures. No namespaces, native code or sockets."""
import copy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('cec_net_routing', ROOT / 'scripts/cec-net-routing.py')
routing = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(routing)


def inputs(count=4):
    context = {'run_id': 'a' * 32, 'manifest_sha256': 'b' * 64,
               'generated_public_sha256': 'c' * 64, 'config_sha256': 'd' * 64,
               'engine_genesis_sha256': 'e' * 64, 'mode': 'cec'}
    roster = [{'operator_id': f'v{i:03}', 'engine_node_id': f'{i + 1:040x}',
               'cec_peer_id': '12D3KooW' + 'A' * 30 + str(i + 1),
               **{service: f'127.0.0.1:{22000 + i * 5 + j}' for j, service in enumerate(routing.SERVICES)}}
              for i in range(count)]
    limits = {'live_pairs_per_forwarder': 64, 'pending_bytes_per_direction': 65536,
              'accept_attempts_per_forwarder': 16384, 'forwarded_bytes_per_forwarder': 8 * 1024**3}
    return context, roster, limits


def link(name, index, kind, peer=None, master=None):
    return {'identity': {'name': name, 'ifindex': index, 'kind': kind,
                        'link_type': 'loopback' if kind == 'loopback' else 'ether',
                        'mac': f'02:ce:00:00:00:{index:02x}', 'mtu': 1500,
                        'peer_ifindex': peer, 'master': master, 'alias': None},
            'counters': dict.fromkeys(routing.COUNTERS, 0)}


def snapshots(plan):
    roles = [row['role'] for row in plan['participants']]
    clock = {'boot_id': '12345678-1234-1234-1234-123456789abc',
             'clock_name': 'CLOCK_MONOTONIC', 'time_namespace': 999}
    before = {}
    for i, role in enumerate([*roles, 'bridge']):
        links = {'lo': link('lo', 1, 'loopback')}
        if role == 'bridge':
            links['br0'] = link('br0', 2, 'bridge')
            links.update({f'b{j}': link(f'b{j}', j + 3, 'veth', 2, 'br0') for j in range(len(roles))})
        else:
            links['eth0'] = link('eth0', 2, 'veth', i + 3)
        before[role] = {'namespace': {'net': i + 100, 'user': 99}, 'clock': copy.deepcopy(clock),
                        'start_ns': 10 + i, 'end_ns': 20 + i, 'links': links}
    after = copy.deepcopy(before)
    for i, role in enumerate([*roles, 'bridge']):
        after[role].update(start_ns=100 + i, end_ns=110 + i)
        for value in after[role]['links'].values():
            value['counters'].update(tx_bytes=(i + 1) * 100, rx_bytes=(i + 1) * 200,
                                     tx_packets=(i + 1) * 2, rx_packets=(i + 1) * 3)
    # Deliberately asynchronous bridge deltas. Live sampling must retain these
    # differences, not pretend they are simultaneous or infer packet loss.
    return before, after


class Routes(unittest.TestCase):
    def test_n4_complete_census_includes_remote_hint_rpc_and_client_abci(self):
        context, roster, limits = inputs()
        plan = routing.build_route_plan(context, roster, limits)
        self.assertEqual(len(plan['routes']), 68)
        self.assertEqual(plan['maximum_pending_userspace_bytes'], 40 * 1024**2)
        for row in roster:
            name = row['operator_id']
            routes = [route for route in plan['routes'] if route['namespace'] == name]
            self.assertEqual(len(routes), 14)
            self.assertEqual(sum(route['service'] == 'native_rpc' and route['direction'] == 'egress' for route in routes), 3)
        self.assertEqual(sum(route['namespace'] == 'client' and route['service'] == 'abci'
                             for route in plan['routes']), 4)
        self.assertEqual(routing.validate_route_plan(plan, context, roster), plan)

    def test_missing_foreign_or_modified_route_refuses(self):
        context, roster, limits = inputs()
        original = routing.build_route_plan(context, roster, limits)
        for change in ('missing', 'foreign', 'wildcard', 'wrong_target'):
            plan = copy.deepcopy(original)
            if change == 'missing':
                plan['routes'].pop()
            elif change == 'foreign':
                plan['routes'].append(copy.deepcopy(plan['routes'][0]))
            elif change == 'wildcard':
                plan['routes'][0]['listen'] = '0.0.0.0:22000'
            else:
                plan['routes'][0]['target_operator'] = 'client'
            with self.subTest(change=change), self.assertRaises(routing.RoutingFailure):
                routing.validate_route_plan(plan, context, roster)

    def test_run_context_and_protocol_identity_are_bound(self):
        context, roster, limits = inputs()
        plan = routing.build_route_plan(context, roster, limits)
        for key in context:
            changed = copy.deepcopy(context)
            changed[key] = 'bft-control' if key == 'mode' else 'f' * len(context[key])
            with self.subTest(key=key), self.assertRaises(routing.RoutingFailure):
                routing.validate_route_plan(plan, changed, roster)
        other = copy.deepcopy(roster)
        other[0]['engine_node_id'] = 'f' * 40
        with self.assertRaises(routing.RoutingFailure):
            routing.validate_route_plan(plan, context, other)

    def test_inputs_reject_duplicate_ports_identifiers_and_non_loopback_endpoints(self):
        for change in ('port', 'operator', 'native', 'cec', 'host', 'leading_zero', 'port_zero'):
            context, roster, limits = inputs()
            field = {'port': 'api', 'operator': 'operator_id', 'native': 'engine_node_id', 'cec': 'cec_peer_id'}.get(change)
            if field:
                roster[1][field] = roster[0][field]
            else:
                roster[0]['api'] = {'host': '172.28.99.2:22000', 'leading_zero': '127.0.0.1:022000',
                                    'port_zero': '127.0.0.1:0'}[change]
            with self.subTest(change=change), self.assertRaises(routing.RoutingFailure):
                routing.build_route_plan(context, roster, limits)

    def test_bounds_reject_boolean_zero_and_oversized_values(self):
        for key in routing.LIMIT_KEYS:
            for value in (True, 0, 2**64):
                context, roster, limits = inputs()
                limits[key] = value
                with self.subTest(key=key, value=value), self.assertRaises(routing.RoutingFailure):
                    routing.build_route_plan(context, roster, limits)
        context, roster, limits = inputs()
        plan = routing.build_route_plan(context, roster, limits)
        plan['participants'][0]['validator'] = 1
        with self.assertRaises(routing.RoutingFailure):
            routing.validate_route_plan(plan, context, roster)

    def test_separate_fault_proxy_and_mutation_refuse(self):
        context, roster, limits = inputs()
        original = copy.deepcopy((context, roster, limits))
        plan = routing.build_route_plan(context, roster, limits)
        self.assertEqual((context, roster, limits), original)
        plan['separate_native_fault_proxy'] = True
        with self.assertRaises(routing.RoutingFailure):
            routing.validate_route_plan(plan, context, roster)


class Accounting(unittest.TestCase):
    def setUp(self):
        self.plan = routing.build_route_plan(*inputs())
        self.before, self.after = snapshots(self.plan)

    def project(self):
        return routing.project_interval(self.plan, self.before, self.after)

    def test_validator_client_and_bridge_are_not_double_counted(self):
        result = self.project()
        self.assertTrue(result['complete_counter_coverage'])
        self.assertEqual(result['whole_validator_veth']['tx_bytes'], 1000)
        self.assertEqual(result['client_veth']['tx_bytes'], 500)
        self.assertEqual(result['whole_participant_veth']['tx_bytes'], 1500)
        self.assertEqual(result['whole_participant_veth']['rx_bytes'], 3000)
        self.assertFalse(result['bridge_added_to_totals'])
        self.assertIsNone(result['physical_ethernet_or_wan_bytes'])
        self.assertIsNone(result['unique_payload_bytes'])

    def test_live_sequential_skew_is_retained_and_not_a_loss_oracle(self):
        result = self.project()
        self.assertTrue(result['complete_counter_coverage'])
        self.assertFalse(result['simultaneous_snapshot'])
        self.assertEqual(result['participant_intervals_ns']['v001']['before'], [11, 21])
        self.assertNotEqual(result['bridge_pair_sequential_delta_differences']['v000']
                            ['participant_tx_minus_bridge_rx'], 0)
        self.assertIsNone(result['traffic_delivery_complete'])

    def test_missing_role_nulls_complete_total_and_preserves_observed_subset(self):
        del self.after['v000']
        result = self.project()
        self.assertFalse(result['complete_counter_coverage'])
        self.assertIsNone(result['whole_participant_veth'])
        self.assertIsNone(result['whole_validator_veth'])
        self.assertEqual(result['observed_participant_subtotal']['tx_bytes'], 1400)
        self.assertEqual(result['failure_codes']['v000'], 'INTERFACE_MISSING_ROLE')

    def test_replaced_interface_and_counter_reset_are_not_valid_subtotals(self):
        self.after['v000']['links']['eth0']['identity']['ifindex'] = 77
        self.before['v001']['links']['eth0']['counters']['rx_bytes'] = 9999
        result = self.project()
        self.assertEqual(result['failure_codes']['v000'], 'INTERFACE_REPLACED')
        self.assertEqual(result['failure_codes']['v001'], 'INTERFACE_COUNTER_RESET')
        self.assertNotIn('v000', result['observed_participants'])
        self.assertEqual(result['observed_participant_subtotal']['tx_bytes'], 1200)

    def test_duplicate_namespace_cannot_yield_a_double_counted_subtotal(self):
        for value in (self.before, self.after):
            value['v001']['namespace']['net'] = value['v000']['namespace']['net']
        result = self.project()
        self.assertFalse(result['complete_counter_coverage'])
        self.assertIsNone(result['observed_participant_subtotal'])
        self.assertIn('topology', result['failure_codes'])

    def test_veth_pairing_and_clock_or_namespace_replacement_are_checked(self):
        for value in (self.before, self.after):
            value['bridge']['links']['b0']['identity']['peer_ifindex'] = 9
        self.after['v001']['clock']['time_namespace'] = 888
        self.after['v002']['namespace']['net'] = 888
        result = self.project()
        self.assertEqual(result['failure_codes']['v000'], 'INTERFACE_VETH_PAIR_IDENTITY')
        self.assertEqual(result['failure_codes']['v001'], 'INTERFACE_CLOCK_CHANGED')
        self.assertEqual(result['failure_codes']['v002'], 'INTERFACE_NAMESPACE_CHANGED')

    def test_wrong_field_type_foreign_link_and_interval_overlap_fail_closed(self):
        self.after['v000']['links']['eth0']['counters']['tx_bytes'] = True
        self.after['v001']['links']['extra'] = link('extra', 3, 'veth', 9)
        self.after['v002']['start_ns'] = 1
        result = self.project()
        self.assertEqual(result['failure_codes']['v000'], 'INTERFACE_COUNTER')
        self.assertEqual(result['failure_codes']['v001'], 'INTERFACE_SET')
        self.assertEqual(result['failure_codes']['v002'], 'INTERFACE_INTERVAL_ORDER')

    def test_drops_remain_explicit_without_invalidating_counter_measurement(self):
        self.after['v000']['links']['eth0']['counters']['rx_dropped'] = 3
        result = self.project()
        self.assertTrue(result['complete_counter_coverage'])
        self.assertEqual(result['whole_validator_veth']['rx_dropped'], 3)
        self.assertIsNone(result['traffic_delivery_complete'])

    def test_projection_preserves_inputs_and_rejects_foreign_participant(self):
        original = copy.deepcopy((self.plan, self.before, self.after))
        self.project()
        self.assertEqual((self.plan, self.before, self.after), original)
        self.after['host'] = copy.deepcopy(self.after['client'])
        with self.assertRaises(routing.RoutingFailure):
            self.project()


if __name__ == '__main__':
    unittest.main()
