"""Linux socket reproduction of the namespace CEC ingress port collision.

Public loopback fixtures only. These demonstrate the locked libp2p TCP bind
sequence and an alternative proxy ingress port; they are not a native gate.
"""
import errno
import copy
import importlib.util
from pathlib import Path
import socket
import unittest
from contextlib import ExitStack


class PortReuse(unittest.TestCase):
    def sockets(self, same_ingress_port=True):
        stack = ExitStack()
        self.addCleanup(stack.close)
        node = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        node.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        node.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        node.bind(('127.0.0.1', 0))
        node.listen(1)
        ingress = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        # Namespace forwarding listeners do not opt into SO_REUSEPORT.
        ingress.bind(('127.0.0.2', node.getsockname()[1] if same_ingress_port else 0))
        ingress.listen(1)
        ingress.settimeout(1)
        dial = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        dial.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        dial.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        dial.settimeout(1)
        return stack, node, ingress, dial

    def test_same_port_ingress_refuses_wildcard_reuse_before_any_connect(self):
        _, node, ingress, dial = self.sockets()
        with self.assertRaises(OSError) as observed:
            dial.bind(('0.0.0.0', node.getsockname()[1]))
        self.assertEqual(observed.exception.errno, errno.EADDRINUSE)
        ingress.setblocking(False)
        with self.assertRaises(BlockingIOError):
            ingress.accept()

    def test_distinct_ingress_port_preserves_reuse_and_connectivity(self):
        stack, node, ingress, dial = self.sockets(False)
        self.assertNotEqual(node.getsockname()[1], ingress.getsockname()[1])
        dial.bind(('0.0.0.0', node.getsockname()[1]))
        dial.connect(ingress.getsockname())
        accepted, _ = ingress.accept()
        stack.enter_context(accepted)
        accepted.settimeout(1)
        self.assertEqual(dial.getsockname()[1], node.getsockname()[1])
        dial.sendall(b'public-port-reuse-probe')
        self.assertEqual(accepted.recv(64), b'public-port-reuse-probe')

    def test_ephemeral_source_port_works_with_original_ingress(self):
        stack, node, ingress, dial = self.sockets()
        dial.connect(ingress.getsockname())
        accepted, _ = ingress.accept()
        stack.enter_context(accepted)
        accepted.settimeout(1)
        self.assertNotEqual(dial.getsockname()[1], node.getsockname()[1])
        accepted.sendall(b'public-ephemeral-probe')
        self.assertEqual(dial.recv(64), b'public-ephemeral-probe')


ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('port_reuse_route_fixtures', ROOT / 'crates/cec-lab/tests/net_routing.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class RoutePolicy(unittest.TestCase):
    def test_cec_ingress_has_dedicated_noncolliding_ports_in_both_modes(self):
        for count in (1, 4, 16):
            for mode in ('cec', 'bft-control'):
                context, roster, limits = F.inputs(count)
                context['mode'] = mode
                # Include endpoints in the selected ingress allocation range.
                for index, row in enumerate(roster):
                    row['cec_peer_id'] = '12D3KooW' + 'A' * 30 + 'ABCDEFGHJKLMNPQR'[index]
                    for offset, service in enumerate(F.routing.SERVICES):
                        row[service] = f'127.0.0.1:{32768 + index * 5 + offset}'
                plan = F.routing.build_route_plan(context, roster, limits)
                occupied = {F.routing.loopback_port(row[s]) for row in roster for s in F.routing.SERVICES}
                ingress = {r['target_operator']: r for r in plan['routes']
                           if r['service'] == 'cec_peer' and r['direction'] == 'ingress'}
                ports = [int(r['listen'].rsplit(':', 1)[1]) for r in ingress.values()]
                with self.subTest(count=count, mode=mode):
                    self.assertEqual(len(set(ports)), count)
                    self.assertTrue(all(1024 <= p <= 65535 and p not in occupied for p in ports))
                    for route in plan['routes']:
                        if route['service'] == 'cec_peer' and route['direction'] == 'egress':
                            self.assertEqual(route['target'], ingress[route['target_operator']]['listen'])
                        elif route['direction'] == 'ingress':
                            source = next(r for r in roster if r['operator_id'] == route['target_operator'])
                            self.assertEqual(route['target'], source[route['service']])
                    self.assertEqual(F.routing.validate_route_plan(plan, context, roster), plan)

    def test_old_shared_port_routes_are_rejected_by_active_plan(self):
        context, roster, limits = F.inputs()
        current = F.routing.build_route_plan(context, roster, limits)
        old = copy.deepcopy(current)
        for route in old['routes']:
            if route['service'] != 'cec_peer':
                continue
            source = next(r for r in roster if r['operator_id'] == route['target_operator'])
            field = 'listen' if route['direction'] == 'ingress' else 'target'
            route[field] = route[field].rsplit(':', 1)[0] + ':' + source['cec_peer'].rsplit(':', 1)[1]
        with self.assertRaises(F.routing.RoutingFailure):
            F.routing.validate_route_plan(old, context, roster)
        old = copy.deepcopy(current)
        old['schema'] = 'cec-isolated-network-routes-v1'
        with self.assertRaises(F.routing.RoutingFailure):
            F.routing.validate_route_plan(old, context, roster)


if __name__ == '__main__':
    unittest.main()
