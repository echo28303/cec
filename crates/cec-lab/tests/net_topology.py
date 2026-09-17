"""Fixed public-fixture tests for topology identity and counter accounting.

These do not start namespaces, native code, CEC, packet capture or traffic.
The separate --calibrate command supplies the real isolated plumbing evidence.
"""
import copy
import importlib.util
import os
from pathlib import Path
import signal
import unittest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("cec_net_topology", ROOT / "scripts/cec-net-topology.py")
topology = importlib.util.module_from_spec(spec)
spec.loader.exec_module(topology)


def link(name, index, kind, peer=None, master=None):
    return {"identity": {"ifindex": index, "name": name, "kind": kind,
                         "link_type": "loopback" if name == "lo" else "ether",
                         "mac": "00:00:00:00:00:00" if name == "lo" else f"02:ce:00:00:00:{index:02x}",
                         "mtu": 65536 if name == "lo" else 1500, "peer_ifindex": peer,
                         "master": master, "alias": None},
            "counters": dict.fromkeys(topology.COUNTERS, 0)}


def fixture():
    initial = {}
    for index, role in enumerate(topology.ROLES):
        initial[role] = {"namespace": {"net": index + 100, "user": 99}, "start_ns": 10, "end_ns": 20,
                         "links": {"lo": link("lo", 1, "loopback"),
                                   "eth0": link("eth0", 2, "veth", index + 3)}}
    initial["bridge"] = {"namespace": {"net": 104, "user": 99}, "start_ns": 10, "end_ns": 20,
                         "links": {"lo": link("lo", 1, "loopback"), "br0": link("br0", 2, "bridge"),
                                   **{f"b{i}": link(f"b{i}", i + 3, "veth", 2, "br0") for i in range(3)}}}
    final = copy.deepcopy(initial)
    for value in final.values():
        value.update(start_ns=30, end_ns=40)
    for index, role in enumerate(topology.ROLES):
        values = final[role]["links"]["eth0"]["counters"]
        values.update(tx_bytes=100 * (index + 1), rx_bytes=150 * (index + 1),
                      tx_packets=index + 2, rx_packets=index + 3)
        port = final["bridge"]["links"][f"b{index}"]["counters"]
        port.update(tx_bytes=values["rx_bytes"], rx_bytes=values["tx_bytes"],
                    tx_packets=values["rx_packets"], rx_packets=values["tx_packets"])
        final[role]["links"]["lo"]["counters"].update(tx_bytes=999, rx_bytes=999, tx_packets=10, rx_packets=10)
    # Bridge upper-interface counters are a separate boundary, never totals.
    final["bridge"]["links"]["br0"]["counters"].update(tx_bytes=8888, rx_bytes=7777)
    return initial, final


class Accounting(unittest.TestCase):
    def rejection(self, code, call):
        with self.assertRaisesRegex(topology.Failure, "^" + code + "$"):
            call()

    def test_sum_uses_only_participant_veth_and_preserves_broadcast_asymmetry(self):
        initial, final = fixture()
        result = topology.aggregate(initial, final)
        self.assertEqual(result["whole_participant_veth"]["tx_bytes"], 600)
        self.assertEqual(result["whole_participant_veth"]["rx_bytes"], 900)
        self.assertEqual(result["participants"]["client"]["loopback"]["tx_bytes"], 999)
        self.assertIsNone(result["unique_transmitted_bytes"])
        self.assertIsNone(result["physical_ethernet_or_wan_bytes"])
        self.assertTrue(result["complete_for_declared_synthetic_interval"])

    def test_same_name_different_ifindex_mac_peer_or_namespace_refuses(self):
        for field, replacement in (("ifindex", 99), ("mac", "02:ff:00:00:00:01"), ("peer_ifindex", 88)):
            initial, final = fixture()
            final["client"]["links"]["eth0"]["identity"][field] = replacement
            self.rejection("INTERFACE_REPLACED", lambda: topology.aggregate(initial, final))
        initial, final = fixture()
        final["client"]["namespace"]["net"] = 999
        self.rejection("NAMESPACE_REPLACED", lambda: topology.aggregate(initial, final))

    def test_extra_or_missing_interface_never_becomes_partial_complete(self):
        initial, final = fixture()
        final["client"]["links"]["extra"] = link("extra", 9, "veth")
        self.rejection("INTERFACE_SET", lambda: topology.aggregate(initial, final))
        del final["client"]["links"]["extra"]
        del final["client"]["links"]["lo"]
        self.rejection("INTERFACE_SET", lambda: topology.aggregate(initial, final))

    def test_counter_reset_and_overlapping_intervals_refuse(self):
        initial, final = fixture()
        initial["client"]["links"]["eth0"]["counters"]["rx_bytes"] = 1000
        self.rejection("COUNTER_RESET", lambda: topology.aggregate(initial, final))
        initial, final = fixture()
        final["client"]["start_ns"] = 19
        self.rejection("INTERVAL_ORDER", lambda: topology.aggregate(initial, final))

    def test_veth_pairing_is_not_inferred_from_names(self):
        initial, final = fixture()
        for value in (initial, final):
            value["bridge"]["links"]["b2"]["identity"]["peer_ifindex"] = 12
        self.rejection("VETH_PAIR_IDENTITY", lambda: topology.aggregate(initial, final))

    def test_pair_counters_must_match_and_loss_is_explicit(self):
        initial, final = fixture()
        final["bridge"]["links"]["b1"]["counters"]["rx_bytes"] += 1
        self.rejection("PAIR_COUNTER_MISMATCH", lambda: topology.aggregate(initial, final))
        initial, final = fixture()
        final["validator1"]["links"]["eth0"]["counters"]["rx_dropped"] = 1
        result = topology.aggregate(initial, final)
        self.assertFalse(result["complete_for_declared_synthetic_interval"])
        self.assertEqual(result["whole_participant_veth"]["rx_dropped"], 1)

    def test_roles_need_distinct_netns_in_one_userns(self):
        initial, final = fixture()
        for value in (initial, final):
            value["client"]["namespace"]["net"] = value["validator0"]["namespace"]["net"]
        self.rejection("TOPOLOGY_NAMESPACES", lambda: topology.aggregate(initial, final))
        initial, final = fixture()
        for value in (initial, final):
            value["client"]["namespace"]["user"] = 123
        self.rejection("TOPOLOGY_NAMESPACES", lambda: topology.aggregate(initial, final))

    def test_original_counter_dicts_are_not_mutated(self):
        initial, final = fixture()
        original = copy.deepcopy((initial, final))
        topology.aggregate(initial, final)
        self.assertEqual((initial, final), original)


class Boundary(unittest.TestCase):
    def test_current_parent_namespace_is_refused_without_network_mutation(self):
        network = os.open("/proc/self/ns/net", os.O_RDONLY)
        user = os.open("/proc/self/ns/user", os.O_RDONLY)
        try:
            with self.assertRaisesRegex(topology.Failure, "^ISOLATION_REQUIRED$"):
                topology.namespace_identity(network, user)
            with self.assertRaisesRegex(topology.Failure, "^NAMESPACE_DESCRIPTOR$"):
                topology.namespace_fd(user, "net")
        finally:
            os.close(network)
            os.close(user)

    def test_projected_stats_require_64bit_integer_counters_and_up_state(self):
        row = {"ifname": "eth0", "ifindex": 2, "flags": ["UP"], "link_type": "ether",
               "address": "02:ce:00:00:00:01", "mtu": 1500, "link_index": 3,
               "linkinfo": {"info_kind": "veth"},
               "stats64": {direction: dict.fromkeys(("bytes", "packets", "errors", "dropped"), 0)
                           for direction in ("rx", "tx")}}
        self.assertEqual(topology.link_projection([row])["eth0"]["counters"]["tx_bytes"], 0)
        row["stats64"]["tx"]["bytes"] = True
        with self.assertRaisesRegex(topology.Failure, "^COUNTER_VALUE$"):
            topology.link_projection([row])
        row["stats64"]["tx"]["bytes"] = 0
        row["flags"] = []
        with self.assertRaisesRegex(topology.Failure, "^LINK_NAME_OR_STATE$"):
            topology.link_projection([row])

    def test_json_rejects_duplicate_and_nonfinite_values(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}'):
            with self.assertRaises(topology.Failure):
                topology.parsed(raw)

    def test_actual_ethtool_feature_underscores_and_fixed_flags_are_retained(self):
        result = topology.parse_offloads("Features for eth0:\n"
                                          "tx-udp_tnl-segmentation: on\n"
                                          "rx-udp_tunnel-port-offload: off [fixed]\n")
        self.assertEqual(result["tx-udp_tnl-segmentation"], {"enabled": True, "fixed": False})
        self.assertEqual(result["rx-udp_tunnel-port-offload"], {"enabled": False, "fixed": True})
        with self.assertRaisesRegex(topology.Failure, "^OFFLOAD_DUPLICATE$"):
            topology.parse_offloads("Features for eth0:\na: on\na: off\n")

    def test_fixed_public_flow_census_is_bounded_and_has_required_paths(self):
        self.assertEqual(len(topology.FLOWS), 9)
        self.assertEqual(sum(a + b + 2 for _, _, a, b in topology.FLOWS), 55571)
        self.assertLess(sum(a + b + 2 for _, _, a, b in topology.FLOWS), 1024 * 1024)
        self.assertEqual({a for a, b, _, _ in topology.FLOWS if a == b}, set(topology.ROLES))
        self.assertEqual(topology.FLOWS[4][:2], topology.FLOWS[5][:2])
        self.assertIn(("validator1", "validator0"), [row[:2] for row in topology.FLOWS])

    def test_cleanup_signal_is_deferred_and_handlers_restored(self):
        old = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
        with topology.CleanupSignals() as state:
            state.defer(signal.SIGTERM, None)
            state.defer(signal.SIGINT, None)
            self.assertTrue(state.pending)
        self.assertEqual({number: signal.getsignal(number) for number in old}, old)


if __name__ == "__main__":
    unittest.main(verbosity=2)
