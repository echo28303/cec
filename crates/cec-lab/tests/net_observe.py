"""Finite observer accounting tests and an optional isolated non-CEC calibration.

Default invocation uses only synthetic packet/proc fixtures. --self-check runs
one fresh user/network namespace, two connected TCP sockets with 512/257 public
bytes, and the actual observer CLI. It never opens keys or starts CEC software.
"""
import importlib.util
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
import uuid


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("cec_net_observe_test", ROOT / "scripts/cec-net-observe.py")
observe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observe)
FLOW = (0x7F000001, 31000, 0x7F000001, 32000)
REVERSE = (FLOW[2], FLOW[3], FLOW[0], FLOW[1])
OWNER_A = ("node", 0, 100, 1000)
OWNER_B = ("node", 1, 200, 2000)


def plan():
    return {"schema": "cec-net-observe-plan-v1", "run_id": "1" * 32, "manifest_sha256": "2" * 64,
            "netns_inode": 10, "parent_netns_inode": 20, "userns_inode": 30, "parent_userns_inode": 40,
            "parent_netns_fd": 1000, "parent_userns_fd": 1001,
            "limits": dict(observe.DEFAULT_LIMITS),
            "services": [{"role": "node", "operator_index": 1, "port": FLOW[3], "kind": "cec_peer"}]}


def packet(payload=0, *, ihl=5, fragment=0, protocol=6, tcp_words=5, flags=0x18, flow=FLOW):
    header = bytearray(ihl * 4 + 20)
    header[0] = 0x40 | ihl
    header[2:4] = struct.pack("!H", len(header) + payload)
    header[6:8] = struct.pack("!H", fragment)
    header[8], header[9] = 64, protocol
    header[12:16], header[16:20] = struct.pack("!I", flow[0]), struct.pack("!I", flow[2])
    struct.pack_into("!HH", header, ihl * 4, flow[1], flow[3])
    header[ihl * 4 + 12], header[ihl * 4 + 13] = tcp_words << 4, flags
    return bytes(header) + b"PUBLIC_PAYLOAD_CANARY" * (payload // 21) + b"p" * (payload % 21)


def filter_result(raw, packet_type=0):
    """Small independent evaluator for precisely the emitted classic-BPF ops."""
    program, accumulator, pc = observe.header_filter(), 0, 0
    while pc < len(program):
        code, yes, no, value = program[pc]
        if code == 0x20:
            if value != 0xFFFFF004:
                raise AssertionError("unexpected ancillary load")
            accumulator = packet_type
        elif code == 0x80:
            accumulator = len(raw)
        elif code in (0x30, 0x28):
            size = 1 if code == 0x30 else 2
            if value + size > len(raw):
                return 0
            accumulator = int.from_bytes(raw[value:value + size], "big")
        elif code == 0x54:
            accumulator &= value
        elif code in (0x15, 0x35):
            condition = accumulator == value if code == 0x15 else accumulator >= value
            pc += yes if condition else no
        elif code == 0x06:
            return value
        else:
            raise AssertionError("unexpected instruction")
        pc += 1
    raise AssertionError("filter did not terminate")


def metadata(raw, arrival=150, status=0):
    snapshot = raw[:filter_result(raw)]
    return observe.packet_metadata(snapshot, [
        (observe.SOL_PACKET, observe.PACKET_AUXDATA,
         struct.pack("=IIIHHHH", status, len(raw), len(snapshot), 0, 0, 0, 0)),
        (socket.SOL_SOCKET, observe.SO_TIMESTAMPNS_NEW, struct.pack("=qq", 0, arrival)),
    ], 0, ("lo", observe.ETH_P_IP, 0, 772, b""))


def accounting(configuration=None):
    result = observe.Accounting(configuration or plan())
    result.before = {FLOW: (101, OWNER_A), REVERSE: (202, OWNER_B)}
    result.before_end_realtime_ns = 100
    return result


def tcp_line(inode=101, state="01", local="0100007F:7918", remote="0100007F:7D00"):
    return f" 0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 1000 0 {inode} 1\n".encode()


def directory():
    os.umask(0o077)
    path = ROOT / ".local" / ("net-observe-test-" + uuid.uuid4().hex)
    path.mkdir(mode=0o700)
    (path / "TEST-SENTINEL.json").write_bytes(observe.encoded({
        "schema": "cec-net-observe-test-v1", "canonical_path": str(path),
        "scope": "finite synthetic fixtures or isolated public-byte calibration; no CEC keys"}))
    return path


def roster_value(configuration, records=None, generation=0, phase="prepared", plan_hash="3" * 64):
    return {"schema": "cec-net-observe-processes-v1", "run_id": configuration["run_id"],
            "plan_sha256": plan_hash, "generation": generation, "phase": phase, "processes": records or []}


class ObserverTests(unittest.TestCase):
    def test_plan_has_finite_caps_and_no_unrecognized_fields(self):
        observe.validate_plan(plan())
        for name, (low, high) in observe.LIMIT_RANGES.items():
            for value in (low - 1, high + 1, True):
                changed = plan()
                changed["limits"][name] = value
                with self.subTest(name=name, value=value), self.assertRaisesRegex(observe.Failure, "INVALID_RESOURCE_LIMIT"):
                    observe.validate_plan(changed)
        changed = plan()
        changed["extra"] = "ignored fields are forbidden"
        with self.assertRaisesRegex(observe.Failure, "PLAN_FIELDS"):
            observe.validate_plan(changed)

    def test_no_duplicate_json_or_nonfinite_values(self):
        for raw, error in ((b'{"a":1,"a":2}', "DUPLICATE_JSON_KEY"),
                           (b'{"a":NaN}', "NONFINITE_JSON")):
            with self.assertRaisesRegex(observe.Failure, error):
                observe.parse_json(raw)

    def test_filter_never_passes_normal_tcp_payload_or_the_outgoing_copy(self):
        for payload in (0, 1, 21, 512, 4096):
            raw = packet(payload)
            self.assertEqual(filter_result(raw), 40)
            self.assertEqual(filter_result(raw, 4), 0)
            self.assertEqual(filter_result(raw, 2), 0)
            self.assertNotIn(b"PUBLIC_PAYLOAD_CANARY", raw[:filter_result(raw)])

    def test_filter_options_fragments_non_tcp_and_invalid_prefixes_are_short(self):
        for raw in (packet(64, ihl=6), packet(64, fragment=0x2000), packet(64, fragment=1),
                    packet(64, protocol=17), packet(64, tcp_words=4), packet()[:30]):
            self.assertEqual(filter_result(raw), 20)
        self.assertEqual(filter_result(b"E" * 10), 1)
        raw = bytearray(packet(64))
        raw[0] = 0x44
        self.assertEqual(filter_result(raw), 1)

    def test_original_auxdata_length_is_separate_from_the_copied_prefix(self):
        value = metadata(packet(512))
        self.assertEqual(value["octets"], 552)
        self.assertEqual(value["snapshot_octets"], 40)
        self.assertEqual(value["data_octets"], 512)
        self.assertEqual(value["tuple"], FLOW)
        self.assertEqual(value["arrival_realtime_ns"], 150)
        with self.assertRaisesRegex(observe.Failure, "PACKET_AUXDATA_REQUIRED"):
            observe.packet_metadata(packet()[:40], [], 0, ("lo", observe.ETH_P_IP, 0))
        with self.assertRaisesRegex(observe.Failure, "PACKET_METADATA_TRUNCATED"):
            observe.packet_metadata(b"", [], socket.MSG_CTRUNC, ("lo", observe.ETH_P_IP, 0))

    def test_ack_and_repeated_packets_are_counted_without_sequence_deduplication(self):
        count = accounting()
        same = metadata(packet(21))
        count.packet(same)
        count.packet(same)
        count.packet(metadata(packet(0, flags=0x10)))
        count.flush(dict(count.before), 200, 210)
        result = count.result()
        self.assertEqual(result["unique_incoming_ipv4"]["tcp"], {"packets": 3, "octets": 162})
        self.assertEqual(result["ipv4_tcp_pure_ack"], {"packets": 1, "octets": 40})
        self.assertEqual(result["ipv4_tcp_data_octets_including_repeats"], 42)
        self.assertEqual(result["sampled_channel_associations"]["cec_peer"]["packets"], 3)
        self.assertFalse(result["complete_per_node_attribution"])
        self.assertIsNone(result["retransmission_packet_count"])

    def test_listening_port_is_never_ownership(self):
        count = accounting()
        count.before = {}
        count.packet(metadata(packet(21)))
        count.flush({}, 200, 210)
        result = count.result()
        self.assertEqual(result["sampled_socket_associations"], [])
        self.assertEqual(result["sampled_channel_associations"]["cec_peer"]["packets"], 0)
        self.assertEqual(result["unknown_source"]["packets"], 1)

    def test_both_censuses_need_the_same_inode_and_process_identity(self):
        for changed in ((102, OWNER_A), (101, ("node", 0, 100, 1001)), None):
            count = accounting()
            after = dict(count.before)
            after[FLOW] = changed
            count.packet(metadata(packet(21)))
            count.flush(after, 200, 210)
            result = count.result()
            self.assertEqual(result["unknown_source"]["packets"], 1)
            self.assertEqual(result["unknown_destination"]["packets"], 0)
            self.assertEqual(result["sampled_channel_associations"]["unattributed"]["packets"], 1)

    def test_registered_client_on_peer_port_is_not_intervalidator_traffic(self):
        count = accounting()
        count.before[FLOW] = (101, ("wallet", None, 100, 1000))
        count.packet(metadata(packet(21)))
        count.flush(dict(count.before), 200, 210)
        self.assertEqual(count.channels["cec_peer"]["packets"], 0)
        self.assertEqual(count.channels["client_observer"]["packets"], 1)
        self.assertEqual(count.client_observer_participation["packets"], 1)

    def test_queued_old_or_future_packets_cannot_borrow_new_socket_ownership(self):
        count = accounting()
        count.packet(metadata(packet(21), arrival=99))
        count.packet(metadata(packet(21), arrival=201))
        count.flush(dict(count.before), 200, 210)
        self.assertEqual(count.unknown_tx["packets"], 2)
        self.assertEqual(count.reasons["arrival_before_census_end"]["packets"], 1)
        self.assertEqual(count.reasons["arrival_outside_census_bracket"]["packets"], 1)
        self.assertEqual(count.endpoints, {})

    def test_flow_capacity_preserves_unknown_bytes_without_queue_growth(self):
        configuration = plan()
        configuration["limits"]["max_flows"] = 1
        count = accounting(configuration)
        count.packet(metadata(packet(21)))
        count.packet(metadata(packet(21, flow=(FLOW[0], FLOW[1] + 1, FLOW[2], FLOW[3]))))
        self.assertEqual(len(count.flows), 1)
        self.assertEqual(count.reasons["flow_capacity"], {"packets": 1, "octets": 61})
        count.flush({}, 200, 210)
        self.assertEqual(count.unknown_tx["packets"], 2)

    def test_fragment_options_and_gso_stay_explicit_not_wire_estimates(self):
        count = accounting()
        count.packet(metadata(packet(64, fragment=0x2000), status=1 << 8))
        count.packet(metadata(packet(64, ihl=6)))
        result = count.result()
        self.assertEqual(result["unknown_reasons"]["fragment"]["packets"], 1)
        self.assertEqual(result["unknown_reasons"]["ipv4_options"]["packets"], 1)
        self.assertEqual(result["gso_marked_observations"]["packets"], 1)
        self.assertEqual(result["tcp_data_length_unknown"]["packets"], 2)
        self.assertIsNone(result["physical_nic_or_wan_bytes"])

    def test_output_has_no_tuple_pid_payload_or_command(self):
        count = accounting()
        count.packet(metadata(packet(21)))
        count.flush(dict(count.before), 200, 210)
        raw = observe.encoded(count.result())
        for private in (b"PUBLIC_PAYLOAD_CANARY", b"127.0.0.1", b"31000", b"32000", b'"pid"', b'"cmdline"'):
            self.assertNotIn(private, raw)

    def test_packet_statistics_are_reset_deltas_and_drops_are_preserved(self):
        class FakeSocket:
            values = iter(((3, 1), (5, 0), (0, 0)))

            def getsockopt(self, *_):
                return struct.pack("=II", *next(self.values))

        capture = object.__new__(observe.Capture)
        capture.socket = FakeSocket()
        capture.stats_packets = capture.stats_drops = capture.stats_reads = 0
        capture.stats_zero_reads = 0
        capture.statistics()
        capture.statistics()
        self.assertEqual(capture.statistics(), (0, 0))
        self.assertEqual((capture.stats_packets, capture.stats_drops, capture.stats_reads), (8, 1, 3))
        self.assertEqual(capture.stats_zero_reads, 1)

    def test_loss_unread_packets_and_statistics_errors_cannot_claim_a_complete_capture(self):
        for changed in ({"drops": 1}, {"kernel_packets": 3}, {"statistics_error": True}):
            values = {"drops": 0, "kernel_packets": 2, "received": 2, "statistics_error": False, **changed}
            self.assertEqual(observe.capture_disposition("COMPLETE_CAPTURE_WINDOW", "VERIFIED_RECORDED_PROCESS_STOP", **values),
                             ("INCOMPLETE", "CAPTURE_LOSS_OR_UNREAD_PACKETS"))
            self.assertEqual(observe.capture_disposition("INCOMPLETE", "PACKET_COUNT_BOUND", **values),
                             ("INCOMPLETE", "PACKET_COUNT_BOUND"))

    def test_tcp_table_excludes_listener_timewait_and_nonowned_rows(self):
        raw = b"header\n" + tcp_line() + tcp_line(303, state="0A", remote="00000000:0000") + tcp_line(0, state="06")
        self.assertEqual(observe.tcp_rows(raw, 3), {FLOW: 101})
        with self.assertRaisesRegex(observe.Failure, "TCP_ROW_LIMIT"):
            observe.tcp_rows(raw, 2)

    def process_fixture(self):
        path = directory()
        proc = path / "proc"
        base = proc / "100"
        (base / "fd").mkdir(parents=True)
        (base / "ns").mkdir()
        (proc / "net").mkdir()
        fields = [b"S"] + [b"0"] * 19
        fields[19] = b"1000"
        (base / "stat").write_bytes(b"100 (synthetic fixture) " + b" ".join(fields))
        (base / "cmdline").write_bytes(b"synthetic-public-command\0")
        (base / "exe").write_bytes(b"synthetic-executable")
        (base / "ns/net").write_bytes(b"synthetic-namespace")
        (base / "fd/3").symlink_to("socket:[101]")
        (proc / "net/tcp").write_bytes(b"header\n" + tcp_line())
        info = (base / "exe").stat()
        record = {"pid": 100, "start_ticks": 1000, "boot_id": "fixture-boot",
                  "exe_dev": info.st_dev, "exe_ino": info.st_ino,
                  "cmdline_sha256": observe.digest((base / "cmdline").read_bytes()),
                  "role": "node", "operator_index": 0}
        configuration = plan()
        configuration["netns_inode"] = (base / "ns/net").stat().st_ino
        roster = observe.Roster(configuration, "3" * 64, "fixture-boot")
        roster.update(observe.encoded(roster_value(configuration)))
        roster.update(observe.encoded(roster_value(configuration, [record], 1, "running")))
        return proc, roster, record

    def test_census_joins_connected_inode_to_exact_recorded_process(self):
        proc, roster, record = self.process_fixture()
        self.assertEqual(observe.census(roster, proc), {FLOW: (101, OWNER_A)})
        changed = dict(record, start_ticks=1001)
        self.assertFalse(observe.process_identity(changed, roster.plan["netns_inode"], proc))
        (proc / "100/fd/3").unlink()
        self.assertEqual(observe.census(roster, proc), {})

    def test_changed_command_invalidates_attribution_but_is_not_process_exit(self):
        proc, roster, record = self.process_fixture()
        (proc / "100/cmdline").write_bytes(b"different-public-command\0")
        self.assertFalse(observe.process_identity(record, roster.plan["netns_inode"], proc))
        self.assertTrue(observe.process_lineage_alive(record, proc))
        changed = dict(record, start_ticks=1001)
        self.assertFalse(observe.process_lineage_alive(changed, proc))

    def test_fd_census_capacity_fails_instead_of_returning_partial_ownership(self):
        proc, roster, _ = self.process_fixture()
        roster.plan["limits"]["max_fds_per_process"] = 1
        (proc / "100/fd/4").symlink_to("socket:[202]")
        with self.assertRaisesRegex(observe.Failure, "FD_CENSUS_LIMIT"):
            observe.census(roster, proc)

    def test_roster_context_append_only_generation_and_start_boundary(self):
        _, roster, record = self.process_fixture()
        configuration = roster.plan
        for value, reason in (
            (roster_value(configuration, [], 2, "running"), "PROCESS_HISTORY_REWRITE"),
            (roster_value(configuration, [record], 0, "running"), "ROSTER_GENERATION_REGRESSION"),
            (roster_value(configuration, [record], 2, "prepared"), "ROSTER_PHASE_REGRESSION"),
            (roster_value(configuration, [record], 2, "running", plan_hash="4" * 64), "ROSTER_CONTEXT"),
        ):
            with self.assertRaisesRegex(observe.Failure, reason):
                roster.update(observe.encoded(value))
        fresh = observe.Roster(configuration, "3" * 64, "fixture-boot")
        with self.assertRaisesRegex(observe.Failure, "START_BEFORE_PROCESSES_REQUIRED"):
            fresh.update(observe.encoded(roster_value(configuration, [record], 1, "running")))

    def test_failed_census_and_clock_steps_clear_cached_associations(self):
        count = accounting()
        count.packet(metadata(packet(21)))
        with patch.object(observe, "census", side_effect=observe.Failure("FD_CENSUS_LIMIT")):
            count.observe_census(None)
        self.assertEqual(count.before, {})
        self.assertEqual(count.unknown_tx["packets"], 1)
        self.assertEqual(count.census_failure_reasons, {"FD_CENSUS_LIMIT": 1})
        count.previous_clock = (0, 0)
        with patch.object(observe.time, "monotonic_ns", return_value=1), \
                patch.object(observe.time, "time_ns", return_value=100_000_000):
            count.observe_census(None)
        self.assertEqual(count.census_failure_reasons["REALTIME_CLOCK_DISCONTINUITY"], 1)

    def test_termination_is_not_swallowed_as_an_attribution_failure(self):
        count = accounting()
        with patch.object(observe, "census", side_effect=observe.Termination()):
            with self.assertRaises(observe.Termination):
                count.observe_census(None)

    def test_stop_requires_exact_context_and_all_recorded_processes_gone(self):
        path = directory()
        configuration = plan()
        roster = observe.Roster(configuration, "3" * 64, "fixture-boot")
        roster.phase, roster.records = "stopped", [{"synthetic": True}]
        (path / "stop.json").write_bytes(observe.encoded({"schema": "cec-net-observe-stop-v1",
            "run_id": configuration["run_id"], "plan_sha256": "3" * 64}))
        with patch.object(observe, "process_lineage_alive", return_value=True):
            with self.assertRaisesRegex(observe.Failure, "RECORDED_PROCESS_STILL_RUNNING"):
                observe.stopped(path, configuration, "3" * 64, roster)
        with patch.object(observe, "process_lineage_alive", return_value=False):
            self.assertTrue(observe.stopped(path, configuration, "3" * 64, roster))

    def test_atomic_output_never_overwrites_prior_evidence(self):
        path = directory()
        observe.write_new(path, "result.json", {"value": 1})
        with self.assertRaises(FileExistsError):
            observe.write_new(path, "result.json", {"value": 2})
        self.assertEqual(json.loads((path / "result.json").read_text()), {"value": 1})
        self.assertTrue((path / "result.json.pending").exists())

    def test_host_namespace_plan_cannot_open_a_capture(self):
        configuration = plan()
        parent_netns = os.open("/proc/self/ns/net", os.O_RDONLY)
        parent_userns = os.open("/proc/self/ns/user", os.O_RDONLY)
        try:
            configuration.update(parent_netns_fd=parent_netns, parent_userns_fd=parent_userns,
                                 parent_netns_inode=os.fstat(parent_netns).st_ino,
                                 parent_userns_inode=os.fstat(parent_userns).st_ino,
                                 netns_inode=os.fstat(parent_netns).st_ino,
                                 userns_inode=os.fstat(parent_userns).st_ino)
            with patch.object(observe.socket, "socket") as opening:
                with self.assertRaisesRegex(observe.Failure, "NAMESPACE_IDENTITY_MISMATCH"):
                    observe.Capture(configuration)
                opening.assert_not_called()
        finally:
            os.close(parent_netns)
            os.close(parent_userns)


def atomic_fixture(path, value):
    temporary = path.with_suffix(".temporary")
    temporary.write_bytes(observe.encoded(value))
    os.replace(temporary, path)


def line_with_deadline(stream, expected, deadline):
    ready = select.select([stream], [], [], max(0, deadline - time.monotonic()))[0]
    if not ready or stream.readline().strip() != expected:
        raise AssertionError("isolated helper protocol failed")


def traffic_child():
    # Test-only public application bytes; never a runtime option of the observer.
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with socket.socket() as client:
            client.settimeout(2)
            client.connect(server.getsockname())
            accepted, _ = server.accept()
            with accepted:
                accepted.settimeout(2)
                print("READY", flush=True)
                if sys.stdin.readline().strip() != "SEND":
                    raise AssertionError("helper command")
                client.sendall(b"P" * 512)
                if accepted.recv(512, socket.MSG_WAITALL) != b"P" * 512:
                    raise AssertionError("public request bytes")
                accepted.sendall(b"R" * 257)
                if client.recv(257, socket.MSG_WAITALL) != b"R" * 257:
                    raise AssertionError("public response bytes")
                print("SENT", flush=True)
                if sys.stdin.readline().strip() != "STOP":
                    raise AssertionError("helper stop")


def isolated_self_check(parent_netns_fd, parent_userns_fd):
    subprocess.run(["/usr/sbin/ip", "link", "set", "lo", "up"], check=True, timeout=2,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    path = directory()
    configuration = plan()
    configuration.update(netns_inode=Path("/proc/self/ns/net").stat().st_ino,
                         userns_inode=Path("/proc/self/ns/user").stat().st_ino,
                         parent_netns_inode=os.fstat(int(parent_netns_fd)).st_ino,
                         parent_userns_inode=os.fstat(int(parent_userns_fd)).st_ino,
                         parent_netns_fd=int(parent_netns_fd), parent_userns_fd=int(parent_userns_fd), services=[])
    configuration["limits"]["duration_seconds"] = 12
    configuration["limits"]["max_packets"] = 1000
    raw_plan = observe.encoded(configuration)
    plan_hash = observe.digest(raw_plan)
    (path / "plan.json").write_bytes(raw_plan)
    (path / "NET-OBSERVE-SENTINEL.json").write_bytes(observe.encoded({
        "schema": "cec-net-observe-owned-v1", "run_id": configuration["run_id"], "canonical_path": str(path)}))
    atomic_fixture(path / "processes.json", roster_value(configuration, plan_hash=plan_hash))
    capture = child = None
    deadline = time.monotonic() + 10
    try:
        capture = subprocess.Popen([sys.executable, str(ROOT / "scripts/cec-net-observe.py"),
                                    "--plan", str(path / "plan.json")], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   pass_fds=(int(parent_netns_fd), int(parent_userns_fd)))
        while not (path / "ready.json").exists():
            if capture.poll() is not None or time.monotonic() >= deadline:
                raise AssertionError("observer did not reach ready; private diagnostic retained")
            time.sleep(0.02)
        child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--traffic-child"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line_with_deadline(child.stdout, "READY", deadline)
        proc = Path("/proc") / str(child.pid)
        exe = (proc / "exe").stat()
        record = {"pid": child.pid, "start_ticks": int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19]),
                  "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  "exe_dev": exe.st_dev, "exe_ino": exe.st_ino,
                  "cmdline_sha256": observe.digest((proc / "cmdline").read_bytes()),
                  "role": "driver", "operator_index": None}
        atomic_fixture(path / "processes.json", roster_value(configuration, [record], 1, "running", plan_hash))
        time.sleep(0.8)  # Hold the connected fd/inode across at least two censuses.
        child.stdin.write("SEND\n")
        child.stdin.flush()
        line_with_deadline(child.stdout, "SENT", deadline)
        time.sleep(0.8)
        child.stdin.write("STOP\n")
        child.stdin.flush()
        if child.wait(timeout=2) != 0:
            raise AssertionError("public-byte helper failed")
        atomic_fixture(path / "processes.json", roster_value(configuration, [record], 2, "stopped", plan_hash))
        (path / "stop.json").write_bytes(observe.encoded({"schema": "cec-net-observe-stop-v1",
            "run_id": configuration["run_id"], "plan_sha256": plan_hash}))
        output, diagnostic = capture.communicate(timeout=3)
        (path / "observer-output.txt").write_bytes(output + diagnostic)
        if capture.returncode != 0:
            raise AssertionError("observer returned incomplete; private result retained")
        result_raw = (path / "result.json").read_bytes()
        result = json.loads(result_raw)
        stats = result["kernel_packet_statistics"]
        tcp = result["unique_incoming_ipv4"]["tcp"]
        link = result["rtnetlink_loopback_boundary_delta"]
        assert result["status"] == "COMPLETE_CAPTURE_WINDOW"
        assert stats["drops"] == 0 and stats["packets_including_drops"] == stats["received"] == tcp["packets"]
        assert stats["reset_reads"] >= 3 and tcp["packets"] >= 8
        assert result["packet_statistics_zero_delta_reads"] >= 2
        assert link["rx_packets"] == link["tx_packets"] == tcp["packets"]
        assert link["rx_bytes"] == link["tx_bytes"] == tcp["octets"]
        assert result["ipv4_tcp_data_octets_including_repeats"] >= 769
        assert tcp["octets"] > 769 and result["copied_header_prefix_octets"] <= 40 * tcp["packets"]
        assert result["ipv4_tcp_pure_ack"]["packets"] >= 1
        assert result["census_failures"] == 0
        assert result["sampled_socket_associations"][0]["tx"]["octets"] >= 769
        assert not result["complete_per_node_attribution"]
        for canary in (b"P" * 64, b"R" * 64, b"127.0.0.1", b'"pid"', b'"cmdline"', str(path).encode()):
            assert canary not in result_raw
        print(json.dumps({"isolated_non_cec_calibration": "PASS", "result_sha256": observe.digest(result_raw),
                          "scope": "512-byte request and 257-byte response, actual filtered packet socket and private CLI lifecycle",
                          "ipv4_tcp": tcp, "kernel_statistics": stats, "interface_delta": link,
                          "statistics_zero_delta_reads": result["packet_statistics_zero_delta_reads"],
                          "pure_ack": result["ipv4_tcp_pure_ack"], "gso": result["gso_marked_observations"],
                          "header_prefix_octets": result["copied_header_prefix_octets"],
                          "unknown_source": result["unknown_source"], "unknown_destination": result["unknown_destination"],
                          "native_or_cec_processes_started": False, "namespace_retained": False}, sort_keys=True))
    finally:
        for process, name in ((child, "traffic-child"), (capture, "observer")):
            if process is None:
                continue
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=1)
            if process.stdout is not None and not process.stdout.closed:
                output, diagnostic = process.communicate(timeout=1)
                raw = (output + diagnostic).encode() if isinstance(output, str) else output + diagnostic
                (path / (name + "-terminal.txt")).write_bytes(raw)


def self_check():
    parent_netns = os.open("/proc/self/ns/net", os.O_RDONLY)
    parent_userns = os.open("/proc/self/ns/user", os.O_RDONLY)
    try:
        command = ["/usr/bin/unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                   str(Path(__file__).resolve()), "--isolated-self-check", str(parent_netns), str(parent_userns)]
        result = subprocess.run(command, capture_output=True, timeout=20, pass_fds=(parent_netns, parent_userns))
    finally:
        os.close(parent_netns)
        os.close(parent_userns)
    if len(result.stdout) + len(result.stderr) > 16384:
        raise AssertionError("self-check output bound")
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-check"]:
        sys.exit(self_check())
    if len(sys.argv) == 4 and sys.argv[1] == "--isolated-self-check":
        isolated_self_check(sys.argv[2], sys.argv[3])
    elif sys.argv[1:] == ["--traffic-child"]:
        traffic_child()
    else:
        unittest.main()
