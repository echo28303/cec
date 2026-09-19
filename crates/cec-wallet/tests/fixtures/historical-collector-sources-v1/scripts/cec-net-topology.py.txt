#!/usr/bin/env python3
"""Finite public TCP calibration in one new user namespace and four netns.

No host link, address, route, firewall, named-netns mount or CEC identity is
created. This is plumbing evidence, not a native benchmark or runtime launcher.
The fixed participants are two validator roles and one client, each attached
to a bridge-only namespace. No packet socket or packet payload log is used.
"""
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
SELF = Path(__file__).resolve()
IP = "/usr/sbin/ip"
ETHTOOL = "/usr/sbin/ethtool"
UNSHARE = "/usr/bin/unshare"
CLONE_NEWNET = 0x40000000
CLONE_NEWUSER = 0x10000000
MAX_OUTPUT = 65536
MAX_RESULT = 2 * 1024 * 1024
ROLES = ("validator0", "validator1", "client")
ADDRESSES = {role: f"172.28.98.{index + 2}" for index, role in enumerate(ROLES)}
FLOWS = (
    ("client", "validator0", 4096, 2048),
    ("validator0", "client", 2048, 4096),
    ("validator0", "validator1", 8192, 4096),
    ("validator1", "validator0", 4096, 8192),
    ("client", "validator1", 1024, 1536),
    ("client", "validator1", 2048, 1024),
    ("validator0", "validator0", 4096, 2048),
    ("validator1", "validator1", 2048, 4096),
    ("client", "client", 512, 257),
)
COUNTERS = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors",
            "tx_errors", "rx_dropped", "tx_dropped")
COMMANDS = []
DEADLINE = None


class Failure(Exception):
    pass


class Termination(BaseException):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pairs(rows):
    value = {}
    for key, item in rows:
        require(key not in value, "DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def parsed(raw, maximum=MAX_OUTPUT):
    require(len(raw) <= maximum, "JSON_BOUND")
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(Failure("NONFINITE_JSON")))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise Failure("JSON_SHAPE") from error


def new_json(path, value):
    raw = encoded(value)
    require(len(raw) <= MAX_RESULT, "RESULT_BOUND")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_mode & 0o077 == 0 and info.st_uid == os.getuid(), "PRIVATE_FILE")
        return parsed(stream.read(MAX_RESULT + 1), MAX_RESULT)


def namespace_fd(fd, kind, inode=None):
    expected_type = {"net": CLONE_NEWNET, "user": CLONE_NEWUSER}[kind]
    value = os.fstat(fd).st_ino
    require(fcntl.ioctl(fd, 0xB703) == expected_type
            and os.readlink(f"/proc/self/fd/{fd}") == f"{kind}:[{value}]"
            and (inode is None or value == inode), "NAMESPACE_DESCRIPTOR")
    return value


def namespace_identity(parent_net, parent_user, expected=None):
    parent = {"net": namespace_fd(parent_net, "net"), "user": namespace_fd(parent_user, "user")}
    net = os.open("/proc/self/ns/net", os.O_RDONLY)
    user = os.open("/proc/self/ns/user", os.O_RDONLY)
    try:
        current = {"net": namespace_fd(net, "net"), "user": namespace_fd(user, "user")}
        require(current["net"] != parent["net"] and current["user"] != parent["user"], "ISOLATION_REQUIRED")
        owner = fcntl.ioctl(net, 0xB701)  # NS_GET_USERNS returns an owned fd.
        try:
            require(namespace_fd(owner, "user") == current["user"], "NETNS_OWNER")
        finally:
            os.close(owner)
        require(expected is None or current == expected, "NAMESPACE_REPLACED")
        return current
    finally:
        os.close(net)
        os.close(user)


def lineage(pid):
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    return {"pid": pid, "start_ticks": int(fields[19])}


def alive(record):
    try:
        fields = Path(f"/proc/{record['pid']}/stat").read_bytes().rsplit(b")", 1)[1].split()
        return int(fields[19]) == record["start_ticks"] and fields[0] not in (b"Z", b"X")
    except FileNotFoundError:
        return False


def parent_death(parent_pid):
    # Called only by a newly forked child, before exec. No process-group signal.
    def setup():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent_pid:
            os._exit(125)
    return setup


def stop_child(child, pidfd):
    if child.poll() is None:
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=0.4)
        except subprocess.TimeoutExpired:
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=0.6)
    return child.returncode


class CleanupSignals:
    def __enter__(self):
        self.pending = False
        self.previous = {}
        for number in (signal.SIGTERM, signal.SIGINT):
            self.previous[number] = signal.signal(number, self.defer)
        return self

    def defer(self, _number, _frame):
        self.pending = True

    def __exit__(self, *_arguments):
        for number, handler in self.previous.items():
            signal.signal(number, handler)


def remaining(cap=1.5):
    value = cap if DEADLINE is None else min(cap, DEADLINE - time.monotonic())
    require(value > 0, "WORK_DEADLINE")
    return value


def command(arguments):
    """Bound output while reading, record/reap only the actual child handle."""
    require(len(COMMANDS) < 96, "COMMAND_COUNT_BOUND")
    started = time.monotonic_ns()
    deadline = time.monotonic() + remaining()
    # This fresh interpreter sets parent-death cleanup before exec. Avoid a
    # Python preexec_fn in an endpoint that has its TCP server thread running.
    child = subprocess.Popen([sys.executable, "-B", str(SELF), "--exec-owned", str(os.getpid()), *arguments],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    fd = os.pidfd_open(child.pid)
    record = {**lineage(child.pid), "argv": arguments, "start_ns": started}
    COMMANDS.append(record)
    buffers = {child.stdout.fileno(): bytearray(), child.stderr.fileno(): bytearray()}
    ready_fds = set(buffers)
    try:
        while ready_fds:
            require(time.monotonic() < deadline, "COMMAND_DEADLINE")
            ready = select.select(list(ready_fds), [], [], max(0, deadline - time.monotonic()))[0]
            require(bool(ready), "COMMAND_DEADLINE")
            for stream in ready:
                raw = os.read(stream, 8192)
                if raw:
                    buffers[stream].extend(raw)
                    require(sum(map(len, buffers.values())) <= MAX_OUTPUT, "COMMAND_OUTPUT_BOUND")
                else:
                    ready_fds.remove(stream)
        child.wait(timeout=max(0.001, deadline - time.monotonic()))
        output, error = bytes(buffers[child.stdout.fileno()]), bytes(buffers[child.stderr.fileno()])
        record.update(stdout_sha256=sha(output), stderr_sha256=sha(error),
                      stderr_public_diagnostic=error[:512].decode("utf-8", "replace"))
        require(child.returncode == 0, "OWNED_COMMAND_REJECTED")
        return output
    finally:
        record.update(exit_code=stop_child(child, fd), end_ns=time.monotonic_ns())
        child.stdout.close()
        child.stderr.close()
        os.close(fd)


def ip(*arguments):
    return command([IP, *arguments])


def link_projection(rows):
    require(type(rows) is list and 0 < len(rows) <= 8, "LINK_COUNT")
    result = {}
    for row in rows:
        name = row["ifname"]
        require(type(name) is str and re.fullmatch(r"[a-z0-9]{1,15}", name)
                and name not in result and "UP" in row["flags"], "LINK_NAME_OR_STATE")
        info = row.get("linkinfo", {})
        identity = {"ifindex": row["ifindex"], "name": name, "kind": info.get("info_kind", "loopback"),
                    "link_type": row["link_type"], "mac": row["address"], "mtu": row["mtu"],
                    "peer_ifindex": row.get("link_index"), "master": row.get("master"),
                    "alias": row.get("ifalias")}
        require(type(identity["ifindex"]) is int and identity["ifindex"] > 0, "IFINDEX")
        stats = row.get("stats64")
        require(type(stats) is dict, "STATS64_REQUIRED")
        values = {name: stats[direction][metric] for name in COUNTERS
                  for direction, metric in [name.split("_", 1)]}
        require(all(type(x) is int and 0 <= x < 2**64 for x in values.values()), "COUNTER_VALUE")
        result[name] = {"identity": identity, "counters": values}
    return result


def snapshot(parent_net, parent_user, expected, role):
    start = time.monotonic_ns()
    context = namespace_identity(parent_net, parent_user, expected)
    links = link_projection(parsed(ip("-j", "-d", "-s", "link", "show")))
    addresses = parsed(ip("-j", "address", "show"))
    routes4 = parsed(ip("-j", "-4", "route", "show"))
    routes6 = parsed(ip("-j", "-6", "route", "show"))
    expected_names = {"lo", "br0", "b0", "b1", "b2"} if role == "bridge" else {"lo", "eth0"}
    require(set(links) == expected_names, "INTERFACE_SET")
    require(not routes6, "NO_IPV6_UPLINK")
    if role == "bridge":
        require(not routes4, "NO_BRIDGE_ROUTE")
        require(links["br0"]["identity"]["kind"] == "bridge", "BRIDGE_KIND")
        for index in range(3):
            require(links[f"b{index}"]["identity"]["kind"] == "veth"
                    and links[f"b{index}"]["identity"]["master"] == "br0", "BRIDGE_PORT")
    else:
        require(len(routes4) == 1 and routes4[0].get("dst") == "172.28.98.0/24"
                and routes4[0].get("dev") == "eth0" and "gateway" not in routes4[0], "ONLY_CONNECTED_ROUTE")
        require(links["eth0"]["identity"]["kind"] == "veth", "ENDPOINT_KIND")
    for row in addresses:
        if row["ifname"] == "lo":
            require({item["local"] for item in row["addr_info"]} <= {"127.0.0.1", "::1"}, "LOCAL_ADDRESSES")
        else:
            expected_ip = [] if role == "bridge" else [(ADDRESSES[role], 24)]
            require([(item["local"], item["prefixlen"]) for item in row["addr_info"]] == expected_ip,
                    "EXACT_ENDPOINT_ADDRESS")
    return {"namespace": context, "start_ns": start, "end_ns": time.monotonic_ns(), "links": links}


def counter_delta(before, after):
    require(before["namespace"] == after["namespace"], "NAMESPACE_REPLACED")
    require(before["end_ns"] <= after["start_ns"], "INTERVAL_ORDER")
    require(before["links"].keys() == after["links"].keys(), "INTERFACE_SET")
    result = {}
    for name, row in before["links"].items():
        final = after["links"][name]
        require(row["identity"] == final["identity"], "INTERFACE_REPLACED")
        require(all(final["counters"][key] >= row["counters"][key] for key in COUNTERS), "COUNTER_RESET")
        result[name] = {key: final["counters"][key] - row["counters"][key] for key in COUNTERS}
    return result


def aggregate(baseline, final):
    require(set(baseline) == set(final) == set(ROLES) | {"bridge"}, "TOPOLOGY_ROLES")
    namespaces = [baseline[role]["namespace"] for role in (*ROLES, "bridge")]
    require(len({value["net"] for value in namespaces}) == 4
            and len({value["user"] for value in namespaces}) == 1, "TOPOLOGY_NAMESPACES")
    deltas = {role: counter_delta(baseline[role], final[role]) for role in baseline}
    for index, role in enumerate(ROLES):
        endpoint = baseline[role]["links"]["eth0"]["identity"]
        port = baseline["bridge"]["links"][f"b{index}"]["identity"]
        require(endpoint["kind"] == port["kind"] == "veth"
                and endpoint["peer_ifindex"] == port["ifindex"]
                and port["peer_ifindex"] == endpoint["ifindex"], "VETH_PAIR_IDENTITY")
        for metric in ("bytes", "packets"):
            require(deltas[role]["eth0"]["tx_" + metric] == deltas["bridge"][f"b{index}"]["rx_" + metric]
                    and deltas[role]["eth0"]["rx_" + metric] == deltas["bridge"][f"b{index}"]["tx_" + metric],
                    "PAIR_COUNTER_MISMATCH")
    whole = {key: sum(deltas[role]["eth0"][key] for role in ROLES) for key in COUNTERS}
    return {"participants": {role: {"veth": deltas[role]["eth0"], "loopback": deltas[role]["lo"]}
                             for role in ROLES},
            "whole_participant_veth": whole, "bridge_consistency_only": deltas["bridge"],
            "complete_for_declared_synthetic_interval": all(
                row[key] == 0 for links in deltas.values() for row in links.values()
                for key in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped")),
            "unique_transmitted_bytes": None, "physical_ethernet_or_wan_bytes": None,
            "scope": "Participant veth TX/RX separately; bridge excluded from sum; loopback separate. All control/ARP/ACK/retransmission and kernel offload units are included."}


class Channel:
    def __init__(self, read_fd, write_fd):
        self.read_fd, self.write_fd = read_fd, write_fd
        self.buffer = bytearray()

    def send(self, value):
        raw = json.dumps(value, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        require(len(raw) <= MAX_OUTPUT, "MESSAGE_BOUND")
        # Messages are bounded and endpoints use a single synchronous caller.
        while raw:
            sent = os.write(self.write_fd, raw)
            require(sent > 0, "CONTROL_WRITE")
            raw = raw[sent:]

    def receive(self):
        while b"\n" not in self.buffer:
            require(select.select([self.read_fd], [], [], remaining(2.0))[0], "CONTROL_DEADLINE")
            raw = os.read(self.read_fd, 8192)
            require(bool(raw), "CONTROL_EOF")
            self.buffer.extend(raw)
            require(len(self.buffer) <= MAX_OUTPUT, "MESSAGE_BOUND")
        raw, _, rest = self.buffer.partition(b"\n")
        self.buffer = bytearray(rest)
        value = parsed(raw)
        require(type(value) is dict and value.get("status") != "FAIL", "ENDPOINT_FAILURE")
        return value


def received(sock, size):
    result = bytearray()
    while len(result) < size:
        raw = sock.recv(size - len(result))
        require(bool(raw), "TCP_EOF")
        result.extend(raw)
    return bytes(result)


class PublicServer:
    def __init__(self, role):
        self.role, self.rows, self.errors = role, [], []
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("0.0.0.0", 41000))
        self.listener.listen(4)
        self.listener.settimeout(0.05)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            while not self.stop.is_set():
                try:
                    conn, _ = self.listener.accept()
                except socket.timeout:
                    continue
                with conn:
                    conn.settimeout(1)
                    index = struct.unpack("!H", received(conn, 2))[0]
                    require(index < len(FLOWS) and index not in self.rows, "FLOW_ID")
                    _, destination, request, response = FLOWS[index]
                    require(destination == self.role, "FLOW_DESTINATION")
                    require(received(conn, request) == bytes([65 + index]) * request, "PUBLIC_REQUEST")
                    conn.sendall(bytes([97 + index]) * response)
                    conn.shutdown(socket.SHUT_WR)
                    require(conn.recv(1) == b"", "TCP_TRAILING")
                    self.rows.append(index)
        except BaseException as error:
            self.errors.append(type(error).__name__)

    def close(self, complete):
        self.stop.set()
        self.thread.join(timeout=1.2)
        self.listener.close()
        require(not self.thread.is_alive() and not self.errors, "SERVER_TERMINAL")
        if complete:
            require(sorted(self.rows) == [i for i, flow in enumerate(FLOWS) if flow[1] == self.role], "SERVER_FLOW_CENSUS")
        return sorted(self.rows)


def parse_offloads(text):
    require(text.startswith("Features for eth0:\n"), "OFFLOAD_HEADER")
    rows = {}
    for line in text.splitlines()[1:]:
        match = re.fullmatch(r"\s*([a-z0-9_-]{1,64}): (on|off)( \[fixed\])?", line)
        require(match is not None and len(rows) < 128, "OFFLOAD_SHAPE")
        name, state, fixed = match.groups()
        require(name not in rows, "OFFLOAD_DUPLICATE")
        rows[name] = {"enabled": state == "on", "fixed": bool(fixed)}
    require(bool(rows), "OFFLOAD_EMPTY")
    return rows


def offloads():
    return parse_offloads(command([ETHTOOL, "-k", "eth0"]).decode("ascii"))


def endpoint(role, parent_net, parent_user):
    global DEADLINE
    DEADLINE = time.monotonic() + 24
    context = namespace_identity(parent_net, parent_user)
    require(socket.if_nameindex() == [(1, "lo")], "FRESH_ENDPOINT_NAMESPACE")
    channel = Channel(0, 1)
    channel.send({"status": "READY", "namespace": context, "lineage": lineage(os.getpid())})
    server = None
    try:
        for _ in range(32):
            request = channel.receive()
            require(set(request) in ({"op"}, {"op", "index"}), "CONTROL_FIELDS")
            operation = request["op"]
            namespace_identity(parent_net, parent_user, context)
            if operation == "configure":
                index = ROLES.index(role)
                ip("link", "set", f"p{index}", "name", "eth0")
                ip("link", "set", "eth0", "addrgenmode", "none")
                ip("link", "set", "eth0", "address", f"02:ce:00:00:01:{index + 1:02x}", "mtu", "1500")
                ip("link", "set", "eth0", "alias", "cec-public-" + role)
                ip("address", "add", ADDRESSES[role] + "/24", "dev", "eth0")
                ip("link", "set", "lo", "up")
                ip("link", "set", "eth0", "up")
                channel.send({"status": "CONFIGURED", "offloads": offloads()})
            elif operation == "server":
                require(server is None, "ONE_SERVER")
                server = PublicServer(role)
                channel.send({"status": "LISTENING"})
            elif operation == "snapshot":
                channel.send({"status": "SNAPSHOT", "snapshot": snapshot(parent_net, parent_user, context, role)})
            elif operation == "flow":
                index = request["index"]
                require(type(index) is int and 0 <= index < len(FLOWS), "FLOW_ID")
                source, destination, size, response_size = FLOWS[index]
                require(source == role and server is not None, "FLOW_SOURCE")
                address = "127.0.0.1" if source == destination else ADDRESSES[destination]
                started = time.monotonic_ns()
                with socket.create_connection((address, 41000), timeout=1) as conn:
                    port = conn.getsockname()[1]
                    conn.sendall(struct.pack("!H", index) + bytes([65 + index]) * size)
                    require(received(conn, response_size) == bytes([97 + index]) * response_size, "PUBLIC_RESPONSE")
                    require(conn.recv(1) == b"", "TCP_TRAILING")
                channel.send({"status": "FLOW_COMPLETE", "index": index, "start_ns": started,
                              "end_ns": time.monotonic_ns(), "ephemeral_port": port,
                              "application_bytes": size + 2 + response_size})
            elif operation == "stop_server":
                rows = server.close(True)
                server = None
                channel.send({"status": "SERVER_STOPPED", "accepted_flows": rows, "offloads": offloads()})
            elif operation == "stop":
                channel.send({"status": "STOPPED", "commands": COMMANDS})
                return
            else:
                raise Failure("CONTROL_OPERATION")
        raise Failure("CONTROL_COUNT_BOUND")
    finally:
        if server is not None:
            server.close(False)


class Participant:
    def __init__(self, role, directory, parent_net, parent_user):
        self.role = role
        self.error = (directory / (role + "-stderr.txt")).open("xb")
        self.child = subprocess.Popen([UNSHARE, "--net", "--", sys.executable, "-B", str(SELF),
                                      "--endpoint", role, str(parent_net), str(parent_user)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.error,
                                     pass_fds=(parent_net, parent_user), preexec_fn=parent_death(os.getpid()))
        self.pidfd = os.pidfd_open(self.child.pid)
        self.record = {"role": role, **lineage(self.child.pid)}
        new_json(directory / (role + "-process.json"), self.record)
        self.channel = Channel(self.child.stdout.fileno(), self.child.stdin.fileno())
        self.netfd = None

    def ready(self, userns):
        response = self.channel.receive()
        require(response["status"] == "READY" and response["lineage"] == lineage(self.child.pid)
                and response["namespace"]["user"] == userns, "ENDPOINT_IDENTITY")
        self.netfd = os.open(f"/proc/{self.child.pid}/ns/net", os.O_RDONLY)
        namespace_fd(self.netfd, "net", response["namespace"]["net"])
        owner = fcntl.ioctl(self.netfd, 0xB701)
        try:
            require(namespace_fd(owner, "user") == userns, "ENDPOINT_NETNS_OWNER")
        finally:
            os.close(owner)
        self.record["namespace"] = response["namespace"]

    def call(self, operation, **values):
        require(alive(self.record), "OWNED_CHILD_EXITED")
        if self.netfd is not None:
            require(Path(f"/proc/{self.child.pid}/ns/net").stat().st_ino == namespace_fd(self.netfd, "net"),
                    "NAMESPACE_REPLACED")
        self.channel.send({"op": operation, **values})
        return self.channel.receive()

    def close(self):
        try:
            code = stop_child(self.child, self.pidfd)
            return {**self.record, "exit_code": code, "lineage_gone": not alive(self.record), "reaped": True}
        finally:
            self.child.stdin.close()
            self.child.stdout.close()
            self.error.close()
            os.close(self.pidfd)
            if self.netfd is not None:
                os.close(self.netfd)


def coordinator(directory, parent_net, parent_user):
    global DEADLINE
    DEADLINE = time.monotonic() + 20
    context = namespace_identity(parent_net, parent_user)
    require(socket.if_nameindex() == [(1, "lo")], "FRESH_BRIDGE_NAMESPACE")
    sentinel = private_json(directory / "NET-TOPOLOGY-SENTINEL.json")
    require(sentinel == {"schema": "cec-public-net-topology-owned-v1", "canonical_path": str(directory),
                         "run_id": directory.name[13:]} and directory.resolve() == directory
            and directory.is_relative_to(ROOT / ".local"), "OWNED_DIRECTORY")
    plan = private_json(directory / "plan.json")
    require(plan["schema"] == "cec-public-net-topology-plan-v1"
            and plan["parent_namespaces"] == {"net": namespace_fd(parent_net, "net"),
                                              "user": namespace_fd(parent_user, "user")}
            and plan["source_sha256"] == sha(SELF.read_bytes()), "PLAN_CONTEXT_OR_SOURCE_CHANGED")
    children, result = [], {"schema": "cec-net-topology-calibration-v1", "status": "FAIL", "namespace": context}
    error = None
    try:
        ip("link", "set", "lo", "up")
        ip("link", "add", "br0", "type", "bridge", "stp_state", "0", "mcast_snooping", "0")
        ip("link", "set", "br0", "addrgenmode", "none")
        ip("link", "set", "br0", "up")
        for index, role in enumerate(ROLES):
            child = Participant(role, directory, parent_net, parent_user)
            children.append(child)
            child.ready(context["user"])
            require(child.record["namespace"]["net"] != context["net"], "ENDPOINT_SEPARATE_NETNS")
            ip("link", "add", f"b{index}", "type", "veth", "peer", "name", f"p{index}")
            ip("link", "set", f"b{index}", "addrgenmode", "none")
            ip("link", "set", f"b{index}", "master", "br0")
            # The pinned live child lineage and its held netns fd are verified.
            require(alive(child.record), "OWNED_CHILD_EXITED")
            ip("link", "set", f"p{index}", "netns", str(child.child.pid))
            child.offloads = child.call("configure")["offloads"]
            ip("link", "set", f"b{index}", "up")
        peers = {child.role: child for child in children}
        for child in children:
            child.call("server")

        def all_snapshots():
            values = {child.role: child.call("snapshot")["snapshot"] for child in children}
            values["bridge"] = snapshot(parent_net, parent_user, context, "bridge")
            return values

        baseline = all_snapshots()
        result.update(baseline=baseline, offload_settings={child.role: child.offloads for child in children}, flows=[])
        for index, (source, _, _, _) in enumerate(FLOWS):
            row = peers[source].call("flow", index=index)
            require(row["status"] == "FLOW_COMPLETE" and row["index"] == index, "FLOW_RESULT")
            result["flows"].append(row)
        result["server_census"] = {}
        for child in children:
            final_server = child.call("stop_server")
            require(final_server["offloads"] == child.offloads, "OFFLOAD_CHANGED")
            result["server_census"][child.role] = final_server["accepted_flows"]
        time.sleep(0.15)
        final = all_snapshots()
        time.sleep(0.15)
        quiet = all_snapshots()
        for role in final:
            require(all(value == 0 for row in counter_delta(final[role], quiet[role]).values() for value in row.values()),
                    "NONQUIET_FINAL_COUNTERS")
        accounting = aggregate(baseline, quiet)
        require(accounting["complete_for_declared_synthetic_interval"], "INTERFACE_DROPS_OR_ERRORS")
        require(result["flows"][4]["ephemeral_port"] != result["flows"][5]["ephemeral_port"], "RECONNECT_PORT_REUSE")
        require(sum(row["application_bytes"] for row in result["flows"]) == 55571 < 1024 * 1024, "TRAFFIC_BOUND")
        require(accounting["whole_participant_veth"]["tx_bytes"]
                + sum(accounting["participants"][role]["loopback"]["tx_bytes"] for role in ROLES) < 1024 * 1024,
                "ACTUAL_KERNEL_BYTE_BOUND")
        for role in ROLES:
            counters = accounting["participants"][role]
            require(all(counters["veth"][key] > 0 and counters["loopback"][key] > 0
                        for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")), "ROLE_TRAFFIC_COVERAGE")
            require(counters["loopback"]["rx_bytes"] == counters["loopback"]["tx_bytes"], "LOCAL_SINGLE_ACCOUNTING")
        result.update(final=final, final_quiet=quiet, accounting=accounting,
                      measurement_closed_ns=time.monotonic_ns(), negative_checks={})
        require(max(row["end_ns"] for row in baseline.values()) <= result["flows"][0]["start_ns"]
                and result["flows"][-1]["end_ns"] <= min(row["start_ns"] for row in final.values()),
                "TRAFFIC_OUTSIDE_COUNTER_BRACKETS")
        wrong = {**context, "net": namespace_fd(parent_net, "net")}
        try:
            namespace_identity(parent_net, parent_user, wrong)
        except Failure as failure:
            require(str(failure) == "NAMESPACE_REPLACED", "WRONG_NAMESPACE_ORACLE")
            result["negative_checks"]["wrong_expected_namespace"] = "REFUSED"
        else:
            raise Failure("WRONG_NAMESPACE_ACCEPTED")
        # Deliberate same-name recreation occurs only AFTER the measurement.
        ip("link", "delete", "b2")
        ip("link", "add", "b2", "type", "veth", "peer", "name", "p2")
        ip("link", "set", "b2", "addrgenmode", "none")
        ip("link", "set", "b2", "master", "br0")
        ip("link", "set", "p2", "netns", str(peers["client"].child.pid))
        peers["client"].call("configure")
        ip("link", "set", "b2", "up")
        replaced = peers["client"].call("snapshot")["snapshot"]
        result["replaced_interface_snapshot"] = replaced
        try:
            counter_delta(baseline["client"], replaced)
        except Failure as failure:
            require(str(failure) == "INTERFACE_REPLACED", "REPLACEMENT_ORACLE")
            result["negative_checks"]["actual_same_name_recreated_veth"] = "REFUSED"
        else:
            raise Failure("REPLACED_INTERFACE_ACCEPTED")
        for child in children:
            response = child.call("stop")
            result.setdefault("endpoint_commands", {})[child.role] = response["commands"]
            child.child.wait(timeout=remaining())
            require(child.child.returncode == 0, "ENDPOINT_EXIT")
        result["status"] = "PASS"
    except BaseException as failure:
        error = failure
        result["cause"] = str(failure) if isinstance(failure, Failure) else type(failure).__name__
    finally:
        with CleanupSignals() as cleanup_signals:
            result["cleanup"] = []
            for child in reversed(children):
                try:
                    result["cleanup"].append(child.close())
                except BaseException as failure:
                    result["cleanup"].append({**child.record, "reaped": False, "lineage_gone": not alive(child.record),
                                              "cause": type(failure).__name__})
            result["coordinator_commands"] = COMMANDS
            result["namespace_handles_closed"] = all(row["reaped"] for row in result["cleanup"])
            result["end_ns"] = time.monotonic_ns()
            if cleanup_signals.pending or not all(row["lineage_gone"] and row["reaped"] for row in result["cleanup"]):
                result["status"] = "FAIL"
                result["cause"] = "OWNED_CLEANUP_INCOMPLETE_OR_INTERRUPTED"
            new_json(directory / "isolated-result.json", result)
    if error:
        raise error
    return result["status"] == "PASS"


def launch():
    os.umask(0o077)
    origin = time.monotonic_ns()
    directory = ROOT / ".local" / ("net-topology-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    require(directory.resolve() == directory, "CANONICAL_DIRECTORY")
    parent_net = os.open("/proc/self/ns/net", os.O_RDONLY)
    parent_user = os.open("/proc/self/ns/user", os.O_RDONLY)
    parent = {"net": namespace_fd(parent_net, "net"), "user": namespace_fd(parent_user, "user")}
    new_json(directory / "NET-TOPOLOGY-SENTINEL.json", {
        "schema": "cec-public-net-topology-owned-v1", "canonical_path": str(directory), "run_id": directory.name[13:]})
    plan = {"schema": "cec-public-net-topology-plan-v1", "source_sha256": sha(SELF.read_bytes()),
            "parent_namespaces": parent, "kernel": os.uname().release, "python": sys.version.split()[0],
            "binary_sha256": {path: sha(Path(path).read_bytes()) for path in (IP, ETHTOOL, UNSHARE, sys.executable)},
            "whole_seconds": 30, "work_seconds": 20, "application_bytes": 55571,
            "max_commands_per_process": 96, "max_commands_total": 384,
            "roles": list(ROLES), "addresses": ADDRESSES, "flows": FLOWS,
            "payload_retained": False, "native_or_cec_processes": False}
    new_json(directory / "plan.json", plan)
    result = {"schema": "cec-public-net-topology-closeout-v1", "status": "FAIL", "start_ns": origin,
              "plan_sha256": sha(encoded(plan)), "source_sha256": plan["source_sha256"]}
    child, pidfd = None, None
    try:
        with (directory / "coordinator.stdout").open("xb") as output, (directory / "coordinator.stderr").open("xb") as error:
            child = subprocess.Popen([UNSHARE, "--user", "--map-root-user", "--net", "--", sys.executable,
                                      "-B", str(SELF), "--coordinator", str(directory), str(parent_net), str(parent_user)],
                                     stdout=output, stderr=error, pass_fds=(parent_net, parent_user),
                                     preexec_fn=parent_death(os.getpid()))
            pidfd = os.pidfd_open(child.pid)
            result["coordinator"] = lineage(child.pid)
            new_json(directory / "coordinator-process.json", result["coordinator"])
            child.wait(timeout=max(0.001, 25 - (time.monotonic_ns() - origin) / 1e9))
            require(child.returncode == 0, "ISOLATED_CALIBRATION_REJECTED")
        value = private_json(directory / "isolated-result.json")
        require(value["status"] == "PASS" and all(row["lineage_gone"] for row in value["cleanup"]), "INCOMPLETE_RESULT")
        require(plan["source_sha256"] == sha(SELF.read_bytes()), "SOURCE_CHANGED")
        result.update(status="PASS", isolated_result_sha256=sha((directory / "isolated-result.json").read_bytes()))
    except BaseException as error:
        result["cause"] = str(error) if isinstance(error, Failure) else type(error).__name__
    finally:
      with CleanupSignals() as cleanup_signals:
        if child is not None:
            result["coordinator_exit_code"] = stop_child(child, pidfd)
            result["coordinator_reaped"] = True
            os.close(pidfd)
        owned = [private_json(path) for path in sorted(directory.glob("*-process.json"))]
        deadline = time.monotonic() + 1
        while any(alive(row) for row in owned) and time.monotonic() < deadline:
            time.sleep(0.01)
        result["all_recorded_lineages_gone"] = not any(alive(row) for row in owned)
        result["parent_namespaces_unchanged"] = parent == {
            "net": Path("/proc/self/ns/net").stat().st_ino, "user": Path("/proc/self/ns/user").stat().st_ino}
        os.close(parent_net)
        os.close(parent_user)
        result["end_ns"] = time.monotonic_ns()
        result["elapsed_seconds"] = (result["end_ns"] - origin) / 1e9
        if cleanup_signals.pending or not result["all_recorded_lineages_gone"] or not result["parent_namespaces_unchanged"] or result["elapsed_seconds"] > 30:
            result.update(status="FAIL", cause="CLEANUP_OR_BOUND")
        new_json(directory / "result.json", result)
    print(json.dumps({"status": result["status"], "cause": result.get("cause"),
                      "private_result": str(directory.relative_to(ROOT) / "result.json"),
                      "result_sha256": sha(encoded(result)), "elapsed_seconds": result["elapsed_seconds"],
                      "all_recorded_lineages_gone": result["all_recorded_lineages_gone"]}, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


def main():
    def terminate(_number, _frame):
        raise Termination()
    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        if len(sys.argv) >= 5 and sys.argv[1] == "--exec-owned":
            require(sys.argv[3] in (IP, ETHTOOL), "OWNED_COMMAND_ALLOWLIST")
            parent_death(int(sys.argv[2]))()
            os.execv(sys.argv[3], sys.argv[3:])
        if sys.argv[1:] == ["--calibrate"]:
            return launch()
        if len(sys.argv) == 5 and sys.argv[1] == "--endpoint" and sys.argv[2] in ROLES:
            endpoint(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
            return 0
        if len(sys.argv) == 5 and sys.argv[1] == "--coordinator":
            return 0 if coordinator(Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])) else 1
        raise Failure("EXPECTED_CALIBRATE")
    except BaseException as error:
        code = str(error) if isinstance(error, Failure) else type(error).__name__
        print("CEC_TOPOLOGY_REJECTED " + code, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
