#!/usr/bin/env python3
"""Bounded, private, header-only counters for an isolated CEC loopback namespace.

This is an optional measurement process, never a node or signing component.
The integration contract is in cec-support/reports/P6-net-observer.md. It must be
started before the recorded workload and stopped after its processes exit.
No packet, header, address, port, PID, command line or private path is exported.
"""
import argparse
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
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
SOL_PACKET = 263
PACKET_STATISTICS = 6
PACKET_AUXDATA = 8
PACKET_IGNORE_OUTGOING = 23
SO_ATTACH_FILTER = 26
SO_LOCK_FILTER = 44
SO_TIMESTAMPNS_NEW = 64
ETH_P_IP = 0x0800
MAX_JSON = 256 * 1024
MAX_PROC_TCP = 4 * 1024 * 1024
MAX_COMMAND = 64 * 1024
ROLES = {"node", "engine", "wallet", "driver", "observer"}
CHANNELS = {"cec_peer", "native_peer", "api", "metrics", "abci", "rpc"}
DEFAULT_LIMITS = {
    "duration_seconds": 1800, "max_packets": 5_000_000, "census_ms": 250,
    "max_flows": 4096, "max_processes": 256, "max_fds_per_process": 4096,
    "max_total_fds": 32768, "max_tcp_rows": 16384,
    "receive_buffer_bytes": 4 * 1024 * 1024,
}
LIMIT_RANGES = {
    "duration_seconds": (1, 1800), "max_packets": (1, 5_000_000),
    "census_ms": (250, 2000), "max_flows": (1, 4096),
    "max_processes": (1, 256), "max_fds_per_process": (1, 4096),
    "max_total_fds": (1, 32768), "max_tcp_rows": (1, 16384),
    "receive_buffer_bytes": (256 * 1024, 8 * 1024 * 1024),
}


class Failure(Exception):
    pass


class Termination(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def integer(value, low=0, high=(1 << 64) - 1):
    return type(value) is int and low <= value <= high


def keys(value, expected, code):
    require(type(value) is dict and set(value) == set(expected), code)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def parse_json(raw):
    require(len(raw) <= MAX_JSON, "JSON_BYTE_LIMIT")
    try:
        return json.loads(raw, object_pairs_hook=no_duplicates,
                          parse_constant=lambda _: (_ for _ in ()).throw(Failure("NONFINITE_JSON")))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise Failure("INVALID_JSON") from error


def private_read(path, maximum=MAX_JSON):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_mode & 0o077 == 0, "PRIVATE_REGULAR_FILE_REQUIRED")
        require(info.st_size <= maximum, "PRIVATE_FILE_BYTE_LIMIT")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        require(len(raw) <= maximum, "PRIVATE_FILE_BYTE_LIMIT")
        return raw
    finally:
        os.close(fd)


def write_new(directory, name, value):
    # All names are source constants. Final files are never overwritten.
    raw = encoded(value)
    require(len(raw) <= MAX_JSON, "OUTPUT_BYTE_LIMIT")
    temporary = directory / (name + ".pending")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        os.link(temporary, directory / name, follow_symlinks=False)
        temporary.unlink()
        directory_fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        os.close(fd)


def validate_plan(plan):
    keys(plan, ("schema", "run_id", "manifest_sha256", "netns_inode", "parent_netns_inode",
                "userns_inode", "parent_userns_inode", "parent_netns_fd", "parent_userns_fd",
                "limits", "services"), "PLAN_FIELDS")
    require(plan["schema"] == "cec-net-observe-plan-v1", "PLAN_SCHEMA")
    require(type(plan["run_id"]) is str and re.fullmatch(r"[0-9a-f]{32}", plan["run_id"]), "RUN_ID")
    require(type(plan["manifest_sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", plan["manifest_sha256"]), "MANIFEST_HASH")
    for name in ("netns_inode", "parent_netns_inode", "userns_inode", "parent_userns_inode"):
        require(integer(plan[name], 1), "NAMESPACE_ID")
    require(plan["netns_inode"] != plan["parent_netns_inode"]
            and plan["userns_inode"] != plan["parent_userns_inode"], "ISOLATION_REQUIRED")
    require(integer(plan["parent_netns_fd"], 3, 1023) and integer(plan["parent_userns_fd"], 3, 1023)
            and plan["parent_netns_fd"] != plan["parent_userns_fd"], "PARENT_NAMESPACE_DESCRIPTORS")
    keys(plan["limits"], DEFAULT_LIMITS, "LIMIT_FIELDS")
    for name, (low, high) in LIMIT_RANGES.items():
        require(integer(plan["limits"][name], low, high), "INVALID_RESOURCE_LIMIT")
    require(type(plan["services"]) is list and len(plan["services"]) <= 256, "SERVICE_BOUND")
    seen = set()
    for service in plan["services"]:
        keys(service, ("role", "operator_index", "port", "kind"), "SERVICE_FIELDS")
        require(service["role"] in ("node", "engine")
                and integer(service["operator_index"], 0, 63)
                and integer(service["port"], 1, 65535)
                and type(service["kind"]) is str and service["kind"] in CHANNELS, "SERVICE_VALUE")
        require((service["role"] == "node" and service["kind"] in ("cec_peer", "api", "metrics", "abci"))
                or (service["role"] == "engine" and service["kind"] in ("native_peer", "rpc")), "SERVICE_ROLE")
        key = (service["role"], service["operator_index"], service["port"])
        require(key not in seen, "DUPLICATE_SERVICE")
        seen.add(key)
    return plan


def load_plan(path):
    require(path.is_absolute() and path.name == "plan.json", "PLAN_PATH")
    directory = path.parent
    require(directory.resolve(strict=True) == directory
            and directory.is_relative_to(ROOT / ".local"), "PRIVATE_LOCAL_DIRECTORY_REQUIRED")
    info = directory.stat()
    require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "PRIVATE_DIRECTORY_REQUIRED")
    raw = private_read(path)
    plan = validate_plan(parse_json(raw))
    sentinel = parse_json(private_read(directory / "NET-OBSERVE-SENTINEL.json"))
    require(sentinel == {"schema": "cec-net-observe-owned-v1", "run_id": plan["run_id"],
                         "canonical_path": str(directory)}, "SENTINEL_MISMATCH")
    for name in ("ready.json", "stop.json", "result.json", "ready.json.pending", "result.json.pending"):
        require(not os.path.lexists(directory / name), "FRESH_OBSERVER_DIRECTORY_REQUIRED")
    return directory, plan, digest(raw)


def proc_read(path, maximum):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "PROC_BYTE_LIMIT")
    return raw


def process_identity(record, netns_inode, proc=Path("/proc")):
    """Return False for departed/reused identities, never adopt the new PID owner."""
    base = proc / str(record["pid"])
    try:
        fields = proc_read(base / "stat", 8192).rsplit(b")", 1)[1].split()
        if fields[0] in (b"Z", b"X") or int(fields[19]) != record["start_ticks"]:
            return False
        if (base / "ns/net").stat().st_ino != netns_inode:
            return False
        info = (base / "exe").stat()
        if (info.st_dev, info.st_ino) != (record["exe_dev"], record["exe_ino"]):
            return False
        return digest(proc_read(base / "cmdline", MAX_COMMAND)) == record["cmdline_sha256"]
    except (FileNotFoundError, ProcessLookupError):
        return False
    except (IndexError, ValueError) as error:
        raise Failure("PROC_IDENTITY_SHAPE") from error


def process_lineage_alive(record, proc=Path("/proc")):
    # Exec/argv/namespace changes invalidate attribution, but do NOT prove that
    # a recorded process exited. The stop boundary uses PID+start lineage only.
    try:
        fields = proc_read(proc / str(record["pid"]) / "stat", 8192).rsplit(b")", 1)[1].split()
        return fields[0] not in (b"Z", b"X") and int(fields[19]) == record["start_ticks"]
    except (FileNotFoundError, ProcessLookupError):
        return False
    except (IndexError, ValueError) as error:
        raise Failure("PROC_IDENTITY_SHAPE") from error


class Roster:
    def __init__(self, plan, plan_hash, boot_id):
        self.plan = plan
        self.plan_hash = plan_hash
        self.boot_id = boot_id
        self.records = []
        self.generation = -1
        self.phase = "prepared"
        self.latest_hash = None
        self.versions = 0
        self.chain = hashlib.sha256()

    def update(self, raw):
        value = parse_json(raw)
        keys(value, ("schema", "run_id", "plan_sha256", "generation", "phase", "processes"), "ROSTER_FIELDS")
        require(value["schema"] == "cec-net-observe-processes-v1"
                and value["run_id"] == self.plan["run_id"]
                and value["plan_sha256"] == self.plan_hash, "ROSTER_CONTEXT")
        require(integer(value["generation"], 0, 10_000), "ROSTER_GENERATION")
        require(value["phase"] in ("prepared", "running", "stopped"), "ROSTER_PHASE")
        require(type(value["processes"]) is list
                and len(value["processes"]) <= self.plan["limits"]["max_processes"], "PROCESS_BOUND")
        seen = set()
        for record in value["processes"]:
            keys(record, ("pid", "start_ticks", "boot_id", "exe_dev", "exe_ino", "cmdline_sha256",
                          "role", "operator_index"), "PROCESS_FIELDS")
            require(integer(record["pid"], 1, (1 << 31) - 1)
                    and integer(record["start_ticks"], 1) and integer(record["exe_dev"])
                    and integer(record["exe_ino"], 1) and record["boot_id"] == self.boot_id,
                    "PROCESS_IDENTITY")
            require(type(record["cmdline_sha256"]) is str
                    and re.fullmatch(r"[0-9a-f]{64}", record["cmdline_sha256"]), "COMMAND_DIGEST")
            require(type(record["role"]) is str and record["role"] in ROLES, "PROCESS_ROLE")
            require((record["role"] in ("node", "engine") and integer(record["operator_index"], 0, 63))
                    or (record["role"] in ("wallet", "driver", "observer") and record["operator_index"] is None),
                    "PROCESS_OPERATOR")
            identity = (record["pid"], record["start_ticks"])
            require(identity not in seen, "DUPLICATE_PROCESS")
            seen.add(identity)
        current_hash = digest(raw)
        if self.generation == -1:
            require(value["phase"] == "prepared" and not value["processes"], "START_BEFORE_PROCESSES_REQUIRED")
        elif current_hash == self.latest_hash:
            return
        else:
            require(value["generation"] > self.generation, "ROSTER_GENERATION_REGRESSION")
            require(value["processes"][:len(self.records)] == self.records, "PROCESS_HISTORY_REWRITE")
            require(("prepared", "running", "stopped").index(value["phase"])
                    >= ("prepared", "running", "stopped").index(self.phase), "ROSTER_PHASE_REGRESSION")
            require(self.phase != "stopped", "ROSTER_CHANGED_AFTER_STOP")
        self.records = value["processes"]
        self.generation = value["generation"]
        self.phase = value["phase"]
        self.latest_hash = current_hash
        self.versions += 1
        self.chain.update(bytes.fromhex(current_hash))


def tcp_rows(raw, maximum):
    require(len(raw) <= MAX_PROC_TCP, "TCP_BYTE_LIMIT")
    lines = raw.splitlines()
    require(bool(lines) and len(lines) - 1 <= maximum, "TCP_ROW_LIMIT")
    result = {}
    for line in lines[1:]:
        fields = line.split()
        require(len(fields) >= 10, "TCP_ROW_SHAPE")
        try:
            local, remote = fields[1].split(b":"), fields[2].split(b":")
            # /proc/net/tcp represents IPv4 words in the host byte order.
            local_ip = int.from_bytes(struct.pack("=I", int(local[0], 16)), "big")
            remote_ip = int.from_bytes(struct.pack("=I", int(remote[0], 16)), "big")
            local_port, remote_port = int(local[1], 16), int(remote[1], 16)
            inode = int(fields[9])
            state = int(fields[3], 16)
        except (ValueError, IndexError, struct.error) as error:
            raise Failure("TCP_ROW_SHAPE") from error
        require(integer(local_port, 0, 65535) and integer(remote_port, 0, 65535)
                and integer(inode) and integer(state, 1, 12), "TCP_ROW_VALUE")
        if state in (6, 10) or not inode or not remote_port or not local_port or not remote_ip:
            continue  # LISTEN and TIME_WAIT are never ownership evidence.
        key = (local_ip, local_port, remote_ip, remote_port)
        if key in result and result[key] != inode:
            result[key] = None
        else:
            result[key] = inode
    return result


def census(roster, proc=Path("/proc")):
    """Bounded fd/inode census; a failed census cannot leave stale associations."""
    limits = roster.plan["limits"]
    rows_before = tcp_rows(proc_read(proc / "net/tcp", MAX_PROC_TCP), limits["max_tcp_rows"])
    owners = {}
    total = 0
    for record in roster.records:
        if not process_identity(record, roster.plan["netns_inode"], proc):
            continue
        inodes = set()
        try:
            with os.scandir(proc / str(record["pid"]) / "fd") as entries:
                for index, entry in enumerate(entries, 1):
                    total += 1
                    require(index <= limits["max_fds_per_process"] and total <= limits["max_total_fds"],
                            "FD_CENSUS_LIMIT")
                    try:
                        target = os.readlink(entry.path)
                    except FileNotFoundError:
                        continue
                    match = re.fullmatch(r"socket:\[(\d+)\]", target)
                    if match:
                        inodes.add(int(match[1]))
            if not process_identity(record, roster.plan["netns_inode"], proc):
                continue
        except (FileNotFoundError, ProcessLookupError):
            continue
        identity = (record["role"], record["operator_index"], record["pid"], record["start_ticks"])
        for inode in inodes:
            if inode in owners and owners[inode] != identity:
                owners[inode] = None  # Shared/inherited sockets are ambiguous.
            else:
                owners[inode] = identity
    rows_after = tcp_rows(proc_read(proc / "net/tcp", MAX_PROC_TCP), limits["max_tcp_rows"])
    return {key: (inode, owners[inode]) for key, inode in rows_before.items()
            if inode is not None and rows_after.get(key) == inode and owners.get(inode) is not None}


def header_filter():
    """Classic BPF for SOCK_DGRAM IPv4: 1, 20 or 40 header bytes, never TCP data.

    IPv4 options, fragments and incomplete/invalid TCP base headers receive only
    the 20-byte IPv4 prefix. Unsupported IPv4 prefixes receive only their first
    byte. PACKET_HOST admits one loopback copy; outgoing is also socket-disabled.
    """
    instructions = []
    labels = {}

    def ins(code, k=0, true=None, false=None):
        instructions.append((code, k, true, false))

    def label(name):
        labels[name] = len(instructions)

    ins(0x20, (0xFFFFF000 + 4))  # LD W ABS SKF_AD_PKTTYPE
    ins(0x15, 0, false="reject")
    ins(0x80)  # LD W LEN
    ins(0x35, 20, false="tiny")
    ins(0x30, 0)
    ins(0x54, 0xF0)
    ins(0x15, 0x40, false="tiny")
    ins(0x30, 0)
    ins(0x54, 0x0F)
    ins(0x35, 5, false="tiny")
    ins(0x15, 5, false="base")
    ins(0x30, 9)
    ins(0x15, 6, false="base")
    ins(0x28, 6)
    ins(0x54, 0x3FFF)
    ins(0x15, 0, false="base")
    ins(0x80)
    ins(0x35, 40, false="base")
    ins(0x28, 2)
    ins(0x35, 40, false="base")
    ins(0x30, 32)
    ins(0x54, 0xF0)
    ins(0x35, 0x50, false="base")
    ins(0x06, 40)
    label("base")
    ins(0x06, 20)
    label("tiny")
    ins(0x06, 1)
    label("reject")
    ins(0x06, 0)
    return [(code, 0 if yes is None else labels[yes] - index - 1,
             0 if no is None else labels[no] - index - 1, k)
            for index, (code, k, yes, no) in enumerate(instructions)]


def attach_filter(sock):
    class Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]

    class Program(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.POINTER(Filter))]

    compiled = header_filter()
    array = (Filter * len(compiled))(*(Filter(*item) for item in compiled))
    program = Program(len(compiled), array)
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(program))
    sock.setsockopt(socket.SOL_SOCKET, SO_LOCK_FILTER, 1)


def interface_snapshot():
    """One finite RTM_GETLINK dump; namespace must contain only an UP loopback."""
    require(socket.if_nameindex() == [(1, "lo")], "LOOPBACK_ONLY_NAMESPACE_REQUIRED")
    route = proc_read(Path("/proc/net/route"), 16384).splitlines()
    require(len(route) <= 33 and all(line.split()[1] != b"00000000" for line in route[1:]),
            "NO_DEFAULT_ROUTE_REQUIRED")
    seq = 1
    payload = struct.pack("=BBHiII", socket.AF_UNSPEC, 0, 0, 0, 0, 0)
    request = struct.pack("=IHHII", 16 + len(payload), 18, 0x301, seq, 0) + payload
    result = None
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as netlink:
        netlink.settimeout(0.5)
        netlink.sendto(request, (0, 0))
        for _ in range(4):
            raw, _, flags, address = netlink.recvmsg(65536)
            require(not flags & socket.MSG_TRUNC and address[0] == 0, "NETLINK_BOUND")
            offset = 0
            while offset < len(raw):
                require(offset + 16 <= len(raw), "NETLINK_SHAPE")
                length, kind, _, received_seq, _ = struct.unpack_from("=IHHII", raw, offset)
                require(length >= 16 and offset + length <= len(raw) and received_seq == seq, "NETLINK_SHAPE")
                body = raw[offset + 16:offset + length]
                if kind == 3:
                    require(result is not None, "LOOPBACK_STATISTICS_REQUIRED")
                    return result
                require(kind == 16 and len(body) >= 16, "NETLINK_MESSAGE")
                _, _, _, index, link_flags, _ = struct.unpack_from("=BBHiII", body)
                require(index == 1 and link_flags & 1 and link_flags & 8, "UP_LOOPBACK_REQUIRED")
                attrs = {}
                cursor = 16
                while cursor < len(body):
                    require(cursor + 4 <= len(body), "NETLINK_ATTRIBUTE")
                    size, tag = struct.unpack_from("=HH", body, cursor)
                    require(size >= 4 and cursor + size <= len(body), "NETLINK_ATTRIBUTE")
                    attrs[tag] = body[cursor + 4:cursor + size]
                    cursor += (size + 3) & ~3
                require(attrs.get(3) == b"lo\0" and len(attrs.get(23, b"")) >= 8 * 8, "STATS64_REQUIRED")
                values = struct.unpack_from("=8Q", attrs[23])
                result = dict(zip(("rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
                                   "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"), values))
                offset += (length + 3) & ~3
    raise Failure("NETLINK_MESSAGE_BOUND")


def validate_namespace(plan):
    # The launcher opens its own namespace descriptors BEFORE unshare, retains
    # them through exec and pins both their inode and type. PID 1 is not assumed
    # to represent the launcher's namespace (and may have restricted procfs).
    for name, short, clone_type in (("net", "netns", 0x40000000), ("user", "userns", 0x10000000)):
        parent_fd = plan["parent_" + short + "_fd"]
        parent_inode = plan["parent_" + short + "_inode"]
        require(os.fstat(parent_fd).st_ino == parent_inode
                and os.readlink(f"/proc/self/fd/{parent_fd}") == f"{name}:[{parent_inode}]"
                and fcntl.ioctl(parent_fd, 0xB703) == clone_type, "PARENT_NAMESPACE_DESCRIPTOR_MISMATCH")
        require(Path(f"/proc/self/ns/{name}").stat().st_ino == plan[short + "_inode"]
                and plan[short + "_inode"] != parent_inode,
                "NAMESPACE_IDENTITY_MISMATCH")
    return interface_snapshot()


def packet_metadata(data, ancillary, flags, address):
    require(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), "PACKET_METADATA_TRUNCATED")
    aux = [value for level, kind, value in ancillary if level == SOL_PACKET and kind == PACKET_AUXDATA]
    require(len(aux) == 1 and len(aux[0]) == 20, "PACKET_AUXDATA_REQUIRED")
    stamps = [value for level, kind, value in ancillary
              if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS_NEW]
    require(len(stamps) == 1 and len(stamps[0]) == 16, "PACKET_TIMESTAMP_REQUIRED")
    seconds, nanoseconds = struct.unpack("=qq", stamps[0])
    require(seconds >= 0 and 0 <= nanoseconds < 1_000_000_000, "PACKET_TIMESTAMP_SHAPE")
    status, length, snapshot, mac, network, _, _ = struct.unpack("=IIIHHHH", aux[0])
    require(snapshot == len(data) and 0 < snapshot <= 40 and length >= snapshot
            and mac == 0 and network == 0, "PACKET_LENGTH_METADATA")
    require(address[0] == "lo" and address[1] == ETH_P_IP and address[2] == 0, "PACKET_SCOPE")
    packet = {"kind": "malformed_ipv4", "octets": length, "snapshot_octets": snapshot,
              "gso": bool(status & (1 << 8)), "tuple": None, "reason": "unsupported_ipv4_prefix",
              "pure_ack": False, "data_octets": None, "length_mismatch": False,
              "arrival_realtime_ns": seconds * 1_000_000_000 + nanoseconds}
    if len(data) < 20 or data[0] >> 4 != 4 or data[0] & 15 < 5:
        return packet
    packet["kind"] = "tcp" if data[9] == 6 else "other_ipv4"
    packet["reason"] = "non_tcp" if data[9] != 6 else "unsupported_tcp_header"
    total = int.from_bytes(data[2:4], "big")
    packet["length_mismatch"] = total != length
    if packet["kind"] != "tcp":
        return packet
    if int.from_bytes(data[6:8], "big") & 0x3FFF:
        packet["reason"] = "fragment"
        return packet
    if data[0] & 15 != 5:
        packet["reason"] = "ipv4_options"
        return packet
    if len(data) != 40 or data[32] >> 4 < 5 or total < 20 + (data[32] >> 4) * 4 or total != length:
        return packet
    source, destination = int.from_bytes(data[12:16], "big"), int.from_bytes(data[16:20], "big")
    source_port, destination_port = struct.unpack_from("!HH", data, 20)
    if source >> 24 != 127 or destination >> 24 != 127 or not source_port or not destination_port:
        packet["reason"] = "unsupported_endpoint"
        return packet
    packet["tuple"] = (source, source_port, destination, destination_port)
    packet["reason"] = None
    packet["data_octets"] = total - 20 - (data[32] >> 4) * 4
    packet["pure_ack"] = data[33] == 0x10 and packet["data_octets"] == 0
    return packet


class Capture:
    def __init__(self, plan):
        validate_namespace(plan)  # No host-namespace packet socket is ever opened.
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, plan["limits"]["receive_buffer_bytes"])
            self.socket.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
            self.socket.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
            self.socket.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS_NEW, 1)
            attach_filter(self.socket)  # Attached and locked before enabling reception.
            self.bind_before_monotonic_ns = time.monotonic_ns()
            self.socket.bind(("lo", ETH_P_IP))
            self.bind_after_monotonic_ns = time.monotonic_ns()
            self.socket.setblocking(False)
            self.receive_buffer = self.socket.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except BaseException:
            self.socket.close()
            raise
        self.stats_packets = 0
        self.stats_drops = 0
        self.stats_reads = 0
        self.stats_zero_reads = 0
        self.received = 0

    def receive(self):
        # The kernel filter already removes payload. recvmsg length is NOT the
        # original packet length after BPF trimming; mandatory AUXDATA is.
        data, ancillary, flags, address = self.socket.recvmsg(40, socket.CMSG_SPACE(20) + socket.CMSG_SPACE(16))
        self.received += 1
        return packet_metadata(data, ancillary, flags, address)

    def statistics(self):
        packets, drops = struct.unpack("=II", self.socket.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
        self.stats_packets += packets
        self.stats_drops += drops
        self.stats_reads += 1
        self.stats_zero_reads += int(packets == 0 and drops == 0)
        return packets, drops

    def close(self):
        self.socket.close()


def counter():
    return {"packets": 0, "octets": 0}


def add(target, packets, octets):
    target["packets"] += packets
    target["octets"] += octets


class Accounting:
    def __init__(self, plan):
        self.maximum = plan["limits"]["max_flows"]
        self.services = {(s["role"], s["operator_index"], s["port"]): s["kind"] for s in plan["services"]}
        self.totals = {kind: counter() for kind in ("tcp", "other_ipv4", "malformed_ipv4")}
        self.channels = {kind: counter() for kind in sorted(CHANNELS | {"client_observer", "other_attributed", "unattributed"})}
        self.client_observer_participation = counter()
        self.unknown_tx, self.unknown_rx = counter(), counter()
        self.endpoints = {}
        self.reasons = {}
        self.flows = {}
        self.before = {}
        self.before_end_realtime_ns = None
        self.previous_clock = None
        self.flow_high_water = 0
        self.gso = counter()
        self.pure_ack = counter()
        self.length_mismatch = counter()
        self.header_prefix_octets = 0
        self.tcp_data_octets = 0
        self.tcp_data_length_unknown = counter()
        self.census_failures = 0
        self.census_failure_reasons = {}
        self.census_count = 0
        self.max_census_duration_ns = 0

    def unknown(self, packets, octets, reason):
        add(self.unknown_tx, packets, octets)
        add(self.unknown_rx, packets, octets)
        add(self.channels["unattributed"], packets, octets)
        add(self.reasons.setdefault(reason, counter()), packets, octets)

    def packet(self, packet):
        size = packet["octets"]
        add(self.totals[packet["kind"]], 1, size)
        self.header_prefix_octets += packet["snapshot_octets"]
        if packet["gso"]:
            add(self.gso, 1, size)
        if packet["length_mismatch"]:
            add(self.length_mismatch, 1, size)
        if packet["kind"] != "tcp":
            return
        if packet["pure_ack"]:
            add(self.pure_ack, 1, size)
        if packet["data_octets"] is None:
            add(self.tcp_data_length_unknown, 1, size)
        else:
            self.tcp_data_octets += packet["data_octets"]
        key = packet["tuple"]
        if key is None:
            self.unknown(1, size, packet["reason"])
        elif self.before_end_realtime_ns is None or packet["arrival_realtime_ns"] < self.before_end_realtime_ns:
            self.unknown(1, size, "arrival_before_census_end")
        elif key not in self.flows and len(self.flows) >= self.maximum:
            self.unknown(1, size, "flow_capacity")
        else:
            value = self.flows.setdefault(key, {**counter(), "last_arrival_realtime_ns": 0})
            add(value, 1, size)
            value["last_arrival_realtime_ns"] = max(value["last_arrival_realtime_ns"], packet["arrival_realtime_ns"])
            self.flow_high_water = max(self.flow_high_water, len(self.flows))

    def endpoint(self, owner, direction, value):
        key = owner[:2]
        target = self.endpoints.setdefault(key, {"tx": counter(), "rx": counter()})[direction]
        add(target, value["packets"], value["octets"])

    def flush(self, after, after_start_realtime_ns=None, after_end_realtime_ns=None):
        for flow, value in self.flows.items():
            if after_start_realtime_ns is None or value["last_arrival_realtime_ns"] > after_start_realtime_ns:
                self.unknown(value["packets"], value["octets"], "arrival_outside_census_bracket")
                continue
            reverse = (flow[2], flow[3], flow[0], flow[1])
            source = self.before.get(flow)
            destination = self.before.get(reverse)
            source = source[1] if source is not None and after.get(flow) == source else None
            destination = destination[1] if destination is not None and after.get(reverse) == destination else None
            if source is not None:
                self.endpoint(source, "tx", value)
            else:
                add(self.unknown_tx, value["packets"], value["octets"])
            if destination is not None:
                self.endpoint(destination, "rx", value)
            else:
                add(self.unknown_rx, value["packets"], value["octets"])
            channel = "unattributed"
            if source is not None and destination is not None:
                client = source[0] in ("wallet", "driver", "observer") or destination[0] in ("wallet", "driver", "observer")
                if client:
                    add(self.client_observer_participation, value["packets"], value["octets"])
                candidates = {self.services.get((source[0], source[1], flow[1])),
                              self.services.get((destination[0], destination[1], flow[3]))} - {None}
                if len(candidates) == 1:
                    channel = next(iter(candidates))
                    if channel in ("cec_peer", "native_peer"):
                        role = "node" if channel == "cec_peer" else "engine"
                        if source[0] != role or destination[0] != role or source[1] == destination[1]:
                            channel = "client_observer" if client else "other_attributed"
                    elif channel == "abci" and ({source[0], destination[0]} != {"node", "engine"}
                                                or source[1] != destination[1]):
                        channel = "client_observer" if client else "other_attributed"
                elif client:
                    channel = "client_observer"
                else:
                    channel = "other_attributed"
            else:
                add(self.reasons.setdefault("unbracketed_socket_owner", counter()), value["packets"], value["octets"])
            add(self.channels[channel], value["packets"], value["octets"])
        self.flows.clear()
        self.before = after
        self.before_end_realtime_ns = after_end_realtime_ns

    def observe_census(self, roster):
        started = time.monotonic_ns()
        realtime = time.time_ns()
        try:
            if self.previous_clock is not None:
                old_monotonic, old_realtime = self.previous_clock
                require(abs((realtime - old_realtime) - (started - old_monotonic)) <= 50_000_000,
                        "REALTIME_CLOCK_DISCONTINUITY")
            after = census(roster)
            ended = time.time_ns()
            require(0 <= ended - realtime <= time.monotonic_ns() - started + 50_000_000,
                    "REALTIME_CLOCK_DISCONTINUITY")
        except (Failure, OSError) as error:
            after = {}
            ended = None
            self.census_failures += 1
            code = str(error) if isinstance(error, Failure) else "CENSUS_IO_ERROR"
            self.census_failure_reasons[code] = self.census_failure_reasons.get(code, 0) + 1
        self.previous_clock = (started, realtime)
        self.max_census_duration_ns = max(self.max_census_duration_ns, time.monotonic_ns() - started)
        self.census_count += 1
        self.flush(after, realtime, ended)

    def result(self):
        return {
            "unique_incoming_ipv4": self.totals,
            "ipv4_tcp_pure_ack": self.pure_ack,
            "ipv4_tcp_data_octets_including_repeats": self.tcp_data_octets,
            "tcp_data_length_unknown": self.tcp_data_length_unknown,
            "gso_marked_observations": self.gso,
            "ip_declared_length_differs_from_kernel_length": self.length_mismatch,
            "copied_header_prefix_octets": self.header_prefix_octets,
            "sampled_socket_associations": [{"role": role, "operator_index": index, **values}
                                            for (role, index), values in sorted(self.endpoints.items())],
            "unknown_source": self.unknown_tx, "unknown_destination": self.unknown_rx,
            "unknown_reasons": self.reasons, "sampled_channel_associations": self.channels,
            "sampled_client_observer_participation": self.client_observer_participation,
            "all_tcp_endpoints_bracketed": self.unknown_tx["packets"] == 0 and self.unknown_rx["packets"] == 0,
            "complete_per_node_attribution": False,
            "attribution_scope": "kernel receive timestamp between same connected tuple/inode and recorded-process censuses; not continuous ownership proof",
            "census_count": self.census_count, "census_failures": self.census_failures,
            "census_failure_reasons": self.census_failure_reasons,
            "max_census_duration_ns": self.max_census_duration_ns, "interval_flow_high_water": self.flow_high_water,
            "retransmission_packet_count": None, "physical_nic_or_wan_bytes": None,
        }


def stopped(directory, plan, plan_hash, roster):
    try:
        value = parse_json(private_read(directory / "stop.json"))
    except FileNotFoundError:
        return False
    require(value == {"schema": "cec-net-observe-stop-v1", "run_id": plan["run_id"],
                      "plan_sha256": plan_hash}, "STOP_CONTEXT")
    require(roster.phase == "stopped", "STOPPED_ROSTER_REQUIRED")
    require(not any(process_lineage_alive(record) for record in roster.records),
            "RECORDED_PROCESS_STILL_RUNNING")
    return True


def capture_disposition(status, cause, *, drops, kernel_packets, received, statistics_error):
    if statistics_error or drops or kernel_packets != received:
        status = "INCOMPLETE"
        if cause == "VERIFIED_RECORDED_PROCESS_STOP":
            cause = "CAPTURE_LOSS_OR_UNREAD_PACKETS"
    return status, cause


def run(directory, plan, plan_hash):
    boot_id = proc_read(Path("/proc/sys/kernel/random/boot_id"), 128).decode().strip()
    roster = Roster(plan, plan_hash, boot_id)
    roster.update(private_read(directory / "processes.json"))
    accounting = Accounting(plan)
    capture = Capture(plan)
    origin = time.monotonic_ns()
    deadline = origin + plan["limits"]["duration_seconds"] * 1_000_000_000
    interval = plan["limits"]["census_ms"] * 1_000_000
    next_census = origin
    end_requested = None
    quiet_since = None
    status, cause = "INCOMPLETE", "DURATION_BOUND"
    baseline, final_interface = None, None
    stats_error = False
    try:
        baseline = validate_namespace(plan)
        capture.statistics()
        write_new(directory, "ready.json", {"schema": "cec-net-observe-ready-v1", "run_id": plan["run_id"],
                                           "plan_sha256": plan_hash, "monotonic_ns": origin,
                                           "observer_pid": os.getpid(), "netns_inode": plan["netns_inode"]})
        while time.monotonic_ns() < deadline:
            now = time.monotonic_ns()
            if now >= next_census:
                roster.update(private_read(directory / "processes.json"))
                validate_namespace(plan)
                accounting.observe_census(roster)
                capture.statistics()  # Each read resets; accumulate every delta.
                next_census = time.monotonic_ns() + interval
                if end_requested is None and stopped(directory, plan, plan_hash, roster):
                    end_requested = time.monotonic_ns()
                    quiet_since = end_requested
            readable = select.select([capture.socket], [], [], 0.025)[0]
            if readable:
                for _ in range(256):
                    if capture.received >= plan["limits"]["max_packets"]:
                        raise Failure("PACKET_COUNT_BOUND")
                    try:
                        packet = capture.receive()
                    except BlockingIOError:
                        break
                    accounting.packet(packet)
                    quiet_since = time.monotonic_ns() if end_requested is not None else None
            now = time.monotonic_ns()
            if end_requested is not None:
                if now - quiet_since >= interval and not readable:
                    status, cause = "COMPLETE_CAPTURE_WINDOW", "VERIFIED_RECORDED_PROCESS_STOP"
                    break
                if now - end_requested >= 2_000_000_000:
                    raise Failure("POST_STOP_DRAIN_BOUND")
        accounting.observe_census(roster)
        final_interface = validate_namespace(plan)
    except Termination:
        status, cause = "INCOMPLETE", "EXTERNAL_TERMINATION"
    except Failure as error:
        status = "INCOMPLETE"
        cause = str(error)
    except (OSError, ValueError, struct.error):
        status = "INCOMPLETE"
        cause = "OBSERVATION_OPERATION_FAILED"
    finally:
        # Never turn a truncated/failed capture into a successful measurement.
        accounting.flush({})
        try:
            capture.statistics()
        except OSError:
            stats_error = True
        capture.close()
    status, cause = capture_disposition(status, cause, drops=capture.stats_drops,
                                        kernel_packets=capture.stats_packets, received=capture.received,
                                        statistics_error=stats_error)
    if baseline is not None and final_interface is not None:
        if all(final_interface[key] >= baseline[key] for key in baseline):
            interface_delta = {key: final_interface[key] - baseline[key] for key in baseline}
            if any(interface_delta[key] for key in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped")):
                status = "INCOMPLETE"
                if cause == "VERIFIED_RECORDED_PROCESS_STOP":
                    cause = "INTERFACE_ERRORS_OR_DROPS"
        else:
            status, cause, interface_delta = "INCOMPLETE", "INTERFACE_COUNTER_REGRESSION", None
    else:
        interface_delta = None
    result = {
        "schema": "cec-net-observe-result-v1", "run_id": plan["run_id"], "manifest_sha256": plan["manifest_sha256"],
        "plan_sha256": plan_hash, "observer_source_sha256": digest(Path(__file__).read_bytes()),
        "header_filter_sha256": digest(b"".join(struct.pack("=HBBI", *item) for item in header_filter())),
        "status": status, "cause": cause, "privacy_export_status": "NOT_SCANNED_PRIVATE_STAGING",
        "scope": "whole observer window; incoming loopback IPv4 kernel skbs; TCP includes ACKs and retransmitted observations; no sequence deduplication",
        "window_start_monotonic_ns": origin, "window_end_monotonic_ns": time.monotonic_ns(),
        "capture_bind_boundary_monotonic_ns": [capture.bind_before_monotonic_ns, capture.bind_after_monotonic_ns],
        "limits": plan["limits"], "actual_socket_receive_buffer_bytes": capture.receive_buffer,
        "kernel_packet_statistics": {"packets_including_drops": capture.stats_packets, "drops": capture.stats_drops,
                                     "received": capture.received, "reset_reads": capture.stats_reads, "read_error": stats_error},
        "packet_statistics_zero_delta_reads": capture.stats_zero_reads,
        "rtnetlink_loopback_boundary_delta": interface_delta,
        "interface_scope": "separate RTM_GETLINK statistics boundaries; not a conversion to physical wire bytes",
        "process_roster_versions": roster.versions, "process_roster_hash_chain_sha256": roster.chain.hexdigest(),
        "last_process_roster_sha256": roster.latest_hash, "registered_process_identities": len(roster.records),
        "network_namespace_inode": plan["netns_inode"], "user_namespace_inode": plan["userns_inode"],
        "offload_scope": "kernel skb observations; GSO/coalescing may differ from segmented wire packets; no segment reconstruction",
        "excluded_scope": ["IPv6", "non-IPv4 link protocols", "physical NIC framing", "Rust action/steady-window attribution"],
        **accounting.result(),
    }
    write_new(directory, "result.json", result)
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()

    def terminate(_signal, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        raise Termination()

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        directory, plan, plan_hash = load_plan(args.plan)
        result = run(directory, plan, plan_hash)
        print(json.dumps({"status": result["status"], "cause": result["cause"]}, sort_keys=True))
        return 0 if result["status"] == "COMPLETE_CAPTURE_WINDOW" else 1
    except Failure as error:
        print(json.dumps({"status": "FAIL", "cause": str(error)}, sort_keys=True))
    except Termination:
        print(json.dumps({"status": "FAIL", "cause": "EXTERNAL_TERMINATION"}, sort_keys=True))
    except (OSError, ValueError, struct.error):
        print(json.dumps({"status": "FAIL", "cause": "SETUP_OR_OUTPUT_OPERATION_FAILED"}, sort_keys=True))
    return 1


if __name__ == "__main__":
    sys.exit(main())
