"""Owned S05 GPM-only CONNECT transport; no host process/file/TCP-listener API."""
from __future__ import annotations
import ipaddress
from pathlib import Path
import re
import select
import socket
import socketserver
import threading
import time

PROVIDER_SUFFIXES = ('google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com')
# Chromium's production GPM enclave identity, not the entire ua5v.com domain:
# https://github.com/chromium/chromium/blob/main/device/fido/enclave/constants.cc
PROVIDER_HOSTS = ('enclave.ua5v.com',)


class ProviderProxy:
    def __init__(self, path: Path):
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.sockets = set()
        self.accepted = 0
        self.provider_tunnels = {}
        self.refused_provider_hosts = {}
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                remote = None
                try:
                    self.request.settimeout(10)
                    with proxy.lock:
                        if len(proxy.sockets) >= 32 or proxy.accepted >= 128:
                            return
                        proxy.accepted += 1
                        proxy.sockets.add(self.request)
                    data = bytearray()
                    while b'\r\n\r\n' not in data:
                        chunk=self.request.recv(1024)
                        if not chunk:
                            return
                        data += chunk
                        if len(data) > 8192:
                            return
                    head, extra = bytes(data).split(b'\r\n\r\n', 1)
                    line = head.split(b'\r\n', 1)[0]
                    match = re.fullmatch(rb'CONNECT ([a-zA-Z0-9.-]{1,253}):443 HTTP/1\.[01]', line)
                    if match is None:
                        self.request.sendall(b'HTTP/1.1 403 Forbidden\r\n\r\n'); return
                    host = match.group(1).decode('ascii').lower()
                    if host not in PROVIDER_HOSTS and not any(host == suffix or host.endswith('.'+suffix) for suffix in PROVIDER_SUFFIXES):
                        with proxy.lock:
                            proxy.refused_provider_hosts[host] = proxy.refused_provider_hosts.get(host, 0) + 1
                        self.request.sendall(b'HTTP/1.1 403 Forbidden\r\n\r\n'); return
                    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
                    if not addresses or len(addresses) > 64:
                        return
                    # Connect an already resolved, checked endpoint. Hostnames are
                    # never handed to connect after the public-IP decision.
                    if any(not ipaddress.ip_address(row[4][0]).is_global for row in addresses):
                        return
                    for family, kind, protocol, _, address in addresses:
                        candidate = socket.socket(family, kind, protocol)
                        candidate.settimeout(10)
                        try:
                            candidate.connect(address); remote = candidate; break
                        except OSError:
                            candidate.close()
                    if remote is None:
                        return
                    with proxy.lock:
                        proxy.sockets.add(remote)
                        proxy.provider_tunnels[host] = proxy.provider_tunnels.get(host, 0) + 1
                    self.request.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                    if extra:
                        remote.sendall(extra)
                    deadline = time.monotonic()+900
                    while not proxy.stop.is_set() and time.monotonic() < deadline:
                        ready, _, _ = select.select([self.request, remote], [], [], 0.2)
                        for source in ready:
                            raw = source.recv(32768)
                            if not raw:
                                return
                            (remote if source is self.request else self.request).sendall(raw)
                except (OSError, ValueError):
                    pass
                finally:
                    with proxy.lock:
                        proxy.sockets.discard(self.request)
                        if remote is not None:
                            proxy.sockets.discard(remote)
                    if remote is not None:
                        remote.close()

        class Server(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True
            block_on_close = False

        self.server = Server(str(path), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval':0.1}, daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.server.shutdown()
        with self.lock:
            for stream in self.sockets:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        self.server.server_close()
        self.thread.join(timeout=10)
