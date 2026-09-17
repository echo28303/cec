"""Bounded in-process byte forwarders for the native synchronization test only.

One selector thread owns accepted sockets. The caller owns all listener FDs and
keeps them alive through native shutdown. Nothing parses or records payloads.
"""
import copy
import errno
import queue
import selectors
import socket
import threading


class ProxyFailure(Exception):
    pass


def endpoint(value):
    if not isinstance(value, str) or value.count(":") != 1:
        raise ProxyFailure("PROXY_ENDPOINT")
    host, port = value.split(":")
    if host != "127.0.0.1" or not port.isascii() or not port.isdigit() or str(int(port)) != port or not 1 <= int(port) <= 65535:
        raise ProxyFailure("PROXY_ENDPOINT")
    return host, int(port)


class End:
    def __init__(self, connection, pair, connecting=False):
        self.socket, self.pair = connection, pair
        self.peer = None
        self.pending = bytearray()
        self.connecting, self.eof, self.write_closed = connecting, False, False


class ProxyNetwork:
    def __init__(self, routes, *, max_connections=64, max_attempts=256,
                 max_bytes=512 * 1024 * 1024, buffer_bytes=65536):
        if not 0 < len(routes) <= 12 or not all(isinstance(v, int) and v > 0 for v in
                                                (max_connections, max_attempts, max_bytes, buffer_bytes)):
            raise ProxyFailure("PROXY_BOUNDS")
        self.max_connections, self.max_attempts = max_connections, max_attempts
        self.max_bytes, self.buffer_bytes = max_bytes, buffer_bytes
        self.selector = selectors.DefaultSelector()
        self.commands = queue.Queue(maxsize=8)
        self.listeners, self.edges, self.pairs = {}, {}, {}
        self.sequence, self.transferred = 0, 0
        self.error, self.thread, self.stopping = None, None, False
        self.lock = threading.Lock()
        self.wake_read, self.wake_write = socket.socketpair()
        self.wake_read.setblocking(False)
        self.wake_write.setblocking(False)
        self.selector.register(self.wake_read, selectors.EVENT_READ, ("wake", None))
        try:
            endpoints = set()
            for route in routes:
                if set(route) != {"source_operator", "target_operator", "listen_address", "target_address"}:
                    raise ProxyFailure("PROXY_ROUTE_FIELDS")
                key = route["source_operator"], route["target_operator"]
                if key[0] == key[1] or key in self.edges:
                    raise ProxyFailure("PROXY_ROUTE_DUPLICATE")
                address, target = endpoint(route["listen_address"]), endpoint(route["target_address"])
                if address in endpoints or address == target:
                    raise ProxyFailure("PROXY_LISTENER_DUPLICATE")
                endpoints.add(address)
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                # Retain immediately so even bind/listen/register failures close it.
                self.listeners[key] = listener
                listener.setblocking(False)
                listener.bind(address)
                listener.listen(16)
                self.edges[key] = {"route": copy.deepcopy(route), "target": target, "enabled": True,
                                   "attempts": 0, "accepted": 0, "disabled_rejections": 0,
                                   "connect_failures": 0, "closed": 0, "bytes": 0}
                self.selector.register(listener, selectors.EVENT_READ, ("listener", key))
            self.thread = threading.Thread(target=self._run, name="cec-native-proxy", daemon=False)
            self.thread.start()
        except BaseException:
            self.close()
            raise

    def check(self):
        if self.error:
            raise ProxyFailure(self.error)
        if self.thread is None or not self.thread.is_alive():
            raise ProxyFailure("PROXY_THREAD_NOT_ALIVE")

    def _command(self, kind, value=None):
        self.check()
        done = threading.Event()
        request = [kind, value, done, None]
        try:
            self.commands.put_nowait(request)
            self.wake_write.send(b"x")
        except (queue.Full, OSError):
            raise ProxyFailure("PROXY_COMMAND_QUEUE") from None
        if not done.wait(2):
            raise ProxyFailure("PROXY_COMMAND_DEADLINE")
        self.check()
        return request[3]

    def set_isolated(self, operator, isolated):
        return self._command("isolate", (operator, bool(isolated)))

    def snapshot(self):
        with self.lock:
            return {"schema": "cec-native-proxy-counters-v0", "error": self.error,
                    "live_pairs": len(self.pairs), "forwarded_bytes": self.transferred,
                    "limits": {"pairs": self.max_connections, "attempts_per_edge": self.max_attempts,
                               "bytes": self.max_bytes, "buffer_per_direction": self.buffer_bytes},
                    "edges": [{k: copy.deepcopy(v) for k, v in row.items() if k != "target"}
                              for _, row in sorted(self.edges.items())], "payload_recorded": False}

    def _close_pair(self, number):
        pair = self.pairs.pop(number, None)
        if pair is None:
            return
        key, ends = pair
        self.edges[key]["closed"] += 1
        for end in ends:
            try:
                self.selector.unregister(end.socket)
            except (KeyError, ValueError):
                pass
            end.socket.close()

    def _events(self, end):
        if end.pair not in self.pairs:
            return
        if end.eof and end.peer.eof and not end.pending and not end.peer.pending:
            self._close_pair(end.pair)
            return
        if end.peer.eof and not end.pending and not end.connecting and not end.write_closed:
            try:
                end.socket.shutdown(socket.SHUT_WR)
            except OSError:
                self._close_pair(end.pair)
                return
            end.write_closed = True
        flags = 0
        if not end.eof and not end.connecting and len(end.peer.pending) < self.buffer_bytes:
            flags |= selectors.EVENT_READ
        if end.connecting or end.pending:
            flags |= selectors.EVENT_WRITE
        try:
            old = self.selector.get_key(end.socket)
        except KeyError:
            old = None
        if flags:
            if old is None:
                self.selector.register(end.socket, flags, ("end", end))
            else:
                self.selector.modify(end.socket, flags, ("end", end))
        elif old is not None:
            self.selector.unregister(end.socket)

    def _accept(self, key):
        try:
            incoming, _ = self.listeners[key].accept()
        except BlockingIOError:
            return
        outgoing = None
        try:
            edge = self.edges[key]
            edge["attempts"] += 1
            if edge["attempts"] > self.max_attempts:
                raise ProxyFailure("PROXY_ATTEMPT_BOUND")
            if not edge["enabled"]:
                edge["disabled_rejections"] += 1
                incoming.close()
                return
            if len(self.pairs) >= self.max_connections:
                raise ProxyFailure("PROXY_CONNECTION_BOUND")
            incoming.setblocking(False)
            outgoing = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            outgoing.setblocking(False)
            code = outgoing.connect_ex(edge["target"])
            if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
                edge["connect_failures"] += 1
                incoming.close()
                outgoing.close()
                return
            self.sequence += 1
            a, b = End(incoming, self.sequence), End(outgoing, self.sequence, code != 0)
            a.peer, b.peer = b, a
            self.pairs[self.sequence] = key, (a, b)
            edge["accepted"] += 1
            self._events(a)
            self._events(b)
        except BaseException:
            incoming.close()
            if outgoing is not None:
                outgoing.close()
            raise

    def _transfer(self, end, flags):
        if end.pair not in self.pairs:
            return
        key, _ = self.pairs[end.pair]
        try:
            if end.connecting and flags & selectors.EVENT_WRITE:
                if end.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                    self.edges[key]["connect_failures"] += 1
                    self._close_pair(end.pair)
                    return
                end.connecting = False
            if not end.connecting and flags & selectors.EVENT_WRITE and end.pending:
                try:
                    remaining = self.max_bytes - self.transferred
                    if remaining <= 0:
                        raise ProxyFailure("PROXY_BYTE_BOUND")
                    # A bounded copy avoids keeping a buffer export alive when
                    # shrinking pending after send (also exercised by the spy).
                    n = end.socket.send(end.pending[:remaining])
                    if n <= 0:
                        raise ProxyFailure("PROXY_ZERO_WRITE")
                    del end.pending[:n]
                    self.transferred += n
                    self.edges[key]["bytes"] += n
                except BlockingIOError:
                    pass
            if not end.connecting and flags & selectors.EVENT_READ:
                available = self.buffer_bytes - len(end.peer.pending)
                if available > 0:
                    try:
                        raw = end.socket.recv(min(available, 65536))
                        if raw:
                            end.peer.pending.extend(raw)
                        else:
                            end.eof = True
                    except BlockingIOError:
                        pass
        except OSError:
            self._close_pair(end.pair)
            return
        self._events(end)
        self._events(end.peer)

    def _run(self):
        try:
            while not self.stopping:
                events = self.selector.select(0.2)
                with self.lock:
                    for selected, flags in events:
                        kind, value = selected.data
                        if kind == "wake":
                            try:
                                self.wake_read.recv(64)
                            except BlockingIOError:
                                pass
                            while True:
                                try:
                                    request = self.commands.get_nowait()
                                except queue.Empty:
                                    break
                                command, argument, done, _ = request
                                if command == "isolate":
                                    operator, isolated = argument
                                    keys = [key for key in self.edges if operator in key]
                                    if not keys:
                                        raise ProxyFailure("PROXY_OPERATOR_UNKNOWN")
                                    for key in keys:
                                        self.edges[key]["enabled"] = not isolated
                                    if isolated:
                                        for number, (key, _) in list(self.pairs.items()):
                                            if key in keys:
                                                self._close_pair(number)
                                    request[3] = {"operator": operator, "isolated": isolated, "edges": len(keys)}
                                done.set()
                        elif kind == "listener":
                            self._accept(value)
                        else:
                            self._transfer(value, flags)
        except BaseException as error:
            self.error = str(error) if isinstance(error, ProxyFailure) else "PROXY_INTERNAL_FAILURE"
        finally:
            with self.lock:
                for number in list(self.pairs):
                    self._close_pair(number)

    def close(self):
        self.stopping = True
        try:
            self.wake_write.send(b"x")
        except OSError:
            pass
        if self.thread is not None:
            self.thread.join(2)
            if self.thread.is_alive():
                raise ProxyFailure("PROXY_SHUTDOWN_DEADLINE")
        for listener in self.listeners.values():
            listener.close()
        self.wake_read.close()
        self.wake_write.close()
        self.selector.close()
