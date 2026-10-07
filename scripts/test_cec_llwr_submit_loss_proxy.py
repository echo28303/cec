#!/usr/bin/env python3
"""Real HTTP transport regression for both maintained T06 submit-loss proxies.

Run from the checkout under the finite owner:
  timeout --signal=TERM --kill-after=5s 35s python3 -B scripts/test_cec_llwr_submit_loss_proxy.py

Public synthetic query DATA only: no wallet, native daemon, recovery/payment
construction, admission claim or financial fault. The original native failure's
cause remains UNKNOWN. Static authority equivalence belongs to its separate
qualification receipt, not these transport tests.
"""
from __future__ import annotations

import http.server
import importlib.util
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
OPERATIONS = (("get_network", 0.0), ("get_checkpoints", 0.65), ("get_artifact", 0.0), ("get_trickle_header", 0.0))
MAX_REPLY = 96_000


def load_controller(name: str):
    """Import maintained controller definitions; never invoke its main/run."""
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location("tested_" + name.replace("-", "_"), path)
    if spec is None or spec.loader is None:
        raise RuntimeError("CONTROLLER_IMPORT_UNAVAILABLE")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OwnedFixtureServer(http.server.ThreadingHTTPServer):
    # Non-daemon handlers are owned and joined by server_close, not abandoned.
    daemon_threads = False
    block_on_close = True

    def __init__(self, *args):
        self.handler_lock = threading.Lock()
        self.handler_threads = []
        self.request_count = 0
        super().__init__(*args)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(6)
        return connection, address

    def process_request(self, request, client_address):
        with self.handler_lock:
            # Four boundary queries plus status-trickle and close-stall:6.
            if self.request_count >= 6:
                self.shutdown_request(request)
                return
            self.request_count += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        with self.handler_lock:
            self.handler_threads.append(threading.current_thread())
        super().process_request_thread(request, client_address)


class QueryFixture(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        if self.path != "/v0":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 65_536:
            self.send_error(400)
            return
        self.connection.settimeout(6)
        query = json.loads(self.rfile.read(size))
        if query["operation"] == "get_stall":
            self.server.stalled.set()
            try:
                self.connection.recv(1)
            except OSError:
                pass
            return
        if query["operation"] == "get_trickle_status":
            try:
                for byte in b"HTTP/1.1 200 OK\r\n":
                    self.connection.sendall(bytes([byte]))
                    time.sleep(0.35)
            except OSError:
                pass
            return
        if query["operation"] == "get_trickle_header":
            try:
                self.connection.sendall(b"HTTP/1.1 200 OK\r\n")
                for byte in b"Content-Length: 70000\r\n\r\n":
                    self.connection.sendall(bytes([byte]))
                    time.sleep(0.35)
            except OSError:
                pass
            return
        # Exactly four public query requests per fixture, with fixed delays.
        delay = {"get_network": 2.15, "get_checkpoints": 0.0, "get_artifact": 5.2}[query["operation"]]
        time.sleep(delay)
        reply = json.dumps({"ok": True, "data": {"fixture": "PUBLIC_SYNTHETIC_DATA", "padding": "x" * 70_000}}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(reply)
        except (BrokenPipeError, ConnectionResetError):
            # The intentional >5s case loses the requester before reply.
            pass

    def log_message(self, *args):
        pass


def fixture_client(address, operation, fragment_delay, observations, errors):
    """Send the maintained Hyper transport's HTTP/1.1 header/body shape."""
    body = json.dumps({"operation": operation}, separators=(",", ":")).encode()
    header = (
        f"POST /v0 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        f"content-type: application/json\r\nconnection: close\r\n"
        f"content-length: {len(body)}\r\n\r\n"
    ).encode()
    wire = header + body
    started = time.monotonic()
    connection = None
    try:
        connection = socket.create_connection(address, timeout=6)
        connection.sendall(wire[:20])
        time.sleep(fragment_delay)
        connection.sendall(wire[20:])
        connection.shutdown(socket.SHUT_WR)
        response = bytearray()
        while True:
            part = connection.recv(65_536)
            if not part:
                break
            response.extend(part)
            if len(response) > MAX_REPLY:
                raise RuntimeError("SYNTHETIC_REPLY_BOUND")
        response_body = None
        if response.startswith(b"HTTP/1.1 200"):
            response_body = json.loads(bytes(response).split(b"\r\n\r\n", 1)[1])
        observations[operation] = {
            "seconds": time.monotonic() - started,
            "response_body": response_body,
            "response_bytes": len(response),
        }
    except BaseException as error:
        # Fixed exception class only; never print body, address or exception text.
        errors.append(type(error).__name__)
    finally:
        if connection is not None:
            connection.close()


class SubmitLossProxyTransportTests(unittest.TestCase):
    def check_controller(self, name):
        controller = load_controller(name)
        with tempfile.TemporaryDirectory(prefix="cec-submit-proxy-http-") as temporary:
            output = Path(temporary)
            # TemporaryDirectory is owner700; it contains no private wallet DATA.
            server = OwnedFixtureServer(("127.0.0.1", 0), QueryFixture)
            server.timeout = 0.2
            server.stalled = threading.Event()
            serve = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
            serve.start()
            proxy = None
            close_proxy = None
            status_proxy = None
            status_client = None
            stalled_client = None
            clients = []
            observations = {}
            errors = []
            kill_calls = []
            try:
                def forbidden_kill(*args):
                    kill_calls.append(True)
                    raise RuntimeError("SYNTHETIC_FINANCIAL_KILL_FORBIDDEN")

                proxy = controller.SubmitProxy(
                    "127.0.0.1:0", f"127.0.0.1:{server.server_port}", output, forbidden_kill
                )
                clients = [
                    threading.Thread(
                        target=fixture_client,
                        args=(proxy.listener.getsockname(), operation, delay, observations, errors),
                    )
                    for operation, delay in OPERATIONS
                ]
                for client in clients:
                    client.start()
                client_deadline = time.monotonic() + 7
                for client in clients:
                    client.join(max(0.0, client_deadline - time.monotonic()))
                self.assertFalse(any(client.is_alive() for client in clients), "CLIENT_CLEANUP_UNKNOWN")
                self.assertEqual(errors, [], "SYNTHETIC_TCP_CLIENT_FAILURE")
                self.assertEqual(set(observations), {operation for operation, _ in OPERATIONS})
                expected = {"ok": True, "data": {"fixture": "PUBLIC_SYNTHETIC_DATA", "padding": "x" * 70_000}}
                reply = observations["get_network"]
                # 1: actual >2s reply succeeds, complete >64KiB payload preserved.
                self.assertTrue(reply["response_body"] == expected and 2 <= reply["seconds"] < 5 and reply["response_bytes"] > 65_536)
                reply = observations["get_checkpoints"]
                # 2: complete headers arriving after .5s remain valid inside5s.
                self.assertTrue(reply["response_body"] == expected and 0.5 < reply["seconds"] < 5)
                reply = observations["get_artifact"]
                # 3: no late >5s response is promoted to successful delivery.
                self.assertTrue(reply["response_body"] is None and 4.8 <= reply["seconds"] < 5.8)
                detail = proxy.failure_detail
                # 4: precise finite diagnosis, no unrestricted exception text.
                self.assertTrue(detail["code"] in ("PROXY_SOCKET_TIMEOUT", "UPSTREAM_REPLY_DEADLINE") and detail["stage"] == "upstream_reply" and detail["operation_class"] == "READ_QUERY" and detail["financial_outcome"] == "UNKNOWN" and detail["native_cause_confirmed"] is False)
                # 5: all traffic is public query DATA; never enter financial fault.
                self.assertTrue(proxy.events == [] and kill_calls == [] and list(output.iterdir()) == [])
                # 6-7: arbitrary private-looking exception text cannot be emitted.
                for error in (OSError("UNPRINTED_TEST_SENTINEL"), controller.C.Refused("UNPRINTED_TEST_SENTINEL")):
                    with self.subTest(error_type=type(error).__name__):
                        self.assertNotIn("UNPRINTED_TEST_SENTINEL", json.dumps(controller.safe_proxy_failure(error, "http_request", "UNCLASSIFIED")))
                # Absolute response headers must also expire, even if each byte
                # arrives faster than a socket's inactivity timeout.
                reply = observations["get_trickle_header"]
                self.assertTrue(reply["response_body"] is None and 4.8 <= reply["seconds"] < 5.8)
                proxy.close()
                status_proxy = controller.SubmitProxy(
                    "127.0.0.1:0", f"127.0.0.1:{server.server_port}", output, forbidden_kill
                )
                status_observations = {}
                status_errors = []
                status_client = threading.Thread(
                    target=fixture_client,
                    args=(status_proxy.listener.getsockname(), "get_trickle_status", 0.0, status_observations, status_errors),
                )
                status_client.start()
                status_client.join(7)
                status_reply = status_observations.get("get_trickle_status")
                self.assertTrue(not status_client.is_alive() and status_errors == [] and status_reply is not None and status_reply["response_body"] is None and 4.8 <= status_reply["seconds"] < 5.8 and status_proxy.events == [], "TRICKLED_STATUS_AFTER_CUTOFF")
                status_proxy.close()
                close_proxy = controller.SubmitProxy(
                    "127.0.0.1:0", f"127.0.0.1:{server.server_port}", output, forbidden_kill
                )
                stalled_observations = {}
                stalled_errors = []
                stalled_client = threading.Thread(
                    target=fixture_client,
                    args=(close_proxy.listener.getsockname(), "get_stall", 0.0, stalled_observations, stalled_errors),
                )
                stalled_client.start()
                self.assertTrue(server.stalled.wait(1), "STALLED_UPSTREAM_NOT_OBSERVED")
                started_close = time.monotonic()
                close_proxy.close()
                close_duration = time.monotonic() - started_close
                stalled_client.join(1)
                self.assertTrue(close_duration < 1.5 and not stalled_client.is_alive(), "CLOSE_DID_NOT_INTERRUPT_UPSTREAM")
                self.assertTrue(not any(t.is_alive() for t in close_proxy.workers + [close_proxy.acceptor, close_proxy.deadline_guardian]) and close_proxy.upstreams == {}, "OWNED_PROXY_ROSTER_NOT_REAPED")
                self.assertTrue(stalled_errors == [] and stalled_observations["get_stall"]["response_body"] is None and close_proxy.events == [] and kill_calls == [], "CLOSE_FORWARDED_OR_FINANCIAL_EVENT")
            finally:
                # Every cleanup stage runs even if an earlier cleanup refuses.
                try:
                    try:
                        if proxy is not None:
                            proxy.close()
                    finally:
                        try:
                            if close_proxy is not None:
                                close_proxy.close()
                        finally:
                            if status_proxy is not None:
                                status_proxy.close()
                finally:
                    try:
                        server.shutdown()
                    finally:
                        server.server_close()  # owns and joins bounded fixture handlers
                        serve.join(1)
                        for client in clients:
                            client.join(0.2)
                        if stalled_client is not None:
                            stalled_client.join(0.2)
                        if status_client is not None:
                            status_client.join(0.2)
                with server.handler_lock:
                    handlers = tuple(server.handler_threads)
                self.assertEqual(server.request_count, 6, "EXACT_OWNED_FIXTURE_REQUESTS")
                self.assertEqual(len(handlers), 6, "UNKNOWN_HANDLER_OWNERSHIP")
                self.assertTrue(all(not handler.daemon and not handler.is_alive() for handler in handlers), "HANDLERS_NOT_OWNED_AND_JOINED")
                self.assertFalse(serve.is_alive(), "FIXTURE_SERVER_NOT_REAPED")
                self.assertFalse(any(client.is_alive() for client in clients), "FIXTURE_CLIENT_NOT_REAPED")

    def test_ordinary_proxy_absolute_deadline_and_safe_diagnostics(self):
        self.check_controller("cec-llwr-submit-loss.py")

    def test_child_proxy_absolute_deadline_and_safe_diagnostics(self):
        self.check_controller("cec-llwr-child-submit-loss.py")



class StreamRouteFixture(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if self.path != "/v0" or not 0 < size <= 65536:
            return
        body = self.rfile.read(size)
        with self.server.handler_lock:
            self.server.stream_bodies.append(body)
        request = json.loads(body)
        if request["limit"] == 2:
            # Actual EOF before status: exercises proxy READ_QUERY failure class.
            self.close_connection = True
            return
        reply = b'{"ok":true,"data":{"fixture":"PUBLIC_STREAM_DATA"}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


class StreamCheckpointsRouteTests(unittest.TestCase):
    def check_route(self, name):
        controller = load_controller(name)
        with tempfile.TemporaryDirectory(prefix="cec-stream-route-") as temporary:
            server = OwnedFixtureServer(("127.0.0.1", 0), StreamRouteFixture)
            server.stream_bodies = []
            serve = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
            serve.start()
            kills = []
            valid = b'{"operation":"stream_checkpoints","from_height":7,"limit":1}'
            failed_read = b'{"operation":"stream_checkpoints","from_height":7,"limit":2}'
            forbidden = (
                b'{"operation":"unknown_public_operation"}',
                b'{"operation":"receive"}',
                b'{"operation":"dry_run","payment_b64":"AA=="}',
            )
            try:
                for number, body in enumerate((valid, failed_read) + forbidden):
                    with self.subTest(case=number):
                        output = Path(temporary) / str(number)
                        output.mkdir(mode=0o700)
                        proxy = controller.SubmitProxy(
                            "127.0.0.1:0", f"127.0.0.1:{server.server_port}", output,
                            lambda *_: kills.append(True),
                        )
                        connection = None
                        try:
                            connection = socket.create_connection(proxy.listener.getsockname(), timeout=6)
                            wire = (f"POST /v0 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                    f"Content-Type: application/json\r\nConnection: close\r\n"
                                    f"Content-Length: {len(body)}\r\n\r\n").encode() + body
                            connection.sendall(wire)
                            connection.shutdown(socket.SHUT_WR)
                            received = bytearray()
                            while True:
                                part = connection.recv(65536)
                                if not part:
                                    break
                                received.extend(part)
                                self.assertLessEqual(len(received), 96000)
                            if number == 0:
                                self.assertTrue(received.startswith(b"HTTP/1.1 200"))
                                self.assertEqual(bytes(received).split(b"\r\n\r\n", 1)[1],
                                                 b'{"ok":true,"data":{"fixture":"PUBLIC_STREAM_DATA"}}')
                                self.assertIsNone(proxy.failure_detail)
                            else:
                                self.assertEqual(received, b"")
                                detail = proxy.failure_detail
                                self.assertIsNotNone(detail)
                                self.assertEqual(detail["operation_class"], "READ_QUERY" if number == 1 else "UNCLASSIFIED")
                                self.assertEqual(detail["stage"], "upstream_reply" if number == 1 else "http_request")
                                self.assertEqual(detail["financial_outcome"], "UNKNOWN")
                                self.assertFalse(detail["native_cause_confirmed"])
                            self.assertEqual(proxy.events, [])
                            self.assertFalse(proxy.faulted.is_set())
                            self.assertEqual(kills, [])
                            self.assertEqual(list(output.iterdir()), [])
                        finally:
                            if connection is not None:
                                connection.close()
                            proxy.close()
                        self.assertFalse(any(thread.is_alive() for thread in [proxy.acceptor, proxy.deadline_guardian] + proxy.workers))
                        self.assertEqual(len(proxy.upstreams), 0)
                        self.assertEqual(proxy.queue.unfinished_tasks, 0)
                self.assertEqual(server.stream_bodies, [valid, failed_read], "PUBLIC_BODY_CHANGED_OR_FORBIDDEN_FORWARDED")
            finally:
                server.shutdown()
                server.server_close()
                serve.join(1)
            with server.handler_lock:
                handlers = tuple(server.handler_threads)
            self.assertEqual(len(handlers), 2)
            self.assertTrue(all(not t.daemon and not t.is_alive() for t in handlers))
            self.assertFalse(serve.is_alive())

    def test_ordinary_stream_checkpoints_route(self):
        self.check_route("cec-llwr-submit-loss.py")

    def test_child_stream_checkpoints_route(self):
        self.check_route("cec-llwr-child-submit-loss.py")


if __name__ == "__main__":
    unittest.main()
