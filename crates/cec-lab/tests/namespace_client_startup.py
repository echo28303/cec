"""Real public HTTP/pipe regressions for an API backend not yet listening.

The public server's empty response models a forwarder that accepted a request
and then found its upstream listener unavailable. Partial/malformed responses
still fail closed. No real network, credentials, payment or native gate claim.
"""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    'startup_public_transport', ROOT / 'crates/cec-lab/tests/namespace_client_transport.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
S, T = F.S, F.T


class Startup(unittest.TestCase):
    setUp = F.Transport.setUp
    holder = F.Transport.holder
    response = F.Transport.response
    server = F.Transport.server
    message = F.Transport.message

    def test_empty_http_close_is_unavailable_and_next_request_succeeds(self):
        with self.holder() as (client, _):
            with self.response(raw=b''):
                self.assertEqual(client.exchange(self.address, {'operation': 'get_health'},
                    deadline_ns=S.now_ns() + 3 * 10**9), (None, 'REQUEST_UNAVAILABLE'))
            self.assertFalse(client.failed)
            with self.response({'ready': True}):
                self.assertEqual(client.request(self.address, {'operation': 'get_health'}), {'ready': True})
            self.assertEqual(client.sequence, 2)

    def test_partial_header_or_body_close_is_still_fatal(self):
        server = self.server()
        for raw in (b'HTTP/1.1', b'HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{'):
            with self.subTest(raw=raw), self.response(raw=raw):
                with self.assertRaisesRegex(self.storage.Invalid, '^STORAGE_HTTP_TRUNCATED$'):
                    server.handle(self.message())
            self.assertEqual(server.sequence, 0)
            self.assertFalse(T.response_path(S, 0).exists())

    def test_malformed_nonempty_response_is_still_fatal(self):
        server = self.server()
        raw = b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnope'
        with self.response(raw=raw):
            with self.assertRaisesRegex(self.storage.Invalid, '^STORAGE_HTTP_JSON$'):
                server.handle(self.message())
        self.assertEqual(server.sequence, 0)
        self.assertFalse(T.response_path(S, 0).exists())


if __name__ == '__main__':
    unittest.main()
