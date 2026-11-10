#!/usr/bin/env python3
"""No external network: refuse host services before any provider connection."""
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from wallet_s05_provider_proxy import ProviderProxy


class ProviderBoundary(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='cec-s05-proxy-test-')
        self.path = Path(self.directory.name)/'proxy'
        self.proxy = ProviderProxy(self.path)

    def tearDown(self):
        self.proxy.close()
        self.directory.cleanup()

    def request(self, raw):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(self.path))
            client.sendall(raw)
            return client.recv(4096)

    def test_literal_loopback_refuses(self):
        self.assertIn(b'403', self.request(b'CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n'))

    def test_provider_lookalike_refuses(self):
        self.assertIn(b'403', self.request(b'CONNECT evilgoogle.com:443 HTTP/1.1\r\n\r\n'))

    def test_enclave_exception_does_not_allow_parent_siblings_or_subdomains(self):
        for host in ('ua5v.com', 'cable.ua5v.com', 'other.enclave.ua5v.com', 'enclave.ua5v.com.evil'):
            with self.subTest(host=host):
                self.assertIn(b'403', self.request(('CONNECT '+host+':443 HTTP/1.1\r\n\r\n').encode()))

    def test_exact_enclave_still_checks_public_resolution_before_connect(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(self.path))
            private = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))]
            with patch('socket.getaddrinfo', return_value=private) as resolve, patch('socket.socket.connect') as connect:
                client.sendall(b'CONNECT enclave.ua5v.com:443 HTTP/1.1\r\n\r\n')
                self.assertEqual(client.recv(4096), b'')
                resolve.assert_called_once_with('enclave.ua5v.com', 443, type=socket.SOCK_STREAM)
                connect.assert_not_called()

    def test_non_tls_port_refuses(self):
        self.assertIn(b'403', self.request(b'CONNECT accounts.google.com:80 HTTP/1.1\r\n\r\n'))

    def test_generic_http_transport_refuses(self):
        self.assertIn(b'403', self.request(b'GET http://127.0.0.1/ HTTP/1.1\r\n\r\n'))

    def test_allowed_hostname_resolving_private_refuses_before_connect(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(self.path))
            private = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))]
            with patch('socket.getaddrinfo', return_value=private), patch('socket.socket.connect') as connect:
                client.sendall(b'CONNECT accounts.google.com:443 HTTP/1.1\r\n\r\n')
                self.assertEqual(client.recv(4096), b'')
                connect.assert_not_called()
        self.assertEqual(self.proxy.provider_tunnels, {})


if __name__ == '__main__':
    unittest.main()
