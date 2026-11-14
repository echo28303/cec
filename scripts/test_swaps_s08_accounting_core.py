#!/usr/bin/env python3
"""Transport/refusal checks only; never starts original Core or native services."""
from decimal import Decimal
import json
import socket
import struct
import time
import unittest
from unittest import mock
from pathlib import Path
import tempfile
import swaps_s08_accounting_core as core


class AccountingCoreTests(unittest.TestCase):
    def test_nested_money_keeps_exact_decimal_lexemes(self):
        value = dict(vout=[dict(value=Decimal('0.00000001'))],
                     amount=Decimal('20999999.99999999'))
        raw = core.encode(value)
        self.assertIn(b'1E-8', raw)
        decoded = json.loads(raw, parse_float=Decimal)
        self.assertEqual(decoded, value)
        self.assertIsInstance(decoded['vout'][0]['value'], Decimal)
        with self.assertRaisesRegex(RuntimeError, 'FLOAT_FORBIDDEN'):
            core.encode(dict(value=0.1))

    def test_socket_transport_and_disconnect(self):
        left, right = socket.socketpair()
        with left, right:
            core.send_message(left, dict(value=Decimal('0.01000000')))
            self.assertEqual(core.read_message(right)['value'], Decimal('0.01000000'))
            left.sendall(struct.pack('!I', 10) + b'{}')
            left.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(RuntimeError, 'DISCONNECTED'):
                core.read_message(right)

    def test_message_limit_before_payload_read(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(struct.pack('!I', core.MAX_MESSAGE + 1))
            with self.assertRaisesRegex(RuntimeError, 'MESSAGE_LIMIT'):
                core.read_message(right)

    def test_parent_expiry_and_earlier_service_horizon(self):
        with self.assertRaisesRegex(RuntimeError, 'PARENT_EXPIRED'):
            core.remaining(time.monotonic_ns() - 1)
        with self.assertRaisesRegex(RuntimeError, 'PARENT_EXPIRED'):
            core.remaining(time.monotonic_ns() + 10**9, int(time.time()) - 1)
        self.assertLessEqual(core.remaining(time.monotonic_ns() + 10**9), 1)

    def test_read_only_lane_refuses_effects_and_private_descriptors(self):
        for method in ('stop', 'loadwallet', 'sendrawtransaction', 'signrawtransactionwithwallet',
                       'generatetoaddress', 'setmocktime', 'createwallet'):
            with self.assertRaisesRegex(RuntimeError, 'READ_ONLY_RPC_REQUIRED'):
                core.check_rpc(method, [])
        core.check_rpc('getrawtransaction', ['a' * 64, 'true'])
        core.check_rpc('listdescriptors', [], 's07-fixture')
        with self.assertRaisesRegex(RuntimeError, 'PRIVATE_DESCRIPTORS_FORBIDDEN'):
            core.check_rpc('listdescriptors', ['true'], 's07-fixture')

    def test_disconnected_service_refuses_before_rpc(self):
        service = core.CoreOnlyService(core.ROOT, core.SOURCE / '.local/disposable-accounting-unit',
                                      action_deadline_ns=time.monotonic_ns() + 10**9,
                                      cleanup_deadline_ns=time.monotonic_ns() + 2 * 10**9,
                                      service_horizon_unix=int(time.time()) + 10)
        with self.assertRaisesRegex(RuntimeError, 'SERVICE_DISCONNECTED'):
            service.rpc('getbestblockhash')

    def test_live_check_refuses_changed_process_incarnation_without_census(self):
        service = core.CoreOnlyService(core.ROOT, core.SOURCE / '.local/disposable-accounting-unit',
                                      action_deadline_ns=time.monotonic_ns() + 10**9,
                                      cleanup_deadline_ns=time.monotonic_ns() + 2 * 10**9,
                                      service_horizon_unix=int(time.time()) + 10)
        supervisor = dict(pid=101, start_ticks=17, executable='/usr/bin/python3')
        daemon = dict(pid=102, start_ticks=18, executable='/exact/bitcoind')
        service.process = mock.Mock()
        service.process.poll.return_value = None
        service.identity = dict(host_supervisor=supervisor, host_core=daemon)
        with mock.patch.object(core, 'host_identity', side_effect=AssertionError('no census')):
            with mock.patch.object(core, 'process_identity', side_effect=[supervisor, daemon]):
                self.assertEqual(service.require_live(), service.identity)
            with mock.patch.object(core, 'process_identity', side_effect=[supervisor, dict(daemon, start_ticks=19)]):
                with self.assertRaisesRegex(RuntimeError, 'PROCESS_INCARNATION_CHANGED'):
                    service.require_live()

    def test_already_crashed_child_records_exit_and_preserves_first_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'core'
            service = core.CoreOnlyService(core.ROOT, output,
                                          action_deadline_ns=time.monotonic_ns() + 10**9,
                                          cleanup_deadline_ns=time.monotonic_ns() + 2 * 10**9,
                                          service_horizon_unix=int(time.time()) + 10)
            output.mkdir()
            service.process = mock.Mock(returncode=7)
            service.process.poll.return_value = 7
            left, right = socket.socketpair()
            service.channel = left
            core.send_message(right, dict(ok=False, error='CHILD_FIRST_FAILURE',
                                         terminal=dict(core_actual_exit=2)))
            right.close()
            original = RuntimeError('ORIGINAL_FIRST_FAILURE')
            self.assertFalse(service.__exit__(RuntimeError, original, None))
            receipt = json.loads((output / 'terminal.json').read_text())
            self.assertEqual(receipt['actual_exit'], 7)
            self.assertEqual(receipt['terminal']['core_actual_exit'], 2)
            self.assertEqual(receipt['first_failure']['error'], 'ORIGINAL_FIRST_FAILURE')
            service.process.kill.assert_not_called()


if __name__ == '__main__':
    unittest.main()
