#!/usr/bin/env python3
"""Offline selector/RPC regressions; never open a retained Core datadir."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from decimal import Decimal
from unittest.mock import patch


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class CoreSelection(unittest.TestCase):
    def setUp(self):
        self.s09 = module('test_s09_core', 'cec-swap-btc-s09-local.py')
        self.original = module('test_s07_core', 'cec-swap-btc-local.py')

    def test_exact_fresh_selection_and_historical_isolation(self):
        core = self.s09.LocalCore()
        self.assertEqual(core.datadir, self.s09.C/'.local/CEC-SWAPS/S09-P2/r1/core/data')
        self.assertEqual(core.wallet, 's09-p2-fixture')
        self.assertEqual(core.cli, self.original.TOOLS/'bitcoin-cli')
        self.assertEqual(core.daemon, self.original.TOOLS/'bitcoind')
        self.assertEqual(self.s09.PORT, 19487)
        for root in (self.original.ROOT, self.s09.ROOT.parent/'r2'):
            with self.assertRaisesRegex(RuntimeError, 'BTC_EXACT_ROOT'):
                self.s09.LocalCore(root)
        self.assertEqual(self.original.LocalCore().wallet, 's07-fixture')
        self.assertEqual(self.original.PORT, 19447)
        with self.assertRaisesRegex(RuntimeError, 'BTC_EXACT_ROOT'):
            self.original.LocalCore(self.s09.ROOT)

    def test_s08_existing_root_port_patch_keeps_historical_schema(self):
        root = self.original.C/'.local/CEC-SWAPS/S08/r2'
        self.original.ROOT, self.original.PORT = root, 19467
        core = self.original.LocalCore(root)
        self.assertEqual(core.wallet, 's07-fixture')
        self.assertEqual(self.original.PREFLIGHT_SCHEMA, 'cec-swaps-s07-core-preflight-v1')
        with patch.object(self.original.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'0')) as run:
            core.rpc('getblockcount')
        self.assertIn('-rpcport=19467', run.call_args.args[0])
        self.assertIn('-datadir='+str(root/'core/data'), run.call_args.args[0])

    def test_s09_rpc_uses_new_endpoint_and_exact_decimal(self):
        core = self.s09.LocalCore()
        with patch.object(self.s09._fixture.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'{"value":0.01010000}')) as run:
            result = core.rpc('gettxout', ['ab'*32, '0', 'true'])
        command = run.call_args.args[0]
        self.assertIn('-rpcconnect=127.0.0.1', command)
        self.assertIn('-rpcport=19487', command)
        self.assertIn('-datadir='+str(core.datadir), command)
        self.assertNotIn('ab'*32, command)
        self.assertEqual(result['value'], Decimal('0.01010000'))
        self.assertEqual(sum(self.s09.sats(x) for x in ('0.01010000', '0.00100000', '0.00100000')), 1210000)
        with self.assertRaisesRegex(RuntimeError, 'BTC_NO_FLOAT_MONEY'):
            self.s09.sats(0.0101)

    def test_s09_setup_schema_refuses_historical_setup(self):
        core = self.s09.LocalCore()
        descriptor = {'descriptors': []}
        setup = dict(schema='cec-swaps-s09-core-preflight-v1', genesis=self.s09.GENESIS,
                     policy=dict(core_version=280100, anchor=dict(height=1, hash='anchor'),
                                 wallet_descriptor_sha256=list(bytes.fromhex(self.s09._fixture.descriptor_digest(core.wallet, descriptor)))))
        def rpc(method, args=(), wallet=None, deadline_ns=None):
            if method == 'getblockhash':
                return self.s09.GENESIS if args == ['0'] else 'anchor'
            if method == 'getnetworkinfo':
                return dict(version=280100)
            if method == 'listdescriptors':
                self.assertEqual(wallet, 's09-p2-fixture')
                return descriptor
            self.fail('unexpected RPC '+method)
        with patch.object(self.s09._fixture, 'read', return_value=setup), patch.object(core, 'rpc', side_effect=rpc):
            self.assertIs(core.validate(), setup)
            for old in ('s07', 's08'):
                setup['schema'] = 'cec-swaps-'+old+'-core-preflight-v1'
                with self.assertRaisesRegex(RuntimeError, 'BTC_ORIGINAL_CORE_BINDING'):
                    core.validate()

    def test_prepared_native_scope_is_s09_only_and_precedes_money(self):
        core = self.s09.LocalCore()
        runtime = core.root/'runtime.json'
        prepared = dict(schema='cec-swaps-s09-runtime-v1', native_directory=str(core.root/'native'))
        # Exercise the production selectors without touching the exact run root.
        with patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False), \
             patch.object(Path, 'exists', return_value=False), patch.object(self.s09, 'read', return_value=prepared), \
             patch.object(self.s09.os.path, 'lexists', side_effect=lambda p: p == runtime):
            self.assertTrue(core.preflight_scope())
            self.s09.LocalCore()
            for old in ('cec-swaps-s07-runtime-v1', 'cec-swaps-s08-runtime-v1', None):
                prepared['schema'] = old
                self.assertFalse(core.preflight_scope())
                with self.assertRaisesRegex(RuntimeError, 'BTC_S09_RUNTIME'):
                    self.s09.LocalCore()
            prepared['schema'] = 'cec-swaps-s09-runtime-v1'
            for marker in ('trade.json', 'create-result.json', 'w/q/account'):
                with patch.object(self.s09.os.path, 'lexists', side_effect=lambda p: p in (runtime, core.root/marker)):
                    self.assertFalse(core.preflight_scope())
            with patch.object(Path, 'exists', return_value=True), patch.object(Path, 'is_dir', return_value=True), \
                 patch.object(Path, 'iterdir', return_value=iter([core.root/'results/bootstrap.json'])):
                self.assertFalse(core.preflight_scope())
            with patch.object(self.s09, 'read', side_effect=ValueError('malformed')):
                with self.assertRaisesRegex(RuntimeError, 'BTC_S09_RUNTIME'):
                    self.s09.LocalCore()
        with patch.object(Path, 'exists', return_value=True):
            self.assertFalse(self.original.LocalCore().preflight_scope())


if __name__ == '__main__':
    unittest.main()
