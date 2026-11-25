#!/usr/bin/env python3
"""Exact fresh S09 Core fixture, sharing S07's verified binary and mechanics."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

C = Path(__file__).resolve().parents[1]
ROOT = C/'.local/CEC-SWAPS/S09-P2/r1'
W21_S09_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/w21-swap/s09-v1')
GUI_S09_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/gui-s09/r1')
NATIVE_CUSTODY_ROOTS = (W21_S09_ROOT, GUI_S09_ROOT)
W21_CORE_TOOLS = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S07/tools/bitcoin-28.1/bin')
PORT = 19487
WALLET = 's09-p2-fixture'
PREFLIGHT_SCHEMA = 'cec-swaps-s09-core-preflight-v1'

# A distinct module instance keeps historical callers' exact selectors intact.
_spec = importlib.util.spec_from_file_location('swaps_s09_core_fixture', C/'scripts/cec-swap-btc-local.py')
_fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixture)
_fixture.ROOT, _fixture.PORT = ROOT, PORT
_fixture.WALLET, _fixture.PREFLIGHT_SCHEMA = WALLET, PREFLIGHT_SCHEMA
TOOLS, GENESIS = _fixture.TOOLS, _fixture.GENESIS
DAEMON_SHA, CLI_SHA = _fixture.DAEMON_SHA, _fixture.CLI_SHA
sats, sha, read = _fixture.sats, _fixture.sha, _fixture.read


class LocalCore(_fixture.LocalCore):
    def allowed_root(self, root):
        return root in NATIVE_CUSTODY_ROOTS or super().allowed_root(root)

    def __init__(self, root=ROOT):
        super().__init__(root)
        if root in NATIVE_CUSTODY_ROOTS:
            self.wallet = 'gui-s09-fixture' if root == GUI_S09_ROOT else 'w21-s09-fixture'
            self.cli, self.daemon = W21_CORE_TOOLS/'bitcoin-cli', W21_CORE_TOOLS/'bitcoind'
        self.validated_setup = None
        if os.path.lexists(self.root/'runtime.json'):
            _fixture.need(self.prepared_runtime(), 'BTC_S09_RUNTIME')

    def validate(self, deadline_ns=None):
        self.validated_setup = super().validate(deadline_ns)
        return self.validated_setup

    def verify_original_unspent_setup(self, deadline_ns):
        _fixture.need(self.root == W21_S09_ROOT and self.validated_setup is not None,
                      'BTC_W21_S09_ORIGINAL_SETUP_REQUIRED')
        setup = self.validated_setup
        _fixture.need(self.rpc('getblockcount', deadline_ns=deadline_ns) == 103
                      and self.rpc('getrawmempool', deadline_ns=deadline_ns) == [],
                      'BTC_W21_S09_NO_TRADE_BEFORE_CONTACT_RESUME')
        for row in setup['setup_transactions']:
            coin = self.rpc('gettxout', [row['transaction'], str(row['vout']), 'true'],
                            deadline_ns=deadline_ns)
            _fixture.need(coin is not None and coin['confirmations'] >= 2
                          and sats(coin['value']) == row['satoshis'],
                          'BTC_W21_S09_EXACT_ORIGINAL_SETUP_COIN')

    def prepared_runtime(self):
        runtime = self.root/'runtime.json'
        if not runtime.is_file() or runtime.is_symlink():
            return False
        try:
            value = read(runtime)
        except (OSError, ValueError):
            return False
        return (isinstance(value, dict) and value.get('schema') == 'cec-swaps-s09-runtime-v1'
                and value.get('native_directory') == str(self.root/'native'))

    def preflight_scope(self):
        # S09 prepares and starts the native profile before Core setup. Protected
        # identity vaults exist, but financial wallet initialization must follow.
        if not self.prepared_runtime():
            return False
        if self.root in NATIVE_CUSTODY_ROOTS:
            # The actor keys now come from authenticated enrollment before
            # preparing the exact coins. No trade or provider may have started.
            return (read(self.root/'create-result.json') ==
                    dict(status='PASS', owners=3, authenticated_genesis=True)
                    and (self.root/'s09-external-accounts.json').is_file()
                    and not any(os.path.lexists(self.root/name) for name in (
                        'trade.json', 'setup-result.json', 'service-bootstrap-result.json')))
        forbidden = ('trade.json', 'create-result.json', 'setup-result.json',
                     'recovery-protection-ready.json', 'w/p/account', 'w/q/account', 'w/r/account')
        if any(os.path.lexists(self.root/name) for name in forbidden):
            return False
        results = self.root/'results'
        return not results.is_symlink() and (not results.exists() or (results.is_dir() and not any(results.iterdir())))

    def selected_actor_keys(self):
        if self.root not in NATIVE_CUSTODY_ROOTS:
            return super().selected_actor_keys()
        path = self.root/'s09-external-accounts.json'
        info = path.lstat()
        _fixture.need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                      and info.st_uid == os.geteuid() and info.st_nlink == 1
                      and 0 < info.st_size <= 16384 and path.resolve(strict=True) == path,
                      'BTC_W21_S09_AUTHENTICATED_ACCOUNT_FILE')
        value = read(path)
        _fixture.need(value.get('schema') == 'cec-wallet-w21-s09-selected-bitcoin-accounts-v1',
                      'BTC_W21_S09_AUTHENTICATED_ACCOUNT_SCHEMA')
        keys = {name: value['actors'][name]['pubkey'] for name in ('bob', 'carol')}
        _fixture.need(all(re.fullmatch(r'0[23][0-9a-f]{64}', key) for key in keys.values())
                      and keys['bob'] != keys['carol'], 'BTC_W21_S09_AUTHENTICATED_PUBLIC_KEYS')
        return keys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('preflight', 'validate'))
    args = parser.parse_args()
    os.umask(0o077)
    with LocalCore() as core:
        value = core.preflight() if args.action == 'preflight' else core.validate()
    print(json.dumps(dict(status='PASS', root=str(ROOT), core_version=value['policy']['core_version'],
                         scope='Core fixture only; no trade or native transaction')))


if __name__ == '__main__':
    main()
