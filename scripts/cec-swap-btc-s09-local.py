#!/usr/bin/env python3
"""Exact fresh S09 Core fixture, sharing S07's verified binary and mechanics."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path

C = Path(__file__).resolve().parents[1]
ROOT = C/'.local/CEC-SWAPS/S09-P2/r1'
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
    def __init__(self, root=ROOT):
        super().__init__(root)
        self.validated_setup = None
        if os.path.lexists(self.root/'runtime.json'):
            _fixture.need(self.prepared_runtime(), 'BTC_S09_RUNTIME')

    def validate(self, deadline_ns=None):
        self.validated_setup = super().validate(deadline_ns)
        return self.validated_setup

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
        forbidden = ('trade.json', 'create-result.json', 'setup-result.json',
                     'recovery-protection-ready.json', 'w/p/account', 'w/q/account', 'w/r/account')
        if any(os.path.lexists(self.root/name) for name in forbidden):
            return False
        results = self.root/'results'
        return not results.is_symlink() and (not results.exists() or (results.is_dir() and not any(results.iterdir())))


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
