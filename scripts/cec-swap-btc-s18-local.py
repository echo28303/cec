#!/usr/bin/env python3
"""Exact S18-P2 Core fixture using the maintained isolated Core mechanics."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path

C = Path(__file__).resolve().parents[1]
_roots_spec = importlib.util.spec_from_file_location('s18_core_roots', C / 'scripts/swaps_s18_roots.py')
roots = importlib.util.module_from_spec(_roots_spec)
_roots_spec.loader.exec_module(roots)
ROOT = roots.selected_root()
_authority_spec = importlib.util.spec_from_file_location('s18_core_authority', C / 'scripts/swaps_s18_authority.py')
authority = importlib.util.module_from_spec(_authority_spec)
_authority_spec.loader.exec_module(authority)
PORT = 19587
WALLET = 's18-p2-fixture'
PREFLIGHT_SCHEMA = 'cec-swaps-s18-core-preflight-v1'

_spec = importlib.util.spec_from_file_location('swaps_s18_core_fixture', C / 'scripts/cec-swap-btc-local.py')
_fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixture)
_fixture.ROOT, _fixture.PORT = ROOT, PORT
_fixture.WALLET, _fixture.PREFLIGHT_SCHEMA = WALLET, PREFLIGHT_SCHEMA
TOOLS, GENESIS = _fixture.TOOLS, _fixture.GENESIS
DAEMON_SHA, CLI_SHA = _fixture.DAEMON_SHA, _fixture.CLI_SHA
sats, sha, read = _fixture.sats, _fixture.sha, _fixture.read


class LocalCore(_fixture.LocalCore):
    def __init__(self, root=None, execution_namespace=None):
        root = ROOT if root is None else root
        if ROOT == roots.R3 or Path(root) == roots.R3:
            _fixture.need(ROOT == roots.R3 and Path(root) == roots.R3, 'BTC_S18_SELECTED_ROOT')
            authority.validate(roots.R3, require_parent=True)
        super().__init__(root)
        self.execution_namespace = execution_namespace
        self.validated_setup = None
        _fixture.need(self.prepared_runtime(), 'BTC_S18_RUNTIME')
        if not (self.directory / 'setup.json').exists():
            _fixture.need(self.preflight_scope(), 'BTC_S18_PREFLIGHT_SCOPE')

    def launch_daemon(self, argv, **options):
        if ROOT == roots.R3 or self.root == roots.R3:
            _fixture.need(ROOT == roots.R3 and self.root == roots.R3, 'BTC_S18_SELECTED_ROOT')
            authority.validate(roots.R3, require_parent=True)
        if self.execution_namespace is not None:
            argv = self.execution_namespace.command(argv)
            options['pass_fds'] = (self.execution_namespace.descriptor,)
        return super().launch_daemon(argv, **options)

    def validate(self, deadline_ns=None):
        self.validated_setup = super().validate(deadline_ns)
        return self.validated_setup

    def prepared_runtime(self):
        runtime = self.root / 'runtime.json'
        if not runtime.is_file() or runtime.is_symlink():
            return False
        try:
            value = read(runtime)
        except (OSError, ValueError):
            return False
        identities = self.root / 'identities.json'
        if not identities.is_file() or identities.is_symlink():
            return False
        try:
            owners = read(identities)
        except (OSError, ValueError):
            return False
        return (isinstance(value, dict) and value.get('schema') == 'cec-swaps-s18-runtime-v1'
                and value.get('native_directory') == str(self.root / 'native')
                and isinstance(owners, dict) and owners.get('schema') == 'cec-swaps-s18-identities-v1'
                and set(owners.get('owners', {})) == {'alice', 'bob', 'carol', 'reserve',
                                                     'validator0', 'validator1', 'validator2', 'validator3'})

    def preflight_scope(self):
        # Protected identities precede Core setup; financial owners follow it.
        if not self.prepared_runtime():
            return False
        forbidden = ('trade.json', 'create-result.json', 'setup-result.json',
                     'recovery-protection-ready.json', 'w/p/account', 'w/q/account', 'w/r/account')
        if any(os.path.lexists(self.root / name) for name in forbidden):
            return False
        results = self.root / 'results'
        return (not results.is_symlink() and
                (not results.exists() or (results.is_dir() and not any(results.iterdir()))))


def main():
    global ROOT
    ROOT = roots.selected_root()
    _fixture.ROOT = ROOT
    os.environ['CEC_SWAPS_S18_ROOT'] = str(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('preflight', 'validate'))
    parser.add_argument('--root', type=Path, default=ROOT)
    args = parser.parse_args()
    os.umask(0o077)
    with LocalCore() as core:
        value = core.preflight() if args.action == 'preflight' else core.validate()
    print(json.dumps(dict(status='PASS', root=str(ROOT), core_version=value['policy']['core_version'],
                         scope='Core fixture only; no trade or native transaction')))


if __name__ == '__main__':
    main()
