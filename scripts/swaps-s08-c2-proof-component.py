#!/usr/bin/env python3
"""Actual wallet eligibility/preparation with a fresh, owned Core observation.

The native escrow/request is structural component DATA, not a native accepted
anchor, Claim proof, financial effect or finality qualification. Retained S08/r2
contributes only public genesis/profile and the pinned public observer helper.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import time

SOURCE = Path(__file__).resolve().parents[1]
SELECTOR = ('wallet_store::swap_owner_store::tests::swaps_s08_c2_proof_tests::'
            'actual_wallet_public_knowledge_proof_preparation_component')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--public-native', type=Path,
                        default=SOURCE / '.local/CEC-SWAPS/S08/r2/native')
    parser.add_argument('--public-helper', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.root.absolute()
    if root.exists() or '/S08/r2' in str(root) or not root.parent.is_dir():
        raise RuntimeError('FRESH_SEPARATE_COMPONENT_ROOT_REQUIRED')
    root.mkdir(mode=0o700)
    binary = args.binary.resolve(strict=True)
    helper = args.public_helper.resolve(strict=True)
    native = args.public_native.resolve(strict=True)
    # Reuse the maintained Core identity/configuration/coin setup and teardown.
    spec = importlib.util.spec_from_file_location('cec_c2_owned_core', SOURCE / 'scripts/cec-swap-btc-local.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = root
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        module.PORT = reserved.getsockname()[1]
    metrics = []

    def run_phase(phase):
        environment = dict(os.environ, CEC_SWAPS_C2_COMPONENT_ROOT=str(root),
                           CEC_SWAPS_C2_COMPONENT_PHASE=phase,
                           CEC_SWAPS_C2_PUBLIC_NATIVE=str(native),
                           CEC_SWAPS_C2_PUBLIC_HELPER=str(helper))
        started = time.monotonic()
        with (root / (phase + '.log')).open('xb') as log:
            completed = subprocess.run([str(binary), SELECTOR, '--exact', '--ignored',
                                        '--nocapture', '--test-threads=1'],
                                       env=environment, stdout=log, stderr=subprocess.STDOUT,
                                       timeout=360)
        if completed.returncode:
            raise RuntimeError('COMPONENT_PHASE_FAILED_' + phase.upper())
        cases = ('sender',) if phase == 'dispatched' else ('main', 'sender', 'recipient')
        for case in cases:
            result = json.loads((root / case / (phase + '.result.json')).read_text())
            if result.get('status') != 'PASS':
                raise RuntimeError('COMPONENT_RESULT_FAILED_' + phase.upper() + '_' + case.upper())
        metrics.append(dict(phase=phase, seconds=time.monotonic()-started))

    # The context manager always stops ONLY this fresh owned daemon, including
    # when the Rust component refuses. Failed roots/logs remain for diagnosis.
    with module.LocalCore(root) as core:
        core.preflight()
        run_phase('prepare')
        transactions = json.loads((root / 'main/transactions.json').read_text())
        if any(json.loads((root / case / 'transactions.json').read_text()) != transactions
               for case in ('sender', 'recipient')):
            raise RuntimeError('SHARED_PUBLIC_CORE_TRANSACTION_MISMATCH')
        core.rpc('sendrawtransaction', [transactions['fund']])
        core.refresh()
        run_phase('unobserved')
        core.rpc('sendrawtransaction', [transactions['claim']])
        core.refresh()
        run_phase('observed')
    run_phase('offline')
    run_phase('guards')
    run_phase('dispatched')
    result = dict(status='PASS', root=str(root), phases=metrics,
                  scope='actual wallet proof eligibility/preparation; genuine Core public knowledge; structural native request DATA',
                  retained_r2_services_started=False, native_proof_generated=False)
    module.save_new(root / 'result.json', result)
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    main()
