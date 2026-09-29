"""Secret-safe wallet command diagnostic projection component tests.

These tests use public synthetic command records only. They do not execute a
wallet, native cryptography, HTTP, Cargo, or any service.
"""
import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


X = module('cec_concurrent_wallet_diagnostics_tests', 'scripts/cec-concurrent-export.py')
F = module('cec_concurrent_wallet_diagnostics_fixtures', 'crates/cec-lab/tests/load_summary.py')

EXPECTED_FIXED_CODES = set('''
INVALID_WALLET_COMMAND INVALID_WALLET_CONFIGURATION INVALID_TRUSTED_GENESIS_OR_PROFILE
INVALID_SIGNED_CHECKPOINT_HISTORY INVALID_REMOTE_EVIDENCE LOCAL_WALLET_RESOURCE_LIMIT HISTORY_SYNC_DEADLINE_REACHED
WALLET_IO_ERROR INVALID_CEC_ADDRESS WRONG_NETWORK_OR_PROFILE INVALID_WALLET_ARTIFACT
WALLET_NOT_SYNCHRONIZED UNVERIFIED_OR_REWOUND_HISTORY INVALID_RECEIPT
RECIPIENT_OR_AMOUNT_MISMATCH NATIVE_CRYPTOGRAPHY_FAILED INVALID_NOTE_COMMITMENT_OR_OWNERSHIP
INSUFFICIENT_SPENDABLE_NOTES CHECKPOINTED_CONSOLIDATION_REQUIRED ARITHMETIC_OVERFLOW
PRIVATE_FILE_PERMISSIONS_REQUIRED WALLET_ALREADY_OPEN AGE_ENCRYPTION_ERROR
MISSING_OR_STALE_OPERATION_JOURNAL PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED
OS_ENTROPY_UNAVAILABLE UNKNOWN_OUTGOING_OPERATION MALFORMED WRONG_NETWORK WRONG_PROFILE
WRONG_EPOCH INVALID_PROOF INVALID_AUTHORIZATION INVALID_FEE DUPLICATE_NULLIFIER
UNKNOWN_ANCHOR ALREADY_CHECKPOINTED RESERVATION_CONFLICT CERTIFIED_CONFLICT BUSY
CAPACITY_EXHAUSTED STORAGE_FAILURE SAFETY_HALT INVALID_CERTIFICATE NOT_FOUND UNAVAILABLE
NOT_READY FAST_PATH_DISABLED LOCAL_AUTH_REQUIRED
'''.split())


def command(error_code='INVALID_SIGNED_CHECKPOINT_HISTORY'):
    offsets = dict.fromkeys(X.H.COMMAND_STAGES)
    offsets.update(command_started=10, wallet_open_started=11, wallet_open_complete=12,
                   bootstrap_started=13, bootstrap_complete=14,
                   verified_history_sync_started=15, command_finished=16)
    return {
        'schema': 'cec-wallet-command-timings-v1',
        'clock': 'shared-process-monotonic-offsets',
        'command': 'send',
        'succeeded': False,
        'error_code': error_code,
        'tx_id_hex': None,
        'offsets_ns': offsets,
    }


class ConcurrentWalletDiagnostics(unittest.TestCase):
    def test_action6_failure_retains_fixed_code_and_last_existing_progress_stage(self):
        projected = X.command(command())
        self.assertEqual(projected['schema'], 'cec-sanitized-wallet-command-timings-v1')
        self.assertEqual(projected['failure_diagnostic'], {
            'classification': 'VERIFIED_FIXED_CODE',
            'error_code': 'INVALID_SIGNED_CHECKPOINT_HISTORY',
            'last_stage': {'name': 'verified_history_sync_started', 'offset_ns': 15},
        })
        self.assertTrue(projected['error_recorded'])
        self.assertEqual(projected['offsets_ns']['command_finished'], 16)

    def test_every_source_defined_fixed_error_code_is_retained_exactly(self):
        self.assertEqual(set(X.FIXED_WALLET_ERROR_CODES), EXPECTED_FIXED_CODES)
        for error_code in sorted(EXPECTED_FIXED_CODES):
            with self.subTest(error_code=error_code):
                diagnostic = X.command(command(error_code))['failure_diagnostic']
                self.assertEqual(diagnostic['classification'], 'VERIFIED_FIXED_CODE')
                self.assertEqual(diagnostic['error_code'], error_code)

    def test_arbitrary_secret_shaped_and_debug_text_is_never_exported(self):
        rejected = [
            'UNLISTED_UPPERCASE_SECRET_CODE',
            '/private/wallet/path/seed.age',
            'API_KEY=PUBLIC_SYNTHETIC_SECRET_SHAPED_VALUE',
            'amount=999 witness=PUBLIC_SYNTHETIC_WITNESS',
            'raw_response={debug:PUBLIC_SYNTHETIC_BODY}',
        ]
        for raw in rejected:
            with self.subTest(raw=raw):
                projected = X.command(command(raw))
                encoded = json.dumps(projected, sort_keys=True)
                self.assertTrue(projected['error_recorded'])
                self.assertEqual(projected['failure_diagnostic']['classification'],
                                 'REDACTED_UNRECOGNIZED')
                self.assertIsNone(projected['failure_diagnostic']['error_code'])
                self.assertNotIn(raw, encoded)

    def test_null_and_success_combinations_are_explicit_or_fail_closed(self):
        missing = X.command(command(None))
        self.assertFalse(missing['error_recorded'])
        self.assertEqual(missing['failure_diagnostic']['classification'], 'MISSING_FIXED_CODE')
        self.assertIsNone(missing['failure_diagnostic']['error_code'])
        succeeded = command(None)
        succeeded['succeeded'] = True
        clean = X.command(succeeded)
        self.assertEqual(clean['failure_diagnostic']['classification'], 'NONE')
        self.assertFalse(clean['error_recorded'])
        mismatch = command('BUSY')
        mismatch['succeeded'] = True
        with self.assertRaisesRegex(X.Failure, '^COMMAND_SUCCESS_ERROR_MISMATCH$'):
            X.command(mismatch)

    def test_last_stage_uses_recorded_clock_and_excludes_terminal_bookkeeping(self):
        value = command('WALLET_IO_ERROR')
        value['offsets_ns']['verified_history_sync_started'] = 14
        value['offsets_ns']['wallet_prepare_started'] = 15
        value['offsets_ns']['wallet_inputs_and_witnesses_ready'] = 15
        projected = X.command(value)
        self.assertEqual(projected['failure_diagnostic']['last_stage'], {
            'name': 'wallet_inputs_and_witnesses_ready', 'offset_ns': 15})
        self.assertEqual(projected['offsets_ns']['command_finished'], 16)

    def test_sequential_projection_uses_same_command_contract_and_versions_schema(self):
        action = F.action(0)
        action['commands'] = [command('INVALID_SIGNED_CHECKPOINT_HISTORY')]
        projected = X.safe_actions([action])[0]['commands'][0]
        self.assertEqual(projected['failure_diagnostic']['error_code'],
                         'INVALID_SIGNED_CHECKPOINT_HISTORY')
        fixture = F.fixture()
        result, _, trace = X.sequential_aggregate(
            fixture[3], {'whole_service_cpu_seconds_delta': None, 'scope': 'PUBLIC'}, fixture[0])
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(trace['schema'], 'cec-sequential-sanitized-trace-v2')
        self.assertTrue(all(row['schema'] == 'cec-sanitized-wallet-command-timings-v1'
                            for action in trace['actions'] for row in action['commands']))


if __name__ == '__main__':
    unittest.main()
