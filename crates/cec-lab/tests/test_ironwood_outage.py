#!/usr/bin/env python3
"""Component ownership/oracle regressions; no child, socket or private run.

Run only in a bounded RAM-only wrapper. Scripted statuses are component evidence,
never genuine wallet/proof or native outage evidence.
"""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import sys
import types
import unittest
import time
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[3]
CONTROLLER_SHA = '4531a0e8d0280531ddc9a655714fa4027438f902793be8c898812a818acad51a'
sys.dont_write_bytecode = True


def load(name, relative, expected):
    path = ROOT / relative
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise RuntimeError('PUBLIC_COMPONENT_SOURCE_PIN')
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


C = load('outage_controller_component', 'crates/cec-lab/tests/ironwood_outage.py', CONTROLLER_SHA)
U = load('outage_utility_component', C.UTILITY, C.SOURCE_PINS[C.UTILITY])
S = load('outage_vertical_component', C.BASE, C.SOURCE_PINS[C.BASE])
E = load('outage_enforcement_component', C.SERVICE, C.SOURCE_PINS[C.SERVICE])
O = load('outage_original_component', 'scripts/cec-scenarios.py', C.SOURCE_PINS['scripts/cec-scenarios.py'])
Experiment = C.experiment_class(S, O)


def contract():
    run = ROOT / '.local/runs/ironwood-n4-cec-outage-99'
    return {'schema': 'cec-ironwood-outage-input-v1', 'run': str(run), 'run_id': '1' * 32,
        'manifest_sha256': '2' * 64, 'sentinel_sha256': '3' * 64, 'config_hash_hex': '4' * 64,
        'profile_identity': copy.deepcopy(U.PROFILE), 'candidate_lock_sha256': U.CANDIDATE,
        'source_sha256': {**C.SOURCE_PINS, C.SELF: CONTROLLER_SHA},
        'binary_sha256': {**U.BINARIES, 'driver': C.SOURCE_PINS['scripts/cec-lab'],
                          'scenario': C.SOURCE_PINS['scripts/cec-scenarios.py']},
        'plan_sha256': '5' * 64, 'evidence_directory': str(run / 'evidence/ironwood-outage-99'),
        'unit': 'cec-ironwood-outage-component-only.service', 'build_record': copy.deepcopy(C.BUILD),
        'cpus': list(range(12))}


def record(operator='v000', kind='engine', pid=1234):
    return {'operator': operator, 'kind': kind, 'pid': pid, 'start_ticks': '678',
            'boot_id': '11111111-1111-1111-1111-111111111111', 'executable': '/public/component-only',
            'argv': ['/public/component-only'], 'log': 'logs/component-only.log', 'terminal': None}


class Process:
    def __init__(self, pid=1234):
        self.pid, self.returncode = pid, None

    def poll(self):
        return self.returncode

    def wait(self, timeout):
        self.returncode = 0
        return 0


def controller(row=None):
    value = Experiment.__new__(Experiment)
    row = record() if row is None else row
    process = Process(row['pid'])
    value.owned = types.SimpleNamespace(children=[(process, row)], records=[row])
    value.budget = types.SimpleNamespace(remaining=lambda: 3)
    value.outage_stopping = True
    value.run = types.SimpleNamespace(check_process=lambda r: not r['terminal'],
        save_processes=lambda rows: None,
        latest=lambda rows, op, kind: next((r for r in reversed(rows) if r['operator'] == op and r['kind'] == kind), None))
    value.original_processes = lambda: copy.deepcopy(value.owned.records)
    def terminate(r):
        r.update(terminal='STOPPED_EXIT_UNOBSERVED', termination_signal='SIGTERM')
    value.original_terminate = terminate
    return value, process, row


class ScriptedOutage(O.Scenario):
    """Runs the actual original outage body against finite controlled outcomes."""
    def __init__(self, pre='FINAL_NOT_YET_SPENDABLE', post='FINAL_NOT_YET_SPENDABLE'):
        self.api = ['public-synthetic'] * 4
        self.checks, self.events, self.wallet_calls, self.stops = [], [], [], []
        self.pre, self.post, self.first_queries, self.second_queries = pre, post, 0, 0
        self.restart_required = False
        self.started = 0
        rows = [record('v000', 'engine', 100), record('v000', 'node', 101)]
        def terminate(r):
            self.stops.append(r['kind'])
            r['terminal'] = 'OWNED_CHILD_REAPED'
        self.run = types.SimpleNamespace(manifest={'mode': 'cec', 'validators': [{'operator_id': 'v000'}]},
            processes=lambda: rows, latest=lambda rows, op, kind: next(r for r in rows if r['kind'] == kind),
            check_process=lambda r: r['terminal'] is None, terminate=terminate,
            guard_stopped=lambda r: None, save_processes=lambda r: None)

    def event(self, name, **fields):
        self.events.append({'name': name, **fields})

    def payment_request(self, wallet, amount, label):
        return Path('/public/synthetic') / label

    def request(self, index, operation, **parameters):
        return {'height': 1 + bool(self.wallet_calls)}

    def wait(self, action, predicate, code, seconds=90):
        if code == 'CHECKPOINT_CLOCK_DID_NOT_ADVANCE':
            value = {'height': 2}
        else:
            value = action()
        if not predicate(value):
            raise O.ScenarioError(code)
        return value

    def status(self, index, tx):
        if tx == 'a' * 64:
            self.first_queries += 1
            state = self.pre if self.first_queries == 1 else self.post if self.first_queries == 2 else 'CHECKPOINTED'
        else:
            self.second_queries += 1
            state = 'FINAL_NOT_YET_SPENDABLE' if self.second_queries == 1 else 'CHECKPOINTED'
        return {'status': state, 'checkpoint_height': 2}

    def wallet(self, name, command, *options, api_index=0):
        self.wallet_calls.append((name, command, api_index))
        if command in ('send', 'retry'):
            second = command == 'send' and any(c == 'retry' for _, c, _ in self.wallet_calls)
            return {'admission_reported': True, 'tx_id_hex': ('b' if second else 'a') * 64}
        if command == 'receive':
            return {'receipt_independently_verified': True}
        return {'state': 'INDEPENDENT_SCAN_COMPLETE'}


class OutageBoundaries(unittest.TestCase):
    def test_actual_pinned_disk_floor_uses_available_run_filesystem_bytes(self):
        path = Path('/public/synthetic-run')
        floor = 100 * 1024**3
        for delta in (-1, 0, 1):
            # Total free blocks and preferred I/O block size must not replace
            # usable blocks and fragment size for this admission decision.
            observed = types.SimpleNamespace(f_bavail=floor + delta, f_frsize=1,
                f_bfree=floor * 2, f_bsize=4096)
            with patch.object(C.os, 'statvfs', return_value=observed) as probe:
                if delta < 0:
                    with self.assertRaisesRegex(E.Failure, '^FREE_DISK_FLOOR$'):
                        C.require_run_disk_floor(path, E)
                else:
                    self.assertEqual(C.require_run_disk_floor(path, E), floor + delta)
                probe.assert_called_once_with(path)

    def test_exact_qualified_contract_accepts_only_new_outage_run(self):
        value = contract()
        self.assertIs(C.validate_input(value, U), value)
        value['run'] = str(ROOT / '.local/runs/ironwood-n4-cec-independent-pilot-01')
        with self.assertRaises(C.Failure):
            C.validate_input(value, U)

    def test_old_profile_changed_image_source_build_and_extra_field_fail(self):
        changes = [lambda v: v['profile_identity'].update(profile_name='CEC-ORCHARD-FIXED-V2'),
            lambda v: v['binary_sha256'].update(node='0' * 64),
            lambda v: v['source_sha256'].update({'scripts/cec-scenarios.py': '0' * 64}),
            lambda v: v['build_record'].update(sha256='0' * 64), lambda v: v.update(bypass=True)]
        for change in changes:
            value = contract()
            change(value)
            with self.assertRaises(C.Failure):
                C.validate_input(value, U)

    def test_cpu_duplicate_boolean_unit_and_path_escape_fail(self):
        for field, bad in [('cpus', [0] * 12), ('cpus', [False, *range(1, 12)]),
                           ('unit', 'cec-ram-other.service'), ('run', str(ROOT / '.local/runs/../escape'))]:
            value = contract()
            value[field] = bad
            with self.assertRaises(C.Failure):
                C.validate_input(value, U)

    def test_two_notes_and_original_timer_are_strict_typed_plan(self):
        C.validate_plan(copy.deepcopy(C.PLAN))
        for change in [lambda v: v['wallets'][0].update(allocations_atomic=['100']),
                       lambda v: v['local'].update(checkpoint_interval_ms=30000),
                       lambda v: v['local'].update(verification_workers=True),
                       lambda v: v['local'].update(engine_workers=1.0)]:
            value = copy.deepcopy(C.PLAN)
            change(value)
            with self.assertRaises(C.Failure):
                C.validate_plan(value)

    def test_process_ledger_is_checked_and_returns_retained_objects(self):
        value, _, row = controller()
        self.assertIs(value.processes()[0], row)
        value.original_processes = lambda: [record(pid=9999)]
        with self.assertRaises(C.Failure):
            value.processes()

    def test_survivor_spawn_reuses_only_exact_owned_handle(self):
        value, process, row = controller()
        self.assertIs(value.spawn({'operator_id': 'v000'}, 'engine', value.owned.records), row)
        self.assertEqual(value.owned.children, [(process, row)])
        foreign = copy.deepcopy(row)
        value.owned.records = [foreign]
        with self.assertRaises(C.Failure):
            value.spawn({'operator_id': 'v000'}, 'engine', value.owned.records)

    def test_copied_process_record_never_authorizes_stop(self):
        value, process, row = controller()
        with self.assertRaises(C.Failure):
            value.terminate(copy.deepcopy(row))
        self.assertIsNone(process.returncode)
        self.assertIsNone(row['terminal'])

    def test_outage_stop_refuses_other_validator_even_if_owned(self):
        value, process, _ = controller(record('v001'))
        with self.assertRaises(C.Failure):
            value.terminate(value.owned.records[0])
        self.assertIsNone(process.returncode)

    def test_exact_collector_stop_reaps_and_requires_normal_exit(self):
        value, process, row = controller()
        with patch.object(S, 'identity_absent', return_value=True):
            value.terminate(row)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(row['terminal'], 'OWNED_CHILD_REAPED')
        self.assertEqual(row['termination_signal'], 'SIGTERM')

    def test_forced_stop_cannot_be_reported_as_normal_outage(self):
        value, _, row = controller()
        value.original_terminate = lambda r: r.update(terminal='STOPPED', termination_signal='SIGKILL_AFTER_10_SECONDS')
        with patch.object(S, 'identity_absent', return_value=True), self.assertRaises(C.Failure):
            value.terminate(row)

    def test_restart_ready_does_not_replace_exact_retained_history_check(self):
        value, _, _ = controller()
        value.victim_state = {'height': 2, 'private_journal': {'sha256': 'a' * 64}}
        value.scenario = types.SimpleNamespace(restart_required=True,
            checked=lambda name, condition: self.assertTrue(condition), event=lambda name: None)
        children = [(Process(100 + index), record(pid=100 + index)) for index in range(10)]
        children[0][0].returncode = children[1][0].returncode = 0
        value.owned.children = children
        fresh = children[-1][1]
        fresh['native_signing_state_before'] = copy.deepcopy(value.victim_state)
        value.owned.records = [fresh]
        value.run.start = lambda: {'ready': True}
        value.health = lambda: None
        value.restart_collector()
        fresh['native_signing_state_before']['private_journal']['sha256'] = 'b' * 64
        with self.assertRaises(C.Failure):
            value.restart_collector()

    def test_failed_original_stage_remains_failed_and_downstream_not_run(self):
        value, _, _ = controller()
        value.budget.work_until = time.monotonic() + 535
        value.budget.phase_until = value.budget.work_until
        value.stage_rows = [{'name': n, 'status': 'NOT_RUN', 'limit_seconds': t} for n, t in C.STAGES]
        with patch.object(S.signal, 'setitimer'), self.assertRaises(O.ScenarioError):
            with value.stage('unchanged_outage_scenario', 300):
                raise O.ScenarioError('COLLECTOR_LOSS_BEFORE_CHECKPOINT')
        self.assertEqual(value.stage_rows[2]['status'], 'FAIL')
        self.assertTrue(all(row['status'] == 'NOT_RUN' for row in value.stage_rows[3:]))

    def test_actual_original_outage_body_preserves_both_payments_and_exact_retry(self):
        case = ScriptedOutage()
        case.run_outage()
        self.assertEqual(case.checks, [{'name': name, 'status': 'PASS'} for name in C.OUTAGE_CHECKS])
        self.assertEqual(case.stops, ['engine', 'node'])
        self.assertIn(('alice', 'retry', 1), case.wallet_calls)
        self.assertIn(('alice', 'send', 1), case.wallet_calls)
        self.assertIn(('recipient', 'receive', 2), case.wallet_calls)
        self.assertTrue(case.restart_required)

    def test_original_pre_loss_checkpoint_cutoff_still_fails_without_stopping(self):
        case = ScriptedOutage(pre='CHECKPOINTED')
        with self.assertRaisesRegex(O.ScenarioError, '^COLLECTOR_LOSS_BEFORE_CHECKPOINT$'):
            case.run_outage()
        self.assertEqual(case.stops, [])
        self.assertFalse(case.restart_required)

    def test_original_after_stop_checkpoint_cutoff_still_fails_without_retry(self):
        case = ScriptedOutage(post='CHECKPOINTED')
        with self.assertRaisesRegex(O.ScenarioError, '^RECEIPT_STILL_PRECHECKPOINT_AFTER_CONFIRMED_COLLECTOR_STOP$'):
            case.run_outage()
        self.assertEqual(case.stops, ['engine', 'node'])
        self.assertNotIn(('alice', 'retry', 1), case.wallet_calls)

    def test_wallet_adapter_uses_owned_private_command_and_original_bound(self):
        calls = []
        experiment = types.SimpleNamespace(directory=Path('/public/synthetic-controller'),
            commands=types.SimpleNamespace(rows=[]), budget=types.SimpleNamespace(remaining=lambda: 120),
            command=lambda *args: calls.append(args))
        Adapter = C.scenario_class(O, experiment, S)
        case = Adapter.__new__(Adapter)
        case.run = types.SimpleNamespace(binary=lambda role: '/public/synthetic-wallet')
        case.config = lambda name, index: Path('/public/synthetic-config')
        case.event = lambda *args, **kwargs: None
        with patch.object(S, 'json_file', return_value={'state': 'PENDING_UNKNOWN'}):
            case.wallet('alice', 'send', '--request', '/public/synthetic-request')
        self.assertEqual(calls[0][2:], (120, 1))
        self.assertEqual(calls[0][1], experiment.directory / 'private/wallet-00.log')
        with self.assertRaises(C.Failure):
            case.wallet('alice', 'send', expected_error='IGNORE_FAILURE')


if __name__ == '__main__':
    unittest.main()
