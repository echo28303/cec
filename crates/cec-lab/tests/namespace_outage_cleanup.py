"""Public cleanup fixtures; no native processes, network, signing or file state.

--baseline preserves three red integration counterexamples against unchanged
ordinary daemon_stop. Default tests exercise only the opt-in W07 capability.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('w07_cleanup_public_fixture', ROOT / 'crates/cec-lab/tests/benchmark_outage.py')
BASELINE = '--baseline' in sys.argv


class CleanupFixture(F.Fixture):
    def __init__(self, mode='cec'):
        super().__init__(mode, defer_adapter=True)
        self.runtime = self.S
        self.guard_visits = []
        self.run.guard_stopped = self.later_guard
        self.make_adapter()
        self.capability = self.cleanup_capability

    def later_guard(self, record):
        self.guard_visits.append(record)
        record['native_signing_state_after_stop'] = {'height': 6 if self.launches else 5}

    def cleanup(self):
        self.runtime.CLEANING = True
        if BASELINE:
            try:
                self.runtime.daemon_stop(self.run, self.items, strict=False)
            except BaseException:
                return {'status': 'INCOMPLETE'}
            return {'status': 'COMPLETE'}
        return self.capability.stop(self.items)

    def all_terminal(self):
        return all(item['record']['reaped'] for item in self.S.OWNED)

    def intent(self):
        value = {'sequence': 0, 'event': 'STOP_INTENT', 'at_ns': self.now,
            'run_id': self.run.manifest['run_id'], 'mode': self.run.manifest['mode'],
            'warmup': self.reference('warmup.json'),
            'converged_heads': self.heads(F.M.ROLES, self.now + 1000),
            'victim_operator': 'v003', 'affected_processes': ['engine', 'node']}
        self.save('w07-fault-event-00.json', value)
        return value


class PreservedCounterexamples(unittest.TestCase):
    def test_original_stop_observation_is_not_replaced_after_restart(self):
        f = CleanupFixture()
        f.arm()
        f.close()
        original = copy.deepcopy(f.items[7]['native_record'])
        f.adapter.restart(f.now + 10_000)
        f.cleanup()
        self.assertEqual(f.items[7]['native_record'], original)

    def test_failed_history_save_still_closes_every_owned_handle(self):
        f = CleanupFixture()
        f.arm()
        f.close()
        f.run.save_processes = lambda records: (_ for _ in ()).throw(OSError('public save failure'))
        with self.assertRaises(OSError):
            f.adapter.restart(f.now + 10_000)
        result = f.cleanup()
        self.assertTrue(f.all_terminal(), 'retained child left live after history publication failure')
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertEqual(len(f.persisted), 8)
        self.assertEqual(len(f.items), 9)

    def test_cancellation_after_wait_and_save_failure_do_not_skip_remaining_nodes(self):
        f = CleanupFixture()
        original_reap = f.runtime.reap
        fired = False
        def cancelled(item, until):
            nonlocal fired
            value = original_reap(item, until)
            if not fired:
                fired = True
                raise KeyboardInterrupt('public cancellation after retained wait')
            return value
        f.runtime.reap = cancelled
        f.run.save_processes = lambda records: (_ for _ in ()).throw(OSError('public save failure'))
        result = f.cleanup()
        self.assertTrue(f.all_terminal(), 'post-wait cancellation skipped remaining retained nodes')
        self.assertEqual(result['status'], 'INCOMPLETE')


@unittest.skipIf(BASELINE, 'Only the three original red examples belong to the baseline run')
class W07CleanupCases(unittest.TestCase):
    def restarted(self, mode='cec'):
        f = CleanupFixture(mode)
        f.arm()
        f.close()
        f.adapter.restart(f.now + 10_000)
        return f

    def test_full_ten_handle_cleanup_preserves_original_generation_and_waits_all(self):
        f = self.restarted()
        before = copy.deepcopy(f.items[7]['native_record'])
        stopped_before = len(f.signals)
        result = f.cleanup()
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['terminal_handles'], 10)
        self.assertEqual(len(f.persisted), 10)
        self.assertTrue(result['history_complete'])
        self.assertTrue(result['original_observations_preserved'])
        self.assertTrue(result['independent_close_all_required'])
        self.assertEqual(f.items[7]['native_record'], before)
        # Original victims were never signalled/reaped again; eight live remain.
        self.assertEqual(len(f.signals) - stopped_before, 8)
        self.assertEqual(sum(row is f.items[7]['native_record'] for row in f.guard_visits), 1)
        self.assertEqual(f.items[9]['native_record']['native_signing_state_after_stop'], {'height': 6})

    def test_before_arm_and_after_outage_without_restart_both_close_initial_eight(self):
        for after_arm in (False, True):
            f = CleanupFixture()
            if after_arm:
                f.arm()
            result = f.cleanup()
            self.assertEqual(result['status'], 'COMPLETE')
            self.assertEqual(result['retained_handles'], 8)
            self.assertTrue(f.all_terminal())
            self.assertEqual(len(f.persisted), 8)

    def test_prior_arm_cancellation_after_wait_is_mirrored_without_retry(self):
        f = CleanupFixture()
        original_reap = f.S.reap
        fired = False
        def cancelled(item, until):
            nonlocal fired
            value = original_reap(item, until)
            if not fired:
                fired = True
                raise KeyboardInterrupt('public arm cancellation')
            return value
        f.S.reap = cancelled
        with self.assertRaises(KeyboardInterrupt):
            f.arm()
        self.assertIsNone(f.items[7]['native_record']['terminal'])
        self.assertTrue(f.adapter.failed)
        result = f.cleanup()
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertTrue(f.all_terminal())
        self.assertTrue(all(row['terminal'] == 'EXIT_OBSERVED' for row in f.persisted))
        self.assertTrue(f.adapter.failed)  # Cleanup never repairs campaign status.

    def test_failed_exec_handshake_still_retains_exact_child_without_inventing_row(self):
        f = CleanupFixture()
        f.arm()
        f.close()
        def partial_exec(label, *args, **kwargs):
            item = f.item(label, 301)
            del item['native_record']
            item['record']['start_ticks'] = None
            item['pidfd'] = None
            f.S.OWNED.append(item)
            raise OSError('public failed exec handshake')
        f.S.start_exec = partial_exec
        with self.assertRaises(OSError):
            f.adapter.restart(f.now + 10_000)
        partial = f.S.OWNED[-1]
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertEqual(result['retained_handles'], 9)
        self.assertEqual(result['terminal_handles'], 9)
        self.assertTrue(partial['record']['reaped'])
        self.assertNotIn('native_record', partial)
        self.assertEqual(len(f.persisted), 8)

    def test_restart_accounting_tag_failure_does_not_block_closeout(self):
        f = CleanupFixture()
        f.arm()
        f.close()
        def tag_failure(*args):
            raise OSError('public accounting tag failure')
        f.accounting.tag = tag_failure
        with self.assertRaises(OSError):
            f.adapter.restart(f.now + 10_000)
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertEqual(result['terminal_handles'], 9)
        self.assertEqual(len(f.persisted), 8)

    def test_foreign_disk_history_is_never_overwritten(self):
        f = self.restarted()
        foreign = copy.deepcopy(f.persisted)
        foreign[0]['pid'] = 9999
        f.persisted = copy.deepcopy(foreign)
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())
        self.assertEqual(f.persisted, foreign)

    def test_history_changed_during_closeout_stops_further_publication(self):
        f = self.restarted()
        original_reap = f.runtime.reap
        foreign = copy.deepcopy(f.persisted)
        foreign[0]['pid'] = 9999
        def change_disk(item, until):
            f.persisted = copy.deepcopy(foreign)
            return original_reap(item, until)
        f.runtime.reap = change_disk
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertEqual(f.persisted, foreign)
        self.assertTrue(f.all_terminal())

    def test_original_observation_mutation_is_not_repaired_or_replaced(self):
        f = self.restarted()
        f.items[7]['native_record']['native_signing_state_after_stop'] = {'height': 999}
        guard_visits = len(f.guard_visits)
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertFalse(result['original_observations_preserved'])
        self.assertEqual(f.items[7]['native_record']['native_signing_state_after_stop'], {'height': 999})
        self.assertEqual(len(f.guard_visits), guard_visits)
        self.assertTrue(f.all_terminal())

    def test_extra_or_wrong_generation_is_rejected_without_signalling_it(self):
        for authorized, label in ((False, 'v003-node'), (True, 'v002-node'), (True, 'v003-engine')):
            f = CleanupFixture()
            if authorized:
                f.arm()
                f.close()
                f.capability.authorize_restart()
            extra = f.item(label, 999)
            f.S.OWNED.append(extra)
            f.items.append(extra)
            before = len(f.signals)
            result = f.cleanup()
            self.assertEqual(result['status'], 'INCOMPLETE')
            self.assertFalse(extra['record']['reaped'])
            self.assertEqual(result['retained_handles'], 8)
            # Direct retained-handle outer close_all remains the separate owner.
            self.assertTrue(result['independent_close_all_required'])
            self.assertLessEqual(len(f.signals) - before, 8)

    def test_missing_initial_retained_handle_fails_constructor(self):
        f = CleanupFixture()
        f.runtime.OWNED = list(f.S.OWNED[:-1])
        with self.assertRaisesRegex(f.runtime.Failure, 'INITIAL_CENSUS'):
            f.runtime.W07DaemonCleanup(f.run, f.held, f.items)

    def test_survivor_zero_exit_before_cleanup_is_not_ordinary_completion(self):
        f = CleanupFixture()
        f.reap(f.items[0], 1)
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertIn('W07_CLEANUP_UNEXPECTED_EARLY_EXIT', result['errors'])
        self.assertTrue(f.all_terminal())

    def test_incomplete_term_wait_uses_independent_exact_handle_fallback(self):
        f = CleanupFixture()
        original = f.runtime.reap
        term_attempts = set()
        def refuse_once(item, until):
            pid = item['child'].pid
            if pid not in term_attempts:
                term_attempts.add(pid)
                raise TimeoutError('public first wait timeout')
            return original(item, until)
        f.runtime.reap = refuse_once
        result = f.cleanup()
        self.assertTrue(f.all_terminal())
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertEqual(result['errors'].count('W07_CLEANUP_FORCED_REAP'), 8)

    def test_guard_failure_is_incomplete_but_other_handles_still_stop(self):
        f = self.restarted()
        def refuse_guard(record):
            raise OSError('public stopped guard failure')
        f.run.guard_stopped = refuse_guard
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertFalse(result['history_complete'])
        self.assertTrue(f.all_terminal())
        self.assertTrue(result['original_observations_preserved'])

    def test_restart_authorization_requires_preexisting_frozen_original_stop(self):
        f = CleanupFixture()
        with self.assertRaises(f.runtime.Failure):
            f.capability.authorize_restart()
        self.assertFalse(f.capability.authorized)

    def test_single_use_cleanup_cannot_resignal_any_generation(self):
        f = self.restarted()
        f.cleanup()
        count = len(f.signals)
        with self.assertRaisesRegex(f.runtime.Failure, 'W07_CLEANUP_ONCE'):
            f.cleanup()
        self.assertEqual(len(f.signals), count)

    def test_default_daemon_stop_retains_its_original_eight_live_behavior(self):
        f = CleanupFixture()
        f.runtime.CLEANING = True
        f.runtime.daemon_stop(f.run, f.items, strict=True)
        self.assertTrue(f.all_terminal())
        self.assertEqual(len(f.signals), 8)
        self.assertEqual(len(f.guard_visits), 4)

    def test_changed_descriptor_identity_blocks_signalling_that_handle(self):
        f = CleanupFixture()
        target = f.items[0]['pidfd']
        f.runtime.W07DaemonCleanup._fd_identity = staticmethod(
            lambda fd: (fd, 'changed') if fd == target else (fd,))
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertFalse(f.items[0]['record']['reaped'])
        self.assertEqual(result['terminal_handles'], 7)
        self.assertNotIn(('v000-node', f.runtime.signal.SIGTERM), f.signals)
        self.assertNotIn(('v000-node', f.runtime.signal.SIGKILL), f.signals)

    def test_context_change_during_closeout_blocks_history_and_guard_writes(self):
        f = CleanupFixture()
        original = f.runtime.reap
        before = copy.deepcopy(f.persisted)
        def changed_context(item, until):
            f.run.manifest['mode'] = 'bft-control'
            return original(item, until)
        f.runtime.reap = changed_context
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())
        self.assertEqual(f.persisted, before)
        self.assertEqual(f.guard_visits, [])

    def test_ordinary_bft_uses_identical_retained_generation_cleanup(self):
        cec = self.restarted('cec')
        bft = self.restarted('bft-control')
        self.assertEqual(cec.cleanup(), bft.cleanup())
        self.assertEqual(cec.signals, bft.signals)
        self.assertEqual(len(bft.persisted), 10)
        self.assertEqual(bft.items[7]['native_record']['native_signing_state_after_stop'], {'height': 5})
        self.assertEqual(bft.items[9]['native_record']['native_signing_state_after_stop'], {'height': 6})

    def test_runtime_outside_cleanup_matches_reviewed_combined_baseline(self):
        raw = (ROOT / 'scripts/ironwood-native-namespace-smoke.py').read_bytes()
        begin = raw.index(b'class W07DaemonCleanup:')
        end = raw.index(b'def all_snapshots(holders):', begin)
        # Pin the original W07 cleanup class separately from its surrounding
        # runtime. Only the reviewed privacy deadline entry may normalize away.
        self.assertEqual(hashlib.sha256(raw[begin:end]).hexdigest(),
                         'c06315f3256138a5913f33825ff71cba3d8335345c2856eea69f7bf33bc9d278')
        runtime = load('w07_cleanup_reviewed_deadline_profile',
                       ROOT / 'scripts/ironwood-native-namespace-smoke.py')
        self.assertEqual(runtime.RuntimeContract.DEADLINE_PROFILES['privacy-memo'], (600, 420))
        approved_line = (b"        'recovery': (600, 420), 'privacy-memo': (600, 420), "
                         b"'w06-readiness': (600, 420), 'w06-measured': (1250, 1000)})\n")
        original_line = (b"        'recovery': (600, 420), 'w06-readiness': (600, 420), "
                         b"'w06-measured': (1250, 1000)})\n")
        self.assertEqual(raw.count(approved_line), 1)
        self.assertEqual(raw.count(b"'privacy-memo': (600, 420)"), 1)
        prior = raw[:begin] + raw[end:]
        # Attribute only the exact reviewed artifact-store runtime delta.
        artifact_delta = [("    'cec-lab': '9bb5a309900dcee4975db5cf48dd33d152b36ecb42a93ba0e59ff7cbaeaa0efa',\n", "    'cec-lab': '16e641c2d65a60dd2878b2840ed78592296fb8c3150c4631ad2d923650998c9b',\n    'cec_artifacts.py': 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e',\n"), ("BINARY_NAMES = {'engine', 'engine_guard', 'helper', 'node', 'wallet', 'generator', 'driver', 'scenario'}\n", "BINARY_NAMES = {'engine', 'engine_guard', 'helper', 'node', 'wallet', 'generator', 'driver', 'scenario', 'artifact_helper'}\n"), ('', "    need(value['binary_sha256']['artifact_helper'] == PINS['cec_artifacts.py'], 'INPUT_ARTIFACT_HELPER_PIN')\n")]
        artifact_delta.append(("    'cec-net-exec.py': '8d6c92bbb549c59b3739045389a19418f52b3b03f3d4bd1c320b96d347f4a567',\n","    'cec-net-exec.py': 'bbea6dd38118bcbcccc48619ac1517449524bde9881fb44a498a82ffa0070620',\n"))
        for old, new in artifact_delta:
            self.assertEqual(prior.count(new.encode()), 1)
            prior = prior.replace(new.encode(), old.encode(), 1)
        self.assertEqual(hashlib.sha256(prior).hexdigest(),
                         '85769b199afad38e8b57b1bb03d3154784863f773a3db79276dcb5635fa3d7a4')
        # Preserve the exact source06 outside-class baseline after replacing
        # only its one approved whole line; unrelated runtime changes still fail.
        prior = prior.replace(approved_line, original_line, 1)
        self.assertEqual(hashlib.sha256(prior).hexdigest(),
                         '0efadb1118632ecf36d3500e97d553c9dc18fce151ff411cf3930e931a311a2b')

    def test_unplanned_original_v003_zero_exit_before_arm_is_incomplete(self):
        for kind in ('engine', 'node'):
            with self.subTest(kind=kind):
                f = CleanupFixture()
                target = next(item for item in f.items if item['record']['label'] == 'v003-' + kind)
                f.reap(target, 1)
                self.assertEqual(f.adapter.state, 'INITIAL')
                self.assertEqual(f.adapter.events, [])
                self.assertEqual(f.signals, [])
                result = f.cleanup()
                self.assertEqual(result['status'], 'INCOMPLETE')
                self.assertTrue(f.all_terminal())

    def test_unplanned_observed_but_unreaped_original_victim_is_incomplete(self):
        for kind in ('engine', 'node'):
            f = CleanupFixture()
            target = next(item for item in f.items if item['record']['label'] == 'v003-' + kind)
            f.runtime.exit_observed = lambda item: item is target or item['record']['reaped']
            result = f.cleanup()
            self.assertEqual(result['status'], 'INCOMPLETE')
            self.assertTrue(f.all_terminal())

    def test_stop_intent_alone_cannot_exempt_unplanned_exit(self):
        for kind in ('engine', 'node'):
            f = CleanupFixture()
            f.capability.begin_scheduled_stop(f.intent())
            target = next(item for item in f.items if item['record']['label'] == 'v003-' + kind)
            f.reap(target, 1)
            self.assertEqual(f.capability.scheduled, [])
            result = f.cleanup()
            self.assertEqual(result['status'], 'INCOMPLETE')
            self.assertTrue(f.all_terminal())

    def test_unplanned_victim_terminal_metadata_cannot_authorize_restart(self):
        f = CleanupFixture()
        for item in f.items:
            if item['record']['label'] in f.runtime.W07DaemonCleanup.victims:
                f.reap(item, 1)
                item['native_record'].update(terminal='EXIT_OBSERVED', exit_code=0)
        f.items[7]['native_record']['native_signing_state_after_stop'] = {'height': 5}
        f.save_processes([item['native_record'] for item in f.items])
        with self.assertRaisesRegex(f.runtime.Failure, 'SCHEDULED_STOPS_REQUIRED'):
            f.capability.authorize_restart()
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())

    def test_begin_requires_exact_durable_intent_for_this_run(self):
        for mutation in ('run', 'missing', 'changed'):
            f = CleanupFixture()
            intent = f.intent()
            if mutation == 'run':
                intent['run_id'] = 'another-public-run'
            elif mutation == 'missing':
                del f.files['/public/evidence/w07-fault-event-00.json']
            else:
                f.files['/public/evidence/w07-fault-event-00.json'] += b'changed'
            with self.assertRaises((f.runtime.Failure, KeyError)):
                f.capability.begin_scheduled_stop(intent)
            self.assertEqual(f.signals, [])
            self.assertEqual(f.cleanup()['status'], 'INCOMPLETE')
            self.assertTrue(f.all_terminal())

    def test_binding_receipt_contains_mode_manifest_and_all_original_identities(self):
        f = CleanupFixture('bft-control')
        f.capability.begin_scheduled_stop(f.intent())
        receipt = F.json.loads(f.files['/public/evidence/w07-scheduled-stop-binding.json'])
        self.assertEqual(receipt['mode'], 'bft-control')
        self.assertEqual(receipt['manifest_sha256'], f.run.manifest_hash)
        self.assertEqual([row['pid'] for row in receipt['original_processes']],
                         [item['child'].pid for item in f.items])
        self.assertEqual(f.signals, [])

    def test_exit_between_live_check_and_dispatch_cannot_create_planned_receipt(self):
        f = CleanupFixture()
        f.capability.begin_scheduled_stop(f.intent())
        target = f.items[7]
        def exited_without_signal(item, number):
            f.reap(item, 1)
        f.runtime.send_signal = exited_without_signal
        with self.assertRaisesRegex(f.runtime.Failure, 'SUCCESSFUL_DISPATCH_REQUIRED'):
            f.capability.signal_scheduled_stop(target)
        self.assertEqual(f.capability.scheduled, [])
        f.runtime.send_signal = f.send_signal
        self.assertEqual(f.cleanup()['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())

    def test_dispatch_receipt_failure_or_cancellation_stays_incomplete(self):
        for failure in ('save', 'cancel'):
            f = CleanupFixture()
            f.capability.begin_scheduled_stop(f.intent())
            if failure == 'save':
                def failed_save(name, value):
                    raise OSError('public dispatch receipt persistence failure')
                f.runtime.save = failed_save
            else:
                def cancelled_dispatch(item, number):
                    f.send_signal(item, number)
                    raise KeyboardInterrupt('public dispatch cancellation')
                f.runtime.send_signal = cancelled_dispatch
            with self.assertRaises((OSError, KeyboardInterrupt)):
                f.capability.signal_scheduled_stop(f.items[7])
            self.assertEqual(f.capability.scheduled, [])
            f.runtime.send_signal = f.send_signal
            result = f.cleanup()
            self.assertEqual(result['status'], 'INCOMPLETE')
            self.assertTrue(f.all_terminal())

    def test_node_dispatch_requires_engine_terminal_and_durable_process_stopped(self):
        for missing in ('terminal', 'event'):
            f = CleanupFixture()
            f.capability.begin_scheduled_stop(f.intent())
            f.capability.signal_scheduled_stop(f.items[7])
            if missing == 'event':
                f.reap(f.items[7], 1)
                f.items[7]['native_record'].update(terminal='EXIT_OBSERVED', exit_code=0)
                f.save_processes([item['native_record'] for item in f.items])
            with self.assertRaises((f.runtime.Failure, KeyError)):
                f.capability.signal_scheduled_stop(f.items[6])
            self.assertEqual([label for label, _ in f.signals], ['v003-engine'])
            self.assertEqual(f.cleanup()['status'], 'INCOMPLETE')
            self.assertTrue(f.all_terminal())

    def test_changed_dispatch_evidence_cannot_be_accepted_after_restart(self):
        f = self.restarted()
        f.files['/public/evidence/w07-scheduled-dispatch-00.json'] += b'changed'
        result = f.cleanup()
        self.assertEqual(result['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())

    def test_dispatch_is_for_exact_original_handle_and_never_a_replacement(self):
        f = CleanupFixture()
        f.capability.begin_scheduled_stop(f.intent())
        replacement = f.item('v003-engine', 999)
        with self.assertRaisesRegex(f.runtime.Failure, 'STOP_DISPATCH_HANDLE'):
            f.capability.signal_scheduled_stop(replacement)
        self.assertEqual(f.signals, [])
        self.assertEqual(f.cleanup()['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())

    def test_dispatch_matches_runtime_raw_signal_record_type(self):
        f = CleanupFixture()
        f.capability.begin_scheduled_stop(f.intent())
        def raw_runtime_signal(item, number):
            # Actual S.send_signal records the argument without int conversion.
            f.signals.append((item['record']['label'], number))
            item['record']['signals'].append({'signal': number, 'at_ns': f.now})
        f.runtime.send_signal = raw_runtime_signal
        f.capability.signal_scheduled_stop(f.items[7])
        self.assertIs(type(f.items[7]['record']['signals'][-1]['signal']), int)
        self.assertEqual(len(f.capability.scheduled), 1)
        self.assertEqual(f.cleanup()['status'], 'COMPLETE')
        self.assertTrue(f.all_terminal())

    def test_stop_intent_mode_mismatch_is_rejected_even_with_matching_file_bytes(self):
        f = CleanupFixture()
        intent = f.intent()
        intent['mode'] = 'bft-control'
        f.files['/public/evidence/w07-fault-event-00.json'] = F.encoded(intent)
        with self.assertRaisesRegex(f.runtime.Failure, 'W07_CLEANUP_STOP_INTENT'):
            f.capability.begin_scheduled_stop(intent)
        self.assertEqual(f.signals, [])
        self.assertEqual(f.cleanup()['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())

    def test_process_stopped_mode_mismatch_blocks_node_dispatch(self):
        f = CleanupFixture()
        f.capability.begin_scheduled_stop(f.intent())
        f.capability.signal_scheduled_stop(f.items[7])
        f.reap(f.items[7], 1)
        f.items[7]['native_record'].update(terminal='EXIT_OBSERVED', exit_code=0)
        f.save_processes([item['native_record'] for item in f.items])
        f.save('w07-fault-event-01.json', {'sequence': 1, 'event': 'PROCESS_STOPPED',
            'at_ns': f.now, 'run_id': f.run.manifest['run_id'], 'mode': 'bft-control',
            'label': 'v003-engine', 'exit_code': 0})
        with self.assertRaisesRegex(f.runtime.Failure, 'W07_CLEANUP_PROCESS_STOPPED_EVENT'):
            f.capability.signal_scheduled_stop(f.items[6])
        self.assertEqual([label for label, _ in f.signals], ['v003-engine'])
        self.assertEqual(f.cleanup()['status'], 'INCOMPLETE')
        self.assertTrue(f.all_terminal())


if __name__ == '__main__':
    if BASELINE:
        sys.argv.remove('--baseline')
    unittest.main()
