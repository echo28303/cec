#!/usr/bin/env python3
"""Import-only W07 lifecycle for a held ordinary four-validator benchmark.

Integration contract: the caller pins this
module and runtime, holds operation.lock, and supplies the original eight daemon
handles. A driver handshake MUST block measured admissions until arm() returns.
observe_heads(roles, deadline_ns) must independently verify signed committed heads
and return {role: {height, app_hash}}. It must use only the requested survivors
while v003 is absent; BFT follows its own ordinary committed-inclusion verifier.

Call continuity() at every sampling/driver tick. Keep all eight original records
in resource accounting; intentional terminal victims are not live samples or
zero-valued samples. close_measurement() requires the fixed cutoff census and
terminal resource artifact, both finalized and bound by the caller. Only then
restart() may append two retained-history records. The caller must account all
ten records, verify readiness/replay, export fault-events.json and run whole-run
cleanup even after failures. This module never initializes state or runs cleanup
on arbitrary processes. It has no command-line entry point or automatic restart.

The explicit cleanup capability performs each scheduled signal exactly once.
Event/restart observers join the source-frozen generation-accounting capability;
observer failure poisons this lifecycle and leaves all handles retained.
"""
from __future__ import annotations

import copy
from pathlib import Path
import re
import time

ROLES = ('v000', 'v001', 'v002', 'v003')
LABELS = {role + '-' + kind for role in ROLES for kind in ('node', 'engine')}
VICTIMS = ('v003-engine', 'v003-node')
WINDOW_NS = 150_000_000_000  # 30-second arrival interval plus 120-second drain.


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def immutable(record):
    return {k: v for k, v in record.items()
            if k not in ('terminal', 'exit_code', 'native_signing_state_after_stop')}


class Outage:
    def __init__(self, S, B, run, held, items, accounting, net_fds, user_fd,
                 observe_heads, *, cleanup, event_observer=None, restart_observer=None):
        self.S, self.B, self.run, self.held = S, B, run, held
        self.items, self.accounting = items, accounting
        self.net_fds, self.user_fd = net_fds, user_fd
        self.observe_heads = observe_heads
        self.initial = tuple(items)
        need(type(cleanup) is getattr(S, 'W07DaemonCleanup', None), 'W07_CLEANUP_CAPABILITY_REQUIRED')
        need(cleanup.run is run and cleanup.held is held and len(cleanup.initial) == len(items)
             and all(a is b for a, b in zip(cleanup.initial, items))
             and not cleanup.used and not cleanup.authorized and not cleanup.stop_started,
             'W07_CLEANUP_CONTEXT_REQUIRED')
        need(event_observer is None or callable(event_observer), 'W07_EVENT_OBSERVER_REQUIRED')
        need(restart_observer is None or callable(restart_observer), 'W07_RESTART_OBSERVER_REQUIRED')
        self.cleanup, self.event_observer, self.restart_observer = cleanup, event_observer, restart_observer
        self.bound = {}
        self.restarted = []
        self.restart_bindings = []
        self.stopped_guard = None
        self.terminal = set()
        self.events = []
        self.state = 'INITIAL'
        self.failed = False
        self.start_ns = self.cutoff_ns = None
        self.manifest = S.encoded(run.manifest)
        self.plan = S.encoded(S.PLAN)
        self.run_identity = (run.path, run.manifest_hash)
        need(run.manifest['mode'] in ('cec', 'bft-control'), 'W07_MODE')
        need([v['operator_id'] for v in run.manifest['validators']] == list(ROLES)
             and len(items) == 8 and len({id(i) for i in items}) == 8, 'W07_INITIAL_EIGHT')
        for item in items:
            self._bind(item)
        need(set(self.bound) == LABELS, 'W07_LABEL_CENSUS')
        self.continuity()

    def _bind(self, item):
        row, native = item['record'], item['native_record']
        label = row['label']
        need(label in LABELS and label not in self.bound, 'W07_LABEL_CENSUS')
        need(type(item['pidfd']) is int and item['pidfd'] >= 0
             and type(row['start_ticks']) is int and row['start_ticks'] > 0
             and native['operator'] + '-' + native['kind'] == label
             and row['pid'] == native['pid'] == item['child'].pid
             and str(row['start_ticks']) == native['start_ticks']
             and row['boot_id'] == native['boot_id'] == self.S.PLAN['clock']['boot_id'],
             'W07_RETAINED_IDENTITY')
        self.bound[label] = (item, item['child'], item['pidfd'], row, native,
                            self.S.encoded(immutable(native)))

    def _context(self):
        self.held.assert_held(self.run)
        need(not self.S.CLEANING and self.S.RUN is self.run, 'W07_ACTIVE_RUN')
        need(self.S.encoded(self.run.manifest) == self.manifest
             and self.S.encoded(self.S.PLAN) == self.plan
             and (self.run.path, self.run.manifest_hash) == self.run_identity, 'W07_CONTEXT_CHANGED')
        need(len(self.items) == len(self.initial) + len(self.restarted)
             and all(a is b for a, b in zip(self.items, self.initial + tuple(self.restarted))),
             'W07_HISTORY_CENSUS_CHANGED')
        need(all(sum(item is owned for owned in self.S.OWNED) == 1 for item in self.items),
             'W07_OWNED_HANDLES_CHANGED')
        native_owned = [item for item in self.S.OWNED if item['record']['label'] in LABELS]
        need(len(native_owned) == len(self.items), 'W07_EXTRA_NATIVE_HANDLE')
        self.S.persisted_owned(self.run, self.items)
        self.S.remaining()

    def _live(self, item):
        row, native = item['record'], item['native_record']
        need(row.get('reaped') is False and item['child'].returncode is None
             and native.get('terminal') is None and not self.S.exit_observed(item), 'W07_UNEXPECTED_EXIT')
        actual = self.S.owned_identity(item, True)
        need(actual['pid'] == row['pid'] and actual['start_ticks'] == row['start_ticks']
             and self.run.check_process(native), 'W07_LIVE_IDENTITY')

    def _dead(self, item):
        row, native = item['record'], item['native_record']
        need(row.get('reaped') is True and row.get('identity_absent') is True
             and type(row.get('exit_code')) is int and row['exit_code'] == 0
             and item['child'].returncode == 0
             and native.get('terminal') == 'EXIT_OBSERVED' and native.get('exit_code') == 0,
             'W07_VICTIM_TERMINAL_REQUIRED')

    def continuity(self):
        need(not self.failed, 'W07_POISONED')
        try:
            return self._continuity()
        except BaseException:
            self.failed = True
            raise

    def _continuity(self):
        self._context()
        for label, (item, child, fd, row, native, frozen) in self.bound.items():
            need(item['child'] is child and item['pidfd'] == fd and item['record'] is row
                 and item['native_record'] is native and self.S.encoded(immutable(native)) == frozen,
                 'W07_HANDLE_CHANGED')
            self._dead(item) if label in self.terminal else self._live(item)
        if self.stopped_guard is not None:
            need(self.S.encoded(self.bound['v003-engine'][0]['native_record'].get(
                'native_signing_state_after_stop')) == self.stopped_guard, 'W07_STOPPED_HISTORY_CHANGED')
        for item, child, fd, native, frozen in self.restart_bindings:
            need(item['child'] is child and item['pidfd'] == fd and item['native_record'] is native
                 and self.S.encoded(immutable(native)) == frozen, 'W07_RESTART_HANDLE_CHANGED')
            self._live(item)
        self.S.check_logs()
        return {'live_labels': sorted((LABELS - self.terminal) |
                    ({'v003-node', 'v003-engine'} if len(self.restarted) == 2 else set())),
                'terminal_labels': sorted(self.terminal), 'retained_records': len(self.items)}

    def _deadline(self, deadline_ns):
        need(type(deadline_ns) is int and self.S.now_ns() < deadline_ns
             <= self.S.PLAN['work_deadline_ns'], 'W07_DEADLINE')
        return self.S.deadline_scope(deadline_ns)

    def _event(self, event, **values):
        row = {'sequence': len(self.events), 'event': event, 'at_ns': self.S.now_ns(),
               'run_id': self.run.manifest['run_id'], 'mode': self.run.manifest['mode'], **values}
        filename = f'w07-fault-event-{len(self.events):02d}.json'
        self.S.save(filename, row)
        raw = self.S.read(self.S.DIRECTORY / filename, 65536)
        need(raw == self.S.encoded(row), 'W07_EVENT_READBACK')
        self.events.append(row)
        if self.event_observer is not None:
            self.event_observer(row, self.S.sha(raw))
            need(self.S.encoded(row) == raw
                 and self.S.read(self.S.DIRECTORY / filename, 65536) == raw, 'W07_EVENT_OBSERVER_CHANGED_RECORD')
        return row

    def _heads(self, roles, deadline_ns, *, converged):
        self.continuity()
        heads = self.observe_heads(tuple(roles), deadline_ns)
        need(type(heads) is dict and set(heads) == set(roles), 'W07_READY_ROSTER')
        for head in heads.values():
            need(type(head) is dict and set(head) == {'height', 'app_hash'}
                 and type(head['height']) is int and head['height'] > 0
                 and type(head['app_hash']) is str
                 and re.fullmatch('[0-9a-f]{64}', head['app_hash']), 'W07_VERIFIED_HEAD')
        if converged:
            need(len({(h['height'], h['app_hash']) for h in heads.values()}) == 1,
                 'W07_FOUR_HEAD_CONVERGENCE')
        self.continuity()
        return heads

    def _reference(self, value):
        need(type(value) is dict and set(value) == {'path', 'sha256'}
             and type(value['path']) is str and type(value['sha256']) is str
             and re.fullmatch('[0-9a-f]{64}', value['sha256']), 'W07_EVIDENCE_REFERENCE')
        relative = Path(value['path'])
        need(not relative.is_absolute() and '..' not in relative.parts, 'W07_EVIDENCE_PATH')
        raw = self.S.read(self.S.DIRECTORY / relative, 8 * 1024**2)
        need(self.S.sha(raw) == value['sha256'], 'W07_EVIDENCE_DIGEST')
        return copy.deepcopy(value)

    def arm(self, warmup_reference, deadline_ns):
        """Caller has validated one disjoint terminal warmup and blocked arrivals."""
        need(self.state == 'INITIAL' and not self.failed, 'W07_ARM_ONCE')
        self.state = 'ARMING'
        try:
            with self._deadline(deadline_ns):
                warmup = self._reference(warmup_reference)
                heads = self._heads(ROLES, deadline_ns, converged=True)
                intent = self._event('STOP_INTENT', warmup=warmup, converged_heads=heads,
                                     victim_operator='v003', affected_processes=['engine', 'node'])
                self.cleanup.begin_scheduled_stop(intent)
                for label in VICTIMS:
                    self.continuity()
                    item = self.bound[label][0]
                    self.cleanup.signal_scheduled_stop(item)
                    code = self.S.reap(item, deadline_ns / 10**9)
                    # Preserve the observed terminal even for a nonzero exit.
                    item['native_record'].update(terminal='EXIT_OBSERVED', exit_code=code)
                    self.run.save_processes([i['native_record'] for i in self.items])
                    self.terminal.add(label)
                    self._dead(item)
                    self._event('PROCESS_STOPPED', label=label, exit_code=code)
                self.run.guard_stopped(self.bound['v003-engine'][0]['native_record'])
                guard = self.bound['v003-engine'][0]['native_record'].get('native_signing_state_after_stop')
                need(type(guard) is dict, 'W07_STOPPED_HISTORY_REQUIRED')
                self.stopped_guard = self.S.encoded(guard)
                self.run.save_processes([i['native_record'] for i in self.items])
                heads = self._heads(ROLES[:3], deadline_ns, converged=False)
                self.start_ns = self.S.now_ns()
                self.cutoff_ns = self.start_ns + WINDOW_NS
                need(self.cutoff_ns < self.S.PLAN['work_deadline_ns'], 'W07_DRAIN_BUDGET')
                self._event('MEASUREMENT_READY', start_ns=self.start_ns, cutoff_ns=self.cutoff_ns,
                            survivor_heads=heads)
                self.state = 'MEASURING'
                return {'start_ns': self.start_ns, 'cutoff_ns': self.cutoff_ns}
        except BaseException:
            self.failed = True
            raise

    def close_measurement(self, cutoff_ns, census_reference, resource_reference):
        need(self.state == 'MEASURING' and not self.failed, 'W07_MEASUREMENT_STATE')
        try:
            self.continuity()
            need(type(cutoff_ns) is int and cutoff_ns == self.cutoff_ns
                 and self.S.now_ns() >= cutoff_ns, 'W07_FIXED_DRAIN_CUTOFF')
            census, resources = self._reference(census_reference), self._reference(resource_reference)
            need(census['path'] != resources['path'], 'W07_DISTINCT_TERMINAL_EVIDENCE')
            self._event('MEASURED_EVIDENCE_CLOSED', cutoff_ns=cutoff_ns,
                        census=census, terminal_resources=resources)
            self.state = 'CLOSED'
        except BaseException:
            self.failed = True
            raise

    def restart(self, deadline_ns):
        need(self.state == 'CLOSED' and not self.failed, 'W07_RESTART_AFTER_EVIDENCE_ONLY')
        self.state = 'RESTARTING'
        try:
            with self._deadline(deadline_ns):
                self.continuity()
                self.cleanup.authorize_restart()
                operator = self.run.manifest['validators'][3]
                state = self.run.native_preflight(operator)
                need(type(state.get('height')) is int and state['height'] > 0,
                     'W07_RETAINED_HISTORY_REQUIRED')
                self._event('RESTART_INTENT', excluded_from_measurement=True)
                for kind in ('node', 'engine'):
                    self.continuity()
                    argv = self.run.launch_arguments(operator, kind)
                    if kind == 'engine':
                        state = self.run.native_preflight(operator)
                        need(type(state.get('height')) is int and state['height'] > 0,
                             'W07_RETAINED_HISTORY_REQUIRED')
                        self.run.save_native_guard(operator, state, True, 'before_owned_w07_restart')
                    with self.B.launch_affinity(self.B.NETWORK_CPUS, restore=self.B.DRIVER_CPUS):
                        item = self.S.start_exec('v003-' + kind, self.net_fds['v003'], self.user_fd,
                            argv, self.S.PLAN['input']['binary_sha256'][
                                'node' if kind == 'node' else 'engine_guard'],
                            workers=self.run.manifest['resources'][
                                'node_proof_threads' if kind == 'node' else 'engine_workers'], daemon_logs=True)
                    record = {'operator': 'v003', 'kind': kind, 'pid': item['child'].pid,
                        'start_ticks': str(item['record']['start_ticks']),
                        'boot_id': self.S.PLAN['clock']['boot_id'], 'executable': argv[0], 'argv': argv,
                        'log': str(Path(item['stdout'].name).relative_to(self.run.path)),
                        'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'terminal': None}
                    if kind == 'engine':
                        record['native_signing_state_before'] = state
                    item['native_record'] = record
                    self.items.append(item)
                    self.restarted.append(item)
                    self.restart_bindings.append((item, item['child'], item['pidfd'], record,
                                                  self.S.encoded(immutable(record))))
                    self.accounting.tag(item['child'], kind, 3)
                    if self.restart_observer is not None:
                        self.restart_observer(record, item['child'])
                    self.run.save_processes([i['native_record'] for i in self.items])
                    self._live(item)
                    self._event('PROCESS_RESTARTED', label='v003-' + kind, excluded_from_measurement=True)
                heads = self._heads(ROLES, deadline_ns, converged=True)
                self._event('RESTART_READY', converged_heads=heads, excluded_from_measurement=True)
                self.state = 'RESTARTED'
                result = {'schema': 'cec-w07-fault-events-v1', 'status': 'COLLECTION_COMPLETE',
                    'mode': self.run.manifest['mode'], 'run_id': self.run.manifest['run_id'],
                    'clock': self.S.PLAN['clock'], 'events': self.events,
                    'measurement_start_ns': self.start_ns, 'measurement_cutoff_ns': self.cutoff_ns,
                    'retained_process_records': len(self.items), 'native_qualification': None}
                self.S.save('fault-events.json', result)
                return result
        except BaseException:
            self.failed = True
            raise
