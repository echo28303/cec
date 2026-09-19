#!/usr/bin/env python3
"""Fixed v001 ordinary stop over an already owned initial eight-daemon runtime.

Import-only test orchestration. No spawn, discovery, arbitrary victim, global
cleanup, restart or run reopening. The caller pins this source, authenticates
its held run lease, retains S.OWNED and owns final whole-run cleanup on failure.
No private history values or exception strings are emitted by this module.
"""
from __future__ import annotations

import os
from pathlib import Path
import signal
import time
import types

ROLES = ('v000', 'v001', 'v002', 'v003')
LABELS = frozenset(role + '-' + kind for role in ROLES for kind in ('node', 'engine'))
VICTIMS = ('v001-engine', 'v001-node')


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def secondary_error(primary, secondary):
    if secondary is not primary:
        primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), secondary)[:8]


def fd_identity(fd):
    value = os.fstat(fd)
    return value.st_dev, value.st_ino, value.st_mode


def native_identity(value):
    return {k: v for k, v in value.items()
            if k not in ('terminal', 'exit_code', 'native_signing_state_after_stop')}


class FixedV001Lifecycle:
    """Initial eight only. Retained objects remain owned by S, including failures.

    continuity() checks eight live before stop, then six live and the two
    verified terminal victims after success. stop(deadline_ns) is single-use.
    After the coordinator appends restart records, retire this object rather
    than rebinding it; the full original eight records remain in its history.
    """
    def __init__(self, S, run, daemon_items):
        need(type(S) is types.ModuleType and S.CONTRACT.kind == 'publication', 'FIXED_STOP_RUNTIME')
        need(type(daemon_items) is list and len(daemon_items) == 8
             and len({id(item) for item in daemon_items}) == 8, 'FIXED_STOP_INITIAL_EIGHT')
        self.S, self.run, self.daemon_items = S, run, daemon_items
        self.items = tuple(daemon_items)
        self.plan_raw = S.encoded(S.PLAN)
        self.run_identity = (run, run.path, run.manifest_hash, S.encoded(run.manifest))
        self.bound = {}
        self.attempted = self.failed = self.complete = False
        self.terminal_labels = set()
        self.guard_value = None
        self.persisted_raw = S.encoded(run.processes())
        self.pending_save_raw = None
        for item in self.items:
            row, native = item['record'], item['native_record']
            label = row['label']
            need(label in LABELS and label not in self.bound, 'FIXED_STOP_DAEMON_LABELS')
            need(type(item['pidfd']) is int and item['pidfd'] >= 0, 'FIXED_STOP_PIDFD_REQUIRED')
            need(type(row['pid']) is int and type(row['start_ticks']) is int and row['start_ticks'] > 0
                 and row['pid'] == item['child'].pid and row['parent_pid'] == os.getpid()
                 and row['boot_id'] == S.PLAN['clock']['boot_id'], 'FIXED_STOP_RETAINED_IDENTITY')
            need(native['operator'] + '-' + native['kind'] == label
                 and native['pid'] == row['pid'] and native['start_ticks'] == str(row['start_ticks'])
                 and native['boot_id'] == row['boot_id'] and native.get('terminal') is None
                 and 'exit_code' not in native and 'native_signing_state_after_stop' not in native, 'FIXED_STOP_NATIVE_IDENTITY')
            self.bound[label] = (item, row, native, item['child'], item['pidfd'], fd_identity(item['pidfd']),
                S.encoded({k: row[k] for k in ('label','pid','start_ticks','parent_pid','boot_id','argv')}),
                S.encoded(native_identity(native)))
        need(set(self.bound) == LABELS, 'FIXED_STOP_DAEMON_LABELS')
        self.continuity()

    @property
    def expected_terminal_labels(self):
        return tuple(label for label in VICTIMS if label in self.terminal_labels)

    def _context(self):
        S, run = self.S, self.run
        need(not S.CLEANING and not S.AUXILIARY and S.RUN is run, 'FIXED_STOP_ACTIVE_RUN')
        need(S.encoded(S.PLAN) == self.plan_raw and S.clock() == S.PLAN['clock'], 'FIXED_STOP_CONTEXT_CHANGED')
        need(self.run_identity == (run, run.path, run.manifest_hash, S.encoded(run.manifest)), 'FIXED_STOP_RUN_CHANGED')
        need(str(run.path) == S.PLAN['input']['run'] and run.manifest_hash == S.PLAN['input']['manifest_sha256']
             and run.manifest['run_id'] == S.PLAN['input']['run_id'], 'FIXED_STOP_RUN_CONTEXT')
        need(len(self.daemon_items) == 8 and all(a is b for a,b in zip(self.daemon_items,self.items)),
             'FIXED_STOP_DAEMON_LIST_CHANGED')
        native_owned = [item for item in S.OWNED if item['record']['label'] in LABELS]
        need(len(native_owned) == 8 and all(sum(item is held for held in native_owned) == 1 for item in self.items),
             'FIXED_STOP_OWNED_CENSUS_CHANGED')
        S.remaining()

    def _identity(self, label):
        S = self.S
        item, row, native, child, fd, identity, record_raw, native_raw = self.bound[label]
        need(item['record'] is row and item['native_record'] is native and item['child'] is child
             and item['pidfd'] == fd and fd_identity(fd) == identity, 'FIXED_STOP_HANDLE_CHANGED')
        need(S.encoded({k: row[k] for k in ('label','pid','start_ticks','parent_pid','boot_id','argv')}) == record_raw
             and S.encoded(native_identity(native)) == native_raw, 'FIXED_STOP_RECORD_CHANGED')
        need(row['pid'] == child.pid and row['boot_id'] == S.PLAN['clock']['boot_id'], 'FIXED_STOP_PROCESS_CHANGED')
        if label == 'v001-engine' and self.guard_value is not None:
            need(S.encoded(native.get('native_signing_state_after_stop')) == self.guard_value,
                 'FIXED_STOP_GUARD_CHANGED')
        else:
            need('native_signing_state_after_stop' not in native, 'FIXED_STOP_UNEXPECTED_GUARD')
        return item

    def _live(self, label):
        S = self.S
        item = self._identity(label)
        need(item['record'].get('reaped') is False and item['child'].returncode is None
             and not S.exit_observed(item), 'FIXED_STOP_DAEMON_NOT_LIVE')
        actual = S.owned_identity(item, True)
        need(actual['pid'] == item['record']['pid'] and actual['start_ticks'] == item['record']['start_ticks']
             and actual['parent_pid'] == item['record']['parent_pid'], 'FIXED_STOP_KERNEL_IDENTITY')
        fields = dict(line.split(':',1) for line in S.mod('exec').small(f'/proc/self/fdinfo/{item["pidfd"]}',4096).decode().splitlines())
        need(fields.get('Pid','').strip() == str(actual['pid']), 'FIXED_STOP_PIDFD_IDENTITY')
        need(item['native_record'].get('terminal') is None and 'exit_code' not in item['native_record'],
             'FIXED_STOP_LIVE_TERMINAL_CHANGED')
        need(self.run.check_process(item['native_record']), 'FIXED_STOP_NATIVE_NOT_LIVE')

    def _terminal(self, label):
        item = self._identity(label)
        row = item['record']
        need(row.get('reaped') is True and type(row.get('exit_code')) is int and row['exit_code'] == 0
             and item['child'].returncode == 0 and row.get('identity_absent') is True
             and not Path('/proc',str(row['pid'])).exists(), 'FIXED_STOP_VICTIM_NOT_ORDINARY_TERMINAL')
        need(item['native_record'].get('terminal') == 'EXIT_OBSERVED'
             and type(item['native_record'].get('exit_code')) is int and item['native_record']['exit_code'] == 0,
             'FIXED_STOP_NATIVE_TERMINAL')

    def _survivors(self):
        self._context()
        for label in sorted(LABELS - set(VICTIMS)):
            self._live(label)

    def continuity(self):
        need(not self.failed, 'FIXED_STOP_POISONED')
        self._context()
        self.S.persisted_owned(self.run,self.daemon_items)
        need(self.S.encoded(self.run.processes()) == self.persisted_raw, 'FIXED_STOP_PERSISTED_CHANGED')
        for label in sorted(LABELS):
            self._terminal(label) if label in self.terminal_labels else self._live(label)
        self.S.check_logs()
        return {'expected_terminal_labels':list(self.expected_terminal_labels),
                'live_labels':sorted(LABELS-self.terminal_labels)}

    def _mirror(self):
        for label in VICTIMS:
            item = self._identity(label)
            if item['record'].get('reaped') is True:
                item['native_record'].update(terminal='EXIT_OBSERVED',exit_code=item['record']['exit_code'])

    def _save(self):
        self._survivors()
        rows = [item['native_record'] for item in self.items]
        candidate = self.S.encoded(rows)
        observed = self.S.encoded(self.run.processes())
        # A prior failed save may have atomically placed our exact candidate.
        # No foreign census, reordered row or appended history is overwritten.
        need(observed == self.persisted_raw or (self.pending_save_raw is not None
             and observed == self.pending_save_raw), 'FIXED_STOP_PERSISTED_CHANGED')
        self.pending_save_raw = candidate
        self.run.save_processes(rows)
        self.S.remaining()
        self.S.persisted_owned(self.run,self.daemon_items)
        self.persisted_raw = candidate
        self.pending_save_raw = None
        self._survivors()

    def stop(self, deadline_ns):
        S = self.S
        need(not self.attempted and not self.failed, 'FIXED_STOP_ONCE')
        need(type(deadline_ns) is int and S.now_ns() < deadline_ns <= S.PLAN['work_deadline_ns']
             and (S.CALL_DEADLINE_NS is None or deadline_ns <= S.CALL_DEADLINE_NS), 'FIXED_STOP_ABSOLUTE_DEADLINE')
        self.attempted = True
        try:
            with S.deadline_scope(deadline_ns):
                self.continuity()
                for label in VICTIMS:
                    self._survivors();self._live(label)
                    S.remaining()
                    S.send_signal(self.bound[label][0],signal.SIGTERM)
                    while True:
                        self._survivors();S.remaining()
                        item = self._identity(label)
                        if S.exit_observed(item):
                            break
                        # SIGTERM may complete after the nonblocking exit check.
                        # Keep the unreaped child's identity checks, allowing its
                        # expected zombie state until the next wait observation.
                        S.owned_identity(item)
                        time.sleep(min(.02,S.remaining(.02)))
                    code = S.reap(item,deadline_ns/10**9)
                    self._mirror()
                    need(type(code) is int and code == 0, 'FIXED_STOP_NONZERO_EXIT')
                    self.terminal_labels.add(label)
                    self._terminal(label);self._save()
                self._survivors()
                engine = self.bound['v001-engine'][2]
                try:
                    self.run.guard_stopped(engine)
                except BaseException as primary:
                    try:
                        if 'native_signing_state_after_stop' in engine:
                            self.guard_value = S.encoded(engine['native_signing_state_after_stop'])
                    except BaseException as secondary:
                        secondary_error(primary, secondary)
                    raise
                need('native_signing_state_after_stop' in engine, 'FIXED_STOP_GUARD_NOT_RETAINED')
                self.guard_value = S.encoded(engine['native_signing_state_after_stop'])
                S.remaining();self._save()
                self.continuity()
                observed = S.now_ns()
                need(observed < deadline_ns, 'FIXED_STOP_LATE')
                result = {'schema':'cec-fixed-v001-stop-result-v1','status':'PASS','deadline_ns':deadline_ns,
                    'observed_ns':observed,'terminal_labels':list(self.expected_terminal_labels),
                    'survivor_labels':sorted(LABELS-set(VICTIMS)),
                    'scope':'Exact initial retained v001 engine then node ordinary stop; collector phase and protocol outcome independently required.'}
            self.complete = True
            return result
        except BaseException as primary:
            self.failed = True
            # Mirror observed terminals even when S.reap's terminal-file write
            # failed. No handle is dropped, re-adopted, closed or signalled here.
            for operation in (self._mirror, self._save):
                try:
                    if S.now_ns() < deadline_ns:
                        with S.deadline_scope(deadline_ns): operation()
                except BaseException as secondary:
                    secondary_error(primary, secondary)
            raise
