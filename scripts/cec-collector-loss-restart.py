#!/usr/bin/env python3
"""Fixed v001 history-preserving restart and final eight-current-daemon stop.

Import-only publication experiment component. The previously stopped two
objects remain terminal in the ten-row history. They are never re-signalled,
re-guarded or re-adopted. All fallible launches retain handles in S.OWNED for
the coordinator's unconditional closeout. No process discovery is authority.
"""
from __future__ import annotations

import os
from pathlib import Path
import signal
import threading
import time

NS = 10**9
VICTIMS = ('v001-engine', 'v001-node')
LABELS = frozenset(f'v{i:03}-{kind}' for i in range(4) for kind in ('node','engine'))


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def fd_identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino, info.st_mode


class FixedV001Recovery:
    """One successful selected stop, one restart, then one full ordinary stop."""
    def __init__(self, S, run, lease, daemon_items, stopped):
        need(S.CONTRACT.kind == 'publication' and S.RUN is run and lease.path == run.path,
             'FIXED_RECOVERY_RUNTIME')
        need(stopped.S is S and stopped.run is run and stopped.daemon_items is daemon_items
             and stopped.complete and not stopped.failed and stopped.expected_terminal_labels == VICTIMS,
             'FIXED_RECOVERY_COMPLETED_STOP_REQUIRED')
        stopped.continuity()
        self.S,self.run,self.lease,self.items = S,run,lease,daemon_items
        self.original = tuple(daemon_items)
        need(len(self.original) == 8, 'FIXED_RECOVERY_INITIAL_HISTORY')
        self.pid,self.thread = os.getpid(),threading.get_ident()
        self.plan = S.encoded(S.PLAN)
        self.manifest = (run.path,run.manifest_hash,S.encoded(run.manifest))
        self.persisted = S.encoded(run.processes())
        self.bound = [self.bind(i) for i in self.original]
        self.retired = tuple(i for i in self.original if i['record']['label'] in VICTIMS)
        self.retired_raw = [S.encoded(i['native_record']) for i in self.retired]
        self.current = [i for i in self.original if i not in self.retired]
        self.failed,self.state = False,'STOPPED_V001'
        self.continuity()

    def bind(self, item):
        S = self.S
        row,native = item['record'],item['native_record']
        need(row['label'] == native['operator']+'-'+native['kind'] and row['label'] in LABELS
             and row['pid'] == item['child'].pid == native['pid']
             and str(row['start_ticks']) == native['start_ticks']
             and row['boot_id'] == native['boot_id'] == S.PLAN['clock']['boot_id']
             and row['parent_pid'] == os.getpid(), 'FIXED_RECOVERY_BIND_IDENTITY')
        raw = S.encoded({k:v for k,v in native.items()
                        if k not in ('terminal','exit_code','native_signing_state_after_stop')})
        return (item,row,native,item['child'],item['pidfd'],fd_identity(item['pidfd']),raw)

    def context(self):
        S = self.S
        need(not self.failed and not S.CLEANING and not S.AUXILIARY
             and self.pid == os.getpid() and self.thread == threading.get_ident()
             and S.RUN is self.run and S.CONTRACT.kind == 'publication'
             and S.encoded(S.PLAN) == self.plan and S.clock() == S.PLAN['clock']
             and self.manifest == (self.run.path,self.run.manifest_hash,S.encoded(self.run.manifest)),
             'FIXED_RECOVERY_CONTEXT')
        self.lease.assert_held(self.run)
        need(len(self.items) == len(self.bound)
             and all(item is row[0] for item,row in zip(self.items,self.bound)), 'FIXED_RECOVERY_CENSUS')
        actual = [i for i in S.OWNED if i['record']['label'] in LABELS]
        need(len(actual) == len(self.items) and all(a is b for a,b in zip(actual,self.items)),
             'FIXED_RECOVERY_OWNED_CENSUS')
        for item,row,native,child,pidfd,fdid,raw in self.bound:
            need(item['record'] is row and item['native_record'] is native and item['child'] is child
                 and item['pidfd'] == pidfd and fd_identity(pidfd) == fdid
                 and row['pid'] == native['pid'] == child.pid and str(row['start_ticks']) == native['start_ticks']
                 and row['boot_id'] == native['boot_id'] == S.PLAN['clock']['boot_id']
                 and row['parent_pid'] == os.getpid()
                 and S.encoded({k:v for k,v in native.items()
                    if k not in ('terminal','exit_code','native_signing_state_after_stop')}) == raw,
                 'FIXED_RECOVERY_HANDLE_CHANGED')
        for item,raw in zip(self.retired,self.retired_raw):
            row = item['record']
            need(S.encoded(item['native_record']) == raw and row.get('reaped') is True
                 and row.get('identity_absent') is True and row.get('exit_code') == 0
                 and item['child'].returncode == 0 and not Path(f'/proc/{row["pid"]}').exists(),
                 'FIXED_RECOVERY_RETIRED_HISTORY_CHANGED')
        S.remaining()

    def live(self, items):
        for item in items:
            self.S.owned_identity(item,True)
            need(item['native_record'].get('terminal') is None
                 and self.run.check_process(item['native_record']), 'FIXED_RECOVERY_CURRENT_NOT_LIVE')

    def continuity(self):
        self.context()
        self.S.persisted_owned(self.run,self.items)
        need(self.S.encoded(self.run.processes()) == self.persisted, 'FIXED_RECOVERY_DISK_CHANGED')
        self.live(self.current)
        self.S.check_logs()
        return {'history_entries':len(self.items),'live_labels':[i['record']['label'] for i in self.current],
                'retired_labels':list(VICTIMS)}

    def save(self):
        need(self.S.encoded(self.run.processes()) == self.persisted, 'FIXED_RECOVERY_DISK_CHANGED')
        candidate = self.S.encoded([i['native_record'] for i in self.items])
        self.run.save_processes([i['native_record'] for i in self.items])
        self.S.persisted_owned(self.run,self.items)
        need(self.S.encoded(self.run.processes()) == candidate, 'FIXED_RECOVERY_SAVE_READBACK')
        self.persisted = candidate
        self.S.remaining()

    def deadline(self, until):
        need(type(until) is int and self.S.now_ns() < until <= self.S.PLAN['work_deadline_ns']
             and (self.S.CALL_DEADLINE_NS is None or until <= self.S.CALL_DEADLINE_NS),
             'FIXED_RECOVERY_ABSOLUTE_DEADLINE')

    def restart(self, net_fd, user_fd, until):
        S = self.S
        try:
            self.deadline(until)
            with S.deadline_scope(until):
                need(self.state == 'STOPPED_V001', 'FIXED_RECOVERY_RESTART_ONCE')
                self.continuity()
                self.state = 'RESTARTING'
                operator = next(r for r in self.run.manifest['validators'] if r['operator_id'] == 'v001')
                old = next(i['native_record'] for i in self.retired if i['native_record']['kind'] == 'engine')
                stopped_state = old['native_signing_state_after_stop']
                need(type(stopped_state.get('height')) is int and stopped_state['height'] > 0,
                     'FIXED_RECOVERY_RETAINED_SIGNED_HISTORY')
                for kind in ('node','engine'):
                    self.continuity()
                    # Exact stopped signing state and private journal were
                    # retained. Neither launch may silently provision history.
                    state = self.run.native_preflight(operator)
                    need(state == stopped_state, 'FIXED_RECOVERY_STOPPED_HISTORY_CHANGED')
                    argv = self.run.launch_arguments(operator,kind)
                    if kind == 'engine':
                        self.run.save_native_guard(operator,state,True,'before_owned_collector_restart')
                    S.remaining()
                    item = S.start_exec('v001-'+kind,net_fd,user_fd,argv,
                        S.PLAN['input']['binary_sha256']['node' if kind == 'node' else 'engine_guard'],
                        workers=self.run.manifest['resources']['node_proof_threads' if kind == 'node' else 'engine_workers'],
                        daemon_logs=True)
                    record = {'operator':'v001','kind':kind,'pid':item['child'].pid,
                        'start_ticks':str(item['record']['start_ticks']),'boot_id':S.PLAN['clock']['boot_id'],
                        'executable':argv[0],'argv':argv,
                        'log':str(Path(item['stdout'].name).relative_to(self.run.path)),
                        'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'terminal':None}
                    if kind == 'engine':
                        record['native_signing_state_before'] = state
                    item['native_record'] = record
                    self.items.append(item)
                    self.bound.append(self.bind(item))
                    self.current.append(item)
                    self.save()
                    self.continuity()
                need(len(self.items) == 10 and len(self.current) == 8
                     and {i['record']['label'] for i in self.current} == LABELS, 'FIXED_RECOVERY_TEN_HISTORY_EIGHT_CURRENT')
                self.state = 'RESTARTED'
                return {'schema':'cec-fixed-v001-restart-v1','status':'PASS','observed_ns':S.now_ns(),
                        'deadline_ns':until,'history_entries':10,'retired_history_unchanged':True,
                        'retained_signed_history_checked':True,'scope':'Owned restart only; replay and wallet outcome independently required.'}
        except BaseException:
            self.failed = True
            raise

    def stop_all(self, until):
        S = self.S
        try:
            self.deadline(until)
            with S.deadline_scope(until):
                need(self.state == 'RESTARTED', 'FIXED_RECOVERY_FINAL_STOP_ONCE')
                self.continuity()
                self.state = 'STOPPING'
                current = tuple(self.current)
                for kind in ('engine','node'):
                    group = [i for i in current if i['native_record']['kind'] == kind]
                    need(len(group) == 4, 'FIXED_RECOVERY_FINAL_FOUR')
                    for index,item in enumerate(group):
                        self.context()
                        self.live(group[index:] + [i for i in self.current if i not in group])
                        S.send_signal(item,signal.SIGTERM)
                    for item in group:
                        self.context()
                        need(S.reap(item,until/NS) == 0 and item['record']['identity_absent'] is True,
                             'FIXED_RECOVERY_FINAL_ORDINARY_EXIT')
                        item['native_record'].update(terminal='EXIT_OBSERVED',exit_code=0)
                        self.current.remove(item)
                    self.save()
                for item in current:
                    if item['native_record']['kind'] == 'engine':
                        self.run.guard_stopped(item['native_record'])
                        need('native_signing_state_after_stop' in item['native_record'],
                             'FIXED_RECOVERY_FINAL_GUARD_REQUIRED')
                self.save()
                self.continuity()
                need(not self.current and all(i['record'].get('reaped') and i['record'].get('identity_absent')
                     and i['record'].get('exit_code') == 0 for i in self.items), 'FIXED_RECOVERY_FINAL_TEN_TERMINAL')
                self.state = 'COMPLETE'
                return {'schema':'cec-fixed-collector-final-stop-v1','status':'PASS','observed_ns':S.now_ns(),
                    'deadline_ns':until,'history_entries':10,'ordinary_zero_exit':True,
                    'retired_history_unchanged':True}
        except BaseException:
            self.failed = True
            raise
