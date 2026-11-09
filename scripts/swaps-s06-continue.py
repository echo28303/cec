#!/usr/bin/env python3
"""Selected one-use observation/continuation of the original S06 r2 Fund."""
from __future__ import annotations
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import time

C = Path(__file__).resolve().parents[1]
ROOT = C/'.local/CEC-SWAPS/S06/r2'
ORIGINAL_SOURCE = '9b0d6cd4e9992d394e6e3080368db381fe25ddf5'
COMMAND = 'de259c8421f1ea41feddafe090b15b10'
NATIVE = '718285151cf028810dd183d3a902c6e6b16eb19473c45f4e13b106aa15c792e4'
TRADE = '4e3f995c08caa0f9d3bec4cf0a37aaf0c3fb55a5f0c165218f826373f65fd861'
CONTROLLER_END = 492176680851346
FUND_END = 485497690678974
OLD_FINANCIAL = '3e00000000000000a374fbe4d2a4d15c2ac38f7effa26774cc5b8d09cf696b12372370e72f7d0fc5'
OLD_ROOT = '19088a5098b5f8e1065887b307b4eced101a2f6e03f315d1584ffeb08566f60f'
SCRIPT = 'scripts/swaps-s06-continue.py'
DELTA = {SCRIPT,'crates/cec-wallet/src/swaps_s06_native.rs',
    'crates/cec-wallet/src/nam_payments_native.rs','crates/cec-wallet/src/pndr_owner_runtime.rs',
    'crates/cec-wallet/src/pndr_owner_backend.rs','crates/cec-wallet/src/swap_claim_continuation.rs'}
COLLECTION_DELTA = DELTA | {'crates/cec-node/src/runtime.rs'}
RETAINED = {'runtime.json','artifact-bindings.json','native/manifest.json','native/engine-genesis.json',
    'native/pndr-local-authorization.json','controller-parent.json','reviewed-plan.json','clock-origin.json',
    'trade.json','original-note-selection.json','setup-result.json','contacts-result.json','provider-plan',
    'evm/deployment.json','evm/fixture-config.json','evm/anvil-state.json','evm/keys.json',
    'w/r/swap-external-selection.json','w/q/swap-external-selection.json',
    'requests/native-fund.json','requests/native-fund.retained','requests/terms.json',
    'results/approve-carol.json','results/approve-bob.json',
    f'w/r/client/{COMMAND}.request.json',f'w/r/client/{COMMAND}.receipt.json',
    'captures/s06-command-native-fund/process.json','captures/s06-command-native-fund/wait.json',
    'captures/s06-command-native-fund/stdout','captures/s06-command-native-fund/stderr',
    'captures/s06-command-native-fund/native-ready-parent.json','cleanup-1794189699895057303.json',
    'fee-assemble-0-input.json','fee-assemble-0-output.json','fee-assemble-1-input.json','fee-assemble-1-output.json'}
RETAINED |= {f'fee-control-v00{n}-{kind}-0.json' for n in range(4) for kind in ('seal','install','release')}
QUERY = {'results/native-fund-original-query.json','results/native-fund-original-query-financial.json',
    'results/native-fund-original-query-started.json','s06-native-fund-original-query-attempt-1-actor.json',
    'continuation-original-fund-query-result.json','continuation-original-fund-query.json',
    'continuation-original-fund-query-started.json'}
QUERY_CORRECTION = {'continuation-original-fund-query.json',
    'continuation-original-fund-query-started.json',
    'continuation-query-original-handover-observation.json',
    'captures/s06-native-stop-02/lifecycle.json'}
QUERY |= QUERY_CORRECTION | {'continuation-original-fund-query-startup-correction.json',
    'continuation-original-fund-query-startup-correction-started.json',
    'continuation-query-startup-corrected-original-handover-observation.json'}
PRIOR_FAILURE = dict(config='s06-native-fund-original-query-config.json',
    process='captures/s06-query-original-fund/process.json',wait='captures/s06-query-original-fund/wait.json',
    started='results/native-fund-original-query-started.json',stderr='captures/s06-query-original-fund/stderr',
    native_stop='captures/s06-native-stop-03/lifecycle.json',cleanup='cleanup-1794191181159196281.json')
SOCKET_CORRECTION = QUERY_CORRECTION | set(PRIOR_FAILURE.values()) | {
    'continuation-original-fund-query-startup-correction.json',
    'continuation-original-fund-query-startup-correction-started.json',
    'continuation-query-startup-corrected-original-handover-observation.json',
    'cleanup-1794190782519909436.json','original-fund-stale-socket.json',
    'original-fund-stale-control-socket.json'}
QUERY |= SOCKET_CORRECTION | {'results/native-fund-original-query-attempt-1-started.json',
    'continuation-original-fund-query-socket-correction.json',
    'continuation-original-fund-query-socket-correction-started.json',
    'continuation-query-socket-corrected-original-handover-observation.json'}
POST_ADMISSION = QUERY | {'w/r/swap-fund-continuation.json','w/r/swap-fund-continuation.used',
    'continuation-original-fund.json','continuation-original-fund-started.json',
    's06-native-fund-continue-config.json','s06-native-fund-continue-actor.json',
    'results/native-fund-continue-financial.json','cleanup-1794192925955194623.json',
    'captures/s06-command-native-fund-continue/process.json',
    'captures/s06-command-native-fund-continue/wait.json',
    'captures/s06-command-native-fund-continue/stderr',
    'captures/s06-native-stop-05/lifecycle.json',
    'continuation-handover-use-native-fund-continue.json',
    'continuation-handover-after-native-fund-continue.json',
    'fee-assemble-2-input.json','fee-assemble-2-output.json',
    'fee-assemble-3-input.json','fee-assemble-3-output.json'}


def need(value,code):
    if not value: raise RuntimeError(code)


def read(path): return json.loads(Path(path).read_bytes())


def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def module(name,path):
    spec = importlib.util.spec_from_loader(name,importlib.machinery.SourceFileLoader(name,str(path)))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def select(args):
    collection = args.action == 'continue-after-admission'
    post_admission = args.action == 'query-after-admission'
    socket_correction = args.action == 'query' and args.supplement == ROOT/'continuation-original-fund-query-socket-correction.json'
    correction = args.action == 'query' and args.supplement == ROOT/'continuation-original-fund-query-startup-correction.json'
    expected = ROOT/('continuation-original-fund-collection.json' if collection else 'continuation-original-fund-post-admission-query.json' if post_admission else 'continuation-original-fund-query-socket-correction.json' if socket_correction else 'continuation-original-fund-query-startup-correction.json' if correction else 'continuation-original-fund-query.json' if args.action == 'query' else 'continuation-original-fund.json')
    need(args.root == ROOT and not ROOT.is_symlink() and args.supplement == expected
         and expected.is_file() and not expected.is_symlink() and sha(expected) == args.supplement_sha256,
         'S06_CONTINUATION_EXACT_SUPPLEMENT')
    value = read(expected)
    schema = 'cec-swaps-s06-original-fund-collection-controller-v1' if collection else 'cec-swaps-s06-original-fund-post-admission-query-controller-v1' if post_admission else 'cec-swaps-s06-original-fund-query-socket-correction-v1' if socket_correction else 'cec-swaps-s06-original-fund-query-startup-correction-v1' if correction else 'cec-swaps-s06-original-fund-query-controller-v1' if args.action == 'query' else 'cec-swaps-s06-original-fund-controller-v1'
    need(value.get('schema') == schema and value.get('root') == str(ROOT)
         and value.get('owner_build_id') == args.owner_build,'S06_CONTINUATION_SCHEMA')
    delta = value['source_delta']
    need(set(delta) == (COLLECTION_DELTA if collection else DELTA),'S06_CONTINUATION_EXACT_SOURCE_SCOPE')
    for name,row in delta.items():
        need(set(row) == {'before_sha256','after_sha256'} and sha(C/name) == row['after_sha256'],
             'S06_CONTINUATION_SOURCE_AFTER')
        if name == SCRIPT:
            old = subprocess.check_output(['git','ls-tree','-z',ORIGINAL_SOURCE,'--',name],cwd=C,timeout=15)
            need(old == b'' and row['before_sha256'] is None,'S06_CONTINUATION_NEW_CONTROLLER_ONLY')
        else:
            old = subprocess.check_output(['git','show',ORIGINAL_SOURCE+':'+name],cwd=C,timeout=15)
            need(hashlib.sha256(old).hexdigest() == row['before_sha256'],'S06_CONTINUATION_SOURCE_BEFORE')
    required = RETAINED | (QUERY|{'w/r/swap-fund-continuation.json'} if args.action == 'continue' else set())
    if post_admission: required |= POST_ADMISSION
    if collection:
        required |= POST_ADMISSION | {
            'w/r/swap-fund-collection-continuation.json',
            'results/native-fund-post-admission-query.json',
            'results/native-fund-post-admission-query-financial.json',
            's06-native-fund-post-admission-query-actor.json',
            'continuation-original-fund-post-admission-query.json',
            'continuation-original-fund-post-admission-query-started.json',
            'continuation-original-fund-post-admission-query-result.json',
            'cleanup-1794194060075972206.json'}
        need(value.get('node_events_directory') == str(ROOT/'native/evidence/fund-collection-events')
             and value.get('original_consumed_handovers') == 2
             and value.get('remaining_selected_handovers') == 3
             and not (ROOT/'w/r/swap-fund-collection-continuation.used').exists(),
             'S06_COLLECTION_EXACT_UNUSED_SELECTION')
    files = value['retained_files']
    need(required <= set(files),'S06_CONTINUATION_COMPLETE_RETAINED_BINDINGS')
    if post_admission:
        need(value.get('observation_seconds') == 600
             and value.get('node_events_directory') == str(ROOT/'native/evidence/fund-post-admission-query-events')
             and not any((ROOT/name).exists() for name in (
                 'continuation-original-fund-post-admission-query-started.json',
                 'results/native-fund-post-admission-query.json')),'S06_POST_ADMISSION_QUERY_ONCE')
        actor = read(ROOT/'s06-native-fund-continue-actor.json')
        need(actor['outcome'] == 'stopped' and actor['terminal_error'] is None
             and actor['proof_jobs_started'] == actor['worker_failures'] == 0
             and actor['network_jobs_started'] == 2,'S06_POST_ADMISSION_PRIOR_ACTOR')
        before = read(ROOT/'results/native-fund-original-query-financial.json')
        after = read(ROOT/'results/native-fund-continue-financial.json')
        need(all(before[k] == after[k] for k in ('transaction','candidate_sha256','proof_sha256','frames','inputs','locks'))
             and after['native_observation']['status'] == 'PENDING_UNKNOWN'
             and after['native_observation']['last_error'] == 'UNAVAILABLE'
             and (ROOT/'w/r/swap-fund-continuation.used').read_text() == sha(ROOT/'w/r/swap-fund-continuation.json'),
             'S06_POST_ADMISSION_ORIGINAL_UNCERTAINTY')
        rows = read(ROOT/'continuation-handover-after-native-fund-continue.json')['statuses']
        need(len(rows) == 4 and all(r['consensus_ready'] and r['financial_ready'] and not r['sealed']
             and r['financial_authority_hex'] == r['effective_authority_hex'] == rows[0]['financial_authority_hex']
             and r['installed_root_hex'] == rows[0]['installed_root_hex'] for r in rows),
             'S06_POST_ADMISSION_COMPLETED_HANDOVER')
        cleanup = read(ROOT/'cleanup-1794192925955194623.json')
        need(cleanup['native_stop_complete'] and not cleanup['success']
             and cleanup['cleanup_overrun_seconds'] == 0,'S06_POST_ADMISSION_GUARDED_STOP')
    if socket_correction:
        need(value.get('observation_seconds') == 600 and SOCKET_CORRECTION <= set(files),
             'S06_QUERY_EXACT_SOCKET_CORRECTION_ALLOWANCE')
        old = read(ROOT/'results/native-fund-original-query-started.json')
        wait = read(ROOT/'captures/s06-query-original-fund/wait.json')
        need(sha(ROOT/'results/native-fund-original-query-started.json')
             == '9b5af1a5a9ab99671791503bc38f892f0c92e578ee449fbbde2a2463d8830dbf'
             and old['command_id'] == COMMAND and old['owner'] == 2
             and wait['actual_exit'] == 101 and not wait['timed_out']
             and 'SWAPS_S06_PHASE_FAIL class=ACTOR_START' in (ROOT/'captures/s06-query-original-fund/stderr').read_text()
             and not any((ROOT/name).exists() for name in ('s06-native-fund-original-query-actor.json',
                 'results/native-fund-original-query.json','results/native-fund-original-query-financial.json')),
             'S06_QUERY_EXACT_PRE_ACTOR_SOCKET_FAILURE')
        for name in ('continuation-original-fund-query-started.json','continuation-original-fund-query-startup-correction-started.json'):
            old = read(ROOT/name)
            need(old['action'] == 'query' and old['original_controller_deadline_ns'] == CONTROLLER_END
                 and old['original_fund_deadline_ns'] == FUND_END and old['work_deadline_ns'] == 480527813595277,
                 'S06_QUERY_OLD_ALLOWANCE_PRESERVED')
        stop = read(ROOT/'captures/s06-native-stop-03/lifecycle.json')
        cleanup = read(ROOT/'cleanup-1794191181159196281.json')
        need(stop['success'] and stop['result']['status'] == 'STOPPED' and stop['result']['history_preserved']
             and cleanup['native_stop_complete'] and not cleanup['success']
             and cleanup['cleanup_overrun_seconds'] == 0,'S06_QUERY_SOCKET_FAILURE_GUARDED_STOP')
    if correction:
        need(QUERY_CORRECTION <= set(files) and not (ROOT/'results/native-fund-original-query-started.json').exists(),
             'S06_QUERY_STARTUP_FAILED_BEFORE_OWNER')
        old = read(ROOT/'continuation-original-fund-query-started.json')
        need(old['action'] == 'query' and old['original_controller_deadline_ns'] == CONTROLLER_END
             and old['original_fund_deadline_ns'] == FUND_END
             and time.monotonic_ns() < old['work_deadline_ns'], 'S06_QUERY_ORIGINAL_ALLOWANCE')
        rows = read(ROOT/'continuation-query-original-handover-observation.json')['statuses']
        need(len(rows) == 4 and all(r['financial_authority_hex'] == OLD_FINANCIAL
             and r['installed_root_hex'] == OLD_ROOT and not r['sealed']
             and r['pending_transition_id_hex'] is None and r['pending_transition_b64'] is None for r in rows)
             and not all(r['consensus_ready'] for r in rows), 'S06_QUERY_TRANSIENT_STARTUP_OBSERVATION')
        stop = read(ROOT/'captures/s06-native-stop-02/lifecycle.json')
        need(stop['success'] and stop['result']['status'] == 'STOPPED'
             and stop['result']['history_preserved'], 'S06_QUERY_STARTUP_GUARDED_STOP')
    for name,digest in files.items():
        path = ROOT/name
        need(isinstance(name,str) and not Path(name).is_absolute() and '..' not in Path(name).parts
             and path.is_file() and not path.is_symlink() and path.resolve() == path
             and sha(path) == digest,'S06_CONTINUATION_RETAINED_BYTES')
    bindings = read(ROOT/'artifact-bindings.json')
    original = bindings['provenance']
    need(original['source_head'] == ORIGINAL_SOURCE,'S06_CONTINUATION_ORIGINAL_SOURCE')
    for name,row in original['source_files'].items():
        need(name not in DELTA and sha(C/name) == row['sha256'],'S06_CONTINUATION_FROZEN_LAUNCHERS')
    for name,digest in original['cargo_locks'].items():
        need(sha(C/name) == digest,'S06_CONTINUATION_FROZEN_LOCKS')
    parent = read(ROOT/'controller-parent.json')
    ready = read(ROOT/'captures/s06-command-native-fund/native-ready-parent.json')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    need(parent['schema'] == 'cec-swaps-s06-parent-v1' and parent['boot_id'] == boot
         and parent['deadline_monotonic_ns'] == CONTROLLER_END and parent['budget_seconds'] == 14400
         and parent['cleanup_reserve_seconds'] == 480
         and ready['boot_id'] == boot and ready['deadline_monotonic_ns'] == FUND_END,
         'S06_CONTINUATION_ORIGINAL_PARENTS')
    need(time.monotonic_ns() < min(FUND_END,CONTROLLER_END-480*10**9),'S06_CONTINUATION_PARENT_EXPIRED')
    request = read(ROOT/'requests/native-fund.json')
    need(request['owner'] == 2 and request['operation']['op'] == 'fund'
         and request['operation']['command_id'] == COMMAND
         and (ROOT/'requests/native-fund.retained').read_text() == COMMAND,'S06_CONTINUATION_ORIGINAL_FUND')
    need(not (ROOT/'journey-completion.json').exists(),'S06_CONTINUATION_ALREADY_FINISHED')
    if args.action in ('continue','continue-after-admission'):
        timing = read(ROOT/'trade.json')['terms']['timing']
        need(int(time.time()) < min(timing['quote_expiry'],timing['last_new_exposure']),
             'S06_CONTINUATION_ORIGINAL_TERMS_NO_NEW_FUNDING_EXPIRED')
        if collection:
            # Measured startup, one release window and the original Fund plus
            # external-funding preparation must fit before either old parent.
            need(min((FUND_END-time.monotonic_ns())/1e9,
                     min(timing['quote_expiry'],timing['last_new_exposure'])-time.time()) > 600,
                 'S06_COLLECTION_REMAINING_STARTUP_AND_FUNDING_BUDGET')
    return value


def journey_class(original):
    base = original.base

    class Continued(original.Journey):
        def __init__(self,args,selected):
            self.action,self.selection,self.supplement_sha256 = args.action,selected,args.supplement_sha256
            self.collection = args.action == 'continue-after-admission'
            self.plan = original.policy(ROOT/'reviewed-plan.json')
            runtime = read(ROOT/'runtime.json')
            artifacts = original.module('s06_continuation_artifacts',C/'scripts/cec_artifacts.py')
            store = artifacts.Store(create=False)
            _,runtime_build = base.validated_build_selection(store,runtime['runtime_build'])
            _,workers = base.validated_build_selection(store,runtime['worker_build'])
            _,owner = base.validated_build_selection(store,args.owner_build)
            need(set(runtime_build['roles']) == original.RUNTIME and set(workers['roles']) == original.WORKERS
                 and runtime_build['provenance'] == workers['provenance'] == read(ROOT/'artifact-bindings.json')['provenance'],
                 'S06_CONTINUATION_ORIGINAL_ARTIFACTS')
            need(set(owner['roles']) == {'wallet_test'}
                 and owner['provenance'].get('original_runtime_sha256') == sha(ROOT/'runtime.json')
                 and owner['provenance'].get('native_manifest_sha256') == sha(ROOT/'native/manifest.json')
                 and owner['provenance'].get('source_delta') == selected['source_delta'],'S06_CONTINUATION_SELECTED_OWNER')
            expected = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
            expected['helper'] = dict(path=str(store.object(runtime_build['roles']['helper']['sha256'])),sha256_hex=runtime_build['roles']['helper']['sha256'])
            need(runtime['roles'] == expected,'S06_CONTINUATION_ORIGINAL_WORKERS')
            base.Journey.__init__(self,owner_build=args.owner_build)
            if self.collection:
                _,node_build = base.validated_build_selection(store,selected['node_build_id'])
                need(set(node_build['roles']) == {'node'}
                     and node_build['provenance'] == owner['provenance']
                     and not self.run._runtime_binaries
                     and self.run.runtime_selection is None,'S06_COLLECTION_COMPATIBLE_NODE_BUILD')
                row = node_build['roles']['node']
                path = ROOT/'native/bin'/('cec-node-s06-warm-'+row['sha256'])
                need(selected['node'] == dict(path=str(path),sha256=row['sha256'],bytes=row['bytes'])
                     and selected['original_node_sha256'] == self.run.manifest['binaries']['node']['sha256'],
                     'S06_COLLECTION_EXPLICIT_NODE_ROLE')
                if not path.exists(): store.materialize(row['sha256'],path,row['bytes'])
                need(path.resolve(strict=True) == path and path.is_file()
                     and path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o222 == 0
                     and path.stat().st_size == row['bytes'] and sha(path) == row['sha256'],
                     'S06_COLLECTION_IMMUTABLE_NODE')
                # The existing managed role override preserves the original
                # manifest, executable and signing state. All four launches
                # use this explicitly selected immutable object.
                self.run._runtime_binaries['node'] = selected['node']
            self.total_deadline_ns = CONTROLLER_END
            end = min(CONTROLLER_END-480*10**9,FUND_END)
            self.query_correction = selected['schema'] == 'cec-swaps-s06-original-fund-query-startup-correction-v1'
            self.query_socket_correction = selected['schema'] == 'cec-swaps-s06-original-fund-query-socket-correction-v1'
            self.query_post_admission = args.action == 'query-after-admission'
            self.observation_started_ns = time.monotonic_ns()
            if args.action not in ('continue','continue-after-admission'):
                end = min(end,self.observation_started_ns+600*10**9 if self.query_socket_correction or self.query_post_admission else
                          read(ROOT/'continuation-original-fund-query-started.json')['work_deadline_ns']
                          if self.query_correction else time.monotonic_ns()+900*10**9)
            self.capture.deadline_ns = self.recovery_deadline_ns = end
            self.active_indices = [0,1,2,3]
            self.owner_build = args.owner_build
            self.owner_pin = self.roles['wallet_test']
            self.release_label = None

        def statuses(self):
            return [self.fee_control(node,'status') for node in self.run.manifest['validators']]

        def clean_statuses(self,rows):
            return len(rows) == 4 and all(r['consensus_ready'] and not r['sealed']
                and r['pending_transition_id_hex'] is None and r['pending_transition_b64'] is None
                and not r.get('halted',False) for r in rows)

        def reconcile_old_handover(self):
            rows = self.until(self.statuses,lambda rows:self.clean_statuses(rows),
                              'S06_CONTINUATION_ALL_CONSENSUS_READY',seconds=120)
            label = self.action+'-socket-corrected' if self.query_socket_correction else self.action+'-startup-corrected' if self.query_correction else self.action
            base.save(ROOT/f'continuation-{label}-original-handover-observation.json',dict(statuses=rows))
            expected = read(ROOT/'continuation-handover-after-native-fund-continue.json')['statuses'][0] if self.query_post_admission or self.collection else dict(financial_authority_hex=OLD_FINANCIAL,installed_root_hex=OLD_ROOT)
            need(self.clean_statuses(rows) and all(r['financial_authority_hex'] == expected['financial_authority_hex']
                 and r['installed_root_hex'] == expected['installed_root_hex'] for r in rows),'S06_CONTINUATION_ORIGINAL_HANDOVER_RECONCILED')

        def financial_ready(self,deadline):
            controller,recovery = self.capture.deadline_ns,self.recovery_deadline_ns
            self.capture.deadline_ns = self.recovery_deadline_ns = min(controller,int(deadline*10**9))
            try:
                rows = self.until(self.statuses,lambda rows:self.clean_statuses(rows),
                                  'S06_CONTINUATION_CLEAN_BEFORE_HANDOVER',seconds=120)
                if all(r['financial_ready'] for r in rows): return
                labels = ('native-fund-collection-continue','native-claim','native-onward') if self.collection else ('native-fund-continue','native-claim','native-onward')
                need(self.release_label in labels,
                     'S06_CONTINUATION_SELECTED_RELEASE_ONLY')
                uses = list(ROOT.glob('continuation-handover-use-*.json'))
                marker = ROOT/f'continuation-handover-use-{self.release_label}.json'
                need(len(uses) < (4 if self.collection else 3) and not marker.exists(),
                     'S06_CONTINUATION_THREE_NEW_HANDOVERS_NO_RETRY')
                if self.collection:
                    need(all(p.name in {f'continuation-handover-use-{label}.json' for label in
                         ('native-fund-continue',*labels)} for p in uses),
                         'S06_COLLECTION_PRESERVED_HANDOVER_LEDGER')
                baseline = {r['effective_authority_hex'] for r in rows}
                need(len(baseline) == 1,'S06_CONTINUATION_COMMON_AUTHORITY')
                def observe():
                    values = self.statuses()
                    return values if self.clean_statuses(values) else []
                rows = self.until(observe,lambda values:len(values) == 4
                    and len({r['effective_authority_hex'] for r in values}) == 1
                    and values[0]['effective_authority_hex'] not in baseline,
                    'S06_CONTINUATION_NEW_COMMON_AUTHORITY_WINDOW',seconds=90)
                window = rows[0]['effective_authority_hex']
                self.fee_height = max(1,self.height()-1)
                self.history(self.fee_height+1)
                before = self.statuses()
                need(self.clean_statuses(before) and all(r['effective_authority_hex'] == window for r in before),
                     'S06_CONTINUATION_WINDOW_STILL_CURRENT')
                base.save(marker,dict(schema='cec-swaps-s06-continuation-handover-use-v1',label=self.release_label,
                    supplement_sha256=self.supplement_sha256,original_consumed_handovers=1,new_ordinal=len(uses)+1,
                    effective_authority_hex=window,observed_monotonic_ns=time.monotonic_ns()))
                try:
                    self.fee_ready()
                finally:
                    after = self.statuses()
                    base.save(ROOT/f'continuation-handover-after-{self.release_label}.json',dict(statuses=after))
                need(self.clean_statuses(after) and all(r['financial_ready'] for r in after),
                     'S06_CONTINUATION_HANDOVER_READY')
            finally:
                self.capture.deadline_ns,self.recovery_deadline_ns = controller,recovery

        def step(self,name,height=None,release=False,completed_without_ready=False,**extra):
            previous = self.release_label
            if release:
                self.release_label = read(extra['CEC_SWAPS_S06_REQUEST'])['label']
            try:
                return super().step(name,height,release,completed_without_ready,**extra)
            finally:
                self.release_label = previous

        def run_original(self):
            stem = 'continuation-original-fund-collection' if self.collection else 'continuation-original-fund-post-admission-query' if self.query_post_admission else 'continuation-original-fund-query-socket-correction' if self.query_socket_correction else 'continuation-original-fund-query-startup-correction' if self.query_correction else 'continuation-original-fund-query' if self.action == 'query' else 'continuation-original-fund'
            marker = ROOT/f'{stem}-started.json'
            need(not marker.exists(),'S06_CONTINUATION_ONE_USE')
            # Current compiled profile/genesis check is offline, before services.
            original.phase(self.capture,self.roles,'validate-profile')
            need(not any(self.run.check_process(row) for row in self.run.processes()),'S06_CONTINUATION_SERVICES_STOPPED')
            if self.action == 'continue': self.check_query()
            if self.collection: self.check_post_query()
            base.save(marker,dict(schema='cec-swaps-s06-original-fund-post-admission-query-started-v1' if self.query_post_admission else 'cec-swaps-s06-original-fund-controller-started-v1',action='query' if self.query_post_admission else self.action,command_id=COMMAND,
                supplement_sha256=self.supplement_sha256,owner_build_id=self.owner_build,
                original_controller_deadline_ns=CONTROLLER_END,original_fund_deadline_ns=FUND_END,
                observation_started_ns=self.observation_started_ns,
                observation_seconds=600 if self.query_socket_correction or self.query_post_admission else None,
                work_deadline_ns=self.capture.deadline_ns))
            evm = original.module('s06_continuation_evm',C/'scripts/cec-swap-base-local.py')
            deployment = read(ROOT/'evm/deployment.json')
            rpc = read(ROOT/'w/r/swap-external-selection.json')['rpc']
            need(read(ROOT/'w/q/swap-external-selection.json')['rpc'] == rpc,'S06_CONTINUATION_BOTH_RPC_PINS')
            host,port = rpc.rsplit(':',1)
            need(host == '127.0.0.1' and port.isdigit(),'S06_CONTINUATION_LOOPBACK_RPC')
            success = False
            if self.query_post_admission or self.collection:
                events = Path(self.selection['node_events_directory'])
                events.mkdir(mode=0o700)
                os.environ['CEC_NSR_NODE_EVENTS_DIRECTORY'] = str(events)
            try:
                with evm.LocalChain(ROOT/'evm',port=int(port),block_time_seconds=deployment['block_time_seconds']) as chain:
                    need(chain.endpoint == 'http://'+rpc and chain.config['genesis_hash'] == deployment['genesis_hash']
                         and chain.config['genesis_timestamp'] == deployment['genesis_timestamp'],'S06_CONTINUATION_ORIGINAL_EVM')
                    need(all(int(chain.rpc.call('eth_getTransactionCount',[deployment['roles'][actor],tag]),16) == 0
                         for actor in ('alice','bob') for tag in ('latest','pending')),'S06_CONTINUATION_NO_PRIOR_EXTERNAL_ATTEMPT')
                    self.clock(resume=True)
                    self.lifecycle('s06-continued-native-start','start',deadline_ns=self.capture.deadline_ns)
                    if self.collection:
                        records = [self.run.latest(self.run.processes(),n['operator_id'],'node')
                                   for n in self.run.manifest['validators']]
                        need(all(r and self.run.check_process(r) and r['executable'] == self.selection['node']['path']
                                 for r in records),'S06_COLLECTION_FOUR_SELECTED_NODES')
                        base.save(ROOT/'fund-collection-selected-node-processes.json',dict(
                            supplement_sha256=self.supplement_sha256,node_build_id=self.selection['node_build_id'],
                            node=self.selection['node'],processes=records))
                    before = self.height()
                    after = self.until(self.height,lambda h:h >= before+3,'S06_CONTINUATION_FRESH_THREE_BLOCKS',seconds=240)
                    self.reconcile_old_handover()
                    cut = max(1,after-1)
                    self.history(cut+1); self.start_recovery_history(cut+1); self.start_providers()
                    if self.query_post_admission:
                        self.step('query-original-fund-after-admission')
                        query = read(ROOT/'results/native-fund-post-admission-query.json')
                        actor = read(ROOT/'s06-native-fund-post-admission-query-actor.json')
                        need(query['observation_only'] and query['local_request_id'] == COMMAND
                             and query['owner_executable'] == self.owner_pin
                             and actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                             and all(actor[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures')),
                             'S06_POST_ADMISSION_HEALTHY_QUERY_ONLY')
                        metrics = []
                        for node in self.run.manifest['validators']:
                            token = (self.native_directory/'validators'/node['operator_id']/'metrics-token').read_text().strip()
                            metrics.append(dict(node=node['operator_id'],metrics=self.run._local_public_request(
                                node['api_address'],dict(operation='get_metrics'),token=token,timeout=5)))
                        base.save(ROOT/'fund-post-admission-query-metrics.json',dict(nodes=metrics))
                        base.save(ROOT/(stem+'-result.json'),dict(status='PASS',observation_only=True,
                            query_sha256=sha(ROOT/'results/native-fund-post-admission-query.json'),
                            actor_sha256=sha(ROOT/'s06-native-fund-post-admission-query-actor.json'),
                            supplement_sha256=self.supplement_sha256,owner_build_id=self.owner_build,
                            work_deadline_ns=self.capture.deadline_ns))
                    elif self.action == 'query':
                        self.step('query-original-fund-socket-corrected' if self.query_socket_correction else 'query-original-fund')
                        self.check_query()
                        base.save(ROOT/'continuation-original-fund-query-result.json',dict(status='PASS',query_only=True,
                            supplement_sha256=self.supplement_sha256,
                            query_sha256=sha(ROOT/'results/native-fund-original-query.json'),
                            financial_sha256=sha(ROOT/'results/native-fund-original-query-financial.json'),
                            actor_sha256=sha(ROOT/'s06-native-fund-original-query-attempt-1-actor.json'),
                            original_controller_deadline_ns=CONTROLLER_END,original_fund_deadline_ns=FUND_END,
                            work_deadline_ns=self.capture.deadline_ns,owner_build_id=self.owner_build))
                    else:
                        self.complete_original(evm,chain,deployment)
                    success = True
            finally:
                if self.collection:
                    metrics = []
                    for node in self.run.manifest['validators']:
                        try:
                            token = (self.native_directory/'validators'/node['operator_id']/'metrics-token').read_text().strip()
                            metrics.append(dict(node=node['operator_id'],metrics=self.run._local_public_request(
                                node['api_address'],dict(operation='get_metrics'),token=token,timeout=3)))
                        except Exception as error:
                            metrics.append(dict(node=node['operator_id'],unavailable=type(error).__name__))
                    base.save(ROOT/'fund-collection-final-metrics.json',dict(nodes=metrics))
                self.capture.deadline_ns = self.total_deadline_ns
                self.shutdown(success,stem)
            if success and self.action in ('continue','continue-after-admission'): self.verify_final()

        def check_post_query(self):
            query = read(ROOT/'results/native-fund-post-admission-query.json')
            actor = read(ROOT/'s06-native-fund-post-admission-query-actor.json')
            prior = read(ROOT/'results/native-fund-post-admission-query-financial.json')
            need(query['schema'] == 'cec-swaps-s06-native-fund-post-admission-query-v1'
                 and query['observation_only'] and query['local_request_id'] == COMMAND
                 and query['transaction'] == prior['transaction']
                 and query['request_sha256'] == read(ROOT/f'w/r/client/{COMMAND}.request.json')['request_sha256_hex']
                 and query['owner_executable']['sha256_hex'] == 'af8457be13e8625f62cf7df1c56b57e13b4ded673e71bd55b616ae0f1f406951'
                 and query['verified_history_height'] == 131
                 and actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                 and all(actor[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures')),
                 'S06_COLLECTION_EXACT_HEALTHY_POST_ADMISSION_QUERY')
            return prior

        def check_query(self):
            query = read(ROOT/'results/native-fund-original-query.json')
            financial = read(ROOT/'results/native-fund-original-query-financial.json')
            actor = read(ROOT/'s06-native-fund-original-query-attempt-1-actor.json')
            need(query['schema'] == 'cec-swaps-s06-original-fund-query-v1'
                 and query['local_request_id'] == COMMAND
                 and query['request_sha256'] == read(ROOT/f'w/r/client/{COMMAND}.request.json')['request_sha256_hex'],
                 'S06_CONTINUATION_EXACT_QUERY')
            need(query['owner_executable'] == self.owner_pin,'S06_CONTINUATION_QUERY_EXECUTABLE')
            need(query['attempt'] == 1 and query['prior_query_failure'] == {
                key:dict(path=str(ROOT/name),sha256_hex=sha(ROOT/name)) for key,name in PRIOR_FAILURE.items()},
                'S06_CONTINUATION_QUERY_EXACT_PRIOR_FAILURE')
            need(actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                 and all(actor[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures')),
                 'S06_CONTINUATION_QUERY_HEALTHY_ZERO_JOBS')
            need(financial['command_id'] == COMMAND and financial['native_command'] == NATIVE
                 and financial['trade_id'] == TRADE and financial['branch'] == 1 and financial['fee'] == 1
                 and financial['proof_dispatched'] and not financial['possibly_exposed'],
                 'S06_CONTINUATION_ORIGINAL_FINANCIAL_CAPTURE')
            return financial

        def complete_original(self,evm,chain,deployment):
            prior = self.check_post_query() if self.collection else self.check_query()
            cap = ROOT/'w/r'/('swap-fund-collection-continuation.json' if self.collection else 'swap-fund-continuation.json')
            need(sha(cap) == self.selection['fund_cap_sha256'],'S06_CONTINUATION_EXPLICIT_FUND_CAP')
            label = 'native-fund-collection-continue' if self.collection else 'native-fund-continue'
            request = ROOT/'requests'/f'{label}.json'
            base.exact(request,base.encoded(dict(schema='cec-swaps-s06-command-v1',label=label,
                owner=2,operation=dict(op='continue',command_id=COMMAND),drop_native_ack=False,original_label='native-fund')))
            self.step('command',release=True,CEC_SWAPS_S06_REQUEST=str(request),CEC_SWAPS_S06_FUND_CONTINUATION=str(cap))
            response = read(ROOT/'results'/f'{label}.json')
            result = read(ROOT/'results'/f'{label}-financial.json')
            actor = read(ROOT/f's06-{label}-actor.json')
            need(response['request_sha256'] == sha(request)
                 and response['response']['status'] not in ('refused','deferred','stopped','unknown'),
                 'S06_CONTINUATION_ORIGINAL_FUND_COMPLETED')
            need(actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                 and actor['proof_jobs_started'] == actor['worker_failures'] == 0,'S06_CONTINUATION_NO_NEW_PROOF')
            for field in ('command_id','native_command','trade_id','branch','fee','transaction','candidate_sha256','proof_sha256','frames','inputs'):
                need(result[field] == prior[field],'S06_CONTINUATION_ORIGINAL_'+field.upper())
            fund_tx = response['response']['swap']['transaction_id_hex']
            need(fund_tx == prior['transaction'],'S06_CONTINUATION_ORIGINAL_FUND_TRANSACTION')
            self.included(fund_tx)
            # Fund now resolved; later stages retain their original controller
            # allowance without extending the original Fund's phase parent.
            self.capture.deadline_ns = self.recovery_deadline_ns = CONTROLLER_END-480*10**9
            self.snapshot('native-funded',(2,1))
            approval = read(ROOT/'results/approve-bob.json')['response']['swap']['approval_id_hex']
            imported = self.command('native-import',1,dict(op='import_escrow',approval_id_hex=approval,
                funder_root_hex=self.root_id(2),funding_tx_hex=fund_tx,frame_b64=''))
            need(imported['trade_id_hex'] == TRADE,'S06_CONTINUATION_ORIGINAL_IMPORTED_TRADE')
            external_fund,_ = self.transact('external-fund',1,TRADE,'Fund')
            self.external('carol-track-original-funding',2,TRADE,dict(operation='track_funding',transaction_id_hex=external_fund['transaction_id_hex']))
            secret = (ROOT/'w/r/swap-secret').read_bytes().hex()
            self.transact('external-claim',2,TRADE,'Claim',secret)
            self.external('bob-observe-public-preimage',1,TRADE,dict(operation='observe'))
            claimed = self.command('native-claim',1,dict(op='protective_claim',command_id=self.command_id('native-claim'),trade_id_hex=TRADE,fee=1))
            claim_tx = claimed['transaction_id_hex']; self.included(claim_tx)
            self.transact('external-withdraw',2,TRADE,'Withdraw',interrupt=True)
            payout = self.payout('native-payout',1,claim_tx,original.CEC,40)
            onward,rows = self.transfer(payout)
            carol = self.snapshot('final-carol',(2,),height=rows[0]['height'])[0]
            final = [rows[1],rows[0],carol]
            need([int(r['balances'].get(original.CEC,0)) for r in final] == [1039,29,29],'S06_CONTINUATION_FINAL_NATIVE_TOTALS')
            external = {actor:self.external('final-external-'+actor,owner,TRADE,dict(operation='status')) for owner,actor in ((2,'carol'),(1,'bob'))}
            self.check_external_accounting(evm,chain,deployment,external)
            cut = final[0]['height']; self.history(cut+1)
            base.save(ROOT/'journey-completion.json',dict(status='COMPLETE_PENDING_REPLAY',scope='S06 original-pair continuation',asset_hex=original.CEC,
                checked_height=cut,signed_successor=cut+1,native_transactions=[fund_tx,claim_tx,onward],native_fees=3,
                original_payout=payout,external=external,final_snapshots=['s06-native-onward-received-reopened-owner-0-snapshot.json',
                's06-native-onward-received-reopened-owner-1-snapshot.json','s06-final-carol-reopened-owner-2-snapshot.json']))

    return Continued


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('query','query-after-admission','continue','continue-after-admission'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--owner-build',required=True)
    parser.add_argument('--supplement',type=Path,required=True)
    parser.add_argument('--supplement-sha256',required=True)
    args = parser.parse_args()
    selected = select(args)
    original = module('s06_original_frozen_controller',C/'scripts/swaps-s06.py')
    original.base.ROOT = ROOT
    journey_class(original)(args,selected).run_original()


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    main()
