#!/usr/bin/env python3
"""Selected query/continuation of the original r3 Fund; original clocks apply."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import time

C = Path(__file__).resolve().parents[1]
ROOT = C/'.local/CEC-SWAPS/S06/r3'
ORIGINAL = '662c02106e73c1c726500d9d00dd36d598b79b18'
COMMAND = '01fa01c769217ce8c5fd1c87f61dcba1'
FUND_END = 494562879543840
CONTROLLER_END = 501227469520553
SCRIPT = 'scripts/swaps-s06-r3-continue.py'
DELTA = {SCRIPT,'scripts/swaps-s06.py','crates/cec-wallet/src/swaps_s06_native.rs',
         'crates/cec-wallet/src/swap_claim_continuation.rs','crates/cec-wallet/src/nam_payments_native.rs'}
RETAINED = {'runtime.json','artifact-bindings.json','native/manifest.json','native/engine-genesis.json',
    'native/pndr-local-authorization.json','reviewed-plan.json','controller-parent.json','clock-origin.json',
    'trade.json','original-note-selection.json','setup-result.json','contacts-result.json',
    'requests/native-fund.json','requests/native-fund.retained','requests/terms.json',
    'results/approve-carol.json','results/approve-bob.json',
    f'w/r/client/{COMMAND}.request.json',f'w/r/client/{COMMAND}.receipt.json',
    'captures/s06-command-native-fund/process.json','captures/s06-command-native-fund/wait.json',
    'captures/s06-command-native-fund/stderr','captures/s06-command-native-fund/native-ready-parent.json',
    'captures/s06-native-stop/lifecycle.json','cleanup-1794198773440752346.json',
    'evm/deployment.json','evm/fixture-config.json','evm/anvil-state.json','evm/keys.json',
    'w/r/swap-external-selection.json','w/q/swap-external-selection.json'}
QUERY = {'results/native-fund-original-query.json','results/native-fund-original-query-financial.json',
    's06-native-fund-original-query-actor.json','r3-original-fund-query.json','r3-original-fund-query-started.json'}

def need(value,code):
    if not value: raise RuntimeError(code)
def read(path): return json.loads(Path(path).read_bytes())
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def module(name,path):
    spec = importlib.util.spec_from_file_location(name,path)
    result = importlib.util.module_from_spec(spec); spec.loader.exec_module(result); return result

def select(args):
    stem = 'r3-original-fund-'+args.action
    path = ROOT/(stem+'.json')
    need(args.root == ROOT and ROOT.resolve(strict=True) == ROOT and not ROOT.is_symlink()
         and args.supplement == path and path.is_file() and not path.is_symlink()
         and sha(path) == args.supplement_sha256,'R3_EXACT_SELECTED_SUPPLEMENT')
    value = read(path)
    need(value['schema'] == 'cec-swaps-s06-r3-original-fund-controller-v1'
         and value['action'] == args.action and value['root'] == str(ROOT)
         and value['owner_build_id'] == args.owner_build,'R3_SELECTED_CONTEXT')
    need(set(value['source_delta']) == DELTA,'R3_EXACT_SOURCE_SCOPE')
    for name,row in value['source_delta'].items():
        need(sha(C/name) == row['after_sha256'],'R3_SELECTED_SOURCE_AFTER')
        if name == SCRIPT:
            need(row['before_sha256'] is None and subprocess.check_output(
                ['git','ls-tree','-z',ORIGINAL,'--',name],cwd=C) == b'','R3_NEW_CONTROLLER_ONLY')
        else:
            before = subprocess.check_output(['git','show',ORIGINAL+':'+name],cwd=C)
            need(hashlib.sha256(before).hexdigest() == row['before_sha256'],'R3_SELECTED_SOURCE_BEFORE')
    required = RETAINED | (QUERY|{'w/r/swap-fund-continuation.json'} if args.action != 'query' else set())
    if args.action == 'continue-readiness':
        required |= {'w/r/swap-fund-continuation.used','w/r/swap-fund-readiness-continuation.json',
            'r3-original-fund-continue.json','r3-original-fund-continue-started.json',
            'captures/s06-command-native-fund-continue/process.json',
            'captures/s06-command-native-fund-continue/wait.json',
            'captures/s06-command-native-fund-continue/stderr',
            'fee-s06-readiness-failure-0.json','captures/s06-native-stop-03/lifecycle.json',
            'cleanup-1794200649818533079.json'}
    need(required <= set(value['retained_files']),'R3_COMPLETE_ORIGINAL_BINDINGS')
    for name,digest in value['retained_files'].items():
        p = ROOT/name
        need(not Path(name).is_absolute() and '..' not in Path(name).parts and p.resolve(strict=True) == p
             and p.is_file() and not p.is_symlink() and sha(p) == digest,'R3_RETAINED_BYTES')
    parent = read(ROOT/'controller-parent.json')
    old_phase = read(ROOT/'captures/s06-command-native-fund/native-ready-parent.json')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    need(parent['boot_id'] == old_phase['boot_id'] == boot
         and parent['deadline_monotonic_ns'] == CONTROLLER_END and parent['cleanup_reserve_seconds'] == 480
         and old_phase['deadline_monotonic_ns'] == FUND_END
         and time.monotonic_ns() < min(FUND_END,CONTROLLER_END-480*10**9),'R3_ORIGINAL_PARENTS')
    wait = read(ROOT/'captures/s06-command-native-fund/wait.json')
    cleanup = read(ROOT/'cleanup-1794198773440752346.json')
    need(wait['actual_exit'] == -15 and not wait['timed_out'] and wait['native_ready_handoff']
         and cleanup['native_stop_complete'] and not cleanup['success']
         and cleanup['cleanup_overrun_seconds'] == 0,'R3_ORIGINAL_GUARDED_FAILURE')
    need(not (ROOT/(stem+'-started.json')).exists(),'R3_SELECTED_ONE_USE')
    if args.action != 'query':
        name = 'cleanup-1794199722695340105.json'
        need(name in value['retained_files'],'R3_SUCCESSFUL_QUERY_CLEANUP_PIN')
        query_cleanup = read(ROOT/name)
        need(query_cleanup['scope'] == 'r3-original-fund-query' and query_cleanup['success']
             and query_cleanup['native_stop_complete'] and query_cleanup['cleanup_overrun_seconds'] == 0
             and query_cleanup['original_parent_deadline_ns'] == CONTROLLER_END,
             'R3_QUERY_GUARDED_STOP')
    if args.action == 'continue-readiness':
        need((ROOT/'w/r/swap-fund-continuation.used').read_text() == sha(ROOT/'w/r/swap-fund-continuation.json')
             and not (ROOT/'w/r/swap-fund-readiness-continuation.used').exists(),
             'R3_DISTINCT_READINESS_CAP_PRESERVES_CONSUMED_ORIGINAL')
    return value

def journey_class(original):
    base = original.base
    class Continued(original.Journey):
        def __init__(self,args,selected):
            self.action,self.selection,self.supplement_sha = args.action,selected,args.supplement_sha256
            runtime = read(ROOT/'runtime.json')
            artifacts = module('r3_continuation_artifacts',C/'scripts/cec_artifacts.py')
            store = artifacts.Store(create=False)
            _,build = base.validated_build_selection(store,runtime['runtime_build'])
            _,workers = base.validated_build_selection(store,runtime['worker_build'])
            _,owner = base.validated_build_selection(store,args.owner_build)
            old = read(ROOT/'artifact-bindings.json')['provenance']
            need(build['provenance'] == workers['provenance'] == old and old['source_head'] == ORIGINAL,
                 'R3_ORIGINAL_MATCHED_ROLE_BUILDS')
            for name,row in old['source_files'].items():
                expected = selected['source_delta'][name]['before_sha256'] if name in DELTA else sha(C/name)
                need(expected == row['sha256'],'R3_ORIGINAL_SOURCE_BINDINGS')
            need(all(sha(C/n) == d for n,d in old['cargo_locks'].items()),'R3_ORIGINAL_CARGO_LOCKS')
            need(set(owner['roles']) == {'wallet_test'}
                 and owner['provenance']['source_delta'] == selected['source_delta']
                 and owner['provenance']['original_runtime_sha256'] == sha(ROOT/'runtime.json')
                 and owner['provenance']['native_manifest_sha256'] == sha(ROOT/'native/manifest.json'),
                 'R3_SELECTED_OWNER_BUILD')
            base.Journey.__init__(self,owner_build=args.owner_build)
            self.plan = original.policy(ROOT/'reviewed-plan.json')
            self.active_indices = [0,1,2,3]
            self.total_deadline_ns = CONTROLLER_END
            self.capture.deadline_ns = min(FUND_END,CONTROLLER_END-480*10**9)
            if self.action == 'query': self.capture.deadline_ns = min(self.capture.deadline_ns,time.monotonic_ns()+900*10**9)
            self.recovery_deadline_ns = self.capture.deadline_ns
            self.owner_build = args.owner_build

        def query_result(self):
            query = read(ROOT/'results/native-fund-original-query.json')
            actor = read(ROOT/'s06-native-fund-original-query-actor.json')
            financial = read(ROOT/'results/native-fund-original-query-financial.json')
            need(query['schema'] == 'cec-swaps-s06-r3-original-fund-query-v1'
                 and query['observation_only'] and query['local_request_id'] == COMMAND
                 and query['request_sha256'] == '4384dd348799e3273b0d84b663f544982ae1c12417c6003fae052e438de235a6'
                 and actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                 and all(actor[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures')),
                 'R3_EXACT_HEALTHY_ORIGINAL_QUERY')
            expected_owner = self.selection.get('prior_query_owner_sha256',self.roles['wallet_test']['sha256_hex'])
            need(query['owner_executable']['sha256_hex'] == expected_owner,'R3_QUERY_EXECUTABLE_BINDING')
            need(financial['command_id'] == COMMAND and financial['branch'] == 1 and financial['fee'] == 1
                 and financial['proof_dispatched'] and not financial['possibly_exposed'],'R3_ORIGINAL_FINANCIAL_CAPTURE')
            return financial

        def run_selected(self):
            stem = 'r3-original-fund-'+self.action
            original.phase(self.capture,self.roles,'validate-profile')
            need(not any(self.run.check_process(p) for p in self.run.processes()),'R3_STOPPED_BEFORE_STARTUP')
            if self.action != 'query': self.query_result()
            base.save(ROOT/(stem+'-started.json'),dict(schema='cec-swaps-s06-r3-original-fund-controller-started-v1',
                action=self.action,owner_build_id=self.owner_build,supplement_sha256=self.supplement_sha,
                original_controller_deadline_ns=CONTROLLER_END,original_fund_deadline_ns=FUND_END,
                work_deadline_ns=self.capture.deadline_ns,started_monotonic_ns=time.monotonic_ns()))
            events = ROOT/'native/evidence'/stem; events.mkdir(mode=0o700)
            os.environ['CEC_NSR_NODE_EVENTS_DIRECTORY'] = str(events)
            evm = original.module('r3_retained_evm',C/'scripts/cec-swap-base-local.py')
            deployment = read(ROOT/'evm/deployment.json')
            rpc = read(ROOT/'w/r/swap-external-selection.json')['rpc']
            need(read(ROOT/'w/q/swap-external-selection.json')['rpc'] == rpc,'R3_ORIGINAL_BOTH_RPC')
            host,port = rpc.rsplit(':',1); need(host == '127.0.0.1' and port.isdigit(),'R3_ORIGINAL_LOOPBACK_RPC')
            success = False
            try:
                with evm.LocalChain(ROOT/'evm',port=int(port),block_time_seconds=deployment['block_time_seconds']) as chain:
                    need(chain.config['genesis_hash'] == deployment['genesis_hash'],'R3_ORIGINAL_EVM_GENESIS')
                    need(all(int(chain.rpc.call('eth_getTransactionCount',[deployment['roles'][n],tag]),16) == 0
                         for n in ('alice','bob') for tag in ('latest','pending')),'R3_NO_PREVIOUS_EXTERNAL_ATTEMPT')
                    self.clock(resume=True)
                    self.lifecycle('s06-r3-continued-native-start','start',deadline_ns=self.capture.deadline_ns)
                    before = self.height()
                    after = self.until(self.height,lambda h:h >= before+3,'R3_FRESH_THREE_BLOCKS',seconds=240)
                    nodes = self.run.manifest['validators']
                    self.until(lambda:[self.fee_control(n,'status') for n in nodes],
                        lambda rows:all(v['consensus_ready'] and not v['sealed']
                            and v['pending_transition_id_hex'] is None for v in rows),
                        'R3_ORIGINAL_FOUR_CLEAN',seconds=120)
                    self.history(after); self.start_recovery_history(after); self.start_providers()
                    if self.action == 'query':
                        self.step('query-original-fund-r3')
                        financial = self.query_result()
                        base.save(ROOT/(stem+'-result.json'),dict(status='PASS',observation_only=True,
                            transaction=financial['transaction'],query_sha256=sha(ROOT/'results/native-fund-original-query.json'),
                            financial_sha256=sha(ROOT/'results/native-fund-original-query-financial.json'),
                            actor_sha256=sha(ROOT/'s06-native-fund-original-query-actor.json')))
                    else:
                        prior = self.query_result()
                        timing = read(ROOT/'trade.json')['terms']['timing']
                        self.require_tail_budget(timing)
                        readiness = self.action == 'continue-readiness'
                        cap = ROOT/'w/r'/('swap-fund-readiness-continuation.json' if readiness else 'swap-fund-continuation.json')
                        need(sha(cap) == self.selection['fund_cap_sha256'],'R3_EXACT_UNUSED_FUND_CAP')
                        label = 'native-fund-readiness-continue' if readiness else 'native-fund-continue'
                        request = ROOT/'requests'/f'{label}.json'
                        base.exact(request,base.encoded(dict(schema='cec-swaps-s06-command-v1',label=label,
                            owner=2,operation=dict(op='continue',command_id=COMMAND),drop_native_ack=False,original_label='native-fund')))
                        self.step('command',release=True,CEC_SWAPS_S06_REQUEST=str(request),CEC_SWAPS_S06_FUND_CONTINUATION=str(cap))
                        result = read(ROOT/'results'/f'{label}.json')
                        actual = read(ROOT/'results'/f'{label}-financial.json')
                        actor = read(ROOT/f's06-{label}-actor.json')
                        need(result['request_sha256'] == sha(request) and result['response']['status'] not in ('refused','deferred','stopped','unknown')
                             and actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                             and actor['proof_jobs_started'] == actor['worker_failures'] == 0,'R3_ORIGINAL_FUND_CONTINUED_HEALTHILY')
                        need(all(actual[k] == prior[k] for k in ('command_id','native_command','trade_id','branch','fee',
                            'transaction','candidate_sha256','proof_sha256','frames','inputs')),'R3_SAME_ORIGINAL_CANDIDATE_AND_INPUTS')
                        self.included(prior['transaction'])
                        self.capture.deadline_ns = self.recovery_deadline_ns = CONTROLLER_END-480*10**9
                        self.complete_after_fund(evm,chain,deployment,prior['trade_id'],prior['transaction'])
                    success = True
            finally:
                self.capture.deadline_ns = self.total_deadline_ns
                self.shutdown(success,stem)
            if success and self.action != 'query': self.verify_final()
    return Continued

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('query','continue','continue-readiness'))
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--owner-build',required=True)
    p.add_argument('--supplement',type=Path,required=True)
    p.add_argument('--supplement-sha256',required=True)
    args = p.parse_args(); value = select(args)
    original = module('s06_r3_original',C/'scripts/swaps-s06.py'); original.base.ROOT = ROOT
    journey_class(original)(args,value).run_selected()

if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    main()
