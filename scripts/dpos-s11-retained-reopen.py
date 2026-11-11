#!/usr/bin/env python3
"""Explicit one-use F1 or phased F2 continuation of the original S11 instance."""
from __future__ import annotations
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import socket
import signal
import subprocess
import time

CHECKOUT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('p4',CHECKOUT/'scripts/dpos-s11-local-service-entry.py')
p4=importlib.util.module_from_spec(spec);spec.loader.exec_module(p4)
base=p4.base
need,read,save,digest=base.need,base.read,base.save,base.digest
PROFILE=p4.s08.PROFILE
SELECTOR='cli::s11_retained_replay_tests::retained_phase'


def preflight(selection,root):
    artifacts=base.module('f1_artifacts',CHECKOUT/'scripts/cec_artifacts.py');store=artifacts.Store(create=False)
    build_id,build=store.select(selection)
    need(root==CHECKOUT/'.local/dpos-s11-p4/run-01','EXACT_RETAINED_INSTANCE')
    need(not (root/'s11-p4-f1-start.json').exists(),'F1_ALLOWANCE_ALREADY_USED')
    prov=build['provenance'];need(prov['boundary']=='S11-P4-F1' and prov['profile']==PROFILE,'EXACT_F1_ARTIFACT')
    need(prov['source_revision']==p4.s08.git('rev-parse','HEAD'),'SOURCE_BASE')
    for f,h in prov['input_source_sha256'].items():need(digest(CHECKOUT/f)==h,'SOURCE_BYTES_'+f)
    for role,name in [('helper','abci-observer-s08-operational-entry-lock.json'),('guard','engine-guard-s08-operational-entry-lock.json')]:
        need(build['roles'][role]['sha256']==read(CHECKOUT/'artifacts'/name)['binary_sha256'],'PINNED_'+role)
    selection=read(root/'selection.json')
    need([selection[k] for k in ['F','L','C','H']]==[2,2,3,4] and [c['L'] for c in selection['cuts']]==[2,2,2],'EXACT_ORIGINAL_CUT')
    need([p4.native_cut(root,i) for i in range(3)]==selection['cuts'],'UNCHANGED_PRIVATE_CUTS')
    for i in range(3):
        need(read(root/f'v{i}/engine/config/cec-native-authority.json')['height']==2,'RETAINED_PROJECTION_F2')
    # Original receipts/custody were snapshotted before edits. DB contents remain
    # unopened until the exclusive allowance record exists.
    entry=read(CHECKOUT/'.local/dpos-s11-p4-f1/entry.json')
    for f,record in entry['retained_files'].items():need(digest(root/f)==record['sha256'],'RETAINED_BYTES_'+f)
    network=read(root/'network.json')
    for n in network['nodes'][:3]:
        for address in [n['abci'],n['p2p'],n['rpc'].removeprefix('http://')]:
            host,port=address.split(':')
            with socket.socket() as sock:sock.bind((host,int(port)))
    return store,build_id,build


def execute(root,out,store,build_id,build,retained_allowance=None):
    need(out.is_absolute() and (out.exists() if retained_allowance else not out.exists()),'F1_OUTPUT')
    if not retained_allowance:out.mkdir(mode=0o700,parents=True)
    prefix=('public-receipt-corrected-' if (out/'receipt-corrected-result.json').exists() else 'receipt-corrected-') if retained_allowance else ''
    bindir=out/(prefix+'bin' if retained_allowance else 'bin');bindir.mkdir(mode=0o700)
    binaries={k:store.materialize(v['sha256'],bindir/k,v['bytes']) for k,v in build['roles'].items()}
    save(out/(prefix+'artifact-build.json'),{'build_id':build_id,'build':build})
    network,public=read(root/'network.json'),read(root/'public.json');nodes=network['nodes']
    cut=read(root/'selection.json');native_sha=digest(root/'engine-genesis.json')
    env={**os.environ,'CEC_S11_F1_ROOT':str(root),'CEC_S11_F1_OUTPUT':str(out),'CEC_S11_F1_HELPER':str(binaries['helper']),'GOMAXPROCS':'2','RAYON_NUM_THREADS':'2'}
    owned=base.Owned(out,env)
    result={'status':'FAIL','original_selection':cut,'allowance_seconds':300,'build_id':build_id}
    # One fixed marker belongs to this original instance, independent of output
    # path. Exclusive creation prevents a controller restart from renewing it.
    if retained_allowance:
        marker=read(root/'s11-p4-f1-start.json');need(marker==retained_allowance and marker['output']==str(out),'SAME_F1_ALLOWANCE')
        need(not (out/'native-attempt.json').exists(),'NO_SECOND_NATIVE_ATTEMPT')
        for record in out.glob('*result.json'):
            prior=read(record);need(not any(c['label'].startswith('engine-') for c in prior.get('commands',[])),'NO_SECOND_NATIVE_ATTEMPT')
        start,deadline=marker['started_monotonic'],marker['deadline_monotonic']
        need(time.monotonic()<deadline,'ORIGINAL_F1_DEADLINE')
        failed=out/'f2-history';need(not list(failed.iterdir()),'FAILED_CAPTURE_HAS_NO_CLOSURE')
        failed.rename(out/(prefix+'f2-history-failed'))
        save(out/(prefix+'receipt-correction.json'),{'original_start':marker,'build_id':build_id,'reason':'public receipt mode is not custody authority; source unchanged','remaining_seconds':deadline-time.monotonic()})
    else:
        start=time.monotonic();deadline=start+300
        save(root/'s11-p4-f1-start.json',{'schema':'cec-s11-p4-f1-start-v1','started_monotonic':start,'deadline_monotonic':deadline,'budget_seconds':300,'output':str(out),'build_id':build_id,'original_deadline_sha256':digest(root/'native-deadline.json')})
    def finite(label,cmd,extra=None):
        remaining=deadline-time.monotonic();need(remaining>0,'ABSOLUTE_F1_DEADLINE');owned.finite(prefix+label,cmd,remaining,extra)
    def spawn(label,cmd):
        need(time.monotonic()<deadline,'F1_DEADLINE_BEFORE_SPAWN')
        return owned.spawn(label,cmd)
    def phase(name):finite(name,[binaries['test'],'--exact',SELECTOR,'--ignored','--nocapture','--test-threads=1'],{'CEC_S11_F1_PHASE':name})
    def views():return [read(root/f'v{i}/engine/config/cec-native-authority.json') for i in range(3)]
    def capture(label,height):
        dest=out/label;dest.mkdir(mode=0o700)
        job={'schema':'cec-s11-stopped-history-job-v1','run':str(root),'run_id':network['run_id'],'config_hash':public['config_hash_hex'],'engine_genesis_sha256':native_sha,'capture_binary_sha256':digest(binaries['inspector']),'selection_sha256':digest(root/'selection.json'),'expected_height':height,'output_directory':str(dest),'slots':[{'index':i,'public_key_hex':nodes[i]['public_key_hex'],'provision_receipt_sha256':digest(root/f'provision-{i}.stdout'),'native_config_sha256':digest(root/f'v{i}/engine/config/config.toml')} for i in range(3)]}
        path=out/(prefix+label+'-job.json');save(path,job)
        finite(label,[binaries['inspector'],'-test.v','-test.run=^TestS11StoppedHistoryCaptureFromJob$','-test.timeout='+str(max(1,int(deadline-time.monotonic())))+'s'],{'CEC_S11_STOPPED_CAPTURE_JOB':str(path)})
        need(read(dest/'capture.json')['sources_unchanged'] is True,'CAPTURE_UNCHANGED')
    def app(i):
        command=[binaries['node'],'--dpos-operational-entry']
        for key,value in [('--genesis',root/f'v{i}/engine/config/genesis.json'),('--genesis-sha256',native_sha),('--config-hash',public['config_hash_hex']),('--native-helper',binaries['helper']),('--profile',root/'profile'),('--store',root/f'v{i}/writer/db'),('--identity',root/f'v{i}/writer/identity'),('--listen',nodes[i]['abci']),('--engine-rpc',nodes[i]['rpc']),('--reopen-native-history',out/f'f2-history/slot-{i}')]:command.extend([key,value])
        return command
    def engine(i):return [binaries['guard'],'start','--home',root/f'v{i}/engine','--guard-dir',root/f'v{i}/guard','--run-id',network['run_id'],'--cec-config-hash',public['config_hash_hex'],'--genesis-sha256',native_sha]
    try:
        capture('f2-history',2)
        phase('stopped');phase('refusals');phase('constructed')
        apps=[(f'app-reopen-{i}',spawn(f'app-reopen-{i}',app(i))) for i in range(3)]
        def listening():
            for n in nodes[:3]:
                host,port=n['abci'].split(':')
                with socket.create_connection((host,int(port)),timeout=min(1,max(.01,deadline-time.monotonic()))):pass
            return True
        p4.wait_until(deadline,[p for _,p in apps],listening,'F1_REOPENED_LISTEN')
        phase('query')
        need([p4.native_cut(root,i) for i in range(3)]==cut['cuts'],'ORIGINAL_CUTS_BEFORE_START')
        need([v['height'] for v in views()]==[2,2,2],'REOPENED_F2_BEFORE_ENGINES')
        save(out/'before-native.json',{'elapsed_seconds':time.monotonic()-start,'L_i':[2,2,2],'reopened_heights':[2,2,2]})
        need(time.monotonic()<deadline,'F1_DEADLINE_BEFORE_NATIVE_ATTEMPT')
        save(out/'native-attempt.json',{'started_monotonic':time.monotonic(),'original_deadline_monotonic':deadline,'count':3})
        engines=[(f'engine-reopen-{i}',spawn(f'engine-reopen-{i}',engine(i))) for i in range(3)]
        def reached():
            heights=[int(p4.bounded_rpc(n,'/status',deadline)[1]['sync_info']['latest_block_height']) for n in nodes[:3]]
            need(max(heights)<7 and max(v['height'] for v in views())<7,'STOP_BEFORE_E7')
            return min(heights)>=4 and min(v['height'] for v in views())>=3
        p4.wait_until(deadline,[p for _,p in apps+engines],reached,'FRESH_C3_SIGNED_H4')
        # Immutable separate post-native capture supplies every Stage on final
        # cold-open, including a later latest checkpoint if one was activated.
        save(out/'native-stop.json',p4.stop_native(engines,apps,deadline))
        floors=[v['height'] for v in views()];need(len(set(floors))==1 and 4<=floors[0]<7,'FINAL_STOPPED_FLOOR')
        save(out/'app-stop.json',p4.stop_apps(apps,deadline))
        capture('final-history',floors[0])
        # Reuse exact signature/prefix matcher with a read-only view of original
        # custody and the newly captured public H4. No original file is changed.
        class ViewRoot:
            def __truediv__(self,name):return (out/'final-history/slot-0'/str(name).removeprefix('history/') if str(name).startswith('history/') else root/name)
        save(out/'fresh-precommits.json',p4.fresh_precommits(ViewRoot(),nodes,cut['cuts'],3,4))
        phase('final')
        need(time.monotonic()<deadline,'F1_ACCEPTANCE_DEADLINE')
        result.update(status='PASS',F=2,L_i=[2,2,2],C=3,H=4,final_height=floors[0])
    except BaseException as error:
        result['error']=f'{type(error).__name__}: {error}';raise
    finally:
        result['cleanup']=p4.cleanup(owned);result['commands']=owned.records
        result['elapsed_seconds']=time.monotonic()-start;result['all_reaped']=all(p.returncode is not None for _,p in owned.children)
        if result['elapsed_seconds']>300:result['status']='FAIL';result['cleanup_budget_overrun']=True
        save(out/(prefix+'result.json'),result)



F2_ROLES = {'node', 'test', 'inspector', 'helper', 'guard', 'driver',
            'p4_driver', 'operational_driver', 'base_driver', 'artifact_helper'}


def checked_hashes(records, label):
    need(isinstance(records, dict) and records, label + '_REQUIRED')
    for name, expected in records.items():
        path = Path(name)
        need(path.is_absolute() and path.resolve() == path, label + '_CANONICAL_PATH')
        need(digest(path) == expected, label + '_BYTES_' + name)


def f2_preflight(selection, root, out, readiness_path):
    """Offline bindings only; no capture, writer open, listener or engine."""
    need(root == CHECKOUT / '.local/dpos-s11-p4/run-01' and root.resolve() == root,
         'EXACT_RETAINED_INSTANCE')
    need(out.is_absolute() and out.resolve() == out and out.is_dir()
         and out.parent == CHECKOUT / '.local/dpos-s11-p4-f2', 'PREPARED_F2_OUTPUT')
    for marker in ('s11-p4-f2-service-start.json', 's11-p4-f2-native-attempt.json'):
        need(not (root / marker).exists(), 'F2_ALLOWANCE_ALREADY_USED')
    need(not (out / 'f2-live-result.json').exists(), 'F2_RESULT_ALREADY_EXISTS')
    artifacts = base.module('f2_artifacts', CHECKOUT / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need(set(build['roles']) == F2_ROLES, 'EXACT_F2_ROLES')
    prov = build['provenance']
    need(prov['boundary'] == 'S11-P4-F2' and prov['profile'] == PROFILE,
         'EXACT_F2_ARTIFACT')
    for name, expected in prov['input_source_sha256'].items():
        need(digest(CHECKOUT / name) == expected, 'F2_SOURCE_' + name)
    code = {'driver': Path(__file__), 'p4_driver': CHECKOUT / 'scripts/dpos-s11-local-service-entry.py',
            'operational_driver': CHECKOUT / 'scripts/dpos-s08-operational-entry.py',
            'base_driver': CHECKOUT / 'scripts/dpos-s07-p3.py',
            'artifact_helper': CHECKOUT / 'scripts/cec_artifacts.py'}
    for role, path in code.items():
        need(build['roles'][role]['sha256'] == digest(path), 'F2_SOURCE_ROLE_' + role)
    for role, name in [('helper', 'abci-observer-s08-operational-entry-lock.json'),
                       ('guard', 'engine-guard-s08-operational-entry-lock.json')]:
        need(build['roles'][role]['sha256'] == read(CHECKOUT / 'artifacts' / name)['binary_sha256'],
             'PINNED_' + role)
    binaries = {role: out / 'bin' / role for role in F2_ROLES}
    for role, path in binaries.items():
        need(path.is_file() and not path.is_symlink() and path.stat().st_size == build['roles'][role]['bytes']
             and digest(path) == build['roles'][role]['sha256'], 'MATERIALIZED_F2_ROLE_' + role)
    need(read(out / 'artifact-build.json') == {'build_id': build_id, 'build': build},
         'PREPARED_ARTIFACT_RECEIPT')
    ready = read(readiness_path)
    need(ready['schema'] == 'cec-s11-p4-f2-readiness-v1' and ready['status'] == 'PASS'
         and ready['root'] == str(root) and ready['output'] == str(out)
         and ready['artifact_build_id'] == build_id, 'SUCCESSFUL_EXACT_F2_READINESS')
    history = Path(ready['history'])
    need(history == CHECKOUT / '.local/dpos-s11-p4-f1/case-01/f2-history'
         and history.resolve() == history and history.is_dir(), 'ORIGINAL_F1_CLOSURE')
    need(os.environ.get('CEC_S11_F2_HISTORY') == str(history), 'EXPLICIT_F2_HISTORY_ENV')
    need(ready['original_selection_sha256'] == digest(root / 'selection.json'), 'F2_SELECTION_BINDING')
    need(ready['role_sha256'] == {role: row['sha256'] for role, row in build['roles'].items()},
         'READINESS_ROLE_BINDINGS')
    need(ready['phase_results'] == {'stopped': 'PASS_REUSED', 'constructed': 'PASS', 'refusals-f2': 'PASS'},
         'F2_OFFLINE_PHASES_PASS')
    checked_hashes(ready['retained_files'], 'F2_RETAINED')
    checked_hashes(ready['evidence_files'], 'F2_EVIDENCE')
    required = [root / 'selection.json', root / 'artifact-build.json', root / 'native-deadline.json',
                root / 's11-p4-f1-start.json', CHECKOUT / '.local/dpos-s11-p4-f1/entry.json',
                history / 'capture.json', out / 'stopped.json', out / 'constructed.json', out / 'refusals-f2.json']
    bound = ready['retained_files'] | ready['evidence_files']
    need(all(str(path) in bound for path in required), 'ORIGINAL_AND_F1_RECEIPTS_BOUND')
    f1_results = [Path(name) for name in bound if Path(name).parent == history.parent
                  and Path(name).name.endswith('result.json')]
    need(f1_results, 'F1_RESULTS_BOUND')
    for path in f1_results:
        prior = read(path)
        need(not any(row['label'].startswith(('app-', 'engine-'))
                     for row in prior.get('commands', [])), 'F1_NO_ACTUAL_SERVICE_OR_NATIVE')
    for path in history.rglob('*'):
        if path.is_file():
            need(str(path) in bound, 'COMPLETE_ORIGINAL_CLOSURE_BOUND')
    need(digest(history / 'capture.json') == 'de9e8babaaab99d3007a9069a20b06b13af2d866aaa25010cb00722f8e350298',
         'EXACT_SUCCESSFUL_F1_CAPTURE')
    need(digest(out / 'stopped.json') == '3f1aa4cc4927cb68ab306b09f8f5bb152c654ff2efb8f507cb1243813bf6bafd',
         'EXACT_REUSED_STOPPED_FACTS')
    need(read(out / 'constructed.json') == read(out / 'stopped.json'), 'COMPLETE_CONSTRUCTION_EQUALITY')
    need(ready['source_input_sha256'] == prov['input_source_sha256'], 'READINESS_SOURCE_MANIFEST')
    for name, expected in ready['source_input_sha256'].items():
        need(digest(CHECKOUT / name) == expected, 'READINESS_SOURCE_' + name)
    cut = read(root / 'selection.json')
    need([cut[k] for k in ('F', 'L', 'C', 'H')] == [2, 2, 3, 4]
         and [row['L'] for row in cut['cuts']] == [2, 2, 2], 'EXACT_ORIGINAL_F2_CUT')
    need([p4.native_cut(root, i) for i in range(3)] == cut['cuts'], 'UNCHANGED_ORIGINAL_PRIVATE_CUTS')
    need([read(root / f'v{i}/engine/config/cec-native-authority.json')['height'] for i in range(3)] == [2, 2, 2],
         'ORIGINAL_F2_PROJECTIONS')
    # A process mentioning the retained instance may hold custody even if it has
    # not yet bound a port. Exclude this controller's own explicit root argument.
    for proc in Path('/proc').iterdir():
        if proc.name.isdigit() and int(proc.name) != os.getpid():
            try:
                command = (proc / 'cmdline').read_bytes().split(b'\0')
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            actor = command and (Path(os.fsdecode(command[0])).name in
                                 {'node', 'guard', 'test', 'inspector', 'cec-abci-node', 'cec-engine-guard'}
                                 or any(str(path).encode() in command for path in binaries.values()))
            need(not (actor and any(str(root).encode() in arg for arg in command)),
                 'NO_EXISTING_RETAINED_ACTOR')
    network = read(root / 'network.json')
    for node in network['nodes']:
        for address in (node['abci'], node['p2p'], node['rpc'].removeprefix('http://')):
            host, port = address.split(':')
            need(host == '127.0.0.1', 'ORIGINAL_LOOPBACK_ONLY')
            with socket.socket() as sock:
                sock.bind((host, int(port)))
    return build_id, build, binaries, history, ready


def final_signing_cut(root, index, original):
    """Stopped evidence reader; deliberately separate from initial native_cut."""
    import hashlib
    rows, raw = p4.journal(root / f'v{index}/guard/journal.bin')
    need(len(raw) >= original['journal_bytes']
         and hashlib.sha256(raw[:original['journal_bytes']]).hexdigest() == original['journal_sha256'],
         'FINAL_ORIGINAL_SIGNING_PREFIX')
    state = read(root / f'v{index}/engine/data/priv_validator_state.json')
    commits = [json.loads(bytes.fromhex(row['data']['native_state_hex']))
               for row in rows if row['kind'] == 'COMMIT']
    need(commits and commits[-1] == state, 'FINAL_LAST_PRIVATE_COMMIT')
    height = int(state['height'])
    need(3 <= max(int(row['height']) for row in commits) == height <= 6, 'FINAL_SIGNING_BELOW_E7')
    for field, name in [('native_key_sha256', 'config/priv_validator_key.json'),
                        ('node_key_sha256', 'config/node_key.json'), ('native_config_sha256', 'config/config.toml')]:
        need(digest(root / f'v{index}/engine' / name) == original[field], 'FINAL_ORIGINAL_' + field)
    return {'index': index, 'L': height, 'round': int(state['round']), 'step': int(state['step']),
            'journal_bytes': len(raw), 'journal_sequence': rows[-1]['sequence'],
            'journal_sha256': hashlib.sha256(raw).hexdigest(), 'prefix_retained': True}



def owned_group_members(group):
    """Linux process-group census, including descendants after leader exit."""
    members = []
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():
            continue
        try:
            fields = (directory / 'stat').read_text().rsplit(') ', 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(fields[2]) == group:
            members.append((int(directory.name), fields[0]))
    return members


def reap_owned_group(label, process, end):
    """Drain/reap one owned group; subreaper adoption covers orphan helpers."""
    signalled = forced = False
    def inspect():
        process.poll()  # Let Popen own/reap its direct leader and return code.
        for pid, _ in owned_group_members(process.pid):
            if pid != process.pid:
                try:
                    os.waitpid(pid, os.WNOHANG)
                except (ChildProcessError, ProcessLookupError):
                    pass  # A live parent still owns it until adoption.
        return owned_group_members(process.pid)
    members = inspect()
    if any(state != 'Z' for _, state in members):
        signalled = True
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    while members and time.monotonic() < end:
        time.sleep(min(.05, max(0, end-time.monotonic())))
        members = inspect()
    if members:
        forced = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        # Mandatory post-deadline reaping never creates acceptance credit.
        force_end = time.monotonic()+10
        while members and time.monotonic() < force_end:
            time.sleep(.01)
            members = inspect()
    return {'label': label, 'pid': process.pid, 'exit_code': process.returncode,
            'signalled_during_cleanup': signalled, 'forced': forced,
            'remaining_group_pids': [pid for pid, _ in members],
            'group_empty': not members and process.returncode is not None}

def execute_f2(root, out, build_id, build, binaries, history, ready, readiness_path):
    """Only Phase B. Phase A and all stopped Phase C collectors are external."""
    network, public = read(root / 'network.json'), read(root / 'public.json')
    nodes, cut = network['nodes'], read(root / 'selection.json')
    native_sha = digest(root / 'engine-genesis.json')
    env = {**os.environ, 'CEC_S11_F1_ROOT': str(root), 'CEC_S11_F1_OUTPUT': str(out),
           'CEC_S11_F1_HELPER': str(binaries['helper']), 'CEC_S11_F2_HISTORY': str(history),
           'GOMAXPROCS': '2', 'RAYON_NUM_THREADS': '2'}
    owned = base.Owned(out, env)
    apps, engines, cleanup = [], [], []
    native_started = None
    result = {'schema': 'cec-s11-p4-f2-live-result-v1', 'status': 'FAIL', 'phase': 'B',
              'build_id': build_id, 'original_selection': cut, 'held_index': 3,
              'allowance_seconds': 300, 'live_work_seconds': 210, 'shutdown_reserve_seconds': 90,
              'query_scope': 'maintained Query plus exact state/guard/projection join to complete construction',
              'phase_C': 'NOT_RUN; separate stopped capture and private collectors required'}
    def app(i):
        command = [binaries['node'], '--dpos-operational-entry']
        for key, value in [('--genesis', root / f'v{i}/engine/config/genesis.json'),
                           ('--genesis-sha256', native_sha), ('--config-hash', public['config_hash_hex']),
                           ('--native-helper', binaries['helper']), ('--profile', root / 'profile'),
                           ('--store', root / f'v{i}/writer/db'), ('--identity', root / f'v{i}/writer/identity'),
                           ('--listen', nodes[i]['abci']), ('--engine-rpc', nodes[i]['rpc']),
                           ('--reopen-native-history', history / f'slot-{i}')]:
            command.extend([key, value])
        return command
    app_commands = [app(i) for i in range(3)]
    engine_commands = [[binaries['guard'], 'start', '--home', root / f'v{i}/engine',
                        '--guard-dir', root / f'v{i}/guard', '--run-id', network['run_id'],
                        '--cec-config-hash', public['config_hash_hex'], '--genesis-sha256', native_sha]
                       for i in range(3)]
    def views():
        return [read(root / f'v{i}/engine/config/cec-native-authority.json') for i in range(3)]
    def spawn(label, command):
        need(time.monotonic() < work_deadline, 'F2_WORK_DEADLINE_BEFORE_SPAWN')
        return owned.spawn(label, command)
    def drain(group, end):
        for label, process in group:
            cleanup.append(reap_owned_group(label, process, end))
    # Adopt/reap any helper orphaned by an exiting owned process. This does not
    # authorize touching another process group.
    need(ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0, 'F2_SUBREAPER_REQUIRED')
    # The exclusive root-bound marker, not output creation or readiness work,
    # starts this single live allowance. No operation can renew it.
    start = time.monotonic()
    deadline, work_deadline = start + 300, start + 210
    binding = {'schema': 'cec-s11-p4-f2-service-start-v1', 'root': str(root), 'output': str(out),
               'started_monotonic': start, 'deadline_monotonic': deadline,
               'work_deadline_monotonic': work_deadline, 'budget_seconds': 300,
               'readiness_path': str(readiness_path), 'readiness_sha256': digest(readiness_path),
               'build_id': build_id, 'role_sha256': ready['role_sha256'],
               'original_selection': cut, 'retained_files': ready['retained_files'],
               'evidence_files': ready['evidence_files'], 'history': str(history),
               'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    save(root / 's11-p4-f2-service-start.json', binding)
    native_stop_deadline = app_stop_deadline = None
    try:
        for i, command in enumerate(app_commands):
            label = f'app-reopen-{i}'
            apps.append((label, spawn(label, command)))
        def listening():
            for node in nodes[:3]:
                need(time.monotonic() < work_deadline, 'F2_LISTEN_DEADLINE')
                host, port = node['abci'].split(':')
                with socket.create_connection((host, int(port)),
                                              timeout=min(1, max(.01, work_deadline-time.monotonic()))):
                    pass
            return True
        p4.wait_until(work_deadline, [p for _, p in apps], listening, 'F2_REOPENED_LISTEN')
        owned.finite('query-f2', [binaries['test'], '--exact', SELECTOR, '--ignored', '--nocapture',
                                '--test-threads=1'], max(.01, work_deadline-time.monotonic()),
                     {'CEC_S11_F1_PHASE': 'query'})
        reopened = read(out / 'reopened.json')
        need(reopened['status'] == 'PASS_ACTUAL_REOPENED_BEFORE_ENGINES', 'ACTUAL_QUERY_PASSED')
        constructed = read(out / 'constructed.json')
        need([row['retained_writer_facts_joined_by_identical_state_hash_and_guard']
              for row in reopened['writers']] == constructed['writers'], 'ACTUAL_QUERY_FULL_CONSTRUCTION_JOIN')
        need([p4.native_cut(root, i) for i in range(3)] == cut['cuts'], 'ORIGINAL_CUTS_BEFORE_F2_NATIVE')
        need(views() == [row['projection'] for row in constructed['writers']], 'EXACT_F2_PROJECTION_BEFORE_NATIVE')
        remaining = deadline-time.monotonic()
        save(out / 'before-native-f2.json', {'elapsed_seconds': time.monotonic()-start,
             'remaining_seconds': remaining, 'L_i': [2, 2, 2], 'reopened_heights': [2, 2, 2],
             'full_construction_query_join': True, 'query_sha256': digest(out / 'reopened.json'),
             'constructed_sha256': digest(out / 'constructed.json')})
        native_started = time.monotonic()
        need(deadline-native_started >= 150 and native_started < work_deadline,
             'F2_NATIVE_150_SECONDS_HEADROOM')
        save(root / 's11-p4-f2-native-attempt.json', {'schema': 'cec-s11-p4-f2-native-attempt-v1',
             'service_start_sha256': digest(root / 's11-p4-f2-service-start.json'),
             'started_monotonic': native_started, 'deadline_monotonic': deadline,
             'output': str(out), 'root': str(root), 'count': 3, 'remaining_seconds': deadline-native_started})
        for i, command in enumerate(engine_commands):
            label = f'engine-reopen-{i}'
            engines.append((label, spawn(label, command)))
        observed = {}
        def reached():
            heights = [int(p4.bounded_rpc(node, '/status', work_deadline)[1]['sync_info']['latest_block_height'])
                       for node in nodes[:3]]
            projections = views()
            need(max(heights) < 7 and max(v['height'] for v in projections) < 7, 'STOP_BEFORE_E7')
            if min(heights) >= 4 and min(v['height'] for v in projections) >= 3:
                raw, block = p4.bounded_rpc(nodes[0], '/block?height=4', work_deadline)
                need(int(block['block']['header']['height']) == 4
                     and int(block['block']['last_commit']['height']) == 3, 'CAPTURED_H4_C3')
                base.put(out / 'captured-h4-rpc.json', raw)
                observed.update(heights=heights, projections=projections)
                return True
            return False
        p4.wait_until(work_deadline, [p for _, p in apps+engines], reached, 'F2_FRESH_C3_SIGNED_H4')
        result['progress_observation'] = observed
        result['progress_monotonic'] = time.monotonic()
        native_stop_deadline = min(deadline, time.monotonic()+45)
        stopped = p4.stop_native(engines, apps, native_stop_deadline)
        result['native_stop'] = stopped
        save(out / 'native-stop-f2.json', stopped)
        need(time.monotonic() < deadline, 'F2_FINAL_READER_DEADLINE')
        floors = [row['height'] for row in views()]
        need(all(4 <= height <= 6 for height in floors), 'FINAL_FLOORS_4_THROUGH_6')
        final_cuts = [final_signing_cut(root, i, original) for i, original in enumerate(cut['cuts'])]
        need(time.monotonic() < deadline, 'F2_FINAL_READER_DEADLINE')
        save(out / 'final-signing-f2.json', {'cuts': final_cuts, 'final_floor_i': floors})
        app_stop_deadline = min(deadline, time.monotonic()+30)
        stopped_apps = p4.stop_apps(apps, app_stop_deadline)
        result['app_stop'] = stopped_apps
        save(out / 'app-stop-f2.json', stopped_apps)
        result.update(status='PASS', F=2, L_i=[2, 2, 2], C=3, H=4,
                      final_floor_i=floors, final_private_L_i=[row['L'] for row in final_cuts])
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        # A failed ordered stop gets only the remainder of the same stop bound.
        # Cleanup is mandatory after expiry; any forced kill/overrun fails Phase B.
        shutdown_started = time.monotonic()
        native_end = native_stop_deadline if native_stop_deadline is not None else min(deadline, shutdown_started+45)
        drain([(label, p) for label, p in owned.children if label.startswith('engine-')], native_end)
        app_end = app_stop_deadline if app_stop_deadline is not None else min(deadline, time.monotonic()+30)
        drain([(label, p) for label, p in owned.children if not label.startswith('engine-')], app_end)
        reaped = time.monotonic()
        result.update(started_monotonic=start, native_started_monotonic=native_started,
                      reaped_monotonic=reaped, services_reaped_monotonic=reaped, elapsed_seconds=reaped-start,
                      cleanup=cleanup, commands=owned.records,
                      all_reaped=all(row['group_empty'] for row in cleanup))
        fallback = any(row['signalled_during_cleanup'] for row in cleanup)
        result['fallback_cleanup'] = fallback
        if reaped > deadline or fallback or any(row['forced'] for row in cleanup) or not result['all_reaped']:
            result['status'] = 'FAIL'
            result['cleanup_budget_overrun'] = reaped > deadline
        # This exclusive record is frozen once. No Phase C collector or later
        # engineering elapsed time can rewrite the live-service outcome.
        save(out / 'f2-live-result.json', result)

def main():
    os.umask(0o077)
    def interrupted(signum,frame):
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        signal.signal(signal.SIGINT,signal.SIG_IGN)
        raise KeyboardInterrupt("F1 controller interrupted")
    signal.signal(signal.SIGTERM,interrupted)
    signal.signal(signal.SIGINT,interrupted)
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--continue-retained-f2',action='store_true')
    mode.add_argument('--continue-p4-f2',action='store_true')
    parser.add_argument('--artifact-build',required=True)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--readiness',type=Path)
    args=parser.parse_args()
    if args.continue_p4_f2:
        need(args.readiness is not None and args.readiness.is_absolute(), 'EXPLICIT_F2_READINESS')
        build_id,build,binaries,history,ready=f2_preflight(args.artifact_build,args.root,args.output,args.readiness)
        execute_f2(args.root,args.output,build_id,build,binaries,history,ready,args.readiness)
    else:
        need(args.readiness is None, 'F1_HAS_NO_F2_READINESS')
        store,build_id,build=preflight(args.artifact_build,args.root)
        execute(args.root,args.output,store,build_id,build)

if __name__=='__main__':main()
