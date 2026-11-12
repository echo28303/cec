#!/usr/bin/env python3
"""B05's one isolated evidence/owner trace. Preparation never starts services."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import time

CHECKOUT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('b05_primitives', CHECKOUT/'scripts/dpos-b03-authority-continuity.py')
b03 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b03)
b01, s11, s08, base = b03.b01, b03.s11, b03.s08, b03.base
need, read, save, put, digest, encoded = base.need, base.read, base.save, base.put, base.digest, base.encoded
ROOT = CHECKOUT/'.local/dpos-b05/native-01'
MARKER = ROOT.parent/'native-use.json'
PROFILE = '144da3014a12d00bd66aca7c57909c9ec0a857a398de04a856da060e2997ff55'
SELECTOR = 'b05_native_tests::native_phase'


def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def checked_public(root):
    public,network,custody=read(root/'public.json'),read(root/'network.json'),read(root/'custody-context.json')
    need(public['schema']=='cec-b05-native-serious-owner-public-v1' and public['profile']==PROFILE
         and public['epoch_blocks']==5 and public['block_interval_ms']==12000, 'AUTHENTICATED_B05_PROFILE')
    need(network['schema']=='cec-b05-native-loopback-v1' and len(network['nodes'])==5
         and custody['root']==str(root) and custody['custody_saved_and_read_back_before_fixture'] is True, 'B05_EXACT_FRESH_CUSTODY')
    indices=public['engine_writer_indices']
    need(len(indices)==4 and sorted(indices)==list(range(4))
         and public['offender_financial_slot']==public['successor_writer_index']==indices[public['offender_engine_index']], 'B05_ENGINE_FINANCIAL_SLOT_BIJECTION')
    roster=json.loads(bytes.fromhex(public['app_state']['network_descriptor_hex']))['roster']
    need(len(roster)==4 and len(custody['financial_public_hex'])==4 and len(custody['native_public_hex'])==5, 'B05_ROSTER_SHAPE')
    for i,node in enumerate(network['nodes']):
        need(node['index']==i and node['public_key_hex']==custody['native_public_hex'][i], 'B05_RETAINED_NATIVE_PUBLIC_IDENTITY')
        if i<4:
            row=next(r for r in roster if r['comet_public_key_hex']==node['public_key_hex'])
            need(row['cec_public_key_hex']==custody['financial_public_hex'][indices[i]], 'B05_ACTUAL_ENGINE_WRITER_MAPPING')
    return public


def environment(root):
    return {**os.environ, 'CEC_B05_ROOT':str(root), 'CEC_B05_HELPER':str(root/'bin/helper'),
            'GOMAXPROCS':'2', 'RAYON_NUM_THREADS':'2'}


def phase(owned, root, name, seconds=300, history=None):
    label=name
    index=1
    while (root/(label+'.stdout')).exists():
        index+=1
        label=f'{name}-{index:02d}'
    owned.finite(label, [root/'bin/test','--exact',SELECTOR,'--ignored','--nocapture','--test-threads=1'],
                 seconds, {'CEC_B05_PHASE':name, **({'CEC_B05_HISTORY':str(history)} if history else {})})


def preflight(selection):
    artifacts = base.module('b05_artifacts', CHECKOUT/'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need(set(build['roles']) == {'node','test','engine','guard','helper','inspector','fixture','driver'}, 'EXACT_B05_ROLES')
    p = build['provenance']
    need(p['boundary'] == 'B05' and p['profile'] == PROFILE, 'B05_PROFILE')
    need(build['roles']['driver']['sha256'] == digest(Path(__file__)), 'REVIEWED_B05_DRIVER')
    for path, expected in p['input_source_sha256'].items():
        need(digest(CHECKOUT/path) == expected, 'REVIEWED_SOURCE_'+path)
    for role, name in [('guard','engine-guard-b03-authority-continuity-lock.json'),
                       ('helper','abci-observer-b03-authority-continuity-lock.json')]:
        need(build['roles'][role]['sha256'] == read(CHECKOUT/'artifacts'/name)['binary_sha256'], 'PINNED_'+role)
    need(build['roles']['engine']['sha256'] == read(CHECKOUT/'artifacts/abci-engine-lock.json')['engine']['binary_sha256'], 'PINNED_ENGINE')
    need(set(p['role_origins']) == set(build['roles']), 'ACTUAL_PER_ROLE_ORIGINS')
    return store, build_id, build


def original(root, command, index):
    public, network = read(root/'public.json'), read(root/'network.json')
    return [root/'bin/guard',command,'--home',root/f'v{index}/engine','--guard-dir',root/f'v{index}/guard',
            '--run-id',network['run_id'],'--cec-config-hash',public['config_hash_hex'],
            '--genesis-sha256',digest(root/'engine-genesis.json')]


def prepare(root, store, build_id, build):
    need(root == ROOT and not root.exists() and not MARKER.exists(), 'ONE_FRESH_EXACT_B05_ROOT')
    root.mkdir(mode=0o700)
    need(root.resolve()==root and stat.S_IMODE(root.stat().st_mode)==0o700
         and root.stat().st_uid==os.geteuid(), 'B05_PRIVATE_CANONICAL_ROOT')
    sync_directory(root.parent)
    (root/'bin').mkdir(mode=0o700)
    (root/'history').mkdir(mode=0o700)
    (root/'captures').mkdir(mode=0o700)
    binaries = {role:store.materialize(row['sha256'],root/'bin'/role,row['bytes']) for role,row in build['roles'].items()}
    save(root/'artifact-build.json',{'build_id':build_id,'build':build})
    owned = b01.Owned(root,environment(root))
    try:
        # Go's test binary exits zero even when no selector matches. Establish
        # exact nonzero selector applicability before creating any custody.
        for label, role, selector in [
            ('native-evidence-selector', 'fixture', 'TestB05NativeDuplicateVoteAfterRotation'),
            ('native-export-selector', 'inspector', 'TestB05StoppedPublicCaptureFromJob'),
        ]:
            owned.finite(label, [binaries[role], '-test.list=^'+selector+'$'], 30)
            need((root/(label+'.stdout')).read_text().splitlines() == [selector], 'B05_NONZERO_'+label)
        owned.finite('native-phase-selector', [binaries['test'], '--list', '--exact', SELECTOR], 30)
        need([line for line in (root/'native-phase-selector.stdout').read_text().splitlines() if line]
             == [SELECTOR+': test', '1 test, 0 benchmarks'], 'B05_NONZERO_NATIVE_PHASE')
        numbers, nodes = b03.ports(15), []
        for i in range(5):
            directory=root/f'v{i}';directory.mkdir(mode=0o700)
            home, guard = directory/'engine', directory/'guard'
            owned.finite(f'provision-{i}',[binaries['guard'],'provision','--home',home,'--guard-dir',guard],60)
            identity=read(root/f'provision-{i}.stdout')
            protected=[home/'config/priv_validator_key.json',home/'data/priv_validator_state.json',
                       home/'config/node_key.json',guard/'journal.bin']
            before=[digest(p) for p in protected]
            owned.finite(f'engine-init-{i}',[binaries['engine'],'init','--home',home],60)
            need(before == [digest(p) for p in protected], 'FRESH_CUSTODY_PRESERVED')
            nodes.append({'index':i,'rpc':f'http://127.0.0.1:{numbers[3*i+1]}','abci':f'127.0.0.1:{numbers[3*i]}',
                          'p2p':f'127.0.0.1:{numbers[3*i+2]}','node_id':identity['node_id'],
                          'public_key_hex':identity['public_key_hex'],'pub_key':read(home/'config/genesis.json')['validators'][0]['pub_key']})
        save(root/'network.json',{'schema':'cec-b05-native-loopback-v1','run_id':os.urandom(16).hex(),'nodes':nodes})
        phase(owned,root,'init',600)
        public=checked_public(root)
        powers={p['consensus_hex']:p['power'] for p in public['powers']}
        offender=public['offender_engine_index']
        total=sum(powers.values());bad=powers[nodes[offender]['public_key_hex']]
        need(len(powers)==4 and all(p>0 for p in powers.values()) and 3*(total-bad)>2*total, 'SURVIVING_WEIGHTED_QUORUM')
        genesis=read(root/'v0/engine/config/genesis.json')
        genesis.update(chain_id=public['chain_id'],initial_height='1',app_hash=public['app_hash_hex'].upper(),
                       app_state=public['app_state'],genesis_time=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))
        genesis['validators']=[{'address':hashlib.sha256(bytes.fromhex(n['public_key_hex'])).digest()[:20].hex().upper(),
                                'pub_key':n['pub_key'],'power':str(powers[n['public_key_hex']]),'name':f'v{n["index"]}'} for n in nodes[:4]]
        genesis['consensus_params']['block'].update(max_bytes='2097152',max_gas='-1')
        genesis['consensus_params']['evidence'].update(max_age_duration=str(6*86400*10**9),max_age_num_blocks='4096',max_bytes='8192')
        genesis['consensus_params'].setdefault('version',{})['app']='0'
        genesis['consensus_params'].setdefault('abci',{})['vote_extensions_enable_height']='0'
        save(root/'engine-genesis.json',genesis)
        lab=base.module('b05_lab',CHECKOUT/'scripts/cec-lab')
        for n in nodes:
            i=n['index'];directory=root/f'v{i}/engine/config'
            (directory/'genesis.json').write_bytes(encoded(genesis))
            os.chmod(directory/'genesis.json',0o600)
            with (directory/'genesis.json').open('rb') as saved:os.fsync(saved.fileno())
            peers=','.join(f'{p["node_id"]}@{p["p2p"]}' for p in nodes if p!=n)
            s08.configure(lab,directory/'config.toml',n,peers)
            with (directory/'config.toml').open('rb') as saved:os.fsync(saved.fileno())
            sync_directory(directory)
            if i<4:
                owned.finite(f'genesis-pop-{i}',[binaries['guard'],'genesis-pop','--home',directory.parent,
                    '--guard-dir',root/f'v{i}/guard','--input',root/f'genesis-pop-request-{i}.json'],60)
                want,got=read(root/f'genesis-pop-expected-{i}.json'),read(root/f'genesis-pop-{i}.stdout')
                need(all(got[k]==want[k] for k in ('public_key_hex','signature_hex')), 'GENESIS_POP')
                owned.finite(f'bind-{i}',original(root,'bind',i),60)
            else:
                owned.finite('successor-pop',[binaries['guard'],'continuity-pop','--home',directory.parent,
                    '--guard-dir',root/'v4/guard','--input',root/'successor-pop-request.json'],60)
                want,got=read(root/'successor-pop-expected.json'),read(root/'successor-pop.stdout')
                need(all(got[k]==want[k] for k in ('public_key_hex','signature_hex')), 'SUCCESSOR_POP')
        phase(owned,root,'preflight')
        save(root/'prepared.json',{'build_id':build_id,'profile':PROFILE,'controller_sha256':digest(Path(__file__)),
             'genesis_sha256':digest(root/'engine-genesis.json'),'root':str(root),
             'survivor_power':total-bad,'offender_power':bad,'total_power':total,
             'candidate_sha256':{p.name:digest(p) for p in root.glob('*.candidate')},'services_started':False})
        sync_directory(root)
    finally:
        save(root/'preparation-cleanup.json',b01.cleanup(owned))


def checked_capture(root, output, job):
    captured=read(output/'capture.json')
    need(captured['schema']==job['schema'].replace('-job-v1','-capture-v1') and captured['sources_unchanged'] is True
         and captured['status']=='VERIFIED_PUBLIC_NATIVE_CLOSURE_NOT_CEC_REPLAY'
         and captured['captured_height']==job['expected_height'] and captured['run_id']==job['run_id']
         and captured['config_hash']==job['config_hash'] and captured['engine_genesis_sha256']==job['engine_genesis_sha256']
         and captured['capture_binary_sha256']==job['capture_binary_sha256'], 'B05_EXPORTER_CONSUMER_CONTEXT')
    requested={s['index']:s for s in job['slots']}
    need(len(captured['slots'])==len(requested) and {s['index'] for s in captured['slots']}==set(requested), 'B05_CAPTURED_SLOTS')
    for slot in captured['slots']:
        need(slot['height']==job['expected_height'] and slot['app_hash_hex']==requested[slot['index']]['expected_app_hash'], 'B05_CAPTURED_HEAD')
        for row in slot['files']:
            path=output/row['path']
            need(path.resolve().is_relative_to(output) and path.stat().st_size==row['bytes'] and digest(path)==row['sha256'], 'B05_CAPTURED_BYTES')
    return captured


def capture_stopped(owned,root,label,active,projections,height,seconds):
    network,public=read(root/'network.json'),read(root/'public.json')
    output=root/'captures'/label;output.mkdir(mode=0o700)
    job={'schema':'cec-b05-stopped-public-history-job-v1','run':str(root),'run_id':network['run_id'],
         'config_hash':public['config_hash_hex'],'engine_genesis_sha256':digest(root/'engine-genesis.json'),
         'capture_binary_sha256':digest(root/'bin/inspector'),'expected_height':height,'output_directory':str(output),
         'slots':[{'index':i,'public_key_hex':network['nodes'][i]['public_key_hex'],
             'native_config_sha256':digest(root/f'v{i}/engine/config/config.toml'),
             'expected_height':height,'expected_app_hash':projections[i]['app_hash_hex']} for i in active]}
    jobpath=root/f'capture-job-{label}.json';save(jobpath,job)
    owned.finite('capture-'+label,[root/'bin/inspector','-test.v','-test.run=^TestB05StoppedPublicCaptureFromJob$','-test.timeout=290s'],
                 seconds,{'CEC_B05_CAPTURE_JOB':str(jobpath)})
    checked_capture(root,output,job)
    return output


def exclusive_marker(value):
    fd=os.open(MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(encoded(value));f.flush();os.fsync(f.fileno())
        fd=os.open(MARKER.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    except BaseException:
        # Even a partial marker consumes this one allowance.
        raise


def routine_schedule(r):
    h=((r+4)//5)*5
    return {'R':r,'H':h,'E':h+2,'parent':h+1,'follow':h+3}


def run(root, build_id, build, review_path):
    need(root == ROOT and review_path is not None and not MARKER.exists(), 'B05_REVIEW_AND_UNUSED_WINDOW')
    prepared,review=read(root/'prepared.json'),read(review_path)
    need(prepared['build_id']==build_id and prepared['profile']==PROFILE
         and review['build_id']==build_id and review['controller_sha256']==digest(Path(__file__))
         and review['independent_review']=='PASS' and review['focused_checks']=='PASS', 'B05_REVIEWED_READY')
    evidence=review['reached_path_evidence']
    for boundary in ('first_late_mature_redeem','same_block_timely_owner','natural_terminal_refusal',
                     'exporter_consumer','affected_implementation_review'):
        row=evidence[boundary];path=Path(row['path'])
        need(path.is_absolute() and path.resolve()==path and path.is_file()
             and digest(path)==row['sha256'], 'B05_REACHED_PATH_'+boundary)
    need(prepared['genesis_sha256']==digest(root/'engine-genesis.json'), 'B05_ORIGINAL_GENESIS')
    for name,expected in prepared['candidate_sha256'].items():
        need(digest(root/name)==expected,'B05_ORIGINAL_CANDIDATE')
    for role,row in build['roles'].items():
        need(digest(root/'bin'/role)==row['sha256'], 'B05_MATERIALIZED_'+role)
    # These are read-only observation routines. Their source bytes are in this
    # build's input closure; no B03 task/controller entry point is invoked.
    observe=base.module('b05_app_observation',CHECKOUT/'scripts/dpos-b03-f1.py')
    owned=b01.Owned(root,environment(root))
    nodes,public=read(root/'network.json')['nodes'],checked_public(root)
    offender=int(public['offender_engine_index'])
    survivors=[i for i in range(4) if i!=offender]
    writer_indices=public['engine_writer_indices']
    result={'status':'FAIL','native_budget_seconds':1200,'work_seconds':1020,'cleanup_reserve_seconds':180,'stops':[]}
    current_history=root/'history'
    histories={i:current_history for i in range(5)}
    expected={i:{'height':0,'state_hash':public['app_hash_hex']} for i in range(5)}
    apps,engines,active,generation=[],[],[],0
    started=time.monotonic()
    deadline,work_end=started+1200,started+1020
    st=root.stat()
    exclusive_marker({'schema':'cec-dpos-b05-native-use-v1','task':'B05','root':str(root),
        'device':st.st_dev,'inode':st.st_ino,'owner_uid':st.st_uid,'profile':PROFILE,'build_id':build_id,
        'source_revision':build['provenance']['source_revision'],'roles':build['roles'],
        'review_sha256':digest(review_path),'prepared_sha256':digest(root/'prepared.json'),
        'candidate_sha256':prepared['candidate_sha256'],'started_monotonic':started,
        'deadline_monotonic':deadline,'work_end_monotonic':work_end,'window_seconds':1200,
        'cleanup_reserve_seconds':180,'consumed_even_if_first_spawn_fails':True})
    save(root/'native-deadline.json',{'started_monotonic':started,'deadline_monotonic':deadline,'work_end_monotonic':work_end})
    def budget(seconds):
        need(work_end-time.monotonic()>=seconds,'B05_NATIVE_TAIL_HEADROOM')
    def command(i):
        writer=writer_indices[i] if i<4 else public['offender_financial_slot']
        return [root/'bin/node','--dpos-authority-continuity','--genesis',root/f'v{i}/engine/config/genesis.json',
            '--genesis-sha256',digest(root/'engine-genesis.json'),'--config-hash',public['config_hash_hex'],
            '--native-helper',root/'bin/helper','--profile',root/'profile','--store',root/f'v{writer}/writer/db',
            '--identity',root/f'v{writer}/writer/identity','--listen',nodes[i]['abci'],'--engine-rpc',nodes[i]['rpc'],
            '--reopen-native-history',histories[i]]
    def launch(indices,bind=None):
        nonlocal apps,engines,active,generation
        budget(100);generation+=1;active=list(indices)
        apps=[(f'app-{generation}-{i}',owned.spawn(f'app-{generation}-{i}',command(i))) for i in active]
        def ready():
            for i in active:
                observe.checked_application(nodes[i]['abci'],root/f'v{i}/engine/config/cec-native-authority.json',
                    public['config_hash_hex'],expected[i],work_end)
                projection=read(root/f'v{i}/engine/config/cec-native-authority.json')
                need(projection['schema']=='cec-native-authority-b03-continuity-v1'
                     and projection['profile_hex']==PROFILE and projection['config_hex']==public['config_hash_hex']
                     and projection['engine_genesis_sha256']==prepared['genesis_sha256'], 'B05_ACTUAL_APPLICATION_CONTEXT')
                live={nodes[j]['public_key_hex'] for j in active}
                for schedule in ('current','next','next_plus_one'):
                    powers=projection[schedule]
                    if schedule=='current' and projection['height']==0:
                        need(not powers,'B05_GENESIS_HAS_NO_CURRENT_BLOCK')
                        continue
                    total=sum(row['power'] for row in powers)
                    surviving=sum(row['power'] for row in powers if row['key_hex'] in live)
                    need(total>0 and 3*surviving>2*total, 'B05_SURVIVING_WEIGHTED_'+schedule)
            return True
        s11.wait_until(work_end,[p for _,p in apps],ready,'B05_APPLICATION_ACTUAL_INFO_QUERY_PROJECTION')
        if bind is not None:
            owned.finite(f'bind-successor-{generation}',original(root,'bind',bind),min(45,work_end-time.monotonic()))
        engines=[(f'engine-create-{generation}-{i}',owned.spawn(f'engine-create-{generation}-{i}',original(root,'start',i))) for i in active]
        s11.wait_until(work_end,[p for _,p in apps+engines],lambda:all('sync_info' in s11.bounded_rpc(nodes[i],'/status',work_end)[1] for i in active),'B05_NATIVE_READY')
    def tip():
        observe.require_live_actors(apps+engines)
        return min(int(s11.bounded_rpc(nodes[i],'/status',work_end)[1]['sync_info']['latest_block_height']) for i in active)
    def wait(h):
        return s11.wait_until(work_end,[p for _,p in apps+engines],lambda:tip()>=h,'B05_NATIVE_HEIGHT_'+str(h))
    def finite(name,minimum=60):
        budget(minimum)
        phase(owned,root,name,min(300,work_end-time.monotonic()),current_history)
    def stop(label):
        nonlocal apps,engines,current_history
        budget(55)
        native=s11.stop_native(engines,apps,min(work_end,time.monotonic()+45))
        projections={i:read(root/f'v{i}/engine/config/cec-native-authority.json') for i in active}
        heights={p['height'] for p in projections.values()}
        need(len(heights)==1,'B05_STOPPED_APPLICATION_HEIGHT_AGREEMENT')
        h=next(iter(heights))
        app_stops=s11.stop_apps(apps,min(work_end,time.monotonic()+45))
        apps,engines=[],[]
        captured=capture_stopped(owned,root,label,active,projections,h,min(300,work_end-time.monotonic()))
        for i in active:
            expected[i]={'height':h,'state_hash':projections[i]['app_hash_hex']}
            histories[i]=captured/f'v{i}'
        current_history=histories[active[0]]
        save(root/'current-history.json',{'history':str(current_history),'height':h,'slots':{str(i):str(histories[i]) for i in active}})
        result['stops'].append({'label':label,'height':h,'native':native,'applications':app_stops,'capture':str(captured)})
        return h
    def submit(stem):
        budget(30)
        raw,response=s11.bounded_rpc(nodes[active[0]],'/broadcast_tx_sync?tx=0x'+(root/f'{stem}.entry').read_bytes().hex(),work_end)
        put(root/f'{stem}-submission.json',raw)
        need(int(response['code'])==0,'B05_NATIVE_ADMISSION_'+stem)
        wanted=(root/f'{stem}.entry').read_bytes();scanned=0
        import base64
        while True:
            current=tip()
            for h in range(scanned+1,current+1):
                _,block=s11.bounded_rpc(nodes[active[0]],f'/block?height={h}',work_end)
                txs=block['block']['data'].get('txs') or []
                matches=sum(base64.b64decode(t,validate=True)==wanted for t in txs)
                need(matches<=1,'B05_ONCE_ONLY_INCLUSION')
                if matches:return h
            scanned=current
            need(time.monotonic()<work_end,'B05_INCLUSION_DEADLINE')
            time.sleep(.1)
    try:
        launch(range(4))
        result['adopt_R']=submit('adopt')
        stop('adopted')
        finite('cuts')
        finite('certify-exit')
        launch(range(4))
        result['exit_R']=submit('exit')
        stop('exit-requested')
        finite('cuts')
        finite('certify-rotate')
        launch(range(4))
        rotation=routine_schedule(submit('rotate'))
        result['rotation']=rotation
        save(root/'key-schedule.json',rotation)
        wait(rotation['parent'])
        need(stop('rotation-E-minus-one')==rotation['parent'],'B05_EXACT_ROTATION_PARENT')
        save(root/'anchor-request.json',{'height':rotation['parent']})
        finite('anchor')
        finite('cuts')
        b03.transfer_native(root,survivors[0],4,rotation['parent'])
        expected[4]=expected[survivors[0]].copy();histories[4]=histories[survivors[0]]
        launch(survivors+[4],4)
        wait(rotation['follow'])
        job={'schema':'cec-dpos-b05-duplicate-vote-job-v1','offender_consensus_hex':nodes[offender]['public_key_hex'],
             # The exact selected test-only adversary authenticates and signs
             # historical H1; owner inclusion may legitimately occur later.
             'successor_consensus_hex':nodes[4]['public_key_hex'],'offense_height':1,
             'observed_rotation_height':rotation['E'],'rpc_node':survivors[0],'offender_node':offender}
        save(root/'duplicate-vote-job.json',job)
        budget(200)
        owned.finite('timely-evidence-submit',[root/'bin/fixture','-test.v','-test.run=^TestB05NativeDuplicateVoteAfterRotation$','-test.timeout=45s'],45,
            {'CEC_B05_NATIVE_ROOT':str(root),'CEC_B05_DV_JOB':str(root/'duplicate-vote-job.json')})
        submitted=read(root/'evidence-submission.json')
        identity=submitted['evidence_hash_hex'].lower()
        def evidence_height():
            current=tip()
            for h in range(rotation['follow'],current+1):
                _,block=s11.bounded_rpc(nodes[active[0]],f'/block?height={h}',work_end)
                if block['block']['evidence'].get('evidence'):
                    return h
            return False
        r=s11.wait_until(work_end,[p for _,p in apps+engines],evidence_height,'B05_ACTUAL_EVIDENCE_INCLUSION')
        result['evidence_R']=r;result['evidence_hash_hex']=identity
        stop('evidence-finalized')
        finite('prepare-realize',180)
        finite('cuts',150)
        finite('certify-realize',120)
        # The unaffected pre-removal authority already has >2/3 power. Its real
        # signed blocks establish the delayed removal; no replacement signer.
        launch(survivors)
        realized=submit('realize')
        f=max(realized,r+2)
        result['realize_R']=realized
        wait(f+1)
        stopped=stop('final-named-checkpoint')
        save(root/'selection.json',{'final_height':f,'signed_follow_on':f+1,'latest_height':stopped,
             'evidence_R':r,'rotation_E':rotation['E'],'adopt_R':result['adopt_R'],'exit_R':result['exit_R']})
        result.update(status='PASS_NATIVE_EXECUTION_PENDING_STOPPED_VERIFICATION',F=f,F_plus_1=f+1,latest=stopped)
    except BaseException as error:
        result['error_type']=type(error).__name__;result['error']=str(error)
        raise
    finally:
        result['cleanup']=b01.cleanup(owned,deadline)
        result['elapsed_seconds']=time.monotonic()-started
        result['commands']=owned.records
        result['remaining_groups']=[row for row in result['cleanup'] if not row['group_empty']]
        save(root/'result.json',result)


def collect(root):
    selection=read(root/'current-history.json')
    owned=b01.Owned(root,environment(root))
    try:
        phase(owned,root,'replay',300,Path(selection['history']))
    finally:
        save(root/'stopped-verification-cleanup.json',b01.cleanup(owned))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','run','collect'])
    parser.add_argument('--build',required=True)
    parser.add_argument('--review',type=Path)
    args=parser.parse_args()
    store,build_id,build=preflight(args.build)
    if args.action=='prepare':prepare(ROOT,store,build_id,build)
    elif args.action=='run':run(ROOT,build_id,build,args.review)
    else:collect(ROOT)


if __name__=='__main__':main()
