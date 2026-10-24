#!/usr/bin/env python3
"""Separately tagged, bounded admitted-collector-loss publication experiment.

Import-only concrete controller stages. P authenticates and pins this module,
the fixed wallet/lifecycle components and genuine fixture before constructing
the class. No arbitrary callbacks, new signer, network API, proof generation
path or implicit retries are introduced. Component tests are not native proof.
"""
from __future__ import annotations

import base64
import contextlib
from pathlib import Path
import time

NS = 10**9
SURVIVORS = ('v000','v002','v003')
ROLES = ('v000','v001','v002','v003')
KINDS = ('payment','reservation_certificate','publish_vote')
MAX_ARTIFACT_CALLS = 240
MAX_ARTIFACT_BYTES = MAX_ARTIFACT_CALLS * 65537


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def schedule(arm):
    need(type(arm) is int and arm > 0, 'COLLECTOR_ARM_TIME')
    return {name:arm+seconds*NS for name,seconds in {
        'arm_ns':0,'gate_ready_ns':5,'node_ready_ns':45,'survivors_ready_ns':85,
        'admission_ns':110,'before_verify_ns':140,'victim_stop_ns':160,
        'after_verify_ns':205,'release_ns':210,'release_observed_ns':215,
        'replacement_ns':265,'receipt_ns':325,'receipt_verify_ns':355,
        'receive_final_ns':395,'restart_ns':425,'checkpoint_ready_ns':510,
        'receive_checkpointed_ns':560,'replay_ns':680,'native_stop_ns':710,
        'inspect_ns':805,'gate_end_ns':820}.items()}


def artifact(S, raw, tx, kind):
    """Strict canonical envelope/body decoding; native oracle verifies bytes."""
    need(type(raw) is bytes and 0 < len(raw) <= 65536, 'COLLECTOR_ARTIFACT_BODY_BOUND')
    value = S.parsed(raw,65536)
    need(type(value) is dict and set(value) == {'ok','code','data'}, 'COLLECTOR_ARTIFACT_FIELDS')
    if value == {'ok':False,'code':'NOT_FOUND','data':None} and value['ok'] is False:
        return None
    need(value['ok'] is True and value['code'] is None and type(value['data']) is dict,
         'COLLECTOR_ARTIFACT_STATUS')
    data = value['data']
    need(set(data) == {'tx_id_hex','kind','artifact_b64'} and data['tx_id_hex'] == tx
         and data['kind'] == kind and type(data['artifact_b64']) is str, 'COLLECTOR_ARTIFACT_CONTEXT')
    try:
        decoded = base64.b64decode(data['artifact_b64'],validate=True)
    except (ValueError,TypeError):
        raise Failure('COLLECTOR_ARTIFACT_BASE64') from None
    need(0 < len(decoded) <= 65536 and base64.b64encode(decoded).decode() == data['artifact_b64'],
         'COLLECTOR_ARTIFACT_CANONICAL')
    return decoded


def release_join(S, delivery, actual, plan, deadlines, gate_ready, node_start, victim_stop, node_ready):
    need(type(actual) is dict and set(actual) == {'input_sha256','context','scheduled_release_ns','actual_release_ns','evidence_sha256'}
         and actual['input_sha256'] == delivery.input_sha
         and S.encoded(actual['context']) == S.encoded(plan['context'])
         and actual['scheduled_release_ns'] == deadlines['release_ns']
         and actual['evidence_sha256'] == S.sha(delivery.release_evidence), 'COLLECTOR_RELEASE_JOIN')
    live=S.parsed(delivery.release_raw)
    armed=live['events'][0]['observed_ns']
    need(type(armed) is int and deadlines['arm_ns'] <= armed <= gate_ready <= node_start <= node_ready
         and node_ready < deadlines['node_ready_ns'] and gate_ready-deadlines['arm_ns'] <= 5*NS
         and type(victim_stop) is int and node_ready <= victim_stop < deadlines['victim_stop_ns']
         and victim_stop < deadlines['release_ns']
         and type(actual['actual_release_ns']) is int
         and deadlines['release_ns'] <= actual['actual_release_ns'] <= S.now_ns() < deadlines['release_observed_ns']
         and live['actual_release_ns'] == actual['actual_release_ns'], 'COLLECTOR_ARM_START_STOP_RELEASE_ORDER')
    return actual['actual_release_ns']-armed


def secondary(primary, error):
    if primary is not error:
        previous=getattr(primary,'cec_secondary_errors',())
        if type(previous) is not tuple or not all(isinstance(e,BaseException) for e in previous):previous=()
        primary.cec_secondary_errors=(*previous,error)[:8]


def session_type(P, L, W, R):
    """P passes reviewed import-only modules; production accepts no overrides."""
    S,G,D,A,V = P.S,P.G,P.D,P.A,P.V

    class CollectorLossSession(P.Session):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.freeze_sha=args[0] if args else kwargs['freeze_sha']
            self.freeze_raw=S.encoded(self.value)
            self.attempted=self.failed=False
            need(self.value['schema'] == 'cec-collector-loss-namespace-freeze-v1', 'COLLECTOR_TAG_REQUIRED')
            self.lifecycle = self.recovery_lifecycle = self.wallet = None
            self.calls,self.bytes = 0,0
            self.seen = {}
            self.result = {'schema':'cec-collector-loss-namespace-result-v1','status':'RUNNING',
                'native_collector_loss_acceptance':'NOT_CLAIMED',
                'scope':'Admitted isolated collector service lost before any receipt; exact-byte replacement and genuine receipt/checkpoint required. No worker-instruction claim.',
                'stages':{},'cleanup':[]}

        def continuity(self):
            need(not self.failed and S.encoded(self.value) == self.freeze_raw, 'COLLECTOR_SESSION_CHANGED_OR_FAILED')
            self.held.assert_held(self.run)
            if self.recovery_lifecycle is not None:
                state = self.recovery_lifecycle.continuity()
            elif self.lifecycle is not None:
                state = self.lifecycle.continuity()
            else:
                S.daemons_live(self.run,self.items)
                state = {'initial_eight_live':True}
            self.delivery.live_children()
            S.check_logs()
            for role,holder in self.holders.items():
                S.owned_identity(holder,True)
                need(S.namespaces(holder['child'].pid) == holder['namespace'], 'COLLECTOR_HOLDER_CONTINUITY')
                S.mod('exec').namespace_identity(self.net_fds[role],'net',holder['namespace']['net'])
            return state

        def fixture(self,action,until,*,phase=None,signed_height=None):
            self.deadline(until)
            need(S.encoded(P.load_freeze(self.freeze_sha)) == self.freeze_raw == S.encoded(self.value),
                 'COLLECTOR_HELD_FREEZE_CHANGED')
            self.held.assert_held(self.run)
            seed = S.parsed(S.read(S.DIRECTORY/'publication-seed-input.json',65536),65536) if action == 'seed' else None
            pre = None if self.fixture_result is None else self.fixture_result['pre_state_sha256']
            job = V.collector_fixture_job(action,self.run,self.directory,seed,pre,phase=phase,signed_height=signed_height)
            name = action+('-'+phase if phase is not None else '')
            path = self.directory/(name+'-job.json')
            S.new_file(path,S.encoded(job))
            offline = 'seed' if action == 'seed' else 'inspect' if action == 'inspect-takeover' else None
            with S.deadline_scope(until):
                if offline:
                    need(all(i['record'].get('reaped') and i['record'].get('identity_absent')
                         and i['record'].get('exit_code') == 0 for i in self.items), 'COLLECTOR_OFFLINE_STOPPED')
                    S.persisted_owned(self.run,self.items)
                    self.phases.release_for_helper(offline,self.run)
                raw,item = S.command('collector-'+name,
                    [self.value['fixture_helper']['path'],'--input',str(path)],self.value['fixture_helper']['sha256'],
                    min(120,max(1,int(S.remaining(120)))),maximum=65536,workers=1)
                need(item['record']['reaped'] and item['record']['identity_absent'] and item['record']['exit_code'] == 0,
                     'COLLECTOR_FIXTURE_TERMINAL')
                if offline:
                    held = self.phases.reacquire(offline)
                    ops = P.operations(held)
                    run = S.mod('lab').Run(held.path,context=S.mod('lab').RunContext(ops))
                    need(run.manifest_hash == self.run.manifest_hash and run.manifest == self.run.manifest,
                         'COLLECTOR_PHASE_RUN_CHANGED')
                    self.run,self.ops,self.held,S.RUN = run,ops,held,run
                S.new_file(self.directory/(name+'-helper.log'),raw)
                value = S.parsed(S.read(Path(job['output']),1024**2),1024**2)
                pre_raw = S.read(self.directory/'pre-state.json',1024**2)
                V.validate_collector_fixture_result(value,action,self.run,S.sha(pre_raw),self.fixture_result,
                    phase=phase,signed_height=signed_height)
                need(S.encoded(P.load_freeze(self.freeze_sha)) == self.freeze_raw == S.encoded(self.value),
                     'COLLECTOR_HELD_FREEZE_CHANGED')
                S.remaining()
            if action == 'seed':
                self.fixture_result = value
            return value

        def deadline(self,until):
            need(type(until) is int and S.now_ns() < until <= S.PLAN['work_deadline_ns']
                 and (S.CALL_DEADLINE_NS is None or until <= S.CALL_DEADLINE_NS), 'COLLECTOR_ABSOLUTE_DEADLINE')

        def slots(self,rounds,until,reserve_ns):
            self.deadline(until)
            start=S.now_ns();last_started=None
            for index in range(rounds):
                slot=start+index*2*NS
                # Consume missed slots; a slow request never creates a burst.
                if index and S.now_ns() > slot:
                    continue
                while S.now_ns() < slot:
                    self.continuity();time.sleep(S.remaining(min(.1,(slot-S.now_ns())/NS)))
                S.remaining()
                if S.now_ns()+reserve_ns >= until:return
                if last_started is not None and S.now_ns()-last_started < 2*NS:continue
                last_started=S.now_ns()
                yield index

        @contextlib.contextmanager
        def observations(self,path,rows):
            primary=None
            try:yield
            except BaseException as error:
                primary=error
                raise
            finally:
                try:S.new_file(path,S.encoded(rows),maximum=65536)
                except BaseException as error:
                    if primary is None:raise
                    secondary(primary,error)

        def query(self,guard,role,kind,until):
            self.deadline(until)
            need(role in ROLES and kind in (*KINDS,'receipt'), 'COLLECTOR_FIXED_ARTIFACT_QUERY')
            self.continuity()
            need(self.calls < MAX_ARTIFACT_CALLS and self.bytes+65537 <= MAX_ARTIFACT_BYTES,
                 'COLLECTOR_FIXED_ARTIFACT_BUDGET')
            query = {'operation':'get_artifact','tx_id_hex':self.fixture_result['tx_id_hex'],'kind':kind}
            self.calls += 1
            started = S.now_ns()
            raw = guard.request(role,query,deadline_ns=until,timeout=1,max_bytes=A.MAX_BODY)
            self.bytes += len(raw)
            value = artifact(S,raw,self.fixture_result['tx_id_hex'],kind)
            observed = S.now_ns()
            need(observed < until, 'COLLECTOR_ARTIFACT_LATE')
            self.continuity()
            return query,raw,value,{'role':role,'kind':kind,'started_ns':started,'observed_ns':observed,
                'deadline_ns':until,'transport_sequence':guard.sequence-1,'body_sha256':S.sha(raw)}

        def absence(self,guard,directory,roles,until):
            self.deadline(until)
            need(tuple(roles) in (ROLES,SURVIVORS), 'COLLECTOR_ABSENCE_CENSUS')
            rows=[]
            for role in roles:
                query,raw,value,row = self.query(guard,role,'receipt',until)
                need(value is None and len(raw) <= 1024, 'COLLECTOR_RECEIPT_MUST_BE_ABSENT')
                S.new_file(directory/f'request-{role}-receipt.json',S.encoded(query))
                S.new_file(directory/f'response-{role}-receipt.raw',raw)
                rows.append(row)
            return rows

        def survivors(self,guard,phase,until):
            need(phase in ('before-loss','after-loss'), 'COLLECTOR_SURVIVOR_PHASE')
            self.deadline(until)
            directory = self.directory/('collector-'+phase)
            directory.mkdir(mode=0o700)
            pending = {(role,kind) for role in SURVIVORS for kind in KINDS}
            rows=[]
            with self.observations(directory/'observations.json',rows), S.deadline_scope(until):
                for _ in self.slots(12,until,2*NS):
                    for role,kind in sorted(pending):
                        query,raw,value,row = self.query(guard,role,kind,until)
                        rows.append(row)
                        if value is None:
                            continue
                        if kind == 'payment':
                            need(value == S.read(self.directory/'exact-payment.bin',65536), 'COLLECTOR_EXACT_T')
                        elif kind == 'reservation_certificate':
                            need(value == S.read(self.directory/'exact-rc.bin',65536), 'COLLECTOR_EXACT_RC')
                        else:
                            need(len(value) == 101, 'COLLECTOR_VOTE_LENGTH')
                        key=(role,kind)
                        need(key not in self.seen or self.seen[key] == value, 'COLLECTOR_ARTIFACT_CHANGED')
                        self.seen[key] = value
                        S.new_file(directory/f'api-{role}-{kind}.bin',value)
                        pending.remove(key)
                    if not pending:
                        break
                need(not pending, 'COLLECTOR_SURVIVOR_ARTIFACT_BOUND')
                # before-loss absence is deliberately captured AFTER the
                # admitted retry, by execute(); after-loss is captured now.
                if phase == 'after-loss':
                    rows.extend(self.absence(guard,directory,SURVIVORS,until))
            return {'status':'OBSERVED_NATIVE_VERIFICATION_REQUIRED','phase':phase,
                'artifact_calls':len(rows),'observed_ns':S.now_ns()}

        def receipt(self,guard,until):
            self.deadline(until)
            rows=[]
            with self.observations(self.directory/'collector-receipt-polls.json',rows), S.deadline_scope(until):
                for _ in self.slots(30,until,2*NS):
                    _,_,value,row=self.query(guard,'v002','receipt',until);rows.append(row)
                    if value is not None:
                        S.new_file(self.directory/'collector-receipt.bin',value)
                        result={'status':'OBSERVED_NATIVE_VERIFICATION_REQUIRED','sha256':S.sha(value),
                            'bytes':len(value),'observed_ns':S.now_ns(),'polls':rows}
                        S.new_file(self.directory/'collector-receipt-observation.json',S.encoded(result))
                        return result
            raise Failure('COLLECTOR_RECEIPT_BOUND')

        def checkpoint_ready(self,control,until):
            self.deadline(until)
            rows=[]
            with self.observations(self.directory/'collector-checkpoint-polls.json',rows), S.deadline_scope(until):
                for index in self.slots(40,until,5*NS):
                    observed={}  # Every candidate in a successful round is fresh.
                    self.continuity()
                    for operator in self.run.manifest['validators']:
                        role=operator['operator_id']
                        S.remaining()
                        try:
                            value=control.request(operator['api_address'],{'operation':'get_health'},timeout=1,deadline_ns=until)
                            good=S.health_context(value,self.run.manifest,S.PLAN['input']['profile_identity'])
                            checkpoint = None
                            if good:
                                need(type(value['height']) is int and 1 <= value['height'] <= 4096,
                                     'COLLECTOR_CHECKPOINT_HEIGHT_BOUND')
                                checkpoint=control.request(operator['api_address'],
                                    {'operation':'get_checkpoint','height':value['height']},timeout=1,deadline_ns=until)
                                need(checkpoint.height == value['height']
                                     and len(checkpoint.replay.root) == 32, 'COLLECTOR_CHECKPOINT_CANDIDATE')
                        except (OSError,S.Failure) as error:
                            if S.transient_api(error) is None:raise
                            rows.append({'round':index,'role':role,'observed_ns':S.now_ns(),'status':'TRANSIENT_API_FAILURE'});continue
                        S.remaining()
                        rows.append({'round':index,'role':role,'observed_ns':S.now_ns(),'status':'CANDIDATE' if good else 'NOT_READY'})
                        if good and checkpoint.replay.tree_size == 4:
                            observed[role]={'observed_ns':S.now_ns(),'health':value,'candidate_replay':{
                                'state_hash_hex':checkpoint.replay.state_hash.hex(),'root_hex':checkpoint.replay.root.hex(),
                                'tree_size':checkpoint.replay.tree_size,'engine_block_hash_hex':checkpoint.replay.engine_block_hash.hex()},
                                'scope':'Candidate readiness only; genuine wallet and full signed replay required.'}
                        else:observed.pop(role,None)
                    if len(observed)==4 and len({row['candidate_replay'].get('root_hex') for row in observed.values()})==1:
                        S.new_file(self.directory/'collector-checkpoint-readiness.json',S.encoded(observed))
                        return observed
            raise Failure('COLLECTOR_CHECKPOINT_READINESS_BOUND')

        def execute(self):
            need(not self.attempted and not self.failed, 'COLLECTOR_SESSION_ONCE')
            self.attempted=True
            try:return self._execute()
            except BaseException:
                self.failed=True
                self.result['status']='FAIL'
                raise
            finally:
                self.result['case_artifact_totals']={'calls':self.calls,'bytes':self.bytes}

        def _execute(self):
            S.fresh_run(self.run);self.phases.create_marker(self.run)
            stages=self.result['stages']
            stages['seed']=self.fixture('seed',min(S.PLAN['work_deadline_ns'],S.now_ns()+120*NS))
            arm=S.now_ns();deadlines=schedule(arm);self.result['deadlines']=deadlines
            need(deadlines['gate_end_ns'] < S.PLAN['work_deadline_ns'], 'COLLECTOR_WORK_RESERVE')
            S.new_file(S.DIRECTORY/'collector-loss-arm.json',S.encoded({'schema':'cec-collector-loss-arm-v1',
                'clock':S.clock(),'deadlines':deadlines,'definition':'Actual controller arm; gate internal ARMED is separate.'}))
            plan=S.PLAN['routes']
            declaration={'schema':'cec-collector-loss-delivery-input-v1','sources':{**D.SOURCES,D.NAME:P.PINS[D.NAME]},
                'runtime_plan_sha256':S.PLAN['plan_sha256'],'route_plan_sha256':G.digest(plan),'context':plan['context'],
                'route_indices':[i for i,r in enumerate(plan['routes']) if r['namespace']=='v001' and r['service']=='cec_peer'
                    and r['direction'] in ('egress','ingress')],
                'clock':S.PLAN['clock'],'start_ns':arm,'ready_ns':deadlines['gate_ready_ns'],
                'release_ns':deadlines['release_ns'],'end_ns':deadlines['gate_end_ns'],'max_connections':256}
            raw=S.encoded(declaration)
            self.delivery=D.CollectorLossDeliverySession(S,G,S.mod('forwarder'),S.mod('routing'),raw,S.sha(raw),
                P.PINS[D.NAME],self.before,self.net_fds,self.user_fd)
            with self.delivery:
                gate_ready=S.now_ns();need(gate_ready < deadlines['gate_ready_ns'],'COLLECTOR_GATE_READY')
                self.result['gate_ready_observed_ns']=gate_ready
                guard=A.Client(S,self.holders['client'],self.net_fds['client'],self.user_fd,self.fixture_result['tx_id_hex'])
                control=self.ops.control=P.Control(guard)
                with S.deadline_scope(deadlines['node_ready_ns']):
                    self.result['node_start_ns']=S.now_ns()
                    for operator in self.run.manifest['validators']:
                        S.start_daemon(self.run,operator,'node',self.net_fds[operator['operator_id']],self.user_fd,self.items)
                    P.pre_engine(self.run,self.items,self.holders,self.net_fds,self.user_fd,control)
                    for operator in self.run.manifest['validators']:
                        S.start_daemon(self.run,operator,'engine',self.net_fds[operator['operator_id']],self.user_fd,self.items)
                    self.lifecycle=L.FixedV001Lifecycle(S,self.run,self.items)
                    readiness=self.ready(control,deadlines['node_ready_ns'])
                self.wallet=W.WalletClient(S,self.run,self.held,self.holders['client'],self.net_fds['client'],self.user_fd,
                    self.fixture_result,{'path':str(self.directory/'collector-payment-request.json'),
                        'sha256':self.fixture_result['payment_request_sha256']})
                stages['survivors_before']=self.survivors(guard,'before-loss',deadlines['survivors_ready_ns'])
                before=self.directory/'collector-before-loss'
                # Separate initial absence establishes no PC before admission.
                initial=self.directory/'collector-before-admission';initial.mkdir(mode=0o700)
                stages['initial_receipt_absence']=self.absence(guard,initial,ROLES,deadlines['survivors_ready_ns'])
                stages['admission']=self.wallet.invoke('admit-v001',min(deadlines['admission_ns'],S.now_ns()+120*NS))
                stages['before_loss_absence']=self.absence(guard,before,ROLES,deadlines['before_verify_ns'])
                stages['verify_before_loss']=self.fixture('verify-survivors',deadlines['before_verify_ns'],phase='before-loss')
                self.continuity()
                stages['victim_stop']=self.lifecycle.stop(deadlines['victim_stop_ns'])
                need(stages['victim_stop']['observed_ns'] < deadlines['release_ns'], 'COLLECTOR_LOSS_BEFORE_RELEASE')
                self.recovery_lifecycle=R.FixedV001Recovery(S,self.run,self.held,self.items,self.lifecycle)
                stages['survivors_after']=self.survivors(guard,'after-loss',deadlines['after_verify_ns'])
                stages['verify_after_loss']=self.fixture('verify-survivors',deadlines['after_verify_ns'],phase='after-loss')
                with S.deadline_scope(deadlines['release_observed_ns']):
                    actual=self.delivery.await_release()
                interval=release_join(S,self.delivery,actual,plan,deadlines,gate_ready,self.result['node_start_ns'],
                    stages['victim_stop']['observed_ns'],readiness['v001']['observed_ns'])
                rejected=self.delivery.require_post_readiness_failures(readiness['v001']['observed_ns'])
                self.result['release']={'adapter':actual,'post_readiness_rejections':rejected,'actual_gate_interval_ns':interval}
                stages['replacement']=self.wallet.invoke('replace-v002',min(deadlines['replacement_ns'],S.now_ns()+120*NS))
                stages['receipt_observation']=self.receipt(guard,deadlines['receipt_ns'])
                stages['receipt_verification']=self.fixture('verify-receipt',deadlines['receipt_verify_ns'])
                need(stages['receipt_verification']['receipt_sha256'] == stages['receipt_observation']['sha256']
                     and stages['receipt_verification']['receipt_bytes'] == stages['receipt_observation']['bytes'],
                     'COLLECTOR_OBSERVED_VERIFIED_RECEIPT_JOIN')
                stages['recipient_first']=self.wallet.invoke('receive-final',min(deadlines['receive_final_ns'],S.now_ns()+120*NS))
                stages['victim_restart']=self.recovery_lifecycle.restart(self.net_fds['v001'],self.user_fd,deadlines['restart_ns'])
                stages['checkpoint_ready']=self.checkpoint_ready(control,deadlines['checkpoint_ready_ns'])
                stages['recipient_checkpointed']=self.wallet.invoke('receive-checkpointed',min(deadlines['receive_checkpointed_ns'],S.now_ns()+120*NS))
                with S.deadline_scope(deadlines['replay_ns']):
                    self.continuity();replay=self.run.verify()
                    need(replay['status']=='PASS' and replay['validators']==4
                         and replay['verified']['status']=='VERIFIED_SIGNED_FULL_REPLAY', 'COLLECTOR_SIGNED_REPLAY')
                    need(type(replay['height']) is int and 1 <= replay['height'] <= 4096
                         and type(replay['evidence']) is str
                         and not Path(replay['evidence']).is_absolute() and '..' not in Path(replay['evidence']).parts,
                         'COLLECTOR_SIGNED_REPLAY_BOUND')
                    source=self.run.path/replay['evidence'];destination=self.directory/'signed-history';destination.mkdir(mode=0o700)
                    for role in ROLES:
                        total=0
                        out=destination/role;out.mkdir(mode=0o700)
                        for height in range(1,replay['height']+1):
                            for kind,bound in (('block',16*1024**2),('commit',4*1024**2)):
                                S.remaining()
                                name=f'{kind}-{height}.json';raw=S.read(source/role/name,bound)
                                total+=len(raw);need(total <= 64*1024**2,'COLLECTOR_SIGNED_HISTORY_BOUND')
                                S.new_file(out/name,raw)
                    stages['signed_replay']=replay
                control.close(deadlines['replay_ns'])
                self.continuity();stages['normal_stop']=self.recovery_lifecycle.stop_all(deadlines['native_stop_ns'])
                inspection=self.fixture('inspect-takeover',deadlines['inspect_ns'],signed_height=replay['height'])
                need(replay['verified']['root_hex']==inspection['root_hex']
                     and replay['verified']['tree_size']==inspection['tree_size']
                     and inspection['signed_height'] == replay['height']
                     and inspection['receipt_sha256'] == stages['receipt_verification']['receipt_sha256']
                     and inspection['pc_sha256'] == stages['receipt_verification']['pc_sha256']
                     and inspection['checkpoint_height'] <= stages['recipient_checkpointed']['result']['checkpoint_height_verified'],
                     'COLLECTOR_SIGNED_STOPPED_JOIN')
                stages['inspection']=inspection
                self.result['signed_prefix_height']=replay['height']
                self.result['stopped_heights']={r['operator']:r['height'] for r in inspection['validators']}
                self.result['transport_requests']={'artifact_calls':guard.sequence,'artifact_bytes':guard.retained,
                    'case_artifact_calls':self.calls,'case_artifact_bytes':self.bytes,
                    'control_calls':control.sequence,'control_bytes':control.retained}
            self.result['status']='STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE'
            return self.result

    return CollectorLossSession
