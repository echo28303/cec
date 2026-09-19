"""Public synthetic driver evidence only; no crypto/network/acceptance claims."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[3]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
D=module('drain_validation',ROOT/'scripts/cec-sequential-drain.py')
F=module('drain_trace_fixture',ROOT/'crates/cec-lab/tests/benchmark_summary.py')
H=F.summary
HASH='a'*64


def fixture(mode='cec',pending=False):
    manifest,msha,_,trace,_,build=F.fixture(mode)
    if pending:
        a=trace['actions'][-1];a['outcome']='TIMED_OUT';a['failure_code']='OBSERVATION_DEADLINE'
        a['checkpoint']=None
        a['offsets_ns']['checkpoint_inclusion_verified']=None
        a['offsets_ns']['target_notes_spendable']=None
        trace['state']='INCOMPLETE';F.refresh(trace)
    plan={'schema':'cec-wallet-end-to-end-plan-v2','run_directory':'/public-synthetic/run',
        'run_id':manifest['run_id'],'run_manifest_sha256':msha,'output_directory':'/public-synthetic/run/driver',
        **{k:trace['bounds'][k] for k in ('poll_interval_ms','max_polls_per_action','artifact_timeout_ms','max_exact_retries')},
        'drain_seconds':1,'actions':[{'sample':a['sample'],'depends_on':a['depends_on'],'deadline_seconds':1,
        'sender_config':f'/public-synthetic/s{i}','recipient_config':f'/public-synthetic/r{i}',
        'request_file':f'/public-synthetic/p{i}'} for i,a in enumerate(trace['actions'])]}
    start=3000;cutoff=start+D.NS
    rows=[{'index':i,'sample':a['sample'],'original_outcome':a['outcome'],'original_deadline_ns':a['deadline_ns'],
        'tx_id_hex':a['tx_id_hex'],'submitted':True,'disposition':'PENDING' if pending and i==2 else 'COMPLETE_BEFORE_DRAIN',
        'failure_code':None,'checks':[],'resolved_at_ns':None} for i,a in enumerate(trace['actions'])]
    drain={'schema':'cec-wallet-end-to-end-drain-v1','state':'COLLECTION_COMPLETE','clock':trace['clock'],
        'run_id':trace['run_id'],'run_manifest_sha256':msha,'mode':mode,'provenance':copy.deepcopy(trace['provenance']),
        'original_trace_sha256':HASH,'original_plan_sha256':HASH,'original_trace_state':trace['state'],
        'measurement_finished_ns':max(a['finished_ns'] for a in trace['actions']),'started_ns':start,'cutoff_ns':cutoff,
        'finished_ns':cutoff+1,'dispatch_bound_seconds':1,'poll_interval_ms':250,'max_observation_rounds':4,
        'observation_rounds':4,'overrun_ns':1,'pending_at_start':int(pending),'unresolved_at_cutoff':int(pending),
        'population_scope':D.SCOPE,'populations':[],'in_flight_action':None,'actions':rows,'limitations':D.LIMITATIONS.copy()}
    for sample,count in (('warmup',1),('measured',2)):
        wait=sample=='measured' and pending
        drain['populations'].append({'sample':sample,'started_ns':start,'planned':count,'submitted':count,
            'excluded_not_submitted':0,'invalid_original':0,'pending_at_start':int(wait),'unresolved_at_cutoff':int(wait),
            'disposition':'UNRESOLVED_AT_CUTOFF' if wait else 'DRAINED_AT_START',
            'first_observed_drained_ns':None if wait else start})
    return drain,trace,plan,manifest,msha,build


def validate(f):
    d,t,p,m,msha,b=f
    return D.validate(d,t,p,plan_sha256=HASH,trace_sha256=HASH,manifest=m,manifest_sha256=msha,build=b,summary=H)


def observed(f,kind='resolved'):
    d,t,_,_,_,_=f;start=d['started_ns'];tx=t['actions'][2]['tx_id_hex'];cec=d['mode']=='cec'
    cert=None;receive=None
    if cec:
        cert={'rc_verified_ns':start+10,'pc_verified_ns':start+20,
            'artifact_sha256':{k:HASH for k in ('reserve_certificate','publish_certificate','receipt')},
            'artifact_bytes':{'payment':None,'reserve_certificate':234,'publish_certificate':234,'receipt':9737},
            'polls':[{'kind':k,'started_ns':start+i*10+1,'finished_ns':start+i*10+5,'result':'RESPONSE'}
                     for i,k in enumerate(('reservation_certificate','receipt'))],
            'enforcement':'strict validator certificates and exact payment bytes; native receipt verification is separate'}
        receive=F.command('receive',start,tx)
    scan=F.command('scan',start+20)
    cp=copy.deepcopy(t['actions'][1]['checkpoint']);cp.update(height=3,verified_tip_height=4)
    has=kind in ('resolved','late')
    c={'started_ns':start,'finished_ns':start+120,'code':'VERIFIED','failure_code':None,'certificates':cert,
       'receive_command':receive,'command':scan,'checkpoint':cp if has else None,'verified_height':4,
       'payment_sha256':HASH,'payment_bytes':9257,'native_receipt_verified_ns':start+60 if cec else None,
       'native_recipient_verified_ns':start+60 if cec else start+110 if has else None,
       'final_verified_ns':start+60 if cec else start+100 if has else None,
       'checkpoint_inclusion_verified_ns':start+100 if has else None,
       'target_notes_spendable':has,'target_notes_spendable_ns':start+110 if has else None}
    if kind in ('unknown','failure'):
        c.update(code='UNAVAILABLE' if kind=='unknown' else 'OBSERVATION_FAILED',verified_height=None)
        scan.update(succeeded=False,error_code='UNAVAILABLE' if kind=='unknown' else 'INVALID_SIGNED_CHECKPOINT_HISTORY')
        if kind=='failure':c['failure_code']='DRAIN_SIGNED_SCAN_REJECTED'
    if kind=='late':
        c['finished_ns']=d['cutoff_ns']+1
    row=d['actions'][2];row['checks']=[c]
    if kind=='resolved':
        row.update(disposition='COMPLETE_DURING_DRAIN',resolved_at_ns=c['finished_ns'])
        d['unresolved_at_cutoff']=0
        d['populations'][1].update(disposition='DRAINED_WITHIN_BOUND',unresolved_at_cutoff=0,
                                   first_observed_drained_ns=c['finished_ns'])
    if kind=='failure':
        row.update(disposition='OBSERVATION_FAILED',failure_code='DRAIN_OBSERVATION_FAILED')
        d['state']='INCOMPLETE';d['populations'][1]['disposition']='OBSERVATION_FAILED'
    return c


class DrainValidation(unittest.TestCase):
    def test_post_command_bookkeeping_can_cross_cutoff(self):
        for phase in ('receive','scan'):
            with self.subTest(phase=phase):
                f=fixture('cec',True);c=observed(f,'absent');cut=f[0]['cutoff_ns'];tx=f[1]['actions'][2]['tx_id_hex']
                c['finished_ns']=cut+1;c['verified_height']=None
                if phase=='receive':
                    c['receive_command']=F.command('receive',cut-62,tx)
                    for k in ('native_receipt_verified_ns','native_recipient_verified_ns','final_verified_ns'):c[k]=cut-2
                    c['command']=None;c['code']='RECEIVE_FINISHED_AFTER_CUTOFF'
                else:
                    c['command']=F.command('scan',cut-71);c['code']='SCAN_FINISHED_AFTER_CUTOFF'
                self.assertEqual(validate(f)['populations'][1]['unresolved_at_cutoff'],1)

    def test_precheck_to_recorded_entry_scheduling_gap_is_retained(self):
        for phase in ('scan','poll'):
            with self.subTest(phase=phase):
                f=fixture('cec',True);c=observed(f,'absent');cut=f[0]['cutoff_ns']
                c.update(finished_ns=cut+10,verified_height=None)
                f[0].update(finished_ns=cut+10,overrun_ns=10)
                if phase=='scan':
                    c['command']=F.command('scan',cut-61);c['code']='SCAN_FINISHED_AFTER_CUTOFF'
                else:
                    c['certificates'].update(rc_verified_ns=None,pc_verified_ns=None,
                        artifact_sha256={},artifact_bytes=dict.fromkeys(c['certificates']['artifact_bytes']),
                        polls=[{'kind':'reservation_certificate','started_ns':cut+1,'finished_ns':cut+5,'result':'UNAVAILABLE'}])
                    c.update(receive_command=None,command=None,code='CUTOFF_AFTER_CERTIFICATES',native_receipt_verified_ns=None,
                        native_recipient_verified_ns=None,final_verified_ns=None)
                self.assertEqual(validate(f)['populations'][1]['unresolved_at_cutoff'],1)

    def test_late_scan_soft_and_hard_errors_remain_unresolved(self):
        for kind in ('unknown','failure'):
            f=fixture('cec',True);c=observed(f,kind);cut=f[0]['cutoff_ns']
            old=c['command'];c['command']=F.command('scan',cut-61)
            c['command'].update(succeeded=False,error_code=old['error_code'])
            c['finished_ns']=cut+10;f[0].update(finished_ns=cut+10,overrun_ns=10)
            self.assertEqual(validate(f)['populations'][1]['unresolved_at_cutoff'],1)

    def test_late_phase_cannot_dispatch_following_phase(self):
        f=fixture('cec',True);c=observed(f);cut=f[0]['cutoff_ns']
        c['receive_command']['offsets_ns']['command_finished']=cut+1
        c['finished_ns']=cut+10;f[0].update(finished_ns=cut+10,overrun_ns=10)
        with self.assertRaises(D.Invalid):validate(f)

    def test_command_error_text_cannot_enter_public_projection(self):
        f=fixture('cec',True);c=observed(f,'failure')
        c['command']['error_code']='PRIVATE_UPPERCASE_PAYLOAD'
        with self.assertRaises(D.Invalid):validate(f)

    def test_hard_receive_error_cannot_continue_to_scan(self):
        f=fixture('cec',True);c=observed(f)
        c['receive_command'].update(succeeded=False,error_code='NATIVE_CRYPTOGRAPHY_FAILED')
        for k in ('native_receipt_verified_ns','native_recipient_verified_ns','final_verified_ns'):c[k]=None
        with self.assertRaises(D.Invalid):validate(f)

    def test_complete_both_modes(self):
        for mode in ('cec','bft-control'):
            r=validate(fixture(mode));self.assertTrue(r['terminal']);self.assertEqual(r['collection_state'],'COLLECTION_COMPLETE')

    def test_resolved_mixed_precomplete_and_late_bookkeeping(self):
        for mode in ('cec','bft-control'):
            f=fixture(mode,True);observed(f)
            r=validate(f);self.assertEqual(r['populations'][1]['first_observed_drained_ns'],3120)
            self.assertEqual(r['original_trace_state'],'INCOMPLETE')

    def test_absence_unknown_failure_and_late(self):
        for mode in ('cec','bft-control'):
            for kind in ('absent','unknown','failure','late'):
                with self.subTest(mode=mode,kind=kind):
                    f=fixture(mode,True);observed(f,kind);r=validate(f)
                    self.assertEqual(r['populations'][1]['unresolved_at_cutoff'],1)
                    self.assertIsNone(r['populations'][1]['first_observed_drained_ns'])

    def test_receipt_only_is_not_checkpoint_resolution(self):
        f=fixture('cec',True);c=observed(f,'absent');r=validate(f)
        self.assertIsNotNone(c['final_verified_ns']);self.assertEqual(r['populations'][1]['unresolved_at_cutoff'],1)

    def test_original_trace_not_mutated(self):
        f=fixture('cec',True);observed(f);before=copy.deepcopy(f);validate(f);self.assertEqual(before,f)

    def test_hash_and_context_mutations(self):
        for key in ('original_trace_sha256','original_plan_sha256','run_manifest_sha256','run_id','mode','clock'):
            f=fixture();f[0][key]='0'*64
            with self.subTest(key=key),self.assertRaises(D.Invalid):validate(f)

    def test_profile_and_provenance_drift(self):
        for target in ('drain','trace','build'):
            f=fixture()
            if target=='build':f[5]['source_sha256']['artifacts/crypto-profile.json']='0'*64
            else:f[0 if target=='drain' else 1]['provenance']['embedded_source_sha256']['crypto-profile.json']='0'*64
            with self.subTest(target=target),self.assertRaises((D.Invalid,H.Invalid)):validate(f)

    def test_closed_fields_nested(self):
        for path in ((),('actions',0),('populations',1),('actions',2,'checks',0),('actions',2,'checks',0,'certificates')):
            f=fixture('cec',True);observed(f);v=f[0]
            for k in path:v=v[k]
            v['secret']='NOT_ALLOWED'
            with self.subTest(path=path),self.assertRaises(D.Invalid):validate(f)

    def test_original_outcome_deadline_or_submission_relabel(self):
        for key,bad in (('original_outcome','PASS'),('original_deadline_ns',1),('submitted',False),('tx_id_hex','0'*64)):
            f=fixture('cec',True);f[0]['actions'][2][key]=bad
            with self.subTest(key=key),self.assertRaises(D.Invalid):validate(f)

    def test_plan_mutation(self):
        for key,bad in (('drain_seconds',True),('drain_seconds',0),('schema','cec-wallet-end-to-end-plan-v1'),('poll_interval_ms',100)):
            f=fixture();f[2][key]=bad
            with self.subTest(key=key),self.assertRaises(D.Invalid):validate(f)

    def test_cutoff_and_round_bound(self):
        for key,bad in (('cutoff_ns',3001),('observation_rounds',5),('finished_ns',10),('overrun_ns',False)):
            f=fixture();f[0][key]=bad
            with self.subTest(key=key),self.assertRaises(D.Invalid):validate(f)

    def test_partial_inflight_cannot_be_terminal(self):
        f=fixture('cec',True);d=f[0];d.update(state='RUNNING',finished_ns=None,overrun_ns=None,unresolved_at_cutoff=None,in_flight_action=2)
        for p in d['populations']:p['unresolved_at_cutoff']=None
        d['populations'][1]['disposition']='OBSERVING'
        self.assertFalse(validate(f)['terminal'])
        d['state']='COLLECTION_COMPLETE'
        with self.assertRaises(D.Invalid):validate(f)

    def test_empty_measured_population_has_no_timestamp(self):
        f=fixture();d,t,p,_,_,_=f
        for i in (1,2):
            a=t['actions'][i];a.update(outcome='DEPENDENCY_UNREACHED',failure_code='DEPENDENCY_UNREACHED',tx_id_hex=None,
                attempted=False,commands=[],poll_count=0,checkpoint=None,artifact_sha256={},
                artifact_bytes=dict.fromkeys(a['artifact_bytes']))
            a['offsets_ns']=dict.fromkeys(a['offsets_ns'])
            d['actions'][i].update(original_outcome=a['outcome'],tx_id_hex=None,submitted=False,disposition='NOT_SUBMITTED')
        t['state']='INCOMPLETE';F.refresh(t);d['original_trace_state']='INCOMPLETE'
        d['populations'][1].update(submitted=0,excluded_not_submitted=2,disposition='EMPTY_SUBMITTED_POPULATION',first_observed_drained_ns=None)
        self.assertIsNone(validate(f)['populations'][1]['first_observed_drained_ns'])
        d['populations'][1]['first_observed_drained_ns']=d['started_ns']
        with self.assertRaises(D.Invalid):validate(f)

    def test_command_cannot_submit_or_build(self):
        for mutate in ('command','stage'):
            f=fixture('cec',True);c=observed(f)
            if mutate=='command':c['command']['command']='send'
            else:c['command']['offsets_ns']['submit_request_started']=c['command']['offsets_ns']['command_started']
            with self.subTest(mutate=mutate),self.assertRaises(D.Invalid):validate(f)

    def test_bft_cannot_claim_receipt(self):
        f=fixture('bft-control',True);c=observed(f);c['native_receipt_verified_ns']=3100
        with self.assertRaises(D.Invalid):validate(f)

    def test_receipt_native_clock_requires_actual_command(self):
        f=fixture('cec',True);c=observed(f);c['receive_command']=None
        with self.assertRaises(D.Invalid):validate(f)

    def test_payment_and_checkpoint_mutation(self):
        for key in ('payment_sha256','checkpoint','verified_height'):
            f=fixture('cec',True);c=observed(f);c[key]='0'*64 if key=='payment_sha256' else None
            with self.subTest(key=key),self.assertRaises(D.Invalid):validate(f)

    def test_unknown_is_not_verified_absence(self):
        f=fixture('cec',True);c=observed(f,'unknown');c['verified_height']=4
        with self.assertRaises(D.Invalid):validate(f)

    def test_no_check_after_resolution(self):
        f=fixture('cec',True);c=observed(f);f[0]['actions'][2]['checks'].append(copy.deepcopy(c))
        with self.assertRaises(D.Invalid):validate(f)

    def test_fixed_errors_and_safe_projection(self):
        f=fixture('cec',True);c=observed(f,'failure');r=validate(f)
        self.assertNotIn('failure_code',repr(r['public_drain']))
        self.assertNotIn('error_code',repr(r['public_drain']))
        self.assertTrue(r['public_drain']['actions'][2]['checks'][0]['failure_recorded'])
        c['failure_code']='PRIVATE_UPPERCASE_PAYLOAD'
        with self.assertRaises(D.Invalid):validate(f)

    def test_collection_success_does_not_resolve_unknown(self):
        f=fixture('cec',True);observed(f,'unknown');r=validate(f)
        self.assertEqual(r['collection_state'],'COLLECTION_COMPLETE')
        self.assertEqual(r['populations'][1]['disposition'],'UNRESOLVED_AT_CUTOFF')


if __name__=='__main__':unittest.main()
