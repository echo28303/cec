"""Pure, closed-schema validation of pinned sequential driver drain evidence.

No I/O, cryptography, imports of executable helpers, network or process control.
The caller authenticates exact input bytes and supplies its frozen original-trace
validator. Native facts remain testimony from the independently pinned driver.
"""
import copy
import re

U64 = 2**64 - 1
NS = 10**9
SCOPE = 'originally-dispatched-targets-only; separate warmup and measured populations; not network-wide drain'
LIMITATIONS = [
    'dispatch-and-observation cutoff; in-flight durable scan/replay may overrun; outer owned service bounds the process tree',
    'original outcomes and deadlines remain immutable; no new payment, retry, dependent action or input unlock',
    'scan updates wallet/cache/witness state; this is no-submission observation, not read-only filesystem access',
    'driver resource collection includes this phase; separate phase CPU, peak memory and network totals are unmeasured',
]
CHECK_FIELDS = '''started_ns finished_ns code failure_code certificates receive_command command checkpoint
verified_height payment_sha256 payment_bytes native_receipt_verified_ns native_recipient_verified_ns
final_verified_ns checkpoint_inclusion_verified_ns target_notes_spendable target_notes_spendable_ns'''.split()
MARKS = ('native_receipt_verified_ns', 'native_recipient_verified_ns', 'final_verified_ns',
         'checkpoint_inclusion_verified_ns', 'target_notes_spendable_ns')
COMPLETE = {'COMPLETE_BEFORE_DRAIN', 'COMPLETE_DURING_DRAIN'}
DRAIN_ERRORS = set('''INVALID_IDENTITY HASH_IO PRIVATE_PATH_IO PRIVATE_PATH_REQUIRED PATH_OUTSIDE_RUN
SYMLINK_REJECTED PATH_IO NONCANONICAL_PATH FILE_IO FILE_LIMIT PATH_ENCODING UNPINNED_TRUST_INPUT
PINNED_TRUST_INPUT_CHANGED PRIVATE_REQUEST_CHANGED WALLET_OPEN EXACT_JOURNAL_BYTES_UNAVAILABLE
JOURNAL_TX_MISMATCH DRAIN_NOT_SUBMITTED DRAIN_TX DRAIN_JOURNAL_TX DRAIN_JOURNAL_CHANGED
SAFE_TIMING_ENCODING API_EVIDENCE_REJECTED ARTIFACT_IDENTITY ARTIFACT_ENCODING EVIDENCE_FIELD
CERTIFICATE_LIMIT INVALID_RESERVATION_CERTIFICATE INVALID_RECEIPT_CERTIFICATES RECEIPT_PAYMENT_CHANGED
CERTIFICATE_ENCODING DRAIN_NATIVE_RECEIPT_REJECTED DRAIN_NATIVE_RECEIPT_CONTEXT DRAIN_NATIVE_RECEIPT_CLOCK
DRAIN_SIGNED_SCAN_REJECTED SCAN_FAILED SCAN_HEIGHT HISTORY_LIMIT CACHE_LOCK_IO CACHE_ALREADY_OPEN
INDEPENDENT_NATIVE_REPLAY COMMITTED_PAYMENT_MISSING COMMITTED_PAYMENT_BYTES_CHANGED PAYMENT_AT_GENESIS
COMMITTED_BLOCK_MISSING WALLET_GENESIS_SCAN WALLET_SIGNED_SCAN TARGET_NOTE_VALIDATION'''.split())
COMMAND_ERRORS = set('''INVALID_CEC_ADDRESS INVALID_WALLET_COMMAND INVALID_WALLET_CONFIGURATION INVALID_TRUSTED_GENESIS_OR_PROFILE
INVALID_SIGNED_CHECKPOINT_HISTORY INVALID_REMOTE_EVIDENCE LOCAL_WALLET_RESOURCE_LIMIT WALLET_IO_ERROR
WRONG_NETWORK_OR_PROFILE INVALID_WALLET_ARTIFACT WALLET_NOT_SYNCHRONIZED UNVERIFIED_OR_REWOUND_HISTORY
INVALID_RECEIPT RECIPIENT_OR_AMOUNT_MISMATCH NATIVE_CRYPTOGRAPHY_FAILED INVALID_NOTE_COMMITMENT_OR_OWNERSHIP
INSUFFICIENT_SPENDABLE_NOTES CHECKPOINTED_CONSOLIDATION_REQUIRED ARITHMETIC_OVERFLOW PRIVATE_FILE_PERMISSIONS_REQUIRED
WALLET_ALREADY_OPEN AGE_ENCRYPTION_ERROR MISSING_OR_STALE_OPERATION_JOURNAL PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED
OS_ENTROPY_UNAVAILABLE UNKNOWN_OUTGOING_OPERATION'''.split())


class Invalid(Exception):
    """Fixed public diagnostics only."""


def need(ok, code):
    if not ok:
        raise Invalid(code)


def fields(v, names):
    need(type(v) is dict and set(v) == set(names), 'DRAIN_FIELDS')


def number(v, maximum=U64, nullable=False):
    need(nullable and v is None or type(v) is int and 0 <= v <= maximum, 'DRAIN_INTEGER')
    return v


def digest(v, size=64, nullable=False):
    need(nullable and v is None or type(v) is str and re.fullmatch('[0-9a-f]{'+str(size)+'}', v), 'DRAIN_DIGEST')
    return v


def diagnostic(v):
    need(v is None or type(v) is str and re.fullmatch('[A-Z][A-Z0-9_]{0,95}', v), 'DRAIN_DIAGNOSTIC')


def submitted(a):
    return a['tx_id_hex'] is not None and any(c['command'] in ('send', 'retry')
        and type(c['offsets_ns']['submit_request_started']) is int for c in a['commands'])


def initial(a):
    if a['outcome'] == 'INVALID_EVIDENCE':
        return 'INVALID_ORIGINAL_EVIDENCE'
    if not submitted(a):
        return 'NOT_SUBMITTED'
    if all(a['offsets_ns'][k] is not None for k in ('checkpoint_inclusion_verified', 'target_notes_spendable')):
        return 'COMPLETE_BEFORE_DRAIN'
    return 'PENDING'


def command(c, kind, tx, start, finish, cutoff, H):
    H.validate_command(c)
    need(c['error_code'] is None or c['error_code'] in COMMAND_ERRORS | H.API_CODES, 'DRAIN_COMMAND_ERROR')
    need(c['command'] == kind, 'DRAIN_COMMAND_KIND')
    times = c['offsets_ns']
    # The source guard precedes CLI entry; scheduling can move the recorded
    # command start past cutoff. Subsequent-phase exclusion is checked below.
    need(start < cutoff and start <= times['command_started'] and times['command_finished'] <= finish, 'DRAIN_COMMAND_CLOCK')
    need(all(v is None for k, v in times.items() if k.startswith(('submit_', 'wallet_prepare', 'wallet_inputs',
         'wallet_native', 'wallet_local', 'wallet_journal', 'wallet_pending', 'native_'))), 'DRAIN_SUBMISSION_OR_PROOF')
    need(c['tx_id_hex'] in (None, tx) and (kind != 'scan' or c['tx_id_hex'] is None), 'DRAIN_COMMAND_TX')
    if kind == 'scan':
        need(all(times[k] is None for k in ('receipt_fetch_started', 'receipt_fetch_complete',
             'recipient_verification_started', 'recipient_verification_complete')), 'DRAIN_SCAN_STAGES')
    return times


def certificates(c, start, finish, cutoff, H):
    fields(c, ('rc_verified_ns', 'pc_verified_ns', 'artifact_sha256', 'artifact_bytes', 'polls', 'enforcement'))
    need(c['enforcement'] == 'strict validator certificates and exact payment bytes; native receipt verification is separate',
         'DRAIN_CERT_SCOPE')
    rc, pc = (number(c[k], nullable=True) for k in ('rc_verified_ns', 'pc_verified_ns'))
    need(all(t is None or start <= t <= finish for t in (rc, pc)) and (pc is None or rc is not None and rc <= pc),
         'DRAIN_CERT_CLOCK')
    sizes = c['artifact_bytes']; hashes = c['artifact_sha256']
    fields(sizes, ('payment', 'reserve_certificate', 'publish_certificate', 'receipt'))
    need(type(hashes) is dict and set(hashes) == {k for k, v in sizes.items() if v is not None}, 'DRAIN_CERT_HASHES')
    need(sizes['payment'] is None and (rc is not None) == (sizes['reserve_certificate'] is not None)
         and (pc is not None) == (sizes['publish_certificate'] is not None)
         and (pc is not None) == (sizes['receipt'] is not None), 'DRAIN_CERT_ARTIFACTS')
    for k, v in sizes.items():
        number(v, 16*1024**2, True)
        if v is not None:
            need(v > 0, 'DRAIN_CERT_SIZE'); digest(hashes[k])
    polls = c['polls']; need(type(polls) is list and len(polls) <= 2, 'DRAIN_POLLS')
    previous = start
    for i, p in enumerate(polls):
        fields(p, ('kind', 'started_ns', 'finished_ns', 'result'))
        a, b = number(p['started_ns']), number(p['finished_ns'])
        need(p['kind'] == ('reservation_certificate', 'receipt')[i] and p['result'] in H.API_CODES
             and previous < cutoff and previous <= a <= b <= finish, 'DRAIN_POLL_CONTEXT')
        previous = b
    if rc is not None:
        need(any(p['result'] == 'RESPONSE' and p['finished_ns'] <= rc for p in polls), 'DRAIN_RC_SOURCE')
    if pc is not None:
        need(len(polls) == 2 and polls[1]['result'] == 'RESPONSE' and polls[1]['finished_ns'] <= pc, 'DRAIN_PC_SOURCE')
    return max(t for t in (previous, rc, pc) if t is not None), pc


def check(v, original, start, cutoff, finish, mode, H):
    fields(v, CHECK_FIELDS)
    a, b = number(v['started_ns']), number(v['finished_ns'])
    need(start <= a <= b and (finish is None or b <= finish), 'DRAIN_CHECK_CLOCK')
    code = v['code']
    need(code in {'VERIFIED', 'UNAVAILABLE', 'OBSERVATION_FAILED', 'CUTOFF_AFTER_CERTIFICATES',
         'RECEIVE_FINISHED_AFTER_CUTOFF', 'SCAN_FINISHED_AFTER_CUTOFF', 'NOT_DISPATCHED_AT_CUTOFF'}, 'DRAIN_CHECK_CODE')
    need(v['failure_code'] is None or v['failure_code'] in DRAIN_ERRORS, 'DRAIN_FAILURE_CODE')
    need((code == 'OBSERVATION_FAILED') == (v['failure_code'] is not None), 'DRAIN_CHECK_FAILURE')
    tx = original['tx_id_hex']
    digest(v['payment_sha256'], nullable=True); number(v['payment_bytes'], 16*1024**2, True)
    need((v['payment_sha256'] is None) == (v['payment_bytes'] is None), 'DRAIN_PAYMENT_PAIR')
    if v['payment_sha256'] is not None:
        need(v['payment_bytes'] > 0, 'DRAIN_PAYMENT_SIZE')
        if 'payment' in original['artifact_sha256']:
            need(v['payment_sha256'] == original['artifact_sha256']['payment']
                 and v['payment_bytes'] == original['artifact_bytes']['payment'], 'DRAIN_PAYMENT_CHANGED')
    else:
        need(code == 'OBSERVATION_FAILED', 'DRAIN_PAYMENT_REQUIRED')
    previous = a; pc = None
    if v['certificates'] is not None:
        need(mode == 'cec', 'DRAIN_CONTROL_CERTIFICATE')
        previous, pc = certificates(v['certificates'], a, b, cutoff, H)
    elif mode == 'cec':
        need(code in ('OBSERVATION_FAILED', 'NOT_DISPATCHED_AT_CUTOFF'), 'DRAIN_CEC_CERT_POLL_REQUIRED')
    marks = {k: number(v[k], nullable=True) for k in MARKS}
    need(all(t is None or a <= t <= b for t in marks.values()), 'DRAIN_STAGE_CLOCK')
    receive = v['receive_command']; scan = v['command']
    if receive is not None:
        need(mode == 'cec' and pc is not None, 'DRAIN_RECEIVE_REQUIRES_PC')
        rt = command(receive, 'receive', tx, max(previous, pc), b, cutoff, H)
        previous = rt['command_finished']
        if not receive['succeeded'] and receive['error_code'] not in ('UNAVAILABLE','BUSY','NOT_FOUND','NOT_READY'):
            need(code == 'OBSERVATION_FAILED' and scan is None, 'DRAIN_RECEIVE_HARD_FAILURE')
        expected = rt['recipient_verification_complete'] if receive['succeeded'] else None
        if expected is not None:
            need(receive['tx_id_hex'] == tx, 'DRAIN_RECEIVE_TX')
        # A hard context failure can retain a successful raw command without
        # promoting it into a verified native receipt timestamp.
        need(marks['native_receipt_verified_ns'] == expected or code == 'OBSERVATION_FAILED'
             and marks['native_receipt_verified_ns'] is None, 'DRAIN_NATIVE_RECEIPT_CLOCK')
    else:
        need(marks['native_receipt_verified_ns'] is None, 'DRAIN_RECEIVE_REQUIRED')
    if mode == 'cec':
        need(marks['native_recipient_verified_ns'] == marks['native_receipt_verified_ns']
             == marks['final_verified_ns'], 'DRAIN_CEC_FINALITY')
        if pc is not None and scan is not None:
            need(receive is not None, 'DRAIN_RECEIVE_BEFORE_SCAN')
    else:
        need(receive is None and marks['native_receipt_verified_ns'] is None
             and marks['final_verified_ns'] == marks['checkpoint_inclusion_verified_ns']
             and marks['native_recipient_verified_ns'] == marks['target_notes_spendable_ns'], 'DRAIN_CONTROL_FINALITY')
    st = None
    if scan is not None:
        st = command(scan, 'scan', tx, previous, b, cutoff, H)
    cp = v['checkpoint']; height = number(v['verified_height'], 4096, True)
    inc, ready = marks['checkpoint_inclusion_verified_ns'], marks['target_notes_spendable_ns']
    need(type(v['target_notes_spendable']) is bool and v['target_notes_spendable'] == (ready is not None)
         and (cp is not None) == (inc is not None), 'DRAIN_INCLUSION_PAIRS')
    if height is not None:
        need(st is not None and scan['succeeded'] and st['command_finished'] < cutoff, 'DRAIN_REPLAY_DISPATCH')
    if cp is not None:
        fields(cp, ('height', 'entry_index', 'verified_tip_height', 'native_block_hash_hex',
                    'block_file_sha256', 'commit_file_sha256', 'state_hash_hex'))
        need(height is not None and 1 <= number(cp['height'], 4096) <= number(cp['verified_tip_height'], 4096) == height
             and st['command_finished'] <= inc, 'DRAIN_CHECKPOINT_CONTEXT')
        number(cp['entry_index'], 2**32-1)
        for k in ('native_block_hash_hex', 'block_file_sha256', 'commit_file_sha256', 'state_hash_hex'):
            digest(cp[k])
    if ready is not None:
        need(inc is not None and inc <= ready, 'DRAIN_SPENDABILITY_ORDER')
    if code == 'VERIFIED':
        need(height is not None, 'DRAIN_VERIFIED_HISTORY_REQUIRED')
    elif code == 'UNAVAILABLE':
        need(scan is not None and not scan['succeeded'] and scan['error_code'] in ('UNAVAILABLE','BUSY','NOT_FOUND','NOT_READY')
             and height is None and cp is None and ready is None, 'DRAIN_UNKNOWN_NOT_ABSENCE')
    elif code != 'OBSERVATION_FAILED':
        need(height is None and cp is None and ready is None, 'DRAIN_CUTOFF_INCLUSION')
        if code == 'NOT_DISPATCHED_AT_CUTOFF':
            need(v['certificates'] is None and receive is None and scan is None and b >= cutoff, 'DRAIN_NO_DISPATCH')
        if code == 'CUTOFF_AFTER_CERTIFICATES':
            need(receive is None and scan is None and b >= cutoff, 'DRAIN_CERT_CUTOFF')
        if code == 'RECEIVE_FINISHED_AFTER_CUTOFF':
            need(receive is not None and scan is None and b >= cutoff, 'DRAIN_RECEIVE_CUTOFF')
        if code == 'SCAN_FINISHED_AFTER_CUTOFF':
            need(scan is not None and scan['succeeded'] and b >= cutoff, 'DRAIN_SCAN_CUTOFF')
    return b if code == 'VERIFIED' and ready is not None and b <= cutoff else None


def validate(drain, trace, plan, *, plan_sha256, trace_sha256, manifest, manifest_sha256, build, summary):
    """Validate parsed evidence; hashes must name caller-authenticated exact bytes."""
    H = summary; d = drain
    fields(plan, ('schema','run_directory','run_id','run_manifest_sha256','output_directory',
        'poll_interval_ms','max_polls_per_action','artifact_timeout_ms','max_exact_retries','drain_seconds','actions'))
    need(type(plan['actions']) is list and 1 <= len(plan['actions']) <= 16, 'DRAIN_PLAN_ACTIONS')
    for a in plan['actions']:
        fields(a, ('sample','sender_config','recipient_config','request_file','deadline_seconds','depends_on'))
        number(a['deadline_seconds'], 120)
        need(a['deadline_seconds'] >= 1, 'DRAIN_PLAN_DEADLINE')
        for k in ('sender_config','recipient_config','request_file'):
            need(type(a[k]) is str and a[k].startswith('/') and '\x00' not in a[k]
                 and len(a[k]) <= 4096, 'DRAIN_PLAN_PATH')
    for k,maximum in (('poll_interval_ms',5000),('max_polls_per_action',120),('artifact_timeout_ms',5000),('max_exact_retries',2)):
        number(plan[k],maximum)
    fields(d, '''schema state clock run_id run_manifest_sha256 mode provenance original_trace_sha256
original_plan_sha256 original_trace_state measurement_finished_ns started_ns cutoff_ns finished_ns
dispatch_bound_seconds poll_interval_ms max_observation_rounds observation_rounds overrun_ns pending_at_start
unresolved_at_cutoff population_scope populations in_flight_action actions limitations'''.split())
    need(plan['schema'] == 'cec-wallet-end-to-end-plan-v2' and type(plan['drain_seconds']) is int
         and 1 <= plan['drain_seconds'] <= 120, 'DRAIN_PLAN_VERSION')
    digest(plan_sha256); digest(trace_sha256); digest(manifest_sha256)
    H.validate_trace(trace, manifest, manifest_sha256,
        {'planned_actions':len(plan['actions']), 'driver_sha256':build['binary_sha256'],
         'warmup_actions':sum(a['sample']=='warmup' for a in plan['actions']),
         'measured_actions':sum(a['sample']=='measured' for a in plan['actions'])}, build)
    need(d['schema']=='cec-wallet-end-to-end-drain-v1' and d['clock']==trace['clock']
         and d['run_id']==trace['run_id']==plan['run_id']==manifest['run_id']
         and d['run_manifest_sha256']==trace['run_manifest_sha256']==plan['run_manifest_sha256']==manifest_sha256
         and d['mode']==trace['mode']==manifest['mode'] and d['provenance']==trace['provenance']
         and d['original_trace_sha256']==trace_sha256 and d['original_plan_sha256']==plan_sha256
         and d['original_trace_state']==trace['state'] and trace['state'] in ('PASS','INCOMPLETE'), 'DRAIN_CONTEXT')
    need(d['population_scope']==SCOPE and d['limitations']==LIMITATIONS, 'DRAIN_SCOPE')
    need(len(plan['actions'])==len(trace['actions']) and all(
         all(p[k]==a[k] for k in ('sample','depends_on')) and p['deadline_seconds']==deadline
         for p,a,deadline in zip(plan['actions'],trace['actions'],trace['bounds']['action_deadlines_seconds'])), 'DRAIN_ORIGINAL_PLAN')
    need(all(plan[k]==trace['bounds'][k] for k in ('poll_interval_ms','max_polls_per_action','artifact_timeout_ms','max_exact_retries')),
         'DRAIN_ORIGINAL_BOUNDS')
    start, cutoff, finish = number(d['started_ns']), number(d['cutoff_ns']), number(d['finished_ns'], nullable=True)
    measured = [a['finished_ns'] for a in trace['actions'] if a['sample']=='measured']
    need(measured and all(type(t) is int for t in measured) and d['measurement_finished_ns']==max(measured)
         and max(a['finished_ns'] for a in trace['actions']) <= start, 'DRAIN_START')
    need(type(d['dispatch_bound_seconds']) is int and d['dispatch_bound_seconds']==plan['drain_seconds'] and cutoff==start+plan['drain_seconds']*NS
         and d['poll_interval_ms']==plan['poll_interval_ms'], 'DRAIN_BOUND')
    maximum=(plan['drain_seconds']*1000+plan['poll_interval_ms']-1)//plan['poll_interval_ms']
    need(type(d['max_observation_rounds']) is int and d['max_observation_rounds']==maximum, 'DRAIN_ROUND_BOUND')
    rounds=number(d['observation_rounds'],maximum)
    need(d['state'] in ('RUNNING','COLLECTION_COMPLETE','INCOMPLETE'), 'DRAIN_STATE')
    terminal=d['state']!='RUNNING'
    need((finish is not None)==terminal, 'DRAIN_TERMINAL_CLOCK')
    if terminal:
        need(finish>=cutoff and type(d['overrun_ns']) is int and d['overrun_ns']==finish-cutoff
             and d['in_flight_action'] is None, 'DRAIN_TERMINAL_BOUND')
    else:
        need(d['overrun_ns'] is None and d['unresolved_at_cutoff'] is None, 'DRAIN_PARTIAL_BOUND')
    original=trace['actions']; rows=d['actions']
    need(type(rows) is list and len(rows)==len(original), 'DRAIN_ACTION_COUNT')
    initial_pending=0; intervals=[]
    for i,(r,a) in enumerate(zip(rows,original)):
        fields(r, ('index','sample','original_outcome','original_deadline_ns','tx_id_hex','submitted',
                   'disposition','failure_code','checks','resolved_at_ns'))
        need(type(r['index']) is int and r['index']==i and r['sample']==a['sample']
             and r['original_outcome']==a['outcome'] and r['original_deadline_ns']==a['deadline_ns']
             and r['tx_id_hex']==a['tx_id_hex'] and type(r['submitted']) is bool and r['submitted']==submitted(a), 'DRAIN_ACTION_IDENTITY')
        state=initial(a); initial_pending+=state=='PENDING'; at=None
        error='INVALID_ORIGINAL_EVIDENCE' if state=='INVALID_ORIGINAL_EVIDENCE' else None
        need(type(r['checks']) is list and len(r['checks'])<=rounds, 'DRAIN_CHECK_BOUND')
        last = start
        for c in r['checks']:
            need(state=='PENDING', 'DRAIN_CHECK_AFTER_TERMINAL')
            at=check(c,a,start,cutoff,finish,d['mode'],H)
            need(last <= c['started_ns'], 'DRAIN_CHECK_ORDER')
            last = c['finished_ns']
            intervals.append((c['started_ns'],c['finished_ns']))
            if c['code']=='OBSERVATION_FAILED':
                state,error='OBSERVATION_FAILED','DRAIN_OBSERVATION_FAILED'
            elif at is not None:
                state='COMPLETE_DURING_DRAIN'
        need(r['disposition']==state and r['failure_code']==error and r['resolved_at_ns']==at, 'DRAIN_ACTION_REDUCTION')
    ordered=sorted(intervals)
    need(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])), 'DRAIN_SERIAL_OBSERVATIONS')
    need(type(d['pending_at_start']) is int and d['pending_at_start']==initial_pending, 'DRAIN_PENDING_START')
    if d['in_flight_action'] is not None:
        i=number(d['in_flight_action'],len(rows)-1)
        need(not terminal and rows[i]['disposition']=='PENDING', 'DRAIN_IN_FLIGHT')
    failed=any(r['failure_code'] is not None for r in rows)
    if terminal:
        need(d['state']==('INCOMPLETE' if failed else 'COLLECTION_COMPLETE') and type(d['unresolved_at_cutoff']) is int
             and d['unresolved_at_cutoff']==sum(r['disposition'] in ('PENDING','OBSERVATION_FAILED','INVALID_ORIGINAL_EVIDENCE') for r in rows),
             'DRAIN_TERMINAL_REDUCTION')
    need(type(d['populations']) is list and len(d['populations'])==2, 'DRAIN_POPULATIONS')
    for p,sample in zip(d['populations'],('warmup','measured')):
        fields(p, ('sample','started_ns','planned','submitted','excluded_not_submitted','invalid_original',
                   'pending_at_start','unresolved_at_cutoff','disposition','first_observed_drained_ns'))
        selected=[(r,a) for r,a in zip(rows,original) if a['sample']==sample]
        sent=[r for r,a in selected if r['submitted']]
        invalid=sum(initial(a)=='INVALID_ORIGINAL_EVIDENCE' for r,a in selected)
        expected={'sample':sample,'started_ns':start,'planned':len(selected),'submitted':len(sent),
            'excluded_not_submitted':len(selected)-len(sent),'invalid_original':invalid,
            'pending_at_start':sum(initial(a)=='PENDING' for r,a in selected),
            'unresolved_at_cutoff':sum(r['disposition'] not in COMPLETE for r in sent) if terminal else None}
        for k,v in expected.items():
            need(type(p[k]) is type(v) and p[k]==v, 'DRAIN_POPULATION_CENSUS')
        bad=any(r['failure_code'] is not None for r,a in selected)
        done=bool(sent) and not bad and all(r['disposition'] in COMPLETE for r in sent)
        when=max(start if r['disposition']=='COMPLETE_BEFORE_DRAIN' else r['resolved_at_ns'] for r in sent) if done else None
        began=bool(sent) and not invalid and all(initial(a) in COMPLETE or not r['submitted'] for r,a in selected)
        disposition=('OBSERVATION_FAILED' if terminal and bad else 'EMPTY_SUBMITTED_POPULATION' if not sent
            else 'DRAINED_AT_START' if began else 'DRAINED_WITHIN_BOUND' if done else 'UNRESOLVED_AT_CUTOFF' if terminal else 'OBSERVING')
        need(p['disposition']==disposition and p['first_observed_drained_ns']==when, 'DRAIN_POPULATION_REDUCTION')
    return {'schema':'cec-sequential-drain-observation-v1','collection_state':d['state'],
        'terminal':terminal,'scope':SCOPE,'original_trace_state':trace['state'],
        'original_actions':[{'index':i,'sample':a['sample'],'outcome':a['outcome'],'deadline_ns':a['deadline_ns']} for i,a in enumerate(original)],
        'populations':copy.deepcopy(d['populations']),'public_drain':safe_projection(d),
        'clock':d['clock'],'started_ns':start,'cutoff_ns':cutoff,'finished_ns':finish,'overrun_ns':d['overrun_ns'],
        'resource_scope':'whole driver child including actions and drain; separate phase resources unavailable',
        'phase_resources':None,'native_verification':'pinned driver testimony; no cryptography performed by this validator',
        'cutoff_authority':'Frozen driver guards precede recorded CLI/API entry; scheduling may cross cutoff. Guard timestamps are not independently recorded. Late entry permits no subsequent observation phase.',
        'acceptance':'NOT_EVALUATED'}


def safe_projection(drain):
    """Call only after validate: closed parsed fields, no diagnostic payloads."""
    out=copy.deepcopy(drain)
    out['schema']='cec-wallet-end-to-end-drain-public-v1'
    for row in out['actions']:
        row['failure_recorded']=row.pop('failure_code') is not None
        for c in row['checks']:
            c['failure_recorded']=c.pop('failure_code') is not None
            for name in ('receive_command','command'):
                if c[name] is not None:
                    c[name]['error_recorded']=c[name].pop('error_code') is not None
    return out
