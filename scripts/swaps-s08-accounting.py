#!/usr/bin/env python3
"""Two owner-authorized, Core-only S08 accounting continuations after closed r27.

The native lease and successful owner command remain historical slot24 evidence.
A new controller parent owns only Core startup, read-only accounting and final joins.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import socket
import stat
import subprocess
import time

SOURCE = Path(__file__).resolve().parents[1]
ROOT = SOURCE / '.local/CEC-SWAPS/S08/r2'
PRIOR = SOURCE / '.local/CEC-SWAPS/S08/obs6'
GRANT = ROOT / 's08-two-additional-accounting-slots-owner.json'
OWNER_TEXT = 'I authroize 2 more slots. Continue.'
RESULT_SHA = '70a72eb5d0827eebccfcc8487d82f6918ee52ed1acb6e9d8e3caab47891496f9'
CLOCK_SHA = '892fcc0d508acfa0980cb6c652cf1062b7aab2b422b682ae1adc84723c8184b8'
SELECTION_SHA = '7140390ded9ca11e9a0bcfd58985541673850d0b8d859acdaadb7c78630bab18'
UNKNOWN_SHA = '673e192741d8e06baaf5dbdc4cf17cac01dc5133ea6cd4d35e80c84b4e642915'

PRIOR_INVENTORY_SHA = '3f1af13e7830df558574493190bb79dd019adba689cad740688acc3a3993e9d4'
PRIOR_PRESERVATION_SHA = 'bb1eca030269c9702a49b6dd08af3e4754380520f38aba858612e4d051995aa4'
PRIOR_ADDITIONAL_SHA = '466e089e848cb2c8a6a0b080078e3e334d34836aa0820384ce99e3b19b94d35e'


def controller():
    spec = importlib.util.spec_from_file_location('s08_accounting_controller', SOURCE/'scripts/swaps-s08.py')
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    value.select_further_operational_run(24)
    value.select_operational_tail()
    value.base.ROOT = value.ROOT
    return value


def read(path):
    return json.loads(Path(path).read_bytes())


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def image(path):
    path = Path(path)
    info = path.lstat()
    assert path.is_absolute() and path.resolve() == path
    assert stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
    return dict(dev=info.st_dev, inode=info.st_ino, size=info.st_size, mtime_ns=info.st_mtime_ns,
                ctime_ns=info.st_ctime_ns, mode=info.st_mode, uid=info.st_uid,
                gid=info.st_gid, nlink=info.st_nlink)


def pin(path):
    return dict(path=str(path), sha256_hex=sha(path))


def source_identity():
    return dict(head=subprocess.check_output(['git','rev-parse','HEAD'], cwd=SOURCE, text=True).strip(),
        files={name:sha(SOURCE/'scripts'/name) for name in (
            'swaps-s08-accounting.py','swaps_s08_accounting_core.py',
            'swaps-s08.py','cec-swap-btc-local.py')})


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()
    with Path(path).open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    assert Path(path).read_bytes() == raw


def stopped_native(m, inventory):
    """Metadata only; no database, journal, native RPC or replay is opened."""
    assert inventory['installed_run_ordinal'] == 24 and inventory['checkpoint_height'] == 6008
    assert set(inventory['journal_file_images']) == set(m.OPERATIONAL_JOURNALS)
    assert inventory['store_metadata_file_images'] and inventory['native_records'] == 556
    assert sha(ROOT/'native/processes.json') == inventory['process_records_sha256']
    for section in ('journal_file_images', 'store_metadata_file_images'):
        for name, expected in inventory[section].items():
            assert image(ROOT/name) == expected, ('NATIVE_STOPPED_IMAGE_CHANGED', name)
    for row in read(ROOT/'native/processes.json')['processes']:
        proc = Path('/proc', str(row['pid']))
        assert not proc.exists() or (proc/'stat').read_text().rsplit(')', 1)[1].split()[19] != str(row['start_ticks'])
    for port in inventory['closed_ports']:
        with socket.socket() as probe:
            probe.settimeout(.25)
            assert probe.connect_ex(('127.0.0.1', port)) == 111
    assert not any(str(ROOT) in line for line in Path('/proc/net/unix').read_text().splitlines())


def retained_completion(m):
    """Decode and join the exact already delivered command, never recollect it."""
    assert sha(PRIOR/'final-stopped-inventory.json') == PRIOR_INVENTORY_SHA
    assert sha(PRIOR/'execution-preservation.json') == PRIOR_PRESERVATION_SHA
    assert sha(PRIOR/'additional-preservation.json') == PRIOR_ADDITIONAL_SHA
    inventory = read(PRIOR/'final-stopped-inventory.json')
    original_rows = {row['path']:row for row in read(PRIOR/'execution-preservation.json')['records']}
    original_rows.update({row['path']:row for row in read(PRIOR/'additional-preservation.json')['records']})
    selected = 'observation-evidence/obs6-r27-'+SELECTION_SHA
    required = ('s08-intake-only-phase-evidence-r27.json', 's08-operational-extension-started-r27.json',
        's08-operational-extension-selection-r27-checked.json', 's08-obs6-original-abort-admitted-r27.json',
        'captures/s08-command-final-external-bob-tail-r27/wait.json',
        'captures/s08-command-final-external-bob-tail-r27/process.json',
        'captures/s08-native-stop-76/lifecycle.json','cleanup-1794664026927638261.json',
        's08-obs6-lifecycle-126538466730613-OWNER_STAGE_END.json',
        's08-obs6-lifecycle-126538470724014-DEPENDENCY_TEARDOWN_BEGIN.json',
        selected+'/final-external-bob.binding.json',
        selected+'/service-view/root/s08-obs6-original-abort-dispatched-r27.used',
        selected+'/service-view/collection-failure-126539514535835.json')
    for name in required:
        assert sha(ROOT/name) == original_rows[name]['sha256_hex'], ('RETAINED_COMPLETION_BYTES_CHANGED',name)
    assert sha(PRIOR/'final-checkpoint/stdout.json') == inventory['checkpoint_receipt_sha256']
    assert sha(ROOT/m.OPERATIONAL_CLOCK) == CLOCK_SHA
    assert sha(ROOT/m.OPERATIONAL_SELECTION) == SELECTION_SHA
    attempt = ROOT/'observation-evidence'/('obs6-r27-'+SELECTION_SHA)
    result_path = attempt/'final-external-bob.json'
    assert sha(result_path) == RESULT_SHA
    result = read(result_path)
    binding = read(result_path.with_suffix('.binding.json'))
    guest = attempt/'service-view/root'
    admission_path = ROOT/'s08-obs6-original-abort-admitted-r27.json'
    dispatch_path = guest/'s08-obs6-original-abort-dispatched-r27.used'
    admission, dispatch = read(admission_path), read(dispatch_path)
    identity = m.original_abort_retained_identity((ROOT/'requests/final-external-bob.retained').read_bytes())
    assert identity['local_request_id'] == 'f53c14a9e64e914d6361022d6bb7768a'
    assert sha(ROOT/'restored/bob/owner/client/f53c14a9e64e914d6361022d6bb7768a.receipt.json') == UNKNOWN_SHA
    assert result['request_sha256'] == admission['request_sha256'] == sha(ROOT/'requests/final-external-bob.json')
    assert result['local_request_id'] == identity['local_request_id']
    assert result['command_request_sha256'] == identity['request_sha256_hex']
    assert admission['original_client_identity'] == dispatch['scope']['original_client_identity'] == identity
    assert dispatch['admission_sha256'] == binding['admission_sha256'] == sha(admission_path)
    assert binding['dispatch_sha256'] == sha(dispatch_path)
    assert binding['clock_sha256'] == admission['clock_sha256'] == dispatch['scope']['selected_clock_sha256'] == CLOCK_SHA
    assert binding['selection_sha256'] == admission['selection_sha256'] == dispatch['scope']['selection_sha256'] == SELECTION_SHA
    assert admission['deadline_monotonic_ns'] == dispatch['deadline_monotonic_ns'] == dispatch['scope']['deadline_monotonic_ns']
    assert binding['result_sha256'] == RESULT_SHA and binding['status'] == result['response']['status'] == 'observed'
    label = 's08-command-final-external-bob-tail-r27'
    capture = ROOT/'captures'/label
    completion = binding['phase_completion']
    assert completion == dict(capture=label, wait_sha256=sha(capture/'wait.json'), process_sha256=sha(capture/'process.json'))
    assert read(capture/'wait.json') == dict(actual_exit=0, completed_without_native_ready=False, timed_out=False)
    process = read(capture/'process.json')
    assert process['label'] == process['capture'] == label
    assert sha(guest/'results/final-external-bob.json') == RESULT_SHA
    swap = result['response']['swap']
    provenance = m.obs2_observation_provenance(swap)
    assert (provenance['protected_base_height'], provenance['protected_base_generation'],
            provenance['observed_target_height'], provenance['signed_successor_height']) == (5798, 140, 6001, 6002)
    assert swap['trade_id_hex'] == m.C1_TRADE
    assert swap['abort_observation']['decision'] == 'native_resolved'
    assert swap['abort_observation']['external']['state'] == 'Claimed'
    phase = read(ROOT/'s08-intake-only-phase-evidence-r27.json')
    assert phase['run_ordinal'] == 24 and len(phase['phases']) == len(phase['actor_reports']) == 1
    entry = phase['phases'][0]
    assert (entry['phase'], entry['owner'], entry['label'], entry['phase_status'], entry['terminal_report_status']) == (
        'command', '1', 'final-external-bob', 'PASS', 'PASS')
    actor = phase['actor_reports'][0]
    terminal = read(m._operational_pin({k:actor[k] for k in ('path', 'sha256_hex')}))
    assert entry['actor_reports'] == [actor] and actor['terminal_fields_complete'] is True
    assert terminal['outcome'] == 'stopped' and all(terminal[k] is None for k in (
        'terminal_error', 'terminal_stage', 'terminal_wallet_error'))
    assert all(terminal[k] == 0 for k in ('proof_jobs_started', 'network_jobs_started', 'unfinished_workers', 'worker_failures'))
    cleanup_path = ROOT/'cleanup-1794664026927638261.json'
    cleanup = read(cleanup_path)
    assert cleanup['success'] is False and cleanup['early_native_stop'] is None
    assert cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds'] == 0
    assert cleanup['original_parent_deadline_ns'] == read(ROOT/m.OPERATIONAL_CLOCK)['deadline_monotonic_ns']
    stop = read(ROOT/'captures/s08-native-stop-76/lifecycle.json')
    assert stop['success'] is True and stop['result']['history_preserved'] is True
    checkpoint = read(PRIOR/'final-checkpoint/stdout.json')
    assert checkpoint['status'] == 'PASS' and checkpoint['checkpoint_height'] == 6008
    assert len(checkpoint['validators']) == 4 and all(x['signed_header_verified'] is True for x in checkpoint['validators'])
    assert checkpoint['financial_database_opened'] is False and checkpoint['journal_content_bytes_read'] == 0
    owner_end = read(ROOT/'s08-obs6-lifecycle-126538466730613-OWNER_STAGE_END.json')
    teardown = read(ROOT/'s08-obs6-lifecycle-126538470724014-DEPENDENCY_TEARDOWN_BEGIN.json')
    assert owner_end['phase_completed'] is True and owner_end['terminal_reports'] == 1
    assert owner_end['provider_actual_exit'] is None
    assert owner_end['monotonic_ns'] < teardown['monotonic_ns'] < cleanup['cleanup_finished_monotonic_ns']
    collection = read(attempt/'service-view/collection-failure-126539514535835.json')
    assert collection['primary']['error'] == 'S08_OBS2_DISTINCT_AUTHENTICATED_OBSERVATION_BASE_AND_TARGET'
    assert collection['secondary'] == [] and collection['service_stopped'] is True
    return dict(result=result, result_path=result_path, binding=binding, phase=phase, swap=swap,
                provenance=provenance, cleanup=cleanup, cleanup_path=cleanup_path,
                checkpoint=checkpoint, stop=stop, admission=admission, dispatch=dispatch)


def authority(m):
    value = read(m._operational_pin(dict(path=str(ROOT/m.OPERATIONAL_OBS6_OWNER), sha256_hex=m.OPERATIONAL_OBS6_OWNER_SHA)))
    assert value['reconstruction'] == 'CONSUMED' and value['external_only'] is True
    return value


def prepare(m):
    assert SOURCE == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source')
    assert not GRANT.exists()
    inventory = read(PRIOR/'final-stopped-inventory.json')
    stopped_native(m, inventory)
    reused = retained_completion(m)
    for slot in (25, 26):
        assert not (ROOT/'accounting-continuations'/f'slot-{slot}').exists()
    value = dict(schema='cec-swaps-s08-two-additional-accounting-slots-v1', root=str(ROOT),
        owner_instruction=OWNER_TEXT, owner_instruction_sha256=hashlib.sha256(OWNER_TEXT.encode()).hexdigest(),
        slots=[25,26], outer_seconds=7200, action_seconds=6600, cleanup_seconds=600,
        installed_native_slot=24, stopped_native_height=6008, selected_source=source_identity(),
        reused_result=pin(reused['result_path']), old_clock=pin(ROOT/m.OPERATIONAL_CLOCK),
        old_selection=pin(ROOT/m.OPERATIONAL_SELECTION), prior_failure_cleanup=pin(reused['cleanup_path']),
        prior_closed_attempt=pin(PRIOR/'closed-attempt.json'), inventory=pin(PRIOR/'final-stopped-inventory.json'),
        signed_stopped_checkpoint=pin(PRIOR/'final-checkpoint/stdout.json'),
        scope='Separate prospective Core-only startup/accounting/immutable joins; old slot24 remains closed',
        native_restarts=0, owner_commands=0, public_targets=0, refreshes=0,
        monetary_proofs=0, payments=0, reconstructions=0,
        remaining_forecast=dict(startup_seconds=675, accounting_seconds=360, shutdown_seconds=60,
                                actions=1095, cleanup=600, wall=1695),
        semantics='New parent is authorized only for new Core-only work; no old parent or native freshness is renewed')
    save(GRANT, value)
    return value


def execute(m, slot):
    from swaps_s08_accounting_core import CoreOnlyService
    grant = read(GRANT)
    grant_image = image(GRANT)
    assert grant['schema'] == 'cec-swaps-s08-two-additional-accounting-slots-v1'
    assert grant['root'] == str(ROOT) and grant['owner_instruction'] == OWNER_TEXT and grant['slots'] == [25,26]
    assert grant['owner_instruction_sha256'] == hashlib.sha256(OWNER_TEXT.encode()).hexdigest()
    assert grant['installed_native_slot'] == 24 and grant['stopped_native_height'] == 6008
    assert (grant['outer_seconds'],grant['action_seconds'],grant['cleanup_seconds']) == (7200,6600,600)
    assert all(grant[k] == 0 for k in ('native_restarts','owner_commands','public_targets','refreshes',
                                     'monetary_proofs','payments','reconstructions'))
    assert slot in (25,26)
    selected_source = grant['selected_source']
    if slot == 26:
        correction = read(ROOT/'s08-accounting-slot26-correction.json')
        prior = ROOT/'accounting-continuations/slot-25/closed.json'
        assert correction['prior_closed'] == pin(prior) and read(prior)['success'] is False
        assert correction['cause'] and correction['correction'] and correction['no_new_financial_permission'] is True
        selected_source = correction['corrected_source']
    assert source_identity() == selected_source, 'S08_ACCOUNTING_SELECTED_SOURCE_CHANGED'
    output = ROOT/'accounting-continuations'/f'slot-{slot}'
    assert not output.exists()
    # Validate unchanged evidence once in this process, before the live clock.
    for name in ('reused_result','old_clock','old_selection','prior_failure_cleanup','prior_closed_attempt',
                 'inventory','signed_stopped_checkpoint'):
        assert pin(Path(grant[name]['path'])) == grant[name]
    inventory = read(Path(grant['inventory']['path']))
    stopped_native(m, inventory)
    reused = retained_completion(m)
    old_authority = authority(m)
    m.ns8_completed_owner_evidence(old_authority)
    context = read(ROOT/m.PROTECTED_HANDOVER_TIME_STARTUP_SELECTION)['context']
    horizon = read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds']
    assert time.time()+grant['remaining_forecast']['wall'] < horizon
    assert not (ROOT/'s08-final-accounting-selection.json').exists()
    class Continuation(m.IntakeOnlyJourney):
        def __init__(self):
            self.intake_authority = old_authority
            self.operational_context = context
            self.intake_completed_stages = set()
            self.intake_phases = reused['phase']['phases']
            self.intake_actor_reports = reused['phase']['actor_reports']
            self.plan = m.policy(ROOT/'reviewed-plan.json')
            self.btc = m.core_module()
            self.c1 = True
            self.native_phase_stopped = self.native_shutdown_started = True
            self.capture = m.base.Capture(ROOT/'captures')
            self.core = None
            self.clock = None

        def completed_intake_authority(self):
            return old_authority

        def retained_final_bob_result(self):
            return reused['result_path']

        def intake_execution_path(self):
            return output/'execution.json'

        def intake_result_path(self,name):
            m.Journey.intake_result_path(self,name) # Preserve the finite names.
            return output/name

        def intake_execution_extra(self):
            return dict(continuation_slot=slot, accounting_clock=pin(output/'clock.json'),
                        original_owner_slot=24, original_controller_status='FAILED_AND_CLOSED')

        def record_intake_timing(self, stage, started, status, **details):
            save(output/f'timing-{time.monotonic_ns()}-{stage}.json',dict(stage=stage,
                seconds=time.monotonic()-started,status=status,**details))

        def require_operational_headroom(self, startup=False):
            assert self.clock is not None
            assert image(GRANT) == grant_image and image(output/'clock.json') == self.clock_image
            now = time.monotonic_ns()
            assert now < self.clock['action_deadline_monotonic_ns']
            remaining = 60+(0 if 'accounting_seconds' in self.intake_completed_stages else 360)
            assert (self.clock['action_deadline_monotonic_ns']-now)/1e9 > remaining
            assert time.time()+remaining+600 < horizon
            assert self.total_deadline_ns-self.clock['action_deadline_monotonic_ns'] == 600*10**9

        def require_native_stop_receipt(self):
            assert self.native_phase_stopped and self.native_shutdown_started
            assert self.native_stop_receipt == pin(output/'reused-native-stop.json')
            return read(output/'reused-native-stop.json')

        def stop_native_for_accounting(self, external_bob):
            assert {k:v for k,v in external_bob.items() if k != 'perspective'} == reused['swap']
            self.reuse_ns8_bob_terminal()
            return self.require_native_stop_receipt()

        def core_accounting_scope(self):
            self.require_native_stop_receipt()
            self.require_operational_headroom()
            return dict(clock_sha256=sha(output/'clock.json'),
                action_deadline_monotonic_ns=self.clock['action_deadline_monotonic_ns'],
                parent_deadline_monotonic_ns=self.total_deadline_ns,service_wall_horizon=horizon,
                continuation_slot=slot, original_native_slot=24,
                original_native_clock_sha256=CLOCK_SHA, reused_result_sha256=RESULT_SHA)

        def require_core_accounting_services(self):
            self.require_operational_headroom()
            self.core.require_live()

        def require_ns8_final_terminal(self, journey):
            # Core and immutable inputs are the only new dependencies. Original
            # provider/Bob terminals remain pinned historical results, never fabricated.
            assert self.core.terminal['core_actual_exit'] == self.core.process.returncode == 0
            assert self.cleanup['success'] and self.cleanup['cleanup_overrun_seconds'] == 0
            self.require_native_stop_receipt()
            self.reuse_ns8_bob_terminal()
            m.ns8_completed_owner_evidence(old_authority)
            external = read(self.intake_result_path('external-accounting.json'))
            assert external['status'] == 'PASS' and external['external'] == journey['external']
            assert journey['native_transactions'][-1] == m.NS4_TRANSFER

    actor = Continuation()
    funding = context['native_funding']
    original = read(ROOT/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
    backing = {field:original[field] for field in ('native_funding_transaction_id_hex',
        'native_escrow_commitment_hex','native_consumption_hex')}
    # Same maintained semantic checks as the live controller, with no fallback to
    # a command and no collector write to the closed attempt.
    actor.abort_check('final-external-bob',1,m.C1_TRADE,funding['transaction_id_hex'],
        'native_resolved',backing,consumed_by=read(ROOT/'monitor-completion.json')['transaction_id_hex'])
    actor.reuse_ns8_bob_terminal()
    core_output = SOURCE/'.local/CEC-SWAPS/S08/obs6-continuation'/f'slot-{slot}'/'core'
    assert not core_output.exists()
    output.mkdir(mode=0o700, parents=True)
    started = time.monotonic_ns()
    actor.clock = dict(schema='cec-swaps-s08-accounting-clock-v1', slot=slot, root=str(ROOT),
        old_native_clock_sha256=CLOCK_SHA, grant_sha256=sha(GRANT),
        started_monotonic_ns=started, started_unix_ns=time.time_ns(),
        action_deadline_monotonic_ns=started+6600*10**9, deadline_monotonic_ns=started+7200*10**9,
        cleanup_reserve_seconds=600, service_wall_horizon=horizon,
        selected_source=selected_source,
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    actor.total_deadline_ns = actor.clock['deadline_monotonic_ns']
    actor.capture.deadline_ns = actor.total_deadline_ns
    save(output/'clock.json', actor.clock)
    actor.clock_image = image(output/'clock.json')
    save(output/'reused-native-stop.json', dict(schema='cec-swaps-s08-reused-failure-cleanup-stop-v1',
        original_native_slot=24, original_result=pin(reused['result_path']),
        original_result_binding=pin(reused['result_path'].with_suffix('.binding.json')),
        original_phase=pin(ROOT/'s08-intake-only-phase-evidence-r27.json'),
        original_stop_lifecycle=pin(ROOT/'captures/s08-native-stop-76/lifecycle.json'),
        original_cleanup=pin(reused['cleanup_path']), old_cleanup_success=False,
        native_stop_complete=True, stopped_height=6008,
        signed_stopped_checkpoint=grant['signed_stopped_checkpoint'],
        new_accounting_clock=pin(output/'clock.json'),
        continuing_services_from_old_parent=[], new_dependencies=['Core-only read-only RPC service'],
        freshness_scope='Historical completed native decision only; no new native currentness'))
    actor.native_stop_receipt = pin(output/'reused-native-stop.json')
    success = False
    primary = None
    core = CoreOnlyService(ROOT, core_output, action_deadline_ns=actor.clock['action_deadline_monotonic_ns'],
        cleanup_deadline_ns=actor.total_deadline_ns, service_horizon_unix=horizon)
    actor.core = core
    try:
        core_started = time.monotonic_ns()
        with core:
            setup = core.validate()
            core_ready = time.monotonic_ns()
            save(output/'core-identity.json', core.identity)
            save(output/'core-startup.json', dict(started_monotonic_ns=core_started,
                ready_monotonic_ns=core_ready, seconds=(core_ready-core_started)/1e9,
                boundary='Core launch through immutable identity and current policy validation'))
            actor.finish_intake_only(setup)
            core_stop_started = time.monotonic_ns()
        core_stopped = time.monotonic_ns()
        actor.cleanup = dict(success=True, native_remained_stopped=True,
            new_core_terminal=core.terminal, started_monotonic_ns=core_stop_started,
            finished_monotonic_ns=core_stopped, seconds=(core_stopped-core_stop_started)/1e9,
            core_resident_seconds=(core_stopped-core_started)/1e9,
            cleanup_overrun_seconds=max(0,(time.monotonic_ns()-actor.total_deadline_ns)/1e9))
        save(output/'cleanup.json', actor.cleanup)
        stopped_native(m, inventory)
        actor.verify_final()
        success = True
    except BaseException as error:
        primary = dict(type=type(error).__name__, error=str(error))
        raise
    finally:
        save(output/'closed.json', dict(schema='cec-swaps-s08-accounting-continuation-closed-v1',
            slot=slot, success=success, primary=primary, core_terminal=core.terminal,
            started_monotonic_ns=started, finished_monotonic_ns=time.monotonic_ns(),
            clock=pin(output/'clock.json'), original_slot24_stays_closed=True,
            new_native_starts=0, new_owner_commands=0, new_refreshes=0,
            new_monetary_proofs=0, new_payments=0, new_reconstructions=0,
            slot26_allocated=(slot==26), original_unknown_sha256=UNKNOWN_SHA))
    save(ROOT/'s08-final-accounting-selection.json',dict(schema='cec-swaps-s08-final-accounting-selection-v1',
        slot=slot,clock=pin(output/'clock.json'),closed=pin(output/'closed.json'),
        journey=pin(output/'journey-result.json'),accounting=pin(output/'external-accounting.json'),
        reused_native_slot=24,reused_result_sha256=RESULT_SHA))
    print(json.dumps(dict(status='LOCAL_SWAP_MONITOR_AND_RECOVERY_PASS', slot=slot,
        installed_native_slot=24, native_stopped_height=6008, output=str(output))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare','run'))
    parser.add_argument('--slot', type=int, choices=(25,26), default=25)
    args = parser.parse_args()
    os.umask(0o077)
    m = controller()
    if args.action == 'prepare':
        prepare(m)
        print('PASS offline grant; no clock or services started')
    else:
        execute(m,args.slot)


if __name__ == '__main__':
    main()
