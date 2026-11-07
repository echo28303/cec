#!/usr/bin/env python3
"""Exact W03 S05 native coordination; observer authority stays in explicit hooks."""
from __future__ import annotations
import argparse
import importlib.util
import os
from pathlib import Path
import signal
import stat
import sys
import time

C = Path(__file__).resolve().parents[1]
PARENT = C/'.local/w03-s05'
ROOTS = tuple(PARENT/name for name in ('r1','r2'))
spec = importlib.util.spec_from_file_location('wallet_w03_s05_shared', C/'scripts/wallet-w03-s03.py')
shared = importlib.util.module_from_spec(spec); spec.loader.exec_module(shared)
s06, base = shared.s06, shared.base
need, read, save, exact, sha = base.need, base.read, base.save, base.exact, base.sha
s06.ROOTS, s06.PARENT = ROOTS, PARENT
s06.SELECTOR = 'nam_payments_native::wallet_w03_s05::native_w03_s05_phase'
HOOKS = ('package-ready','incoming1','incoming1-restart','incoming2','controls','later-spend','final-restart')


def preflight(root):
    need(C == shared.EXPECTED_C and root in ROOTS and root.resolve() == root,'S05_EXACT_SCOPE')
    paths = [root/f'owner-{n}.sock{suffix}' for n in range(3) for suffix in ('','.control')]
    paths += [root/role/'c.sock' for role in ('p','q','r')]
    paths += [root/role/peer/'m.sock' for role in ('p','q','r') for peer in ('sa','sb','ra','rb')]
    longest = max(len(os.fsencode(p)) for p in paths)
    need(longest <= 107 and s06.EPOCH_BLOCKS == 5,'S05_SOCKET_FIVE_BLOCK_EPOCH')
    return dict(schema='cec-wallet-w03-s05-preflight-v1',epoch_blocks=5,profile='DposS06Local',
                maximum_socket_bytes=longest,controller_sha256=sha(Path(__file__)),fresh_receive_objects_per_domain=5,
                receive_max_objects=8,receive_max_object_bytes=65536,receive_max_bytes=524288)


def original_deadline(parent=PARENT, now=None, boot=None):
    now = time.monotonic_ns() if now is None else now
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    path = parent/'live-deadline.json'
    if not os.path.lexists(path):
        exact(path,base.encoded(dict(schema='cec-wallet-w03-s05-original-deadline-v1',boot_id=boot,
            started_monotonic_ns=now,deadline_monotonic_ns=now+7200*10**9)))
    value = read(path)
    need(set(value) == {'schema','boot_id','started_monotonic_ns','deadline_monotonic_ns'}
         and value['schema'] == 'cec-wallet-w03-s05-original-deadline-v1' and value['boot_id'] == boot
         and type(value['started_monotonic_ns']) is int and type(value['deadline_monotonic_ns']) is int
         and value['deadline_monotonic_ns']-value['started_monotonic_ns'] == 7200*10**9
         and value['started_monotonic_ns'] <= now < value['deadline_monotonic_ns'],'S05_ORIGINAL_DEADLINE_EXPIRED_OR_CHANGED')
    return value['deadline_monotonic_ns']


def corrected_r2(path):
    need(path is not None and ROOTS[0].is_dir(),'S05_RETAINED_R1_DIAGNOSIS_REQUIRED')
    value = read(path)
    need(value.get('failed_root') == str(ROOTS[0]) and value.get('diagnosis') and value.get('correction')
         and value.get('prefinancial_failure') is True and value.get('owned_process_cleanup_verified') is True,
         'S05_DIAGNOSED_PREFINANCIAL_CORRECTION')
    need(not list((ROOTS[0]/'requests').glob('*-approval.json'))
         and not any((ROOTS[0]/'results'/f'{label}.json').exists() for label in ('incoming1','incoming2','later-spend')),
         'S05_NO_R2_AFTER_FINANCIAL_APPROVAL')
    # Verify identities ourselves; the diagnosis alone does not establish cleanup.
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    children = [read(p) for p in (ROOTS[0]/'captures').glob('*/process.json')]
    if (ROOTS[0]/'native/processes.json').exists(): children += read(ROOTS[0]/'native/processes.json')['processes']
    for child in children:
        proc = Path(f"/proc/{child['pid']}/stat")
        if child.get('boot_id') == boot and proc.exists():
            need(proc.read_text().rsplit(')',1)[1].split()[19] != child['start_ticks'],'S05_R1_CHILD_ACTIVE')


def observer_adapter():
    return base.module('s05_fixed_observer_adapter',C/'scripts/wallet-w03-s05-observer.py')


def validate_hooks(path):
    value = read(path)
    need(set(value) == {'schema','hooks'} and value['schema'] == 'cec-wallet-w03-s05-hooks-v1'
         and set(value['hooks']) == set(HOOKS),'S05_EXPLICIT_HOOKS')
    selected = None
    for row in value['hooks'].values():
        need(set(row) == {'argv','timeout_seconds'} and isinstance(row['argv'],list)
             and len(row['argv']) == 4 and Path(row['argv'][0]).resolve() == Path(sys.executable).resolve()
             and row['argv'][1:3] == [str(C/'scripts/wallet-w03-s05-observer.py'),'--config']
             and Path(row['argv'][3]).is_absolute() and type(row['timeout_seconds']) is int
             and 0 < row['timeout_seconds'] <= 600,'S05_FIXED_SANDBOX_HOOK')
        need(selected is None or row['argv'] == selected,'S05_ONE_APPROVED_OBSERVER_CONFIGURATION')
        selected = row['argv']
    observer_adapter().validate_config(Path(selected[3]))
    return value


def boundary_identity(hooks, manifest_path):
    config_path = Path(hooks['hooks']['package-ready']['argv'][3])
    adapter = observer_adapter(); config = adapter.validate_config(config_path)
    manifest = adapter.sandbox.load_manifest(manifest_path)
    executable = next(row for row in config['files'] if row['role'] == 'observer')
    proof_executable = next(row for row in manifest['files'] if row['role'] == 'observer')
    need(manifest['program'] == config['program'] and executable == proof_executable,
         'S05_PREFLIGHT_ACTUAL_OBSERVER_PIN')
    return dict(adapter_sha256=sha(C/'scripts/wallet-w03-s05-observer.py'),
        sandbox_sha256=sha(C/'scripts/wallet-w03-observer-sandbox.py'),
        config_path=str(config_path),config_sha256=sha(config_path),
        manifest_path=str(manifest_path),manifest_sha256=sha(manifest_path),observer=executable)


def prepare(args):
    check = preflight(args.root)
    need(not os.path.lexists(args.root),'S05_FRESH_ABSENT_ATTEMPT')
    if args.root == ROOTS[1]: corrected_r2(args.correction)
    shared.validate_fixture_input(args.fixture_input)
    hooks = validate_hooks(args.hook_manifest)
    # Execute the reviewed launcher ourselves; a supplied status cannot establish isolation.
    boundary = boundary_identity(hooks,args.isolation_preflight)
    adapter = observer_adapter()
    probe = adapter.sandbox.preflight(adapter.sandbox.load_manifest(args.isolation_preflight))
    args.w03_observer_boundary = boundary
    need(read(args.roles)['_build_metadata']['wallet_w03_s05_driver_sha256'] == sha(Path(__file__)),'S05_FROZEN_DRIVER')
    need(s06.policy(args.plan)['controller_seconds'] == 7200,'S05_7200_PLAN')
    lab = base.module('w03_s05_endpoint_preflight',C/'scripts/cec-lab')
    args.w03_endpoints = [f'127.0.0.1:{p}' for p in lab.choose_ports(21)]
    shared.free_endpoints(args.w03_endpoints)
    base.private_dir(PARENT)
    args.w03_deadline_ns = original_deadline()
    args.wallet_w03 = args.wallet_w03_s05 = True
    s06.prepare(args)
    save(args.root/'w03-s05-preflight.json',check)
    exact(args.root/'observer-hooks.json',base.encoded(hooks))
    exact(args.root/'isolation-preflight.json',base.encoded(dict(result=probe,boundary=boundary)))


def fingerprint(root):
    result = {}
    for path in sorted((root/'w/q').rglob('*')):
        info = path.lstat()
        need(not path.is_symlink(),'S05_Q_PRIVATE_SYMLINK')
        if stat.S_ISREG(info.st_mode):
            result[str(path.relative_to(root))] = dict(bytes=info.st_size,sha256=sha(path),mode=stat.S_IMODE(info.st_mode))
    return result


def public_contacts(root):
    base.private_dir(root/'public-contacts')
    for role in ('p','q','r'):
        base.private_dir(root/'public-contacts'/role)
        for name in ('receive-bundle','change-bundle','receive-key.cipher'):
            exact(root/'public-contacts'/role/name,(root/'w'/role/name).read_bytes())


def offline(root):
    for n in (1,):
        for suffix in ('','.control'):
            need(not os.path.lexists(root/f'owner-{n}.sock{suffix}'),'S05_STALE_Q_IPC_REFUSED')
    public_contacts(root)
    exact(root/'q-financial-offline.json',base.encoded(dict(schema='cec-wallet-w03-s05-q-offline-v1')))
    return fingerprint(root)


def retained_package_resume(args):
    """One explicit diagnosed prepayment continuation; immutable native inputs stay selected."""
    root = args.root
    need(root == ROOTS[1] and args.correction is not None,'S05_EXACT_PACKAGE_RESUME')
    correction = read(args.correction)
    ready_package = args.action == 'resume-ready-package'
    verified_package = args.action in ('resume-verified-package','resume-ready-package')
    keys = {'schema','root','diagnosis','original_deadline_monotonic_ns',
            'bindings','source_changes','cleanup_path'}
    if verified_package: keys.add('cache_bindings')
    need(set(correction) == keys
         and correction['schema'] == ('cec-wallet-w03-s05-ready-package-resume-v1' if ready_package else
             'cec-wallet-w03-s05-verified-package-resume-v1' if verified_package
             else 'cec-wallet-w03-s05-package-resume-v1')
         and correction['root'] == str(root) and isinstance(correction['diagnosis'],str)
         and correction['diagnosis'],'S05_PACKAGE_RESUME_CORRECTION')
    need((root.parent/'live-deadline.json').is_file(),'S05_RETAINED_ORIGINAL_DEADLINE_REQUIRED')
    end = original_deadline()
    need(correction['original_deadline_monotonic_ns'] == end,'S05_RESUME_ORIGINAL_PARENT')
    original = read(root/'artifact-bindings.json')['provenance']
    allowed = {'scripts/wallet-w03-s05.py','scripts/wallet-w03-s05-observer.py'}
    changes = correction['source_changes']
    need(set(changes) == allowed,'S05_ONLY_REVIEWED_PYTHON_CORRECTIONS')
    for name,row in original['current_source_files'].items():
        current = sha(C/name)
        if name in allowed:
            need(set(changes[name]) == {'before_sha256','after_sha256'}
                 and changes[name]['before_sha256'] == row['sha256']
                 and changes[name]['after_sha256'] == current,'S05_EXACT_REVIEWED_SOURCE_CORRECTION')
        else: need(current == row['sha256'],'S05_NO_OTHER_SOURCE_CORRECTION')
    prior_preflight = preflight(root)
    prior_preflight['controller_sha256'] = changes['scripts/wallet-w03-s05.py']['before_sha256']
    need(read(root/'w03-s05-preflight.json') == prior_preflight,'S05_ORIGINAL_PREFLIGHT_RETAINED')
    cleanup = correction['cleanup_path']
    need(isinstance(cleanup,str) and '/' not in cleanup and cleanup.startswith('w03-s05-stop-')
         and cleanup.endswith('.json'),'S05_EXACT_PRIOR_CLEANUP_PATH')
    fixed = {'runtime.json','native/manifest.json','artifact-bindings.json','observer-hooks.json',
        'isolation-preflight.json','w03-s05-preflight.json','setup-result.json','contacts-result.json',
        'results/w03-s05-export.json','results/observer-package-binding.json',
        'observer-input/account.cecav','observer-input/approved.json','requests/account-view-export.json',
        's06-s05-initial-owner-0-snapshot.json','s06-s05-initial-owner-1-snapshot.json',
        'results/snapshot-s05-initial-0.json','results/snapshot-s05-initial-1.json',
        'captures/observer-package-ready/process.json','captures/observer-package-ready/wait.json',
        'captures/observer-package-ready/stdout','captures/observer-package-ready/stderr',cleanup}
    failed_capture = ('observer-package-ready-03' if ready_package else
                      'observer-package-ready-02' if verified_package else 'observer-package-ready')
    if verified_package:
        fixed -= {f'captures/observer-package-ready/{name}' for name in ('process.json','wait.json','stdout','stderr')}
        fixed |= {f'captures/{failed_capture}/{name}' for name in ('process.json','wait.json','stdout','stderr')}
        fixed |= {'results/package-resume-started.json'}
        fixed |= {f'results/observer-package-ready-{command}{suffix}.json'
                  for command in ('create','poll') for suffix in ('','-manifest','-process')}
    if ready_package:
        fixed |= {'results/verified-package-resume-started.json','results/observer-package-ready.json'}
        fixed |= {f'results/observer-package-ready-retained-{command}{suffix}.json'
                  for command in ('reopen','poll') for suffix in ('','-manifest','-process')}
    need(set(correction['bindings']) == fixed and all(sha(root/name) == digest
         for name,digest in correction['bindings'].items()),'S05_ORIGINAL_PACKAGE_BOUNDARY_BYTES')
    failed = read(root/'captures'/failed_capture/'wait.json')
    need(failed.get('actual_exit') == (0 if ready_package else 1) and failed.get('timed_out') is False
         and not read(root/cleanup)['success'],'S05_RETAINED_PREFINANCIAL_PACKAGE_FAILURE')
    for n in range(3):
        need((root/'w'/('p','q','r')[n]/'saved-kit-checked').is_file(),'S05_RETAINED_KITS_REQUIRED')
    need(not list((root/'requests').glob('*-approval.json'))
         and not (root/'q-financial-offline.json').exists()
         and not (root/'native-result.json').exists()
         and (ready_package or not (root/'results/observer-package-ready.json').exists()),
         'S05_NO_APPROVAL_FINANCIAL_OR_COMPLETED_OBSERVER_STATE')
    for label in ('incoming1','incoming2','later-spend'):
        need(not (root/'requests'/f'{label}.json').exists()
             and not list((root/'results').glob(label+'*')),'S05_NO_ATTEMPTED_APPLICATION_PAYMENT')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    children = [read(path) for path in (root/'captures').glob('*/process.json')]
    if (root/'native/processes.json').exists(): children += read(root/'native/processes.json')['processes']
    for child in children:
        proc = Path(f"/proc/{child['pid']}/stat")
        if child.get('boot_id') == boot and proc.exists():
            need(proc.read_text().rsplit(')',1)[1].split()[19] != str(child['start_ticks']),
                 'S05_PRIOR_OWNED_PROCESS_STILL_ACTIVE')
    selected_hooks = validate_hooks(root/'observer-hooks.json')
    recorded = read(root/'isolation-preflight.json')['boundary']
    current = boundary_identity(selected_hooks,Path(recorded['manifest_path']))
    expected = dict(recorded,adapter_sha256=changes['scripts/wallet-w03-s05-observer.py']['after_sha256'])
    need(current == expected,'S05_ONLY_REVIEWED_OBSERVER_BOUNDARY_CORRECTION')
    config = observer_adapter().validate_config(Path(recorded['config_path']))
    cache = Path(config['viewer_directory'])/'cache'
    if verified_package:
        prior_resume = read(root/'results/package-resume-started.json')
        need(prior_resume['schema'] == 'cec-wallet-w03-s05-package-resume-started-v1'
             and prior_resume['root'] == str(root)
             and prior_resume['original_deadline_monotonic_ns'] == end,'S05_EXACT_PREVIOUS_PACKAGE_RESUME')
        need(set(correction['cache_bindings']) == {'observation.enc','observer.lock'}
             and cache.is_dir() and not cache.is_symlink()
             and all(sha(cache/name) == digest for name,digest in correction['cache_bindings'].items()),
             'S05_RETAINED_VERIFIED_CACHE_BYTES')
        for command in ('create','poll'):
            process = read(root/'results'/f'observer-package-ready-{command}-process.json')
            report = read(root/'results'/f'observer-package-ready-{command}.json')
            need(process['returncode'] == 0 and report['schema'] == 'cec-account-observer-report-v1'
                 and report['status'] == 'VERIFIED' and report['command'] == command
                 and report['notes'] == [],'S05_RETAINED_SUCCESSFUL_PACKAGE_READER_DATA')
        poll = read(root/'results/observer-package-ready-poll.json')
        need(len(poll['poll_scopes']) == 4 and all(scope['outcome'] == 'Complete'
             for scope in poll['poll_scopes']),'S05_RETAINED_COMPLETE_PACKAGE_POLL_DATA')
        if ready_package:
            previous = read(root/'results/verified-package-resume-started.json')
            need(previous['schema'] == 'cec-wallet-w03-s05-verified-package-resume-started-v1'
                 and previous['root'] == str(root) and previous['original_deadline_monotonic_ns'] == end,
                 'S05_EXACT_PREVIOUS_VERIFIED_PACKAGE_RESUME')
            complete = read(root/'results/observer-package-ready.json')
            need(complete['status'] == 'PASS' and complete['stage'] == 'package-ready',
                 'S05_COMPLETED_ACTUAL_PACKAGE_READY')
            for command in ('reopen','poll'):
                process = read(root/'results'/f'observer-package-ready-retained-{command}-process.json')
                report = read(root/'results'/f'observer-package-ready-retained-{command}.json')
                need(process['returncode'] == 0 and report['schema'] == 'cec-account-observer-report-v1'
                     and report['status'] == 'VERIFIED' and report['command'] == command
                     and report['notes'] == [],'S05_RETAINED_AUTHENTICATED_PACKAGE_REOPEN_DATA')
            need(all(scope['outcome'] == 'Complete' for scope in report['poll_scopes'])
                 and len(report['poll_scopes']) == 4 and complete['report'] == report,
                 'S05_RETAINED_ACTUAL_PACKAGE_READY_REPORT')
        # These files select retained evidence only. The corrected hook must
        # authenticate/reconstruct this encrypted cache before any payment.
    else:
        need(not os.path.lexists(cache),'S05_NO_UNCERTAIN_OBSERVER_CACHE')
    package = read(root/'results/observer-package-binding.json')
    need(package == dict(package_sha256=sha(root/'observer-input/account.cecav'),
        approved_sha256=sha(root/'observer-input/approved.json'),hook_config_sha256=recorded['config_sha256']),
        'S05_SAME_EXPORTED_PACKAGE_AND_OBSERVER_CONFIG')
    selected = root/'results'/('ready-package-resume-started.json' if ready_package else
        'verified-package-resume-started.json' if verified_package else 'package-resume-started.json')
    need(not selected.exists(),'S05_PACKAGE_RESUME_ALREADY_ATTEMPTED_RECONCILE_ORIGINAL')
    exact(selected,base.encoded(dict(schema=('cec-wallet-w03-s05-ready-package-resume-started-v1' if ready_package else
        'cec-wallet-w03-s05-verified-package-resume-started-v1' if verified_package
        else 'cec-wallet-w03-s05-package-resume-started-v1'),
        correction_path=str(args.correction),correction_sha256=sha(args.correction),root=str(root),
        original_deadline_monotonic_ns=end,started_monotonic_ns=time.monotonic_ns(),
        prior_failed_capture='captures/'+failed_capture,source_changes=changes)))
    return selected_hooks


def run(args):
    root = args.root
    resume = args.action in ('resume-package','resume-verified-package','resume-ready-package')
    if resume:
        selected_hooks = retained_package_resume(args)
    else:
        need(read(root/'w03-s05-preflight.json') == preflight(root),'S05_FROZEN_PREFLIGHT')
        provenance = read(root/'artifact-bindings.json')['provenance']
        need(all(sha(C/name) == row['sha256'] for name,row in provenance['current_source_files'].items()),'S05_FROZEN_SOURCE')
        selected_hooks = validate_hooks(root/'observer-hooks.json')
        recorded = read(root/'isolation-preflight.json')['boundary']
        need(boundary_identity(selected_hooks,Path(recorded['manifest_path'])) == recorded,'S05_UNCHANGED_OBSERVER_BOUNDARY')
    hooks = selected_hooks['hooks']
    end = original_deadline()
    for n in range(3):
        for suffix in ('','.control'):
            need(not os.path.lexists(root/f'owner-{n}.sock{suffix}'),'S05_STALE_OWNER_IPC_REFUSED')
    journey = s06.Journey(original_deadline_ns=end); journey.recovery_deadline_ns = end
    def hook(stage,cut):
        row = hooks[stage]
        journey.history(cut+1)
        env = {**os.environ,'S05_STAGE':stage,'S05_PUBLIC_HISTORY':str(root/'history'),
               'S05_CUT':str(cut),'S05_ANCHOR':str(cut+1),'S05_DEADLINE_NS':str(end)}
        journey.capture.call('observer-'+stage,row['argv'],env,
            timeout=min(row['timeout_seconds'],max(.001,(end-time.monotonic_ns())/10**9)))
    def transfer(label,owner,recipient,amount,mixed):
        request = dict(schema='cec-dpos-s06-transfer-v1',label=label,owner=owner,recipient=recipient,
                       amount=amount,fee=1,required_input=None)
        if mixed: request['additional_asset_hex'] = '01'*32
        path = root/'requests'/f'{label}.json'; exact(path,base.encoded(request))
        # The native phase queries any original attempted result before continuation.
        journey.step('transfer',native_ready_gate='transfer-'+label,CEC_DPOS_S06_REQUEST=str(path))
        tx = read(root/'results'/f'{label}.json')['transaction']
        def included():
            row = journey.api(1,'get_payment_status',tx_id_hex=tx)
            return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None
        height = journey.until(included,lambda h:h is not None,'S05_AUTHENTICATED_INCLUSION',seconds=240)
        journey.until(journey.height,lambda h:h>height+1,'S05_SIGNED_SUCCESSOR',seconds=240)
        return tx,height
    stopped = success = False
    previous = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM,lambda n,f:(_ for _ in ()).throw(RuntimeError('S05_ORIGINAL_LIVE_PARENT_EXPIRED')))
    signal.setitimer(signal.ITIMER_REAL,max(.001,(end-time.monotonic_ns())/10**9))
    try:
        s06.phase(journey.capture,journey.roles,'w03-profile',1)
        endpoints = read(root/'endpoint-selection.json'); shared.free_endpoints(endpoints['native']+[endpoints['history']])
        journey.clock(resume=(root/'clock').exists()); journey.start_native()
        journey.until(journey.height,lambda h:h>=2,'S05_INITIAL_SIGNED_HISTORY',seconds=900)
        journey.history(2); journey.start_recovery_history(2)
        if not resume and not (root/'create-result.json').exists(): journey.step('create',1)
        journey.start_providers()
        if not resume:
            shared.resume_protection(journey,root)
            if not (root/'contacts-result.json').exists(): journey.step('contacts',1)
            journey.snapshot('s05-initial',height=max(1,journey.height()-1),owners=(0,1))
        initial = [read(root/f's06-s05-initial-owner-{n}-snapshot.json')['balances'] for n in (0,1)]
        need([[int(row.get(asset,'0')) for asset in ('00'*32,'01'*32)] for row in initial] == [[1000,700],[30,0]],'S05_AUTHENTICATED_INITIAL_HOLDINGS')
        if not resume: journey.step('w03-s05-export',1,CEC_W03_S05_EXPORT=str(args.export_input))
        if args.action != 'resume-ready-package': hook('package-ready',max(1,journey.height()-1))
        before = offline(root); save(root/'q-offline-before.json',before)
        incoming1,h1 = transfer('incoming1',0,1,5,True)
        hook('incoming1',journey.height()-1)
        # P-only financial intake, while Q remains inaccessible to this actor.
        journey.snapshot('s05-p-change1',owners=(0,))
        need(fingerprint(root) == before,'S05_Q_UNCHANGED_FIRST_INCOMING')
        hook('incoming1-restart',journey.height()-1)
        incoming2,h2 = transfer('incoming2',0,1,7,True)
        hook('incoming2',journey.height()-1)
        need(fingerprint(root) == before,'S05_Q_UNCHANGED_BOTH_INCOMING')
        save(root/'q-offline-after.json',fingerprint(root))
        (root/'q-financial-offline.json').unlink()
        journey.snapshot('s05-q-intake',owners=(1,))
        for index in range(2):
            journey.step('w03-s05-controls',CEC_W03_S05_CONTROLS=str(args.controls_input),
                         CEC_W03_S05_CONTROL_INDEX=str(index))
            original = read(root/'results'/f'w03-s05-control-{index}.json')['original_cut']
            anchor = original['anchor_height']
            journey.history(anchor)
            destination = root/f'history-control-{index}'; base.private_dir(destination)
            for height in range(1,anchor+2):
                for stem in ('block','commit','replay','validators'):
                    source = root/'history'/f'{stem}-{height}.json'
                    if source.exists() and (height <= anchor or stem == 'validators'):
                        target_file = destination/source.name
                        exact(target_file,source.read_bytes()); target_file.chmod(0o400)
        hook('controls',journey.height()-1)
        outgoing,hs = transfer('later-spend',1,0,35,False)
        offline(root)
        hook('later-spend',journey.height()-1)
        hook('final-restart',journey.height()-1)
        (root/'q-financial-offline.json').unlink()
        target = journey.height()-1
        journey.snapshot('s05-final',height=target,owners=(0,1))
        journey.step('w03-s05-accounting',target)
        totals = [read(root/f's06-s05-final-owner-{n}-snapshot.json')['balances'] for n in (0,1)]
        need([[int(row.get(asset,'0')) for asset in ('00'*32,'01'*32)] for row in totals] == [[1021,688],[6,12]],'S05_THREE_PAYMENTS_FEE_ACCOUNTING')
        save(root/'native-result.json',dict(status='PASS',scope='three genuine payments and owner accounting; observer hooks reported separately',
            incoming1=incoming1,incoming2=incoming2,later_spend=outgoing,inclusion_heights=[h1,h2,hs],
            final_cut=target,anchor=target+1,cec_fees=3,original_deadline_monotonic_ns=end))
        journey.lifecycle('w03-s05-native-stop','stop'); stopped = success = True
    finally:
        signal.setitimer(signal.ITIMER_REAL,0); signal.signal(signal.SIGALRM,previous)
        try:
            if not stopped: journey.lifecycle('w03-s05-native-stop','stop')
        finally:
            children = journey.capture.stop(); journey.stop_clock.set()
            if journey.clock_thread is not None: journey.clock_thread.join(3)
            save(root/f'w03-s05-stop-{time.time_ns()}.json',dict(success=success,owned_stop=children,
                original_deadline_monotonic_ns=end,clock_error=journey.clock_error))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('preflight','prepare','run','resume-package','resume-verified-package','resume-ready-package','phase'))
    parser.add_argument('--root',required=True,type=Path)
    for name in ('roles','plan','engine-guard-candidate','fixture-input','correction','hook-manifest','isolation-preflight','export-input','controls-input'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--phase'); parser.add_argument('--height',type=int,default=1)
    args = parser.parse_args(); preflight(args.root); base.ROOT = args.root
    if args.action == 'preflight': print(preflight(args.root))
    elif args.action == 'prepare':
        need(all(getattr(args,name) for name in ('roles','plan','engine_guard_candidate','fixture_input','hook_manifest','isolation_preflight')),'S05_PREPARE_INPUTS')
        prepare(args)
    elif args.action == 'phase':
        end = original_deadline(); journey = s06.Journey(original_deadline_ns=end)
        s06.phase(journey.capture,journey.roles,args.phase,args.height,
                  **{key:os.environ[key] for key in ('CEC_W03_S05_EXPORT','CEC_W03_S05_CONTROLS','CEC_W03_S05_CONTROL_INDEX') if key in os.environ})
    else:
        need(args.export_input and args.controls_input,'S05_OWNER_INPUTS'); run(args)

if __name__ == '__main__':
    signal.signal(signal.SIGTERM,lambda n,f:(_ for _ in ()).throw(SystemExit(128+n)))
    main()
