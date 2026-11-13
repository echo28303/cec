#!/usr/bin/env python3
"""Closed S09-R1 current-C verification of retained w9c3; no setup/signers.

One 2400-action/300-cleanup allowance is created immediately before services.
Use --check-only after freezing the normal-library caller in .local/s09-r1-build.
Failed observations may retry with --phase full or a completed-phase cold suffix
under the same immutable allowance; no protocol authority or old clock is renewed.
"""
from pathlib import Path
import argparse, hashlib, importlib.util, json, math, os, signal, stat, subprocess, time
C=Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec')
B=C/'.local/s09-build'; ROOT=C/'.local/w9c3'
CONTROL=C/'.local/s09-r1-verification'
CALLER=C/'.local/s09-r1-build/caller.json'
RETURN='410b7fb11af89d2fbf32aead46135a15dfda9901edd065f25d9d5bc002d9e33e'
SELECTOR='current_c_verification_tail'
def need(ok,message):
    if not ok: raise SystemExit(message)
def sha(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def write(path,data,mode=0o600):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
def executable(path,digest):
    info=path.stat();need(path.is_absolute() and path.resolve(strict=True)==path and stat.S_ISREG(info.st_mode)
        and info.st_uid==os.getuid() and not info.st_mode&0o222 and os.access(path,os.X_OK)
        and path.name==digest and sha(path)==digest,'immutable original executable changed')
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-only',action='store_true')
    parser.add_argument('--phase',choices=('full','provider-cold','cold'),default='full')
    args=parser.parse_args()
    need(Path.cwd()==C,'exact retained source checkout required')
    need(not (CONTROL/'closure.json').exists(),
         'S09-R1 verification is closed; retain its BLOCKED/PARTIAL evidence and allowance')
    need(json.loads((B/'continuation-11/stop.json').read_bytes())['owned_exit_codes']['coordinator_exit']==0 and json.loads((B/'continuation-11/stop.json').read_bytes())['owned_exit_codes']['consumer_exit']==101,'prior guarded original must be stopped')
    need(json.loads((B/'continuation-04/stop.json').read_bytes())['owned_exit_codes']['lifecycle_seam_exit']==0,'prior lifecycle seam must have passed')
    caller_path=CALLER; roles_path=ROOT/'roles.json'; launch_path=ROOT/'launch.json'; stop_path=ROOT/'stop.json'; clock_path=B/'shared-clock.json'
    caller=json.loads(caller_path.read_bytes());selected=json.loads(roles_path.read_bytes());launch=json.loads(launch_path.read_bytes());stop=json.loads(stop_path.read_bytes());clock=json.loads(clock_path.read_bytes())
    need(caller['same_original_root']==str(ROOT) and launch['logical_root']==str(ROOT)
         and caller['original_roles_sha256']==sha(roles_path)==launch['roles_sha256']
         and caller['clock_sha256']==sha(clock_path) and selected['schema']=='cec-wallet-w06-w10-s09-artifacts-v1'
         and len(selected['roles'])==17 and selected['roles']==caller['unchanged_noncaller_roles'], 'same-original role/clock binding changed')
    need(stop['status']=='STOPPED' and stop['result']=='FAIL' and stop['private_runtime_retained']==launch['private_runtime'], 'original stopped failure required')
    for key in ('started_monotonic_ns','action_deadline_ns','cleanup_deadline_ns','action_seconds','cleanup_seconds'):
        need(clock[key]==launch[key], 'original shared deadline changed')
    need(clock['action_seconds']==7200 and clock['cleanup_seconds']==600,'original selected clock required')
    expected={'crates/cec-wallet/tests/recovered_shared_writer.rs', 'crates/cec-wallet/src/pndr_owner_backend.rs', 'crates/cec-wallet/src/pndr_owner_services.rs', 'crates/cec-wallet/src/runtime_actor.rs', 'crates/cec-wallet/src/native_shared_writer.rs', 'crates/cec-wallet/src/pndr_api.rs', 'crates/cec-wallet/src/pndr_contact_runtime.rs', 'crates/cec-wallet/src/native_shared_host.rs', 'crates/cec-wallet/src/native_catalog_owner.rs'}
    differences={p for p,h in selected['source_files_sha256'].items() if sha(C/p)!=h}
    need(differences==expected==set(caller['source_changes']), 'exact reviewed runtime source differences required')
    for p,row in caller['source_changes'].items():
        need(row['original']==selected['source_files_sha256'][p] and row['current']==sha(C/p),'exact reviewed caller correction changed')
    consumer=Path(caller['consumer']);executable(consumer,caller['consumer_sha256'])
    for row in selected['roles'].values():executable(Path(row['path']),row['sha256_hex'])
    need(caller['command']['exit_code']==0 and 'local-fault-tests' not in ','.join(caller['command']['argv']), 'successful normal-library caller build required')
    need(caller['selector']==SELECTOR and caller['compatibility_review']['status']=='PASS', 'exact closed caller and reviewed worker compatibility required')
    runtime=Path(launch['private_runtime']);run=runtime/'run';inputs=runtime/'inputs'
    need(runtime.parent==Path('/dev/shm') and runtime.resolve(strict=True)==runtime and run.is_dir() and inputs.is_dir(), 'original tmpfs state required')
    for p in (runtime,run,inputs):need(p.stat().st_uid==os.getuid() and stat.S_IMODE(p.stat().st_mode)==0o700,'original private directory metadata changed')
    need(sha(roles_path)==launch['roles_sha256'] and (run/'services.plan').is_file() and (run/'fixture.json').is_file(), 'original selected setup records required')
    need(not (run/'p/sa/s09-r1-withheld.sock').exists(), 'previous provider outage needs exact owning cleanup')
    manifest=run/'native/public/blocks/manifest.json';manifest_digest=sha(manifest)
    history_manifest=json.loads(manifest.read_bytes())
    need(history_manifest['archived_height']==2
         and [row['height'] for row in history_manifest['checkpoints']]==[1,2],
         'exact complete H1/H2 prefix required')
    for row in history_manifest['checkpoints']:
        for kind in ('block','commit'):
            path=manifest.parent/f'{kind}-{row["height"]}.json'
            need(path.stat().st_size==row[kind+'_bytes'] and sha(path)==row[kind+'_sha256'],
                 'retained signed history bytes changed')
    old_socket_inode=(run/'p/c.sock').stat().st_ino if (run/'p/c.sock').exists() else 0
    # Resolve protected retained state without opening a financial actor. Every
    # transition is freshly authenticated by its owning API inside the caller.
    binding_paths = ['fixture.json','services.plan','clock','p/enrollment',
        'c/vault/custody-v1','c/owner/custody-v1','c/owner/recovered-owner-selection',
        'c/owner/restore-complete','c/handoff-before.json',
        'c/shared-'+RETURN+'/custody-v1', 'c/shared-'+RETURN+'/same-pair-fence',
        'c/shared-'+RETURN+'/shared-owner-selection','c/shared-'+RETURN+'/restore-complete',
        'b/import-original.json','b/vault/catalog/catalog.enc',
        'recovery/receive-bundle','recovery/change-bundle',
        'native/public/blocks/manifest.json','native/history-trust',
        'c/native-socket-resume-durable.json']
    for relative in binding_paths:
        p=run/relative
        need(p.is_file() and not p.is_symlink(), 'missing original retained dependency: '+relative)
    fixture=json.loads((run/'fixture.json').read_bytes())
    need(fixture['root']==str(ROOT) and fixture['block_interval_ms']==12000
         and fixture['epoch_blocks']==5 and fixture['bootstrap_blocks']==2
         and fixture['roles']==selected['roles'], 'original context/profile/role binding mismatch')
    retained_binding={p:sha(run/p) for p in binding_paths}
    profile=run/'native/profile'
    need(profile.is_dir() and not profile.is_symlink(), 'original profile directory missing')
    profile_files={p.relative_to(profile).as_posix():sha(p)
                   for p in sorted(profile.rglob('*')) if p.is_file() and not p.is_symlink()}
    need(profile_files and not any(p.is_symlink() for p in profile.rglob('*')),
         'canonical complete original profile required')
    retained_binding['native/profile']=hashlib.sha256(json.dumps(profile_files,sort_keys=True).encode()).hexdigest()
    need(sha(B/'roles-30b7402bc7af.json')==sha(roles_path), 'original role selection changed')
    need(sha(C/'Cargo.lock')==caller['root_lock_sha256'], 'caller lock drift')
    spec=importlib.util.spec_from_file_location('s09_isolation_base',C/'scripts/wallet-w04-w05-s01b.py');base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
    files={'/usr/bin/bwrap':Path('/usr/bin/bwrap').resolve(strict=True),'/usr/bin/ldd':Path('/usr/bin/ldd').resolve(strict=True),'/bin/bash':Path('/bin/bash').resolve(strict=True),'/usr/bin/sleep':Path('/usr/bin/sleep').resolve(strict=True),'/usr/bin/stat':Path('/usr/bin/stat').resolve(strict=True),'/usr/bin/mv':Path('/usr/bin/mv').resolve(strict=True)}
    files.update({row['path']:Path(row['path']) for row in selected['roles'].values()});files[str(consumer)]=consumer
    for program in list(files.values()):
        if program==files['/usr/bin/ldd']:continue
        probe=subprocess.run(['/usr/bin/ldd',str(program)],env={'LANG':'C','LC_ALL':'C'},capture_output=True,timeout=30)
        if probe.returncode==0:
            need(b'not found' not in probe.stdout,'public executable dependency missing');files.update(base.libraries(program))
        else:need(b'not a dynamic executable' in probe.stderr or b'statically linked' in probe.stdout,'dependency inspection failed')
    # No selected coordinator/history for this exact original may already own services.
    active=[]
    targets={selected['roles'][name]['path'] for name in ('coordinator','history')}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():continue
        try:
            image=str((entry/'exe').resolve(strict=True));argv=(entry/'cmdline').read_bytes().split(b'\0')
            if image in targets and any(str(ROOT).encode() in arg for arg in argv):active.append(int(entry.name))
        except (FileNotFoundError,PermissionError,ProcessLookupError):continue
    need(not active,'same-original services are already active')
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    immutable={'logical_root':str(ROOT),'private_runtime':str(runtime),
      'original_launch_sha256':sha(launch_path),'original_stop_sha256':sha(stop_path),
      'original_roles_sha256':sha(roles_path),'original_clock_sha256':sha(clock_path),
      'original_selection_build':'30b7402bc7af3312854423c35891ae89ab019c4e9ef838495c72de89cade60d4',
      'return_operation':RETURN,'writer_generation':4,'predecessor_generation':3,
      'boot_id':boot,'account_context_sha256':sha(run/'fixture.json'),
      'original_backing_device':runtime.stat().st_dev,'original_backing_inode':runtime.stat().st_ino,
      'purpose':'S09-R1 current C only; no signed or financial transition',
      'initial_caller_sha256':caller['consumer_sha256'],
      'retained_binding':retained_binding}
    # An unused preflight has no authority effect. A live record is never
    # renewed; corrected callers are separately pinned in append-only attempts.
    allowance_path=CONTROL/'allowance.json'
    need(not CONTROL.exists() or allowance_path.is_file(),
         'existing verification directory without its original allowance is not reusable')
    if allowance_path.exists():
        allowance=json.loads(allowance_path.read_bytes())
        for key in ('logical_root','private_runtime','original_launch_sha256','original_stop_sha256',
                    'original_roles_sha256','original_clock_sha256','original_selection_build',
                    'return_operation','writer_generation','predecessor_generation','boot_id',
                    'account_context_sha256','original_backing_device','original_backing_inode','purpose'):
            need(allowance[key]==immutable[key], 'conflicting original allowance binding: '+key)
        need(allowance['action_seconds']==2400 and allowance['cleanup_seconds']==300,
             'conflicting allowance limits')
        # Runtime custody/cache files may legitimately advance; the original
        # signed selections, public context and historical commands may not.
        mutable={'c/vault/custody-v1','c/owner/custody-v1','c/shared-'+RETURN+'/custody-v1'}
        for key,digest in allowance['retained_binding'].items():
            if key not in mutable:
                need(retained_binding[key]==digest, 'original retained input changed: '+key)
        action_remaining=(allowance['action_deadline_ns']-time.monotonic_ns())/1e9
    else:
        allowance=None
        action_remaining=2400
    plan=({'current_C_contact_quote_close':180,'provider_refusal_restore':120,
           'cold_quote_close':300,'invariants':60,'margin':540}
          if args.phase=='full' else
          {'provider_refusal_restore':120,'cold_quote_close':300,'invariants':60,'margin':420}
          if args.phase=='provider-cold' else {'cold_quote_close':300,'invariants':60,'margin':240})
    if args.phase=='provider-cold':
        need(any(json.loads(p.read_bytes()).get('result')=='PASS'
                 and json.loads(p.read_bytes()).get('generation')==4
                 and bytes(json.loads(p.read_bytes()).get('operation',[])).hex()==RETURN
                 for p in (run/'c/s09-r1').glob('attempt-*/warm-result.json')),
             'provider/cold suffix requires successful original warm quote/close')
    if args.phase=='cold':
        need(any(json.loads(p.read_bytes()).get('result')=='PASS'
                 and (p.parent/'warm-result.json').is_file()
                 and json.loads((p.parent/'warm-result.json').read_bytes()).get('result')=='PASS'
                 for p in (run/'c/s09-r1').glob('attempt-*/provider-refusal.json')),
             'cold suffix requires persisted successful warm and provider phases')
    need(action_remaining>=sum(plan.values()), 'remaining NEW allowance cannot fit prospectively priced suffix')
    history_remaining=math.floor(min(3600,action_remaining))
    # Probe the real nested bwrap, ldd and private-tmp closure with NO wallet,
    # credential, service plan, state or history bind before spending allowance.
    probe=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--clearenv',
           '--tmpfs','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp']
    parents={str(p) for target in files for p in Path(target).parents
             if str(p) not in ('/','/proc','/dev','/tmp')}
    for p in sorted(parents,key=lambda p:(p.count('/'),p)):probe+=['--dir',p]
    for target,source in sorted(files.items()):probe+=['--ro-bind',str(source),target]
    import shlex
    q=shlex.quote
    probe+=['--','/usr/bin/bwrap','--unshare-user','--unshare-pid','--die-with-parent',
            '--bind','/','/','--proc','/proc','--tmpfs','/tmp','--','/bin/bash','-c',
            '/usr/bin/ldd '+q(str(consumer))+' >/tmp/dependencies && test -s /tmp/dependencies']
    checked=subprocess.run(probe,env={},stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
    need(checked.returncode==0, 'no-wallet nested dependency probe failed: '+checked.stderr.decode(errors='replace')[:500])
    if allowance is not None:
        action_remaining=(allowance['action_deadline_ns']-time.monotonic_ns())/1e9
        need(action_remaining>=sum(plan.values()), 'remaining NEW allowance fell below stage plan')
        history_remaining=math.floor(min(3600,action_remaining))
    if args.check_only:
        print(json.dumps({'status':'READY','new_allowance_started':allowance is not None,
              'action_remaining_seconds':math.floor(action_remaining),'selector':SELECTOR,
              'phase':args.phase,'plan_seconds':plan,'dependency_probe':'PASS','launch':'NOT_RUN'},sort_keys=True))
        return
    CONTROL.mkdir(mode=0o700,exist_ok=True)
    if allowance is None:
        now=time.monotonic_ns()
        allowance={**immutable,'schema':'cec-wallet-s09-r1-allowance-v1',
            'started_monotonic_ns':now,'action_deadline_ns':now+2400*10**9,
            'cleanup_deadline_ns':now+2700*10**9,'action_seconds':2400,'cleanup_seconds':300,
            'initial_stage_plan_seconds':plan}
        write(allowance_path,(json.dumps(allowance,sort_keys=True,indent=2)+'\n').encode())
    # Only this newly selected clock controls these process lifetimes. Original
    # logical time, clocks and provider/trust/height limits remain untouched.
    clock=allowance
    attempts=sorted(CONTROL.glob('attempt-*'))
    number=max([int(p.name.split('-')[-1]) for p in attempts]+[0])+1
    attempt=f'{number:02d}'
    OUT=CONTROL/('attempt-'+attempt)
    metadata={**immutable,'schema':'cec-wallet-s09-r1-attempt-v1','selector':SELECTOR,
        'phase':args.phase,'attempt':attempt,'new_allowance_sha256':sha(allowance_path),
        'consumer_sha256':caller['consumer_sha256'],'reviewed_caller_sha256':sha(caller_path),
        'started_monotonic_ns':time.monotonic_ns(),'remaining_stage_plan_seconds':plan,
        'history_lifetime_seconds':history_remaining,'source_changes':caller['source_changes'],
        'lifecycle_seam':'REUSED continuation-04; no fresh seam execution'}
    OUT.mkdir(mode=0o700)
    capture=ROOT/('runtime-captures/s09-r1-'+attempt)
    (run/('runtime-captures/s09-r1-'+attempt)).mkdir(mode=0o700)
    coordinator=selected['roles']['coordinator']['path'];history=selected['roles']['history']['path']
    # Inputs below are fixed reviewed paths/hashes; shell quotes are supplied by shlex.
    import shlex
    q=shlex.quote
    inside='''#!/bin/bash
set -u
umask 077
coordinator_pid=''
history_pid=''
consumer_pid=''
consumer_code=125
lifecycle_seam_code=125
actual_coordinator_pid=''
provider_socket_inode=''
socket_restore_code=0
find_coordinator() {
    actual_coordinator_pid=''
    for directory in /proc/[0-9]*; do
        [ -r "$directory/cmdline" ] || continue
        [ "$directory/exe" -ef COORDINATOR_PATH ] || continue
        arguments=()
        mapfile -d '' -t arguments < "$directory/cmdline" 2>/dev/null || continue
        if [ "${#arguments[@]}" -eq 3 ] && [ "${arguments[1]}" = --local-current ] && [ "${arguments[2]}" = SERVICES_PLAN ]; then
            actual_coordinator_pid=${directory#/proc/}
            return 0
        fi
    done
    return 1
}
cleanup() {
    incoming=$?
    trap - EXIT TERM INT
    if [ -n "$consumer_pid" ] && kill -0 "$consumer_pid" 2>/dev/null; then kill -TERM "$consumer_pid" 2>/dev/null || true; wait "$consumer_pid"; consumer_code=$?; fi
    # Rust Drop handles normal/unwinding refusal. TERM skips Drop, so restore
    # only the same test-owned socket inode, without replacing any new socket.
    if [ -e WITHHELD_PROVIDER ]; then
        if [ ! -e ORIGINAL_PROVIDER ] && [ -n "$provider_socket_inode" ] && [ "$(/usr/bin/stat -c %i WITHHELD_PROVIDER)" = "$provider_socket_inode" ]; then
            /usr/bin/mv -n -- WITHHELD_PROVIDER ORIGINAL_PROVIDER || socket_restore_code=1
        else socket_restore_code=1; fi
    fi
    # Signal the actual coordinator, so its normal cleanup owns provider joins.
    if find_coordinator; then kill -TERM "$actual_coordinator_pid" 2>/dev/null || true; fi
    if [ -n "$history_pid" ] && kill -0 "$history_pid" 2>/dev/null; then kill -TERM "$history_pid" 2>/dev/null || true; fi
    coordinator_code=125
    history_code=125
    if [ -n "$coordinator_pid" ]; then wait "$coordinator_pid"; coordinator_code=$?; fi
    if [ -n "$history_pid" ]; then wait "$history_pid"; history_code=$?; fi
    printf '{"consumer_exit":%s,"lifecycle_seam_exit":%s,"coordinator_exit":%s,"history_exit":%s,"shell_exit":%s,"coordinator_actual_pid":%s,"socket_restore_exit":%s}\\n' "$consumer_code" "$lifecycle_seam_code" "$coordinator_code" "$history_code" "$incoming" "${actual_coordinator_pid:-null}" "$socket_restore_code" > /continuation/owned-exit-codes.json
    if [ "$incoming" -eq 0 ] && { [ "$coordinator_code" -ne 0 ] || [ "$history_code" -ne 0 ] || [ "$socket_restore_code" -ne 0 ]; }; then incoming=1; fi
    exit "$incoming"
}
trap cleanup EXIT
trap 'exit 143' TERM INT
'''
    inside=inside.replace('COORDINATOR_PATH',q(coordinator)).replace('SERVICES_PLAN',q(str(ROOT/'services.plan')))
    inside=inside.replace('WITHHELD_PROVIDER',q(str(ROOT/'p/sa/s09-r1-withheld.sock'))).replace('ORIGINAL_PROVIDER',q(str(ROOT/'p/sa/m.sock')))
    inside+=('/usr/bin/bwrap --unshare-user --unshare-pid --unshare-net --die-with-parent --bind / / --proc /proc --dev-bind /dev/null /dev/null --dev-bind /dev/urandom /dev/urandom '
      +' '.join('--tmpfs '+q(str(ROOT/name)) for name in ('a','b','c'))+' --tmpfs /inputs --remount-ro / -- '+q(coordinator)+' --local-current '+q(str(ROOT/'services.plan'))+' > /continuation/coordinator.stdout 2> /continuation/coordinator.stderr &\ncoordinator_pid=$!\n')
    inside+=q(history)+' --manifest '+q(str(ROOT/'native/public/blocks/manifest.json'))+' --manifest-sha256 '+q(manifest_digest)+' --address 127.0.0.1:29201 --lifetime-seconds '+str(history_remaining)+' > /continuation/history.stdout 2> /continuation/history.stderr &\nhistory_pid=$!\n'
    inside+='''ready=0
for ((probe=0;probe<50;probe++)); do
    if ! kill -0 "$coordinator_pid" 2>/dev/null || ! kill -0 "$history_pid" 2>/dev/null; then exit 70; fi
'''
    inside+='    if [ -S '+q(str(ROOT/'p/c.sock'))+' ] && [ "$(/usr/bin/stat -c %i '+q(str(ROOT/'p/c.sock'))+' 2>/dev/null)" != '+q(str(old_socket_inode))+''' ] && find_coordinator && ( exec 9<>/dev/tcp/127.0.0.1/29201 ) 2>/dev/null; then ready=1; break; fi
    /usr/bin/sleep 0.1
done
if [ "$ready" -ne 1 ]; then exit 71; fi
'''
    inside+='provider_socket_inode=$(/usr/bin/stat -c %i '+q(str(ROOT/'p/sa/m.sock'))+')\nlifecycle_seam_code=0\n'
    inside+=q(str(consumer))+' --exact '+q(SELECTOR)+' --ignored --nocapture --test-threads=1 > /continuation/consumer.stdout 2> /continuation/consumer.stderr &\nconsumer_pid=$!\nwait "$consumer_pid"\nconsumer_code=$?\nconsumer_pid=\'\'\nexit "$consumer_code"\n'
    inside=inside.replace('/continuation',str(capture))
    write(OUT/'inside.sh',inside.encode(),0o500)
    metadata['inside_sha256']=sha(OUT/'inside.sh');write(OUT/'launch.json',(json.dumps(metadata,sort_keys=True,indent=2)+'\n').encode())
    command=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session','--cap-drop','ALL','--clearenv','--tmpfs','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp']
    parents={str(parent) for target in [*files,str(ROOT),'/inputs','/continuation','/inside.sh'] for parent in Path(target).parents if str(parent) not in ('/','/proc','/dev','/tmp')}
    for parent in sorted(parents,key=lambda p:(p.count('/'),p)):command+=['--perms','0700','--dir',parent]
    for target,source in sorted(files.items()):command+=['--ro-bind',str(source),target]
    command+=['--bind',str(run),str(ROOT),'--ro-bind',str(inputs),'/inputs','--ro-bind',str(roles_path),'/inputs/roles.json','--bind',str(OUT),str(capture),'--ro-bind',str(OUT/'inside.sh'),'/inside.sh','--dir','/dev/shm','--tmpfs','/dev/shm']
    environment={'HOME':'/tmp','TMPDIR':'/tmp','LANG':'C','LC_ALL':'C','CEC_S01B_ROLES':'/inputs/roles.json','CEC_S09_ROOT':str(ROOT),'CEC_S09_DEADLINE_NS':str(clock['action_deadline_ns']),'CEC_S09_R1':'1','CEC_S09_R1_PHASE':args.phase,'CEC_S09_R1_ATTEMPT':attempt,'RAYON_NUM_THREADS':'4','RUST_TEST_THREADS':'1'}
    for key,value in environment.items():command+=['--setenv',key,value]
    command+=['--remount-ro','/','--chdir',str(ROOT),'--','/bin/bash','/inside.sh']
    started=time.monotonic_ns();timed_out=False
    with (OUT/'outer.stdout').open('xb') as stdout,(OUT/'outer.stderr').open('xb') as stderr:
        os.chmod(stdout.name,0o600);os.chmod(stderr.name,0o600)
        process=subprocess.Popen(command,env={},stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,close_fds=True,start_new_session=True)
        import threading
        def observe_children():
            until=time.monotonic()+5
            rows=[]
            while time.monotonic()<until and process.poll() is None:
                rows=[]
                for entry in Path('/proc').iterdir():
                    if not entry.name.isdecimal():continue
                    try:
                        pid=int(entry.name)
                        if pid==os.getpid():continue
                        image=(entry/'exe').resolve(strict=True)
                        argv=(entry/'cmdline').read_bytes().split(b'\0');argv=[arg for arg in argv if arg]
                        role=None
                        if os.path.samefile(image,coordinator) and argv[1:]==[b'--local-current',str(ROOT/'services.plan').encode()]:role='coordinator'
                        elif os.path.samefile(image,history) and b'--manifest' in argv and str(ROOT/'native/public/blocks/manifest.json').encode() in argv:role='history'
                        if role is None:continue
                        ns={}
                        for name in ('pid','mnt','net','user'):
                            try:ns[name]=(entry/'ns'/name).stat().st_ino
                            except (OSError,PermissionError):ns[name]=None
                        rows.append({'role':role,'host_pid':pid,'namespaces':ns})
                    except (OSError,ValueError):continue
                if {row['role'] for row in rows}=={'coordinator','history'}:break
                time.sleep(.05)
            write(OUT/'observed-processes.json',(json.dumps({'outer_host_pid':process.pid,'actual_service_children':rows},sort_keys=True)+'\n').encode())
        observer=threading.Thread(target=observe_children);observer.start()
        try:process.wait(timeout=max(0,(clock['action_deadline_ns']-time.monotonic_ns())/1e9))
        except subprocess.TimeoutExpired:
            timed_out=True;os.killpg(process.pid,signal.SIGTERM)
            try:process.wait(timeout=max(1,min(300,(clock['cleanup_deadline_ns']-time.monotonic_ns())/1e9)))
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=30)
    observer.join(timeout=6)
    codes_path=OUT/'owned-exit-codes.json';codes=json.loads(codes_path.read_bytes()) if codes_path.exists() else None
    output=(OUT/'consumer.stdout').read_bytes() if (OUT/'consumer.stdout').exists() else b''
    passed=process.returncode==0 and not timed_out and codes is not None and all(codes.get(key)==0 for key in ('consumer_exit','lifecycle_seam_exit','coordinator_exit','history_exit','shell_exit')) and b'1 passed; 0 failed; 0 ignored' in output
    now=time.monotonic_ns();stop={'schema':'cec-wallet-s09-r1-stop-v1','status':'PASS' if passed else 'FAIL','outer_exit':process.returncode,'owned_exit_codes':codes,'timed_out':timed_out,'started_monotonic_ns':started,'ended_monotonic_ns':now,'elapsed_seconds':round((now-started)/1e9,3),'shared_elapsed_seconds':round((now-clock['started_monotonic_ns'])/1e9,3),'cleanup_overrun_ns':max(0,now-clock['cleanup_deadline_ns']),'original_failure_preserved':sha(stop_path)==metadata['original_stop_sha256'],'retained_private_state':str(runtime)}
    write(OUT/'stop.json',(json.dumps(stop,sort_keys=True,indent=2)+'\n').encode());print(json.dumps({k:stop[k] for k in ('status','outer_exit','owned_exit_codes','elapsed_seconds','shared_elapsed_seconds')},sort_keys=True))
    need(passed,'current-C verification failed; exact original and append-only diagnostics retained')
if __name__=='__main__':main()
