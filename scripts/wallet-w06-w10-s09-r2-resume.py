#!/usr/bin/env python3
"""S09-R2 B enrolled continuation on its original shared clock; no setup/signers."""
from pathlib import Path
import argparse, hashlib, importlib.util, json, math, os, signal, stat, subprocess, time
C=Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec')
B=C/'.local/s09-r2-build'; ROOT=C/'.local/w9r2b'; CLOCK=C/'.local/s09-r2-verification/shared-clock.json'
SELECTOR='genuine_recovered_writer_journey'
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
    parser.add_argument('--caller',type=Path,required=True)
    parser.add_argument('--attempt',required=True)
    parser.add_argument('--check-only',action='store_true');args=parser.parse_args()
    need(Path.cwd()==C and 2<=len(args.attempt)<=4 and args.attempt.isdecimal(), 'exact checkout and bounded numeric attempt required')
    OUT=B/('resume-enrolled-'+args.attempt)
    caller_path=args.caller; roles_path=ROOT/'roles.json'; launch_path=ROOT/'launch.json'; stop_path=ROOT/'stop.json'; clock_path=CLOCK
    need(caller_path.is_absolute() and caller_path.resolve(strict=True)==caller_path and caller_path.stat().st_size<=262144, 'canonical bounded caller receipt required')
    caller=json.loads(caller_path.read_bytes());selected=json.loads(roles_path.read_bytes());launch=json.loads(launch_path.read_bytes());stop=json.loads(stop_path.read_bytes());clock=json.loads(clock_path.read_bytes())
    need(caller['same_original_root']==str(ROOT) and launch['logical_root']==str(ROOT)
         and caller['original_roles_sha256']==sha(roles_path)==launch['roles_sha256']
         and caller['original_launch_sha256']==sha(launch_path) and caller['original_stop_sha256']==sha(stop_path)
         and caller['clock_sha256']==sha(clock_path) and selected['schema']=='cec-wallet-w06-w10-s09-r2-artifacts-v1'
         and len(selected['roles'])==17 and selected['roles']==caller['unchanged_noncaller_roles'], 'same-original role/clock/stop binding changed')
    need(stop['status']=='STOPPED' and stop['result']=='FAIL' and stop['private_runtime_retained']==launch['private_runtime'], 'original stopped failure required')
    for key in ('started_monotonic_ns','action_deadline_ns','cleanup_deadline_ns','action_seconds','cleanup_seconds'):
        need(clock[key]==launch[key], 'original shared deadline changed')
    need(clock['schema']=='cec-wallet-s09-r2-shared-clock-v1' and clock['action_seconds']==7200 and clock['cleanup_seconds']==600
         and clock['action_deadline_ns']==clock['started_monotonic_ns']+7200*10**9
         and clock['cleanup_deadline_ns']==clock['started_monotonic_ns']+7800*10**9, 'original selected clock required')
    expected={'crates/cec-wallet/tests/recovered_shared_writer.rs','crates/cec-wallet/src/pndr_owner_services.rs'}
    new_script='scripts/wallet-w06-w10-s09-r2-resume.py'
    differences={p for p,h in selected['source_files_sha256'].items() if sha(C/p)!=h}
    need(differences==expected and set(caller['source_changes'])==expected|{new_script}, 'exact reviewed receiver services/caller/launcher differences required')
    for p,row in caller['source_changes'].items():
        need(row['original']==selected['source_files_sha256'].get(p) and row['current']==sha(C/p), 'reviewed correction source changed')
    need(caller['root_lock_sha256']==sha(C/'Cargo.lock'), 'normal caller lock changed')
    consumer=Path(caller['consumer']);executable(consumer,caller['consumer_sha256'])
    for row in selected['roles'].values():executable(Path(row['path']),row['sha256_hex'])
    need(caller['command']['exit_code']==0 and 'local-fault-tests' not in ','.join(caller['command']['argv']), 'successful normal-library caller build required')
    need(caller['selector']==SELECTOR and caller['compatibility_review']['status']=='PASS' and caller['compatibility_review'].get('reason'), 'exact selector and reviewed unchanged worker compatibility required')
    need(not OUT.exists(), 'new append-only continuation output required')
    runtime=Path(launch['private_runtime']);run=runtime/'run';inputs=runtime/'inputs'
    need(runtime.parent==Path('/dev/shm') and runtime.resolve(strict=True)==runtime and run.is_dir() and inputs.is_dir(), 'original tmpfs state required')
    for p in (runtime,run,inputs):need(p.stat().st_uid==os.getuid() and stat.S_IMODE(p.stat().st_mode)==0o700,'original private directory metadata changed')
    need(sha(roles_path)==launch['roles_sha256'] and (run/'services.plan').is_file() and (run/'fixture.json').is_file(), 'original selected setup records required')
    marker=json.loads((run/'handoff-never-entered.json').read_bytes())
    need(marker.get('schema')=='cec-s09-owning-no-handoff-v1' and marker.get('source')=='recovered_shared_writer::run_recovered_writer_journey'
         and marker.get('consumer_started') is True and marker.get('selected_shared_handoff_entered') is False, 'owning first-handoff absence required')
    ready=json.loads((run/'c/initial-readiness.json').read_bytes())
    need(ready['writer_generation']==2 and ready['verified_height']==2 and ready['eligible_native_amount']=='1000'
         and ready['eligible_native_notes']==1 and ready['obligations_complete_and_empty'] is True, 'original C2/H2/eligible1000 readiness required')
    fixture=json.loads((run/'fixture.json').read_bytes())
    need(fixture['root']==str(ROOT) and fixture['roles']==selected['roles'] and fixture['bootstrap_blocks']==2
         and fixture['block_interval_ms']==12000 and fixture['epoch_blocks']==5, 'original fixture profile/worker bindings changed')
    entry_paths={'fixture.json','services.plan','clock','p/enrollment','b/expected.json','b/import-original.json','b/vault/catalog/catalog.enc',
        'c/runtime-template.json','c/initial-readiness.json','handoff-never-entered.json','c/owner/receiver-endpoint-evidence',
        'c/owner/recovered-owner-selection','c/owner/restore-complete','c/owner/same-pair-fence','c/owner/writer-context',
        'native/public/blocks/manifest.json','native/history-trust'}
    need(set(caller['entry_binding'])==entry_paths, 'complete original entry bindings required')
    for name,digest in caller['entry_binding'].items():
        path=run/name;need(path.is_file() and not path.is_symlink() and sha(path)==digest, 'original entry state changed: '+name)
    need(not list((run/'b').glob('shared-*')) and not list((run/'c').glob('shared-*')), 'enrolled-only continuation cannot reopen a retained handoff')
    need(not (run/'c/handoff-before.json').exists(), 'entry before first shared handoff required')
    manifest=run/'native/public/blocks/manifest.json';manifest_digest=sha(manifest)
    retained_history=json.loads(manifest.read_bytes())
    need(retained_history['archived_height']==2 and [r['height'] for r in retained_history['checkpoints']]==[1,2], 'original signed H1/H2 prefix required')
    for row in retained_history['checkpoints']:
        for kind in ('block','commit'):
            path=manifest.parent/f'{kind}-{row["height"]}.json'
            need(path.stat().st_size==row[kind+'_bytes'] and sha(path)==row[kind+'_sha256'], 'retained signed history bytes changed')
    old_socket_inode=(run/'p/c.sock').stat().st_ino if (run/'p/c.sock').exists() else 0
    action_remaining=(clock['action_deadline_ns']-time.monotonic_ns())/1e9
    history_remaining=math.floor(min(3600,action_remaining))
    need(action_remaining>=2400 and history_remaining>0,'original shared action budget cannot fit recorded 2400-second remaining tail')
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
    metadata={'schema':'cec-wallet-s09-r2-enrolled-continuation-v1','logical_root':str(ROOT),'private_runtime':str(runtime),'selector':SELECTOR,
      'original_launch_sha256':sha(launch_path),'original_stop_sha256':sha(stop_path),'original_roles_sha256':sha(roles_path),'reviewed_caller_sha256':sha(caller_path),'consumer_sha256':caller['consumer_sha256'],'clock_sha256':sha(clock_path),
      'started_monotonic_ns':time.monotonic_ns(),'original_action_deadline_ns':clock['action_deadline_ns'],'original_cleanup_deadline_ns':clock['cleanup_deadline_ns'],
      'history_lifetime_seconds':history_remaining,'history_lifetime_derivation':{'per_process_public_history_maximum_seconds':3600,'original_shared_action_cutoff_ns':clock['action_deadline_ns']},
      'history_manifest_sha256':manifest_digest,'new_genesis':False,'new_signer':False,'new_setup':False,'new_payment':False,'source_changes':caller['source_changes']}
    if args.check_only:
        print(json.dumps({'status':'READY','history_remaining_seconds':history_remaining,'action_remaining_seconds':math.floor(action_remaining),'selector':SELECTOR,'launch':'NOT_RUN'},sort_keys=True));return
    need((clock['action_deadline_ns']-time.monotonic_ns())/1e9>=2400, 'remaining original shared budget fell below selected entry guard')
    OUT.mkdir(mode=0o700)
    capture=ROOT/('runtime-captures/s09-r2-enrolled-'+args.attempt)
    (run/'runtime-captures'/('s09-r2-enrolled-'+args.attempt)).mkdir(mode=0o700,parents=True)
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
provider_inode=''
cleanup() {
    incoming=$?
    trap - EXIT TERM INT
    if [ -n "$consumer_pid" ] && kill -0 "$consumer_pid" 2>/dev/null; then kill -TERM "$consumer_pid" 2>/dev/null || true; wait "$consumer_pid"; consumer_code=$?; fi
    if [ -e WITHHELD_PROVIDER ]; then
        if [ ! -e ORIGINAL_PROVIDER ] && [ -n "$provider_inode" ] && [ "$(/usr/bin/stat -c %i WITHHELD_PROVIDER)" = "$provider_inode" ]; then
            /usr/bin/mv -n -- WITHHELD_PROVIDER ORIGINAL_PROVIDER || incoming=1
        else incoming=1; fi
    fi
    for directory in /proc/[0-9]*; do
        [ -r "$directory/cmdline" ] || continue
        [ "$directory/exe" -ef COORDINATOR_PATH ] || continue
        arguments=(); mapfile -d '' -t arguments < "$directory/cmdline" 2>/dev/null || continue
        if [ "${#arguments[@]}" -eq 3 ] && [ "${arguments[1]}" = --local-current ] && [ "${arguments[2]}" = SERVICES_PLAN ]; then
            kill -TERM "${directory#/proc/}" 2>/dev/null || true
        fi
    done
    if [ -n "$history_pid" ] && kill -0 "$history_pid" 2>/dev/null; then kill -TERM "$history_pid" 2>/dev/null || true; fi
    coordinator_code=125
    history_code=125
    if [ -n "$coordinator_pid" ]; then wait "$coordinator_pid"; coordinator_code=$?; fi
    if [ -n "$history_pid" ]; then wait "$history_pid"; history_code=$?; fi
    printf '{"consumer_exit":%s,"coordinator_exit":%s,"history_exit":%s,"shell_exit":%s}' "$consumer_code" "$coordinator_code" "$history_code" "$incoming" > /continuation/owned-exit-codes.json
    if [ "$incoming" -eq 0 ] && { [ "$coordinator_code" -ne 0 ] || [ "$history_code" -ne 0 ]; }; then incoming=1; fi
    exit "$incoming"
}
trap cleanup EXIT
trap 'exit 143' TERM INT
'''
    inside+=('/usr/bin/bwrap --unshare-user --unshare-pid --unshare-net --die-with-parent --bind / / --proc /proc --dev-bind /dev/null /dev/null --dev-bind /dev/urandom /dev/urandom '
      +' '.join('--tmpfs '+q(str(ROOT/name)) for name in ('a','b','c'))+' --tmpfs /inputs --remount-ro / -- '+q(coordinator)+' --local-current '+q(str(ROOT/'services.plan'))+' > /continuation/coordinator.stdout 2> /continuation/coordinator.stderr &\ncoordinator_pid=$!\n')
    inside+=q(history)+' --manifest '+q(str(ROOT/'native/public/blocks/manifest.json'))+' --manifest-sha256 '+q(manifest_digest)+' --address 127.0.0.1:29201 --lifetime-seconds '+str(history_remaining)+' > /continuation/history.stdout 2> /continuation/history.stderr &\nhistory_pid=$!\n'
    inside+='''ready=0
for ((probe=0;probe<50;probe++)); do
    if ! kill -0 "$coordinator_pid" 2>/dev/null || ! kill -0 "$history_pid" 2>/dev/null; then exit 70; fi
'''
    inside+='    if [ -S '+q(str(ROOT/'p/c.sock'))+' ] && [ "$(/usr/bin/stat -c %i '+q(str(ROOT/'p/c.sock'))+' 2>/dev/null)" != '+q(str(old_socket_inode))+''' ]; then ready=1; break; fi
    /usr/bin/sleep 0.1
done
if [ "$ready" -ne 1 ]; then exit 71; fi
'''
    inside+='provider_inode=$(/usr/bin/stat -c %i '+q(str(ROOT/'p/sa/m.sock'))+')\n'
    inside+=q(str(consumer))+' --exact '+q(SELECTOR)+' --ignored --nocapture --test-threads=1 > /continuation/consumer.stdout 2> /continuation/consumer.stderr &\nconsumer_pid=$!\nwait "$consumer_pid"\nconsumer_code=$?\nconsumer_pid=\'\'\nexit "$consumer_code"\n'
    inside=inside.replace('COORDINATOR_PATH',q(coordinator)).replace('SERVICES_PLAN',q(str(ROOT/'services.plan')))
    inside=inside.replace('WITHHELD_PROVIDER',q(str(ROOT/'p/sa/s09-r1-withheld.sock'))).replace('ORIGINAL_PROVIDER',q(str(ROOT/'p/sa/m.sock')))
    inside=inside.replace('/continuation',str(capture))
    write(OUT/'inside.sh',inside.encode(),0o500)
    metadata['inside_sha256']=sha(OUT/'inside.sh');write(OUT/'launch.json',(json.dumps(metadata,sort_keys=True,indent=2)+'\n').encode())
    command=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session','--cap-drop','ALL','--clearenv','--tmpfs','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp']
    parents={str(parent) for target in [*files,str(ROOT),'/inputs','/continuation','/inside.sh'] for parent in Path(target).parents if str(parent) not in ('/','/proc','/dev','/tmp')}
    for parent in sorted(parents,key=lambda p:(p.count('/'),p)):command+=['--perms','0700','--dir',parent]
    for target,source in sorted(files.items()):command+=['--ro-bind',str(source),target]
    command+=['--bind',str(run),str(ROOT),'--ro-bind',str(inputs),'/inputs','--ro-bind',str(roles_path),'/inputs/roles.json','--bind',str(OUT),str(capture),'--ro-bind',str(OUT/'inside.sh'),'/inside.sh','--dir','/dev/shm','--tmpfs','/dev/shm']
    environment={'HOME':'/tmp','TMPDIR':'/tmp','LANG':'C','LC_ALL':'C','CEC_S01B_ROLES':'/inputs/roles.json','CEC_S09_ROOT':str(ROOT),'CEC_S09_DEADLINE_NS':str(clock['action_deadline_ns']),'CEC_S09_R2':'1','CEC_S09_R2_RESUME_ENROLLED':'1','CEC_S09_R2_ATTEMPT':args.attempt,'CEC_S09_COLD_GUARD_SECONDS':'900','RAYON_NUM_THREADS':'4','RUST_TEST_THREADS':'1'}
    for key,value in environment.items():command+=['--setenv',key,value]
    command+=['--remount-ro','/','--chdir',str(ROOT),'--','/bin/bash','/inside.sh']
    started=time.monotonic_ns();timed_out=False
    with (OUT/'outer.stdout').open('xb') as stdout,(OUT/'outer.stderr').open('xb') as stderr:
        os.chmod(stdout.name,0o600);os.chmod(stderr.name,0o600)
        process=subprocess.Popen(command,env={},stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,close_fds=True,start_new_session=True)
        try:process.wait(timeout=max(0,(clock['action_deadline_ns']-time.monotonic_ns())/1e9))
        except subprocess.TimeoutExpired:
            timed_out=True;os.killpg(process.pid,signal.SIGTERM)
            try:process.wait(timeout=max(1,min(600,(clock['cleanup_deadline_ns']-time.monotonic_ns())/1e9)))
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=30)
    codes_path=OUT/'owned-exit-codes.json';codes=json.loads(codes_path.read_bytes()) if codes_path.exists() else None
    output=(OUT/'consumer.stdout').read_bytes() if (OUT/'consumer.stdout').exists() else b''
    passed=process.returncode==0 and not timed_out and codes is not None and all(codes.get(key)==0 for key in ('consumer_exit','coordinator_exit','history_exit','shell_exit')) and b'1 passed; 0 failed; 0 ignored' in output
    now=time.monotonic_ns();stop={'schema':'cec-wallet-s09-r2-enrolled-continuation-stop-v1','status':'PASS' if passed else 'FAIL','outer_exit':process.returncode,'owned_exit_codes':codes,'timed_out':timed_out,'started_monotonic_ns':started,'ended_monotonic_ns':now,'elapsed_seconds':round((now-started)/1e9,3),'shared_elapsed_seconds':round((now-clock['started_monotonic_ns'])/1e9,3),'cleanup_overrun_ns':max(0,now-clock['cleanup_deadline_ns']),'original_failure_preserved':sha(stop_path)==metadata['original_stop_sha256'],'retained_private_state':str(runtime)}
    write(OUT/'stop.json',(json.dumps(stop,sort_keys=True,indent=2)+'\n').encode());print(json.dumps({k:stop[k] for k in ('status','outer_exit','owned_exit_codes','elapsed_seconds','shared_elapsed_seconds')},sort_keys=True))
    need(passed,'same-original continuation failed; original and supplement diagnostics retained')
if __name__=='__main__':main()
