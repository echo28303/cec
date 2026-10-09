#!/usr/bin/env python3
"""Bounded, evidence-preserving TLC runs. No application gate inferred here."""
from __future__ import annotations
import argparse, datetime, hashlib, json, re, shutil, subprocess, time
from pathlib import Path

from cec_resource_policy import _default_support, load_policy, select_threads, cpu_envelope, apply_cpu_envelope

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = _default_support() / 'evidence' / 'p1-model'

def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument('--model', default='CECExclusion')
    p.add_argument('--config', default=None)
    p.add_argument('--seconds', type=int, default=180)
    p.add_argument('--expect-witness', default=None)
    p.add_argument('--resource-config', type=Path)
    p.add_argument('--workers', type=int, help='lower override of policy test_workers')
    a = p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]+', a.model): p.error('invalid model name')
    config = a.config or a.model + '.cfg'
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', config): p.error('invalid configuration name')
    if not 1 <= a.seconds <= 3600: p.error('seconds must be in 1..3600')
    policy = load_policy(a.resource_config)
    workers = select_threads(policy, 'test_workers', a.workers)
    envelope = cpu_envelope(policy)
    apply_cpu_envelope(envelope, policy)
    lock = json.loads((ROOT / 'model/tool-lock.json').read_text())
    jar = ROOT / lock['tool_jar_path']
    if sha(jar) != lock['sha256']: raise SystemExit('TLC jar checksum mismatch')
    source = ROOT / 'model' / (a.model + '.tla')
    cfg = ROOT / 'model' / config
    if not source.is_file() or not cfg.is_file(): raise SystemExit('missing model/configuration')
    if a.expect_witness and (not re.fullmatch(r'Never[A-Za-z0-9_]+', a.expect_witness) or ('INVARIANT '+a.expect_witness) not in cfg.read_text()):
        p.error('only an explicitly configured Never* reachability oracle can be an expected witness')
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    run = SUPPORT / (stamp + '-' + a.model + '-' + cfg.stem)
    run.mkdir(parents=True, exist_ok=False)
    (run / 'RUN-SENTINEL.json').write_text(json.dumps({'purpose':'CEC finite model evidence','model':a.model,'config':config}) + '\n')
    for item in (source, cfg, ROOT/'model/tool-lock.json'):
        shutil.copyfile(item, run/item.name)
    # Auxiliary models are copied for exact source preservation as well.
    for item in (ROOT/'model').glob('*.tla'):
        if item.name != source.name: shutil.copyfile(item,run/item.name)
    cmd = ['java','-Xmx4g','-XX:ActiveProcessorCount='+str(workers),'-jar',str(jar),
           '-workers',str(workers),'-fpmem','0.20','-seed','20260916','-fp','0',
           '-metadir',str(run/'states'),'-config',str(run/cfg.name)]
    cmd.append(str(run/source.name))
    git_commit = subprocess.run(['git','rev-parse','HEAD'],cwd=ROOT,capture_output=True,text=True)
    git_status = subprocess.run(['git','status','--porcelain=v1'],cwd=ROOT,capture_output=True,text=True)
    manifest = {'git_commit':git_commit.stdout.strip() if git_commit.returncode==0 else None,
                'git_commit_status':'captured' if git_commit.returncode==0 else 'no commit available',
                'git_dirty':bool(git_status.stdout),'git_status_porcelain':git_status.stdout,
                'runner_sha256':sha(Path(__file__)),
                'status':'RUNNING','command':cmd,'cwd':str(run),'time_limit_seconds':a.seconds,
                'java_version':subprocess.run(['java','-version'],capture_output=True,text=True).stderr,
                'tool_sha256':sha(jar),'source_sha256':sha(source),'config_sha256':sha(cfg),
                'model_only':True,'expected_reachability_witness':a.expect_witness,
                'algorithm':'exhaustive breadth-first finite-state exploration',
                'cpu_workers':workers,'resource_policy':policy,'cpu_envelope':envelope,
                'max_java_heap':'4GiB','seed':20260916,'fingerprint_polynomial':0,
                'timeout_is_not_pass':True,'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    (run/'run.json').write_text(json.dumps(manifest,indent=2)+'\n')
    start=time.monotonic(); timed_out=False
    with (run/'tlc.log').open('w') as log:
        proc=subprocess.Popen(cmd,cwd=run,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        manifest['pid']=proc.pid
        (run/'run.json').write_text(json.dumps(manifest,indent=2)+'\n')
        try: code=proc.wait(timeout=a.seconds)
        except subprocess.TimeoutExpired:
            timed_out=True
            # Stop only this subprocess, never system-wide Java processes.
            proc.terminate()
            try: code=proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill(); code=proc.wait()
    body=(run/'tlc.log').read_text(errors='replace')
    violations=re.findall(r'Invariant (\w+) is violated',body)
    if timed_out: status='BLOCKED'
    elif a.expect_witness:
        status='PASS' if code != 0 and violations==[a.expect_witness] else 'FAIL'
    else:
        success='Model checking completed. No error has been found.' in body
        status='PASS' if code==0 and success and not violations else 'FAIL'
    manifest.update(status=status,exit_code=code,timed_out=timed_out,elapsed_seconds=time.monotonic()-start,
                    ended_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),violations=violations,
                    interpretation='Reachability witness only; safety checks are separate.' if a.expect_witness else 'Finite explored model/configuration only; no native crypto/storage/network verification.',
                    tlc_log_sha256=sha(run/'tlc.log'))
    (run/'run.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'run':str(run),'status':status,'exit_code':code,'elapsed_seconds':manifest['elapsed_seconds'],'timed_out':timed_out,'last_log_lines':body.splitlines()[-16:]},indent=2))
    return 0 if status=='PASS' else 1

if __name__=='__main__': raise SystemExit(main())
