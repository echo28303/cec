#!/usr/bin/env python3
"""Run the predeclared finite TLC suite sequentially within its budget."""
from __future__ import annotations
import datetime, hashlib, json, subprocess, time
from pathlib import Path
from cec_resource_policy import _default_support
ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=_default_support()/'evidence/p1-model'
def main() -> int:
    plan=json.loads((ROOT/'model/run-plan.json').read_text())
    started=time.monotonic()
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    results=[]
    for case in plan['cases']:
        remaining = int(plan['suite_time_limit_seconds'] - (time.monotonic()-started))
        if remaining <= 0:
            results.append({'case':case,'status':'BLOCKED','reason':'suite declared time budget exhausted'})
            break
        cmd=['python3',str(ROOT/'scripts/run-models.py'),'--model',case['model'],
             '--config',case['config'],'--seconds',str(min(remaining,plan['per_run_time_limit_seconds'])),
             '--workers',str(plan['workers'])]
        if case.get('expected_witness'):
            cmd.extend(['--expect-witness',case['expected_witness']])
        proc=subprocess.run(cmd,cwd=ROOT,text=True,capture_output=True)
        try: result=json.loads(proc.stdout)
        except json.JSONDecodeError:
            result={'status':'FAIL','stdout':proc.stdout,'stderr':proc.stderr}
        result.update(case=case,runner_exit_code=proc.returncode)
        results.append(result)
        print(json.dumps({'case':case['config'],'status':result.get('status'),
                          'elapsed_seconds':result.get('elapsed_seconds')}),flush=True)
        # Preserve first unexpected failure and stop signing/model assertions.
        if proc.returncode: break
    status='PASS' if len(results)==len(plan['cases']) and all(r['status']=='PASS' for r in results) else ('BLOCKED' if any(r['status']=='BLOCKED' for r in results) else 'FAIL')
    summary={'status':status,'scope':'bounded model safety and distinct reachability witnesses only',
             'elapsed_seconds':time.monotonic()-started,'plan':plan,'results':results,
             'suite_runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    out=EVIDENCE/(stamp+'-suite.json')
    out.write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps({'suite_status':status,'summary':str(out)}),flush=True)
    return 0 if status=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
