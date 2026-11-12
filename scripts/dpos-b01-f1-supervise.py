#!/usr/bin/env python3
"""Bounded independent supervisor for the sole B01-F1 service window."""
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def descendants():
    """Subreaper-owned lineage also finds a child lost before PID receipt save."""
    rows = {}
    for p in Path('/proc').iterdir():
        if not p.name.isdigit(): continue
        try:
            fields = (p/'stat').read_text().rsplit(') ',1)[1].split()
            rows[int(p.name)] = (int(fields[1]),int(fields[2]),fields[0])
        except (FileNotFoundError,ProcessLookupError): pass
    owned = {os.getpid()}
    while True:
        expanded = owned | {pid for pid,(parent,_,_) in rows.items() if parent in owned}
        if expanded == owned: break
        owned = expanded
    return {pid: rows[pid] for pid in owned if pid in rows and pid != os.getpid()}


def drain(reaper,controller,out,start):
    if controller.poll() is None:
        os.killpg(controller.pid,signal.SIGTERM)
        try:controller.wait(timeout=1)
        except subprocess.TimeoutExpired:os.killpg(controller.pid,signal.SIGKILL);controller.wait(timeout=1)
    # After controller exit all orphan groups belong to this subreaper,
    # including any child spawned before its durable PID receipt existed.
    records=[]; partial_records=[]
    for p in out.glob('f1-*-process.json'):
        try:records.append(json.loads(p.read_text()))
        except (ValueError,OSError):partial_records.append(p.name)
    groups={r['pid']:r['label'] for r in records}
    for pid,(_,group,_) in descendants().items():
        if group not in (os.getpgrp(),controller.pid):
            try:command=Path(f'/proc/{pid}/cmdline').read_bytes()
            except (FileNotFoundError,ProcessLookupError):command=b''
            label='f1-app-unrecorded' if any(str(out/'bin'/role).encode() in command for role in ('node','helper')) else 'f1-guard-unrecorded'
            groups.setdefault(group,label)
    intervened=False
    for group,label in sorted(groups.items(),key=lambda x:x[1].startswith('f1-app')):
        members=reaper.owned_group_members(group)
        if any(state!='Z' for _,state in members):
            intervened=True;os.killpg(group,signal.SIGTERM)
            grace=min(start+303,time.monotonic()+1)
            while any(state!='Z' for _,state in reaper.owned_group_members(group)) and time.monotonic()<grace:time.sleep(.02)
            if any(state!='Z' for _,state in reaper.owned_group_members(group)):os.killpg(group,signal.SIGKILL)
        end=min(start+309,time.monotonic()+3)
        while reaper.owned_group_members(group) and time.monotonic()<end:
            for pid,_ in reaper.owned_group_members(group):
                try:os.waitpid(pid,os.WNOHANG)
                except ChildProcessError:pass
            time.sleep(.01)
    residue={label:reaper.owned_group_members(group) for group,label in groups.items()}
    return residue,intervened,partial_records


def main():
    os.umask(0o077)
    source = Path(__file__).resolve().parents[1]
    args = sys.argv[1:]
    if args[args.index('--phase')+1] != 'verify-excluded-restart': raise ValueError('F1_PHASE_ONLY')
    out = Path(args[args.index('--output')+1]); root = Path(args[args.index('--root')+1])
    assert root == source/'.local/dpos-b01/run-01' and out.is_absolute()
    spec = importlib.util.spec_from_file_location('f1_supervisor_reaper',source/'scripts/dpos-s11-retained-reopen.py')
    reaper = importlib.util.module_from_spec(spec);spec.loader.exec_module(reaper)
    assert ctypes.CDLL(None).prctl(36,1,0,0,0) == 0
    start = time.monotonic()
    with (out/'supervised-controller.stdout').open('xb') as stdout,(out/'supervised-controller.stderr').open('xb') as stderr:
        controller = subprocess.Popen([sys.executable,str(source/'scripts/dpos-b01-native-lifecycle.py'),*args],stdout=stdout,stderr=stderr,start_new_session=True)
    timed_out = False
    try:
        while controller.poll() is None:
            end = start+295
            marker = root/'b01-f1-window.json'
            if marker.exists():end=min(end,json.loads(marker.read_text())['deadline_monotonic'])
            if time.monotonic() >= end:timed_out=True;raise TimeoutError('F1_OUTER_SERVICE_BOUND')
            time.sleep(.1)
    finally:
        residue,intervened,partial_records=drain(reaper,controller,out,start)
        result_path=out/'f1-result.json';result=json.loads(result_path.read_text()) if result_path.exists() else {}
        passed=controller.returncode==0 and result.get('status')=='PASS_RUNTIME_REFUSAL' and not timed_out and not intervened and not any(residue.values()) and not descendants() and not partial_records
        record={'status':'PASS' if passed else 'FAIL','controller_pid':controller.pid,'controller_exit':controller.returncode,
                'elapsed_seconds':time.monotonic()-start,'emergency_limit_seconds':310,'timed_out':timed_out,
                'intervened':intervened,'partial_records':partial_records,'remaining_groups':residue,'remaining_descendants':descendants()}
        with (out/'supervisor-result.json').open('x') as f:json.dump(record,f,indent=2);f.write('\n')
    if not passed:raise SystemExit(1)


if __name__=='__main__':main()
