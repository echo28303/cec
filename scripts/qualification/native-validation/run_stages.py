#!/usr/bin/env python3
"""Run the fixed nineteen-stage producer graph once, preserving every receipt."""
import argparse
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys

import build as B


def run_process_group(command,cwd,timeout):
    process=subprocess.Popen(command,cwd=cwd,stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,start_new_session=True)
    try:
        output,_=process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            output,_=process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            output,_=process.communicate()
        return process.returncode,output,True
    return process.returncode,output,False


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    B.add_common_arguments(parser)
    parser.add_argument('--emit-only',action='store_true',
                        help='write exact commands, then exit before launching services')
    args=parser.parse_args()
    B.configure_arguments(args)
    route=B.load_route()
    v2=route['schema']==B.ROUTE_V2
    B.need(not v2 or args.emit_only,'FORMAL_SOURCE_VIEW_EMIT_ONLY_REQUIRED')
    B.need(args.emit_only or 'INVOCATION_ID' not in os.environ,'DO_NOT_NEST_CEC_SERVICE')
    source=B.source_check(route)
    producer=B.ref(Path(B.__file__).resolve(strict=True))
    stage_root=Path(route['stage_evidence_root'])
    stage_root.mkdir(mode=0o700)
    st=stage_root.lstat()
    B.need(stage_root.resolve(strict=True)==stage_root and stat.S_ISDIR(st.st_mode)
        and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700,
        'PRIVATE_STAGE_EVIDENCE_ROOT')

    commands=B.stage_commands(route)
    command_manifest=B.EVIDENCE/'STAGE-COMMANDS.json'
    value=(B.command_manifest(route,source,producer,B.ref(Path(__file__).resolve(strict=True)))
           if v2 else {'producer':producer,'source':source,'commands':commands})
    result=B.write_new(command_manifest,value)
    B.need(B.source_check(route)==source,'SOURCE_DRIFT_DURING_STAGE_MANIFEST')
    if args.emit_only:
        print(json.dumps({'manifest':result,'state':'COMMANDS_EMITTED_NOT_EXECUTED',
                          'stage_count':len(commands)}),flush=True)
        return 0

    for name,command in commands.items():
        B.need(B.ref(Path(B.__file__).resolve(strict=True))==producer,'BUILD_RECIPE_CHANGED')
        B.source_check(route)
        print(json.dumps({'starting':name}),flush=True)
        exit_code,output,timed_out=run_process_group(command,B.R,B.TIMEOUT[name]+90)
        receipt=stage_root/(name+'.json')
        value=json.loads(receipt.read_text()) if receipt.is_file() else {}
        print(json.dumps({'stage':name,'command_exit':exit_code,
            'receipt_exit':value.get('exit_code'),'state':value.get('state'),
            'timed_out':timed_out or value.get('timed_out'),'duration_seconds':value.get('duration_seconds')}),
            flush=True)
        if timed_out or exit_code or value.get('exit_code')!=0:
            print('GRAPH_STOPPED_RETAINED_FAILURE',flush=True)
            return 1
    print('NINETEEN_STAGE_COMMANDS_TERMINAL',flush=True)
    return 0


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError) as error:
        print(str(error) or type(error).__name__,file=sys.stderr)
        raise SystemExit(1)
