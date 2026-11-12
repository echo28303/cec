#!/usr/bin/env python3
"""Closed S06-R2 routes, no-funded worker preflight and one shared runtime clock."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import time
C=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('s06_r2_shared',C/'scripts/wallet-w06-w10-s06.py')
previous=importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
base=previous.base
base.SCHEMA='cec-wallet-w06-w10-s06-r2-artifacts-v1'
base.REQUIRED_SOURCES=base.REQUIRED_SOURCES|{
 'scripts/wallet-w06-w10-s06-r2.py',
 'crates/cec-core/src/pndr_wallet_w06_s06_r2_binding.rs',
 'crates/cec-wallet/src/wallet_w06_w10_s06_r2_preflight.rs',
}
ROOTS={'primary':base.EXPECTED_C/'.local/w6s2','replacement':base.EXPECTED_C/'.local/w6s3'}
PARENT=C/'.local/s06-r2-build'
CLOCK=PARENT/'runtime-clock.json'
PRE='wallet_w06_w10_s06_r2_preflight::actual_guarded_worker_preflight'
SIGNER_PRE='wallet_w06_w10_s06_r2_preflight::owned_signer_survives_child_and_refuses_restart'
JOURNEY='wallet_w06_w10_s06_native::supported_recovered_original_r2'

def parent_clock(*,create=False):
 now=time.monotonic_ns()
 boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 if not CLOCK.exists():
  base.need(create,'R2 shared original clock required; no renewal')
  base.write(CLOCK,json.dumps(dict(schema='cec-wallet-s06-r2-runtime-clock-v1',boot_id=boot,started_monotonic_ns=now,action_deadline_monotonic_ns=now+7200*10**9,cleanup_deadline_monotonic_ns=now+7800*10**9),sort_keys=True).encode())
 value=json.loads(CLOCK.read_bytes())
 base.need(set(value)=={'schema','boot_id','started_monotonic_ns','action_deadline_monotonic_ns','cleanup_deadline_monotonic_ns'} and value['schema']=='cec-wallet-s06-r2-runtime-clock-v1' and value['boot_id']==boot and value['action_deadline_monotonic_ns']-value['started_monotonic_ns']==7200*10**9 and value['cleanup_deadline_monotonic_ns']-value['action_deadline_monotonic_ns']==600*10**9 and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'],'R2 original action clock expired or changed')
 return value

def replacement_evidence(path):
 base.need(path is not None,'R2 replacement requires diagnosed owning-absence evidence')
 value=json.loads(path.read_bytes())
 base.need(value.get('schema')=='cec-wallet-s06-r2-prepayment-replacement-v1' and value.get('prior_root')==str(ROOTS['primary']) and value.get('replacement_root')==str(ROOTS['replacement']) and value.get('root_cause') and value.get('corrected_check') and value.get('all_owned_workers_stopped') is True and value.get('selected_original_absent') is True and value.get('owning_evidence_sha256'),'R2 replacement preconditions not established')
 prior=ROOTS['primary']
 base.need((prior/'stop.json').is_file() and not (prior/'c/original-creation-boundary.json').exists(),'R2 replacement forbidden after original creation is possible')
 for relative,digest in value['owning_evidence_sha256'].items():
  candidate=prior/relative
  base.need(not Path(relative).is_absolute() and '..' not in Path(relative).parts and candidate.is_file() and hashlib.sha256(candidate.read_bytes()).hexdigest()==digest,'R2 owning absence evidence changed')
 # This record is a reviewed operator decision over affirmative owning evidence,
 # never an inference from a failed process, missing file or empty UI counter.
 return value

def decision(args):
 root=ROOTS[args.attempt]
 event=root/'control'/f'failed-{args.phase}-{args.child_attempt}.json'
 value=json.loads(event.read_bytes())
 base.need(value.get('schema')=='cec-wallet-s06-r2-child-failure-v1' and value['phase']==args.phase and value['attempt']==args.child_attempt and value['signer_retained'] is True,'R2 exact failed child event required')
 parent_clock()
 base.need(args.diagnosis and args.action in ('retry','stop'),'R2 diagnosed explicit child decision required')
 target=root/'control'/f'decision-{args.phase}-{args.child_attempt}.json'
 base.write(target,json.dumps(dict(schema='cec-wallet-s06-r2-child-decision-v1',event_sha256=hashlib.sha256(event.read_bytes()).hexdigest(),phase=args.phase,attempt=args.child_attempt,action=args.action,diagnosis=args.diagnosis),sort_keys=True).encode())
 print('R2 exact child decision recorded; original signer/clock unchanged')

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--roles',type=Path)
 parser.add_argument('--attempt',choices=ROOTS,default='primary')
 parser.add_argument('--check-only',action='store_true')
 preflights=parser.add_mutually_exclusive_group()
 preflights.add_argument('--worker-preflight',action='store_true')
 preflights.add_argument('--signer-preflight',action='store_true')
 parser.add_argument('--preflight-output',type=Path)
 parser.add_argument('--replacement-evidence',type=Path)
 parser.add_argument('--decision',action='store_true')
 parser.add_argument('--phase',choices=('outage','recover','cold','observe','continue','terminal'))
 parser.add_argument('--child-attempt',type=int)
 parser.add_argument('--action',choices=('retry','stop'))
 parser.add_argument('--diagnosis')
 args=parser.parse_args()
 if args.decision:return decision(args)
 base.need(args.roles is not None,'R2 selected roles required')
 base.ROOT=ROOTS[args.attempt]
 preflight=args.worker_preflight or args.signer_preflight
 base.SELECTORS={'journey':PRE if args.worker_preflight else SIGNER_PRE if args.signer_preflight else JOURNEY}
 selected=base.selection(args.roles)
 if args.check_only:
  print('R2 exact source/role consistency PASS; services and enrollment NOT_RUN')
  return
 args.case='journey';args.resume_capture=False;args.seconds=7800
 base.private_dir(PARENT)
 if preflight:
  base.need(args.preflight_output is not None and args.preflight_output.parent.resolve()==PARENT and not os.path.lexists(args.preflight_output),'R2 one absent preflight output below current build directory required')
  args.r2_action_deadline_ns=time.monotonic_ns()+600*10**9
  args.r2_cleanup_deadline_ns=args.r2_action_deadline_ns
 else:
  if args.attempt=='replacement':replacement_evidence(args.replacement_evidence)
  value=parent_clock(create=args.attempt=='primary')
  args.r2_action_deadline_ns=value['action_deadline_monotonic_ns']
  args.r2_cleanup_deadline_ns=value['cleanup_deadline_monotonic_ns']
  base.need(args.r2_action_deadline_ns-time.monotonic_ns()>=6600*10**9,'R2 remaining shared parent cannot fit full fresh recovery/payment tail')
 base.run(args,selected,s06=True,r2=True,worker_preflight=preflight)
if __name__=='__main__':main()
