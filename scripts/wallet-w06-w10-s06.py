#!/usr/bin/env python3
"""One fresh signed original payment, recovered destination, and cold library review."""
from pathlib import Path
import argparse
import importlib.util
C=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('s06_fixed_isolation',C/'scripts/wallet-w06-w10-s05b.py')
base=importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.ROOT=base.EXPECTED_C/'.local/w6s1'
base.SCHEMA='cec-wallet-w06-w10-s06-artifacts-v1'
base.ROLES=(base.ROLES-{'history'})|{'external_test'}
base.SELECTORS={'journey':'wallet_w06_w10_s06_native::supported_recovered_original'}
base.REQUIRED_SOURCES=base.REQUIRED_SOURCES|{
 'scripts/wallet-w06-w10-s06.py',
 'crates/cec-core/src/pndr_wallet_w06_s06_binding.rs',
 'crates/cec-wallet/src/wallet_w06_w10_s06_native.rs',
 'crates/cec-wallet/tests/native_operation_review.rs',
 'crates/cec-wallet/src/native_session_operation_review.rs',
 'crates/cec-wallet/src/runtime_actor.rs',
 'crates/cec-wallet/src/runtime_client.rs',
 'crates/cec-wallet/src/pndr_recovered_start.rs',
 'crates/cec-wallet/src/pndr_workflow_store.rs',
 'tools/engine-observer/s07_evidence_test.go',
 'crates/cec-abci/src/s07_fixture.rs',
}
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--roles',required=True,type=Path)
 parser.add_argument('--seconds',type=int,default=7800,choices=[7800])
 parser.add_argument('--check-only',action='store_true')
 args=parser.parse_args()
 args.resume_capture=False
 args.case='journey'
 selected=base.selection(args.roles)
 if args.check_only:
  print('S06 exact current roles/source/locks verified; services NOT_RUN')
 else:
  base.run(args,selected,s06=True)
if __name__=='__main__':main()
