#!/usr/bin/env python3
"""Disposable genuine scheduling composition; invoked only by the masked launcher."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from decimal import Decimal


def main():
    source=Path(__file__).resolve().parents[1]
    spec=importlib.util.spec_from_file_location('s08_late_fixture',source/'scripts/swaps-s08.py')
    s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
    root=Path(os.environ['CEC_DIAG6_COMPONENT_ROOT'])
    assert root==Path('/tmp/cec-diag6-component/case') and not root.exists()
    s.ROOT=root.parent
    s.SELECTOR='wallet_store::swap_owner_store::tests::freshness_component::genuine_protected_abort_freshness'
    budget=180 if os.environ.get("CEC_OBS1_COMPONENT") else 600
    deadline=time.monotonic_ns()+budget*10**9
    scope=dict(schema='cec-swaps-s08-late-abort-fixture-v1',run_ordinal=0,
        request_path=str(root/'requests/final-external-bob.json'),
        selected_clock_sha256='11'*32,selection_sha256='22'*32,
        service_identity_sha256='33'*32,deadline_monotonic_ns=deadline)

    class Core:
        invocations=0
        def descriptor(self):return json.loads((root/'late-core.json').read_bytes())
        def validate(self,deadline_ns=None):return dict(policy=self.descriptor()['policy'])
        def fixture_wall_time(self):return int((root/'late-now').read_text())
        def rpc(self,method,args=(),deadline_ns=None):
            d=self.descriptor()
            result=subprocess.run([d['bitcoin_cli'],'-regtest','-rpcconnect=127.0.0.1',
                '-rpcclienttimeout=2',f"-datadir={d['datadir']}",f"-rpcport={d['port']}",method,*map(str,args)],
                check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=min(2,max(.001,((deadline_ns or deadline)-time.monotonic_ns())/10**9)))
            output=result.stdout.strip()
            if not output:return None
            try:return json.loads(output,parse_float=Decimal)
            except json.JSONDecodeError:return output.decode()
        def refresh(self,deadline_ns=None):
            self.invocations+=1
            assert self.invocations==1
            assert (root/'s08-intake-core-freshness-r3.used').is_file()
            now=self.fixture_wall_time()
            for offset in range(6):
                self.rpc('setmocktime',[now-5+offset])
                self.rpc('generatetoaddress',[1,self.descriptor()['mining_address']])
    core=Core()
    env=dict(os.environ,CEC_DIAG6_LATE_SCHEDULE_ONLY='1',CEC_NAM_PHASE_DEADLINE_NS=str(deadline))
    result=s.execute_bounded_wallet(dict(path=sys.argv[1]),env,[],budget,late_schedule=scope,core=core)
    sys.stdout.buffer.write(s.base64.b64decode(result['stdout']))
    sys.stderr.buffer.write(s.base64.b64decode(result['stderr']))
    assert result['code']==0 and core.invocations==1
    used=s.read(root/'s08-intake-core-freshness-r3.used')
    after=s.read(root/'s08-intake-core-freshness-r3.json')
    assert after['after']['height']==used['before']['height']+6
    assert core.fixture_wall_time()-used['before']['time']>300
    assert core.fixture_wall_time()-after['after']['mediantime']<=302
    if os.environ.get("CEC_OBS1_COMPONENT"):
        print(f'OBS1_LATE_ABORT_GENUINE_SCHEDULE_PASS selections=2 refresh_invocations=1 parent_deadline_monotonic_ns={deadline} parent_budget_seconds={budget}')
    else:
        print('S08_LATE_ABORT_GENUINE_SCHEDULE_PASS selections=2 refresh_invocations=1 virtual_preparation_delay_seconds=414')
    return 0


if __name__=='__main__':raise SystemExit(main())
