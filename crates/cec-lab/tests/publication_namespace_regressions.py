#!/usr/bin/env python3
"""Run unchanged runtime/client regressions and retain actual child identities.

Only test-case teardown records are collected. Production lifecycle, transports,
assertions and frozen source contracts are unchanged. Native runs: zero.
"""
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[3]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
R=load('publication_existing_runtime',ROOT/'crates/cec-lab/tests/ironwood_namespace_runtime.py')
T=load('publication_existing_transport',ROOT/'crates/cec-lab/tests/namespace_client_transport.py')
F=load('publication_regression_resources',ROOT/'scripts/cec-net-forwarder.py')
ITEMS=[]
class Runtime(R.RetainedRuntime):
 def tearDown(self):
  owned=list(R.S.OWNED)
  try:super().tearDown()
  finally:ITEMS.extend(owned)
class Transport(T.Transport):
 def tearDown(self):
  ITEMS.extend(T.S.OWNED)
  super().tearDown()
if __name__=='__main__':
 assert len(sys.argv)==2 and sys.argv[1] in ('runtime','transport')
 group=Path('/proc/self/cgroup').read_text().strip()[3:];base=Path('/sys/fs/cgroup')/group.lstrip('/')
 resources={'cgroup':group,'cpus':sorted(os.sched_getaffinity(0)),'memory_max_bytes':int((base/'memory.max').read_text()),'tasks_max':int((base/'pids.max').read_text())}
 assert resources['cpus']==[16,17,18,19] and resources['memory_max_bytes']==4*1024**3
 before=F.checked_resources(resources)
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Runtime if sys.argv[1]=='runtime' else Transport))
 rows=[dict(i['record']) for i in ITEMS]
 children=Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip()
 good=all(r.get('reaped') and r.get('identity_absent') and not r.get('cleanup_error') for r in rows) and not children
 print(json.dumps({'schema':'cec-publication-existing-regressions-v1','suite':sys.argv[1],
  'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),
  'pid':os.getpid(),'start_ticks':R.E.process_identity(os.getpid())['start_ticks'],'children':rows,
  'direct_children':children,'closed':good,'resources':resources,'swap_before':before,'swap_after':F.checked_resources(resources),'native_runs':0},sort_keys=True),flush=True)
 raise SystemExit(0 if result.wasSuccessful() and good else 1)
