"""Disposable F1 allowance, classifier and interrupted-owner checks; no services."""
import ctypes
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import dpos_b01_f1 as f1


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


m=module('b01_f1_test_controller',Path(__file__).with_name('dpos-b01-native-lifecycle.py'))
s=module('b01_f1_test_supervisor',Path(__file__).with_name('dpos-b01-f1-supervise.py'))


class F1Tests(unittest.TestCase):
    def test_fixed_markers_consume_spawn_failure_and_partial_records(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            for name in (f1.WINDOW,f1.START):
                f1.mark(m,root,name,{'output':'first'})
                with self.assertRaises(FileNotFoundError):subprocess.Popen(['/absent-b01-f1-test-executable'])
                with self.assertRaises(FileExistsError):f1.mark(m,root,name,{'output':'second'})
            (root/f1.WINDOW).write_bytes(b'')
            with self.assertRaises(FileExistsError):f1.mark(m,root,f1.WINDOW,{})

    def test_guard_budget_and_natural_exact_exit(self):
        self.assertEqual(f1.guard_budget(m,300,165),45)
        with self.assertRaises(ValueError):f1.guard_budget(m,300,165.001)
        f1.exact_refusal(m,1,f1.REASON+'\n')
        for code,text in [(0,f1.REASON),(-15,f1.REASON),(124,f1.REASON),(1,'guarded native provider failed'),(1,'prefix\n'+f1.REASON)]:
            with self.assertRaises(ValueError):f1.exact_refusal(m,code,text)
        with tempfile.TemporaryDirectory() as temp:
            owner=m.Owned(Path(temp),os.environ.copy())
            process=owner.spawn('natural-exit-one',[sys.executable,'-c','raise SystemExit(1)'])
            self.assertEqual(process.wait(timeout=2),1)
            self.assertTrue(m.reaper.reap_owned_group('natural-exit-one',process,time.monotonic()+2)['group_empty'])

    def test_truncated_protobuf_refuses(self):
        self.assertEqual(f1.pb_fields(b'\x20\x06\x2a\x02ab'),{4:6,5:b'ab'})
        for bad in (b'\x2a\x03ab',b'\x20\x80',b'\x20\x06\x20\x06'):
            with self.assertRaises(ValueError):f1.pb_fields(bad)

    def test_interrupted_owner_partial_receipt_and_unrecorded_child(self):
        self.assertEqual(ctypes.CDLL(None).prctl(36,1,0,0,0),0)
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp);(out/'f1-app-process.json').write_bytes(b'{')
            # A controller creates a new-session child then is interrupted before
            # its receipt. The supervisor adopts that orphan and drains its group.
            code="import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'],start_new_session=True);print(p.pid,flush=True);time.sleep(30)"
            p=subprocess.Popen([sys.executable,'-c',code],stdout=subprocess.PIPE,start_new_session=True,text=True)
            child=int(p.stdout.readline());p.stdout.close()
            residue,intervened,partial=s.drain(m.reaper,p,out,time.monotonic())
            self.assertTrue(intervened);self.assertEqual(partial,['f1-app-process.json']);self.assertFalse(any(residue.values()))
            self.assertFalse(m.reaper.owned_group_members(child))

    def test_exception_and_timeout_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            owner=m.Owned(Path(temp),os.environ.copy())
            p=owner.spawn('hung-disposable',[sys.executable,'-c','import time;time.sleep(30)'])
            with self.assertRaises(subprocess.TimeoutExpired):p.wait(timeout=.02)
            result=m.reaper.reap_owned_group('hung-disposable',p,time.monotonic()+2)
            self.assertTrue(result['group_empty']);self.assertTrue(result['signalled_during_cleanup']);self.assertFalse(result['forced'])


if __name__=='__main__':unittest.main()
