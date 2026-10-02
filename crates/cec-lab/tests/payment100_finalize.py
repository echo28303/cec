"""Lossless resource chunking and fresh ownership guard regressions."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'scripts'))
import cec_payment100_finalize as f

class Tests(unittest.TestCase):
    def network_fixture(self, at):
        base=Path(at)
        (base/'export-staging').mkdir()
        (base/'analysis-staging').mkdir()
        for name,value in {
            'batch.json':dict(offered_ns=10,end_ns=20,before=dict(sample_index=0),after=dict(sample_index=0)),
            'export-staging/http-counters.json':[],
            'coordinator-events.json':[],
            'resources.json':dict(samples=[dict(processes=[])]),
        }.items():
            (base/name).write_text(json.dumps(value))
        return base,dict(commands=[],samples=[])

    def test_missing_sidecar_and_wallet_rss_are_unavailable(self):
        with tempfile.TemporaryDirectory() as at:
            base,analysis=self.network_fixture(at)
            result=f.network_detail(base,analysis)
            self.assertIsNone(result['metrics_sidecar']['request_count'])
            self.assertEqual(result['role_sampled_simultaneous_wallet_rss_peaks_bytes'],dict(sender=None,receiver=None))

    def test_sidecar_count_uses_retained_measured_evidence(self):
        with tempfile.TemporaryDirectory() as at:
            base,analysis=self.network_fixture(at)
            snapshot=base/'analysis-staging/bench-sink-metrics-during.json'
            snapshot.write_text(json.dumps(dict(start_ns=12,end_ns=15,nodes=[{},{}])))
            self.assertEqual(f.network_detail(base,analysis)['metrics_sidecar']['request_count'],2)
            snapshot.write_text(json.dumps(dict(start_ns=9,end_ns=15,nodes=[{},{}])))
            self.assertIsNone(f.network_detail(base,analysis)['metrics_sidecar']['request_count'])

    def test_resource_chunks_preserve_complete_samples_and_order(self):
        resource=dict(samples=[dict(monotonic_ns=i,value=1234,processes=[dict(user_ticks=i,io=None)]) for i in range(8)],ticks_per_second=100)
        with tempfile.TemporaryDirectory() as at:
            directory=Path(at);f.split_resources(resource,directory,limit=200)
            meta=json.loads((directory/'resource-counters.json').read_text())
            actual=[]
            for chunk in meta['sample_chunks']:
                data=(directory/chunk['file']).read_bytes()
                self.assertLessEqual(len(data),200)
                for line in data.splitlines():
                    sample=json.loads(line)
                    sample['processes']=[dict(zip(meta['process_columns'],p['values'])) for p in sample['processes']]
                    actual.append(sample)
            self.assertEqual(actual,resource['samples'])
            self.assertEqual(sum(c['samples'] for c in meta['sample_chunks']),8)

    def test_historical_cleanup_cannot_bypass_current_process_guard(self):
        run=mock.Mock();run.processes.return_value=[{}];run.check_process.return_value=True
        d=mock.Mock();d.load_driver.return_value.Run.return_value=run
        with mock.patch.object(f,'driver',return_value=d):
            with self.assertRaisesRegex(ValueError,'CURRENT_OWNED'):f.require_stopped(Path('/unused'))

if __name__=='__main__':unittest.main()
