#!/usr/bin/env python3
"""P1 supervisor regressions using synthetic metadata; no native/crypto claims."""
from contextlib import ExitStack
import ast
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader('p1_native', str(ROOT/'scripts/cec-p1-native.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
p1 = importlib.util.module_from_spec(spec)
loader.exec_module(p1)


class HarnessTests(unittest.TestCase):
    def test_explicit_p1_fixture_retains_original_initializer_width(self):
        plan = p1.make_plan(2)
        p1.validate_plan(plan)
        self.assertEqual(plan['local']['initializer_proof_threads'], 2)
        self.assertEqual(plan['local']['proof_workers'], 2)
        self.assertEqual(plan['local']['node_proof_threads'], 1)
        self.assertEqual(plan['local']['checkpoint_interval_ms'], 15000)

    @staticmethod
    def readiness_status(ready=True, halted=False, active=True):
        return dict(ready=ready, nodes=[dict(processes={'node':active, 'engine':active},
            health=dict(ready=ready, signing_halted=halted, height=12)) for _ in range(9)])

    def test_post_measurement_wait_preserves_strict_verification_after_transient_readiness(self):
        lab = types.SimpleNamespace(LabError=RuntimeError)
        run = types.SimpleNamespace(status=Mock(side_effect=[self.readiness_status(False), self.readiness_status()]),
            verify=Mock(return_value={'height':12, 'status':'PASS'}))
        result = {}
        with patch.object(p1.time, 'sleep') as sleep:
            self.assertEqual(p1.verify_after_measurement(lab, run, result)['height'], 12)
        self.assertEqual(result['status'], 'PASS'); self.assertEqual(result['status_polls'], 2)
        run.verify.assert_called_once(); sleep.assert_called_once_with(.25)
        self.assertEqual(result['readiness_races'], 0)
        self.assertGreaterEqual(result['phase_elapsed_ns'], 0)

    def test_post_measurement_wait_retries_only_pre_evidence_readiness_race(self):
        lab = types.SimpleNamespace(LabError=RuntimeError)
        run = types.SimpleNamespace(status=Mock(return_value=self.readiness_status()),
            verify=Mock(side_effect=[RuntimeError('ALL_VALIDATORS_MUST_BE_READY'), {'height':12}]))
        result = {}
        with patch.object(p1.time, 'sleep'):
            self.assertEqual(p1.verify_after_measurement(lab, run, result), {'height':12})
        self.assertEqual(result['readiness_races'], 1); self.assertEqual(run.verify.call_count, 2)

    def test_post_measurement_wait_never_retries_replay_or_identity_failure(self):
        lab = types.SimpleNamespace(LabError=RuntimeError)
        error = RuntimeError('CROSS_NODE_REPLAY_DISAGREEMENT')
        run = types.SimpleNamespace(status=Mock(return_value=self.readiness_status()), verify=Mock(side_effect=error))
        result = {}
        with patch.object(p1.time, 'sleep') as sleep, self.assertRaises(RuntimeError) as raised:
            p1.verify_after_measurement(lab, run, result)
        self.assertIs(raised.exception, error); sleep.assert_not_called(); run.verify.assert_called_once()
        self.assertEqual(result['status'], 'FAIL'); self.assertEqual(result['readiness_races'], 0)

    def test_post_measurement_wait_stops_on_halt_or_process_exit(self):
        lab = types.SimpleNamespace(LabError=RuntimeError)
        for status, code in [(self.readiness_status(False, halted=True),'POST_MEASUREMENT_SIGNING_HALT'),
                             (self.readiness_status(False, active=False),'POST_MEASUREMENT_PROCESS_EXIT')]:
            run = types.SimpleNamespace(status=lambda:status, verify=Mock())
            with patch.object(p1.time, 'sleep') as sleep, self.assertRaises(p1.Refused) as raised:
                p1.verify_after_measurement(lab, run, {})
            self.assertEqual(str(raised.exception),code); run.verify.assert_not_called(); sleep.assert_not_called()

    def test_post_measurement_readiness_wait_has_fixed_deadline(self):
        lab = types.SimpleNamespace(LabError=RuntimeError)
        run = types.SimpleNamespace(status=Mock(return_value=self.readiness_status(False)), verify=Mock())
        result = {}
        with patch.object(p1.time, 'monotonic_ns', side_effect=[0,30_000_000_000,30_000_000_001]), \
                patch.object(p1.time, 'sleep') as sleep, self.assertRaises(p1.Refused) as raised:
            p1.verify_after_measurement(lab, run, result)
        self.assertEqual(str(raised.exception),'POST_MEASUREMENT_READINESS_TIMEOUT')
        self.assertEqual(result['status'],'FAIL'); run.verify.assert_not_called(); sleep.assert_not_called()

    def test_post_measurement_wait_export_discards_private_status_fields(self):
        raw = dict(schema='cec-p1-native-result-v1', status='FAIL', arm='reference', kind='smoke',
            artifact_build='a'*64, auxiliary_build='b'*64, supervisor_sha256='c'*64, source_head='d'*40,
            host_preflight={'memory_bytes':{}}, resources=p1.RESOURCES, limits=p1.LIMITS,
            post_measurement_verification=dict(status='FAIL',status_polls=1,readiness_races=0,
                phase_elapsed_ns=1,private='private sentinel'))
        safe = p1.safe_result(raw)
        self.assertNotIn(b'private sentinel',p1.encode(safe))
        self.assertEqual(safe['post_measurement_verification']['status_polls'],1)

    def test_actual_network_frame_budget_and_matched_timer(self):
        for count in (2, 8, 15, 100, 1000):
            plan = p1.make_plan(count); p1.validate_plan(plan)
            self.assertEqual(len(plan['wallets']), 3+2*(count+1))
            self.assertEqual(plan['local']['checkpoint_interval_ms'], 15000)
        invalid = p1.make_plan(8); invalid['local']['max_pending'] = 128
        with self.assertRaises(p1.Refused):
            p1.validate_plan(invalid)
        for count in (0, 1001, True):
            with self.assertRaises(p1.Refused):
                p1.make_plan(count)

    def test_permanent_profile_and_finite_preparation_are_coherent_at_1000(self):
        plan = p1.make_plan(1000)
        p1.validate_plan(plan)
        self.assertEqual(plan['consensus_limits']['max_checkpoint_bytes'], 16*1024**2)
        self.assertEqual(plan['consensus_limits']['max_checkpoint_transactions'], 1024)
        self.assertEqual(plan['local']['native_block_max_bytes'], 32*1024**2)
        self.assertEqual((plan['local']['max_pending'], plan['local']['max_per_peer']), (256,32))
        self.assertEqual(sum(len(row['allocations_atomic']) for row in plan['wallets']), 1005)
        self.assertEqual(p1.preparation_timeout(1000), 7200)
        self.assertGreater(p1.preparation_timeout(100), p1.preparation_timeout(15))
        self.assertLessEqual((256*6+1)*(65536+4), 512*1024**2)
        with self.assertRaises(p1.Refused):
            p1.preparation_timeout(1001)

    def test_json_reader_exact_64_mib_and_one_over(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'large.json'
            # Whitespace padding exercises the real reader with a tiny decoded
            # object; this is a reader envelope test, not a payment fixture.
            with path.open('wb') as output:
                output.write(b'{}')
                for _ in range(63):
                    output.write(b' '*1024**2)
                output.write(b' '*(1024**2-2))
            self.assertEqual(p1.read(path), {})
            with path.open('ab') as output:
                output.write(b' ')
            with self.assertRaisesRegex(p1.Refused, 'JSON_BOUND'):
                p1.read(path)

    def test_rpc_reader_exact_bound_and_one_over(self):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = b'{"result":{}}'+b' '*(p1.JSON_MAX_BYTES-13)
        opener = Mock(); opener.open.return_value = response
        with patch.object(p1.urllib.request, 'build_opener', return_value=opener):
            self.assertEqual(p1.rpc('127.0.0.1:1234', 'status'), {})
            response.read.assert_called_with(p1.JSON_MAX_BYTES+1)
            response.read.return_value += b' '
            with self.assertRaisesRegex(p1.Refused, 'RPC_RESPONSE_BOUND'):
                p1.rpc('127.0.0.1:1234', 'status')

    def test_exact_nanosecond_header_intervals(self):
        self.assertEqual(p1.header_ns('2026-10-01T01:02:03.000000001Z')-
                         p1.header_ns('2026-10-01T01:02:03Z'), 1)
        with self.assertRaises(p1.Refused):
            p1.header_ns('2026-10-01T01:02:03.1234567890Z')

    def test_native_rpc_refuses_nonloopback_before_network(self):
        with patch.object(p1.urllib.request, 'build_opener') as opener:
            for address in ('192.0.2.1:80', 'localhost:80', '127.0.0.1:0', '127.0.0.1:70000'):
                with self.assertRaises(p1.Refused):
                    p1.rpc(address, 'status')
            with self.assertRaises(p1.Refused):
                p1.rpc('127.0.0.1:80', '../unsafe')
            opener.assert_not_called()

    def test_loopback_rpc_refuses_redirect(self):
        found = []
        def capture(*handlers):
            found.extend(handlers)
            raise OSError('synthetic connection failure')
        with patch.object(p1.urllib.request, 'build_opener', side_effect=capture):
            with self.assertRaises(OSError):
                p1.rpc('127.0.0.1:80', 'status')
        redirect = next(h for h in found if isinstance(h, p1.urllib.request.HTTPRedirectHandler))
        with self.assertRaises(p1.Refused):
            redirect.redirect_request(None, None, 302, '', {}, 'https://example.invalid')

    def test_metrics_drop_private_events_and_keep_actual_zero_counters(self):
        forbidden = 'private address and witness sentinel'
        raw = dict(diagnostics={'events':[{'tx_id_hex':forbidden}]},
            bench_events={'address':forbidden}, verification={'hits':0, 'proof_checks':'17', 'seed':forbidden},
            certificates={'strict_signature_calls':7}, abci={'calls':{'check_tx_new':{'count':3,'total_ns':'123'}}})
        safe = p1.safe_metrics(raw)
        encoded = p1.encode(safe)
        self.assertNotIn(forbidden.encode(), encoded)
        self.assertNotIn(b'tx_id_hex', encoded)
        self.assertEqual(safe['verification']['hits'], 0)
        self.assertEqual(safe['verification']['proof_checks'], 17)
        self.assertEqual(safe['certificates']['strict_signature_calls'], 7)
        self.assertIsNone(p1.numeric(2**256-1))

    def test_sample_export_reconstructs_every_private_layer(self):
        forbidden = 'sender recipient key material sentinel'
        sample = dict(elapsed_ns=1, boot_id_sha256='a'*64, processes=[dict(role='node', operator_index=0, available=True,
            pid=123, start_ticks=17, generation={'pid':123,'start_ticks':17},
            user_ticks=1, system_ticks=2, argv=[forbidden], io={'read_bytes':3,'private':forbidden})],
            driver={'pid':124,'argv':[forbidden]}, host={'cpu_affinity_count':32,'private':forbidden,'memory_bytes':{}},
            nodes=[dict(available=True, metrics={'verification':{'hits':1},'private':forbidden},
                generation={'pid':123+index,'start_ticks':17}, health={'height':1,'address':forbidden}) for index in range(9)])
        safe = p1.safe_sample(sample)
        self.assertNotIn(forbidden.encode(), p1.encode(safe))
        self.assertNotIn(b'argv', p1.encode(safe))
        self.assertEqual(safe['processes'][0]['counters']['io'], {'read_bytes':3})
        self.assertEqual(safe['processes'][0]['generation'], {'pid':123,'start_ticks':17})

    def test_metrics_capture_retains_generation_and_null_reason_on_process_loss(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            validators = []
            records = []
            for index in range(9):
                operator = f'v{index}'
                directory = root/'validators'/operator; directory.mkdir(parents=True)
                (directory/'metrics-token').write_text('disposable synthetic token')
                validators.append(dict(operator_id=operator, api_address=f'api{index}', engine_rpc=f'rpc{index}'))
                records.extend(dict(kind=kind, operator=operator, pid=100+2*index+offset)
                    for offset, kind in enumerate(('node', 'engine')))
            run = types.SimpleNamespace(path=root, manifest={'validators':validators},
                processes=lambda:records, check_process=lambda _:True)
            def request(_address, body, **_kwargs):
                return {'height':8} if body['operation'] == 'get_health' else {'verification':{'hits':0}}
            lab = types.SimpleNamespace(request=request, LabError=RuntimeError)
            def process(pid):
                return dict(pid=pid, start_ticks=17, user_ticks=1, system_ticks=1, io={})
            with patch.object(p1, 'proc_sample', side_effect=process), patch.object(p1, 'host', return_value={'memory_bytes':{}}), \
                    patch.object(p1, 'rpc', return_value={'n_txs':'0','total':'0','total_bytes':'0'}):
                sampler = p1.Sampler(lab, run, root/'samples.jsonl')
                complete = sampler.capture(endpoint='FINAL', covers_height=8)
                self.assertTrue(complete['complete'])
                self.assertEqual(p1.safe_sample(complete)['nodes'][0]['metrics']['verification']['hits'],0)
                with patch.object(p1, 'proc_sample', side_effect=lambda pid:None if pid == 100 else process(pid)):
                    missing = sampler.capture(endpoint='FINAL', covers_height=8)
                safe = p1.safe_sample(missing)
                self.assertFalse(safe['complete'])
                self.assertEqual(safe['nodes'][0]['generation'], {'pid':100,'start_ticks':17})
                self.assertEqual(safe['nodes'][0]['missing_reason'], 'PROCESS_UNAVAILABLE')
                self.assertIsNone(safe['nodes'][0]['metrics'])
                self.assertIsNone(safe['processes'][0]['counters'])
                late = sampler.capture(endpoint='FINAL', covers_height=9)
                self.assertFalse(late['complete'])
                self.assertTrue(all(row['missing_reason'] == 'HEIGHT_NOT_COVERED' for row in late['nodes']))

    def test_result_and_attempt_exports_never_copy_private_nested_maps(self):
        forbidden = 'private pair mapping sentinel'
        result = dict(schema='cec-p1-native-result-v1', status='FAIL', arm='reference', kind='measured',
            artifact_build='a'*64, auxiliary_build='b'*64, supervisor_sha256='c'*64, source_head='d'*40,
            host_preflight={'memory_bytes':{}}, resources=p1.RESOURCES, limits=p1.LIMITS,
            measurement={'planned':15,'checkpointed':4,'unresolved':11,'private':forbidden,'scope':forbidden}, private=forbidden)
        safe = p1.safe_result(result)
        self.assertNotIn(forbidden.encode(), p1.encode(safe))
        self.assertEqual(safe['measurement']['unresolved'], 11)
        self.assertIsNone(safe['measurement']['exact_engine_lock_queue_intervals'])
        attempt = p1.safe_attempt(dict(sample='measured', tx_id_hex='e'*64, admitted=False,
            outcome='UNRESOLVED', address=forbidden, command=forbidden))
        self.assertNotIn(forbidden.encode(), p1.encode(attempt))
        self.assertEqual(attempt['outcome'], 'UNRESOLVED')

    def test_symlink_and_existing_destination_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); original = root/'original'; original.write_text('public synthetic')
            alias = root/'alias'; alias.symlink_to(original)
            with self.assertRaises(p1.Refused):
                p1.inside(root, alias)
            p1.write(root/'evidence.json', {'initial':1})
            with self.assertRaises(FileExistsError):
                p1.write(root/'evidence.json', {'replacement':2})
            self.assertEqual(p1.read(root/'evidence.json'), {'initial':1})

    def test_corpus_identity_size_and_duplicate_receipts_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'engine-genesis.json').write_bytes(b'public synthetic genesis')
            corpus_path = root/'corpus'; corpus_path.mkdir(mode=0o700)
            rows = []
            for index in range(4):
                entry = corpus_path/f'entry-{index:02}.bin'; entry.write_bytes(bytes([index])*10)
                rows.append(dict(file=entry.name, sample='warmup' if index == 0 else 'measured',
                    tx_id_hex=f'{index:064x}', native_bytes=10, sha256=p1.sha(entry)))
            corpus = dict(schema='cec-p1-receipt-corpus-v1', status='PASS', run_id='r', manifest_sha256='a'*64,
                genesis_sha256=p1.sha(root/'engine-genesis.json'), validators=9, quorum=7, measured_count=3, entries=rows)
            p1.write(corpus_path/'corpus.json', corpus)
            run = types.SimpleNamespace(path=root, manifest={'run_id':'r'}, manifest_hash='a'*64)
            self.assertEqual(len(p1.load_corpus(run, corpus_path, 3)['entries']), 4)
            corpus['entries'][2]['tx_id_hex'] = corpus['entries'][1]['tx_id_hex']
            p1.write(corpus_path/'corpus.json', corpus, replace=True)
            with self.assertRaises(p1.Refused):
                p1.load_corpus(run, corpus_path, 3)
            corpus['entries'][2]['tx_id_hex'] = f'{2:064x}'
            corpus['quorum'] = 6; p1.write(corpus_path/'corpus.json', corpus, replace=True)
            with self.assertRaises(p1.Refused):
                p1.load_corpus(run, corpus_path, 3)

    def test_1000_corpus_rows_and_complete_projection_survive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'engine-genesis.json').write_bytes(b'public synthetic genesis')
            directory = root/'corpus'; directory.mkdir()
            entries = []
            for index in range(1001):
                path = directory/f'entry-{index:02}.bin'; path.write_bytes(b'public synthetic entry')
                entries.append(dict(file=path.name, sample='warmup' if index == 0 else 'measured',
                    tx_id_hex=f'{index:064x}', native_bytes=path.stat().st_size, sha256=p1.sha(path)))
            corpus = dict(schema='cec-p1-receipt-corpus-v1', status='PASS', run_id='r', manifest_sha256='a'*64,
                genesis_sha256=p1.sha(root/'engine-genesis.json'), validators=9, quorum=7, measured_count=1000, entries=entries)
            p1.write(directory/'corpus.json', corpus)
            run = types.SimpleNamespace(path=root, manifest={'run_id':'r'}, manifest_hash='a'*64)
            loaded = p1.load_corpus(run, directory, 1000)
            attempts = [dict(sample='measured', tx_id_hex=row['tx_id_hex'], admitted=True,
                offered=True, checkpoint_height=2, outcome='CHECKPOINTED') for row in loaded['entries'][1:]]
            projected = [p1.safe_attempt(row) for row in attempts]
            self.assertEqual(len(projected), 1000)
            self.assertEqual(len({row['tx_id_hex'] for row in projected}), 1000)
            self.assertTrue(all(row['outcome'] == 'CHECKPOINTED' for row in projected))
            p1.write(root/'projected.json', projected)
            self.assertEqual(len(p1.read(root/'projected.json')), 1000)
            corpus['entries'].append(dict(entries[-1]))
            p1.write(directory/'corpus.json', corpus, replace=True)
            with self.assertRaisesRegex(p1.Refused, 'CORPUS_COUNT'):
                p1.load_corpus(run, directory, 1000)
            with self.assertRaisesRegex(p1.Refused, 'CORPUS_COUNT_BOUND'):
                p1.load_corpus(run, directory, 1001)

    def test_native_config_recheck_timer_and_proxy_fences(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); rows = []
            for index in range(9):
                home = root/f'validator-{index}/config'; home.mkdir(parents=True)
                (home/'config.toml').write_text('[consensus]\ntimeout_commit="15000ms"\ncreate_empty_blocks_interval="15000ms"\n'
                    '[mempool]\nrecheck=true\ntype="flood"\n[p2p]\npex=false\nseeds=""\n')
                rows.append({'engine_home':f'validator-{index}'})
            run = types.SimpleNamespace(path=root, manifest=dict(validators=rows, resources=p1.RESOURCES, guarded_engine={}))
            p1.check_native_settings(run)
            config = root/'validator-8/config/config.toml'
            config.write_text(config.read_text().replace('recheck=true','recheck=false'))
            with self.assertRaises(p1.Refused):
                p1.check_native_settings(run)

    def test_fallback_refuses_reused_identity_without_signalling(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); evidence = root/'evidence/p1'; evidence.mkdir(parents=True)
            p1.write(evidence/'active-child.json', {'pid':123,'start_ticks':17})
            with patch.object(p1, 'proc_sample', return_value={'start_ticks':18}), patch.object(p1.os, 'killpg') as kill:
                p1.fallback_cleanup(root, root)
                kill.assert_not_called()

    def test_marker_failure_after_launch_terminates_and_reaps_signer(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary)
            process = Mock(pid=123)
            process.poll.return_value = None
            process.wait.return_value = 0
            events = []
            def launch(*_args, **kwargs):
                self.assertTrue(kwargs['start_new_session'])
                events.append('launch')
                return process
            def marker(*_args, **_kwargs):
                events.append('marker_failed')
                raise OSError('synthetic marker write failure')
            with patch.object(p1.subprocess, 'Popen', side_effect=launch), \
                    patch.object(p1, 'proc_sample', return_value={'start_ticks':17}), \
                    patch.object(p1, 'write', side_effect=marker), \
                    patch.object(p1.os, 'killpg') as kill:
                with self.assertRaisesRegex(OSError, 'synthetic marker write failure'):
                    p1.owned_command(['synthetic signer'], evidence, 900)
                self.assertEqual(events, ['launch', 'marker_failed'])
                kill.assert_called_once_with(123, p1.signal.SIGTERM)
                process.wait.assert_called_once_with(timeout=5)
            self.assertFalse((evidence/'active-child.json').exists())

    def test_marker_failure_reaps_signer_after_term_timeout(self):
        with tempfile.TemporaryDirectory() as temporary:
            process = Mock(pid=123)
            process.poll.return_value = None
            process.wait.side_effect = [p1.subprocess.TimeoutExpired('synthetic signer', 5), 0]
            with patch.object(p1.subprocess, 'Popen', return_value=process), \
                    patch.object(p1, 'proc_sample', return_value={'start_ticks':17}), \
                    patch.object(p1, 'write', side_effect=OSError('synthetic marker write failure')), \
                    patch.object(p1.os, 'killpg') as kill:
                with self.assertRaisesRegex(OSError, 'synthetic marker write failure'):
                    p1.owned_command(['synthetic signer'], Path(temporary), 900)
                self.assertEqual(kill.call_args_list, [unittest.mock.call(123, p1.signal.SIGTERM),
                                                     unittest.mock.call(123, p1.signal.SIGKILL)])
                self.assertEqual(process.wait.call_args_list, [unittest.mock.call(timeout=5),
                                                              unittest.mock.call(timeout=5)])

    def test_initial_census_preserves_preexisting_unavailable_and_private_reply_boundary(self):
        ids = [f'{i:064x}' for i in range(3)]
        forbidden = 'private receipt and error sentinel'
        def request(_address, body, timeout):
            tx = body['tx_id_hex']
            if tx == ids[2]:
                raise OSError(forbidden)
            return dict(tx_id_hex=tx, status='CHECKPOINTED' if tx == ids[0] else 'PENDING_UNKNOWN',
                checkpoint_height=4 if tx == ids[0] else None, receipt_b64=forbidden)
        lab = types.SimpleNamespace(request=request, LabError=RuntimeError)
        run = types.SimpleNamespace(manifest={'validators':[{'api_address':'synthetic loopback'}]})
        census = p1.initial_census(lab, run, ids, p1.time.monotonic_ns()+1_000_000_000)
        self.assertEqual(census[ids[0]]['initial_classification'], 'PREEXISTING_CHECKPOINTED')
        self.assertEqual(census[ids[0]]['initial_checkpoint_height'], 4)
        self.assertEqual(census[ids[1]]['initial_classification'], 'KNOWN_UNCHECKPOINTED')
        self.assertEqual(census[ids[2]]['initial_classification'], 'UNAVAILABLE')
        self.assertIsNone(census[ids[2]]['initial_checkpoint_height'])
        self.assertNotIn(forbidden.encode(), p1.encode(census))

    def test_window_outcome_excludes_preexisting_unknown_and_start_head(self):
        self.assertEqual(p1.window_outcome({'initial_classification':'KNOWN_UNCHECKPOINTED'}, 6, 5), 'CHECKPOINTED')
        self.assertEqual(p1.window_outcome({'initial_classification':'KNOWN_UNCHECKPOINTED'}, 5, 5), 'CHECKPOINT_AT_OR_BEFORE_START_HEAD')
        self.assertEqual(p1.window_outcome({'initial_classification':'PREEXISTING_CHECKPOINTED'}, 6, 5), 'PREEXISTING_CHECKPOINTED')
        self.assertEqual(p1.window_outcome({'initial_classification':'UNAVAILABLE'}, 6, 5), 'INITIAL_STATE_UNKNOWN')
        self.assertEqual(p1.window_outcome({'initial_classification':'KNOWN_UNCHECKPOINTED'}, None, 5), 'UNRESOLVED')

    def test_measured_denominator_keeps_all_attempts_and_counts_only_known_new_checkpoints(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            ids = [f'{i:064x}' for i in range(4)]
            rows = [dict(tx_id_hex=tx, sample='warmup' if index == 0 else 'measured', native_bytes=10)
                    for index, tx in enumerate(ids)]
            classes = ('KNOWN_UNCHECKPOINTED', 'PREEXISTING_CHECKPOINTED', 'UNAVAILABLE')
            census = {tx:dict(initial_classification=kind, initial_api_status=None,
                initial_checkpoint_height=4 if kind == 'PREEXISTING_CHECKPOINTED' else None,
                initial_query_started_ns=1, initial_query_finished_ns=2)
                for tx, kind in zip(ids[1:], classes)}
            def submit(_run, row, _directory, at):
                return dict(sample=row['sample'], tx_id_hex=row['tx_id_hex'], native_bytes=10,
                    offered_ns=at, dispatch_ns=at, completed_ns=at, admitted=True, code=0)
            def observed(_lab, _run, selected, *_):
                return {tx:(4 if tx == ids[2] else 6) for tx in selected}
            sampler = Mock(errors=0)
            endpoint_order = []
            def endpoint(**options):
                endpoint_order.append(options['endpoint'])
                return dict(complete=True, metrics_started_ns=1, metrics_finished_ns=2)
            sampler.capture.side_effect = endpoint
            sampler.__enter__ = Mock(return_value=sampler); sampler.__exit__ = Mock(return_value=False)
            run = types.SimpleNamespace(manifest={'validators':[{'engine_rpc':'synthetic loopback'}]})
            blocks = [dict(initial_anchor=True, transactions=0, encoded_transaction_bytes=0),
                      dict(initial_anchor=False, transactions=3, encoded_transaction_bytes=30)]
            with patch.object(p1, 'Sampler', return_value=sampler), \
                    patch.object(p1, 'submit', side_effect=submit), \
                    patch.object(p1, 'checkpointed', side_effect=observed), \
                    patch.object(p1, 'initial_census', return_value=census), \
                    patch.object(p1, 'rpc', return_value={'sync_info':{'latest_block_height':'5'}}), \
                    patch.object(p1, 'durable_sizes', return_value=[]), \
                    patch.object(p1, 'native_blocks', side_effect=lambda *_:(endpoint_order.append('BLOCKS') or blocks, 6)):
                result = p1.measure(None, run, {'entries':rows}, directory, directory, 1, 120)
            self.assertEqual(result['planned'], 3)
            self.assertEqual(result['attempted'], 3)
            self.assertEqual(result['admitted'], 3)
            self.assertEqual(result['eligible'], 1)
            self.assertEqual(result['checkpointed'], 1)
            self.assertEqual(result['preexisting_checkpointed'], 1)
            self.assertEqual(result['initial_unknown'], 1)
            self.assertNotEqual(result['checkpointed'], result['planned'])
            self.assertEqual(result['native_transactions'], 3)
            self.assertEqual(endpoint_order, ['STARTUP', 'PRE_OFFER', 'BLOCKS', 'FINAL'])
            self.assertEqual(sampler.capture.call_args.kwargs, {'endpoint':'FINAL','covers_height':6})
            self.assertTrue(result['final_metrics_available'])
            self.assertAlmostEqual(result['rate_checkpointed_per_second'], 1_000_000_000/result['interval_ns'])
            attempts = p1.read(directory/'attempts.json')
            self.assertEqual([row['outcome'] for row in attempts],
                ['CHECKPOINTED', 'PREEXISTING_CHECKPOINTED', 'INITIAL_STATE_UNKNOWN'])
            safe = p1.safe_measurement(result)
            self.assertEqual(safe['initial_unknown'], 1)
            self.assertIn('unavailable initial observations', safe['rate_population'])

    def synthetic_measure(self, count=15, spacing=5000, drain=1,
                          future_error=None, sampler_error=None, rpc_error=None, final_write_error=None, census_error=None):
        # An in-memory clock/executor reproduces the supported deadline settings
        # without waiting five seconds or starting native/network processes.
        class Clock:
            now = 1_000_000_000
            def tick(self):
                self.now += 1000
                return self.now
            def sleep(self, seconds):
                self.now += int(seconds*1e9)
        clock = Clock(); settled = []; pools = []
        class Pool:
            def __init__(self, **_):
                self.shutdown_called = False; pools.append(self)
            def submit(self, function, run, row, directory, at):
                index = int(row['tx_id_hex'], 16)
                future = Mock()
                def result():
                    settled.append(index)
                    if index == 1 and future_error is not None:
                        raise future_error
                    return function(run, row, directory, at)
                future.result.side_effect = result
                return future
            def shutdown(self, wait):
                self.assert_wait = wait; self.shutdown_called = True
        sampler = Mock(errors=0, started_ns=clock.now)
        sampler.capture.return_value = dict(complete=True, metrics_started_ns=1, metrics_finished_ns=2)
        sampler.__enter__ = Mock(return_value=sampler)
        def close(*_):
            clock.now += 2_000_000_000
            if sampler_error:
                raise sampler_error
        sampler.__exit__ = Mock(side_effect=close)
        rows = [dict(tx_id_hex=f'{index:064x}', sample='warmup' if index == 0 else 'measured',
                     native_bytes=10) for index in range(count+1)]
        run = types.SimpleNamespace(manifest={'validators':[{'engine_rpc':'synthetic loopback'}]})
        def census(_lab, _run, ids, _deadline, observations):
            for tx in ids:
                observations[tx].update(initial_classification='KNOWN_UNCHECKPOINTED', initial_api_status='UNKNOWN',
                    initial_query_started_ns=clock.tick(), initial_query_finished_ns=clock.tick())
                if census_error:
                    raise census_error
            return observations
        def submit(_run, row, _directory, at):
            return dict(sample=row['sample'], tx_id_hex=row['tx_id_hex'], native_bytes=10,
                offered_ns=at, dispatch_ns=clock.tick(), completed_ns=clock.tick(), admitted=True, code=0)
        def blocks(*_):
            clock.now += 3_000_000_000
            return [dict(initial_anchor=True, transactions=0, encoded_transaction_bytes=0)], 5
        original_write = p1.write
        def write(path, value, **kwargs):
            if final_write_error and path.name == 'durable-sizes.json':
                raise final_write_error
            return original_write(path, value, **kwargs)
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            directory = Path(temporary)
            for owner, name, options in [
                (p1.time, 'monotonic_ns', dict(side_effect=clock.tick)),
                (p1.time, 'sleep', dict(side_effect=clock.sleep)),
                (p1, 'Sampler', dict(return_value=sampler)),
                (p1.concurrent.futures, 'ThreadPoolExecutor', dict(side_effect=Pool)),
                (p1, 'submit', dict(side_effect=submit)),
                (p1, 'initial_census', dict(side_effect=census)),
                (p1, 'checkpointed', dict(side_effect=lambda _l,_r,ids,*_:{tx:6 for tx in ids})),
                (p1, 'durable_sizes', dict(return_value=[])),
                (p1, 'native_blocks', dict(side_effect=blocks)),
                (p1, 'rpc', dict(side_effect=rpc_error) if rpc_error else dict(return_value={'sync_info':{'latest_block_height':'5'}})),
                (p1, 'write', dict(side_effect=write))]:
                stack.enter_context(patch.object(owner, name, **options))
            error = None
            try:
                p1.measure(None, run, {'entries':rows}, directory, directory, spacing, drain)
            except Exception as caught:
                error = caught
            attempts = p1.read(directory/'attempts.json')
            measurement = p1.read(directory/'measurement.json')
            final_census = p1.read(directory/'initial-census-final.json')
            return error, attempts, measurement, final_census, settled, pools, sampler

    def test_offering_deadline_retains_all_fifteen_rows_and_settles_first_result(self):
        error, rows, result, census, settled, pools, sampler = self.synthetic_measure()
        self.assertIsInstance(error, p1.Refused)
        self.assertEqual(str(error), 'OFFERING_DEADLINE')
        self.assertEqual(len(rows), 15)
        self.assertEqual(len(census), 15)
        self.assertEqual(settled, [1])
        self.assertTrue(pools[0].shutdown_called)
        self.assertTrue(pools[0].assert_wait)
        sampler.__exit__.assert_called_once()
        self.assertEqual((result['planned'], result['attempted'], result['unoffered']), (15, 1, 14))
        self.assertEqual(result['admitted'], 1)
        self.assertEqual(result['rejected'], 0)
        self.assertIsNone(result['rate_checkpointed_per_second'])
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(rows[0]['submission_state'], 'RESULT_AVAILABLE')
        self.assertEqual(rows[0]['outcome'], 'CHECKPOINT_OBSERVATION_UNKNOWN')
        self.assertEqual(rows[1]['submission_state'], 'NOT_OFFERED')
        self.assertIsNone(rows[1]['admitted'])
        self.assertIsNone(rows[1]['checkpoint_height'])
        safe = p1.safe_measurement(result)
        self.assertEqual(safe['unoffered'], 14)
        self.assertEqual(p1.safe_attempt(rows[1])['submission_state'], 'NOT_OFFERED')

    def test_future_error_preserves_exception_and_collects_other_scheduled_results(self):
        original = RuntimeError('private exception sentinel')
        error, rows, result, _, settled, pools, _ = self.synthetic_measure(
            count=3, spacing=1, drain=120, future_error=original)
        self.assertIs(error, original)
        self.assertEqual(settled, [1, 2, 3])
        self.assertTrue(pools[0].shutdown_called)
        self.assertEqual(result['attempted'], 3)
        self.assertEqual(result['admitted'], 2)
        self.assertEqual(result['admission_unknown'], 1)
        self.assertEqual(result['submissions_unavailable'], 1)
        self.assertIsNone(rows[0]['admitted'])
        self.assertEqual(rows[0]['submission_state'], 'RESULT_UNAVAILABLE')
        self.assertNotIn(b'private exception sentinel', p1.encode(rows)+p1.encode(result))

    def test_secondary_sampler_and_evidence_failures_preserve_original_deadline(self):
        error, rows, result, _, settled, _, _ = self.synthetic_measure(
            sampler_error=OSError('private sampler sentinel'), final_write_error=OSError('private disk sentinel'))
        self.assertEqual(str(error), 'OFFERING_DEADLINE')
        self.assertEqual(settled, [1])
        self.assertEqual(len(rows), 15)
        self.assertEqual(result['evidence_secondary_errors'], 2)
        self.assertFalse(result['resource_sampling_shutdown_complete'])
        self.assertIsNone(result['resource_sampling_finished_ns'])
        self.assertIsNotNone(result['resource_sampling_shutdown_attempt_finished_ns'])
        self.assertNotIn(b'private', p1.encode(result))

    def test_rpc_failure_retains_census_and_unknowns_without_invented_native_zeros(self):
        original = OSError('private rpc sentinel')
        error, rows, result, census, settled, pools, _ = self.synthetic_measure(rpc_error=original)
        self.assertIs(error, original)
        self.assertEqual(len(rows), 15)
        self.assertEqual(len(census), 15)
        self.assertEqual(result['eligible'], 15)
        self.assertEqual((result['attempted'], result['unoffered']), (0, 15))
        self.assertEqual(settled, [])
        self.assertEqual(pools, [])
        self.assertIsNone(result['native_transactions'])
        self.assertIsNone(result['native_final_height'])
        self.assertFalse(result['native_collection_available'])
        self.assertIsNone(result['rate_checkpointed_per_second'])

    def test_partial_census_is_retained_if_query_iteration_aborts(self):
        original = RuntimeError('private census sentinel')
        error, rows, result, census, _, _, _ = self.synthetic_measure(census_error=original)
        self.assertIs(error, original)
        self.assertEqual(result['planned'], 15)
        self.assertEqual(result['eligible'], 1)
        self.assertEqual(result['initial_unknown'], 14)
        self.assertEqual(len(census), 15)
        self.assertEqual(rows[0]['initial_classification'], 'KNOWN_UNCHECKPOINTED')
        self.assertEqual(rows[1]['initial_classification'], 'UNAVAILABLE')
        self.assertIsNone(result['native_transactions'])

    def test_native_head_observation_survives_subsequent_block_collection_error(self):
        run = types.SimpleNamespace(manifest={'validators':[{'engine_rpc':'synthetic loopback'}]})
        head = {}
        original = OSError('private native block sentinel')
        with patch.object(p1, 'rpc', side_effect=[{'sync_info':{'latest_block_height':'7'}}, original]):
            with self.assertRaises(OSError) as caught:
                p1.native_blocks(run, 5, head)
        self.assertIs(caught.exception, original)
        self.assertEqual(head['native_final_height'], 7)
        self.assertIsInstance(head['native_final_height_observed_ns'], int)
        self.assertNotIn(b'private', p1.encode(head))

    def test_resource_native_and_rate_intervals_have_independent_endpoints_and_head(self):
        error, _, result, _, _, _, _ = self.synthetic_measure(count=2, spacing=1, drain=120)
        self.assertIsNone(error)
        self.assertLessEqual(result['resource_sampling_started_ns'], result['started_ns'])
        self.assertLess(result['finished_ns'], result['resource_sampling_finished_ns'])
        self.assertLess(result['resource_sampling_finished_ns'], result['native_collection_started_ns'])
        self.assertLess(result['native_collection_started_ns'], result['native_collection_finished_ns'])
        self.assertEqual(result['native_final_height'], 5)
        self.assertEqual(result['initial_native_height'], 5)
        self.assertEqual(result['interval_ns'], result['finished_ns']-result['started_ns'])
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertIn('separate', p1.safe_measurement(result)['resource_population'])

    def test_unavailable_submission_is_unknown_admission_not_rejection(self):
        run = types.SimpleNamespace(manifest={'validators':[{'engine_rpc':'synthetic loopback'}]})
        row = dict(sample='measured', tx_id_hex='a'*64, native_bytes=10, file='synthetic.bin')
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); (directory/row['file']).write_bytes(b'public synthetic')
            with patch.object(p1, 'rpc', side_effect=OSError('private failure sentinel')):
                result = p1.submit(run, row, directory, 1)
        self.assertIsNone(result['admitted'])
        self.assertIsNone(result['code'])
        self.assertEqual(result['failure_code'], 'NATIVE_SUBMISSION_UNAVAILABLE')

    def test_smoke_abci_probe_two_connections_pipeline_distinct_echo_and_flush(self):
        expected = [b'\x09\x12\x07\x0a\x05first\x0a\x12\x08\x0a\x06second\x02\x1a\x00\x09\x12\x07\x0a\x05after',
                    b'\x09\x12\x07\x0a\x05other\x09\x12\x07\x0a\x05third\x02\x1a\x00\x09\x12\x07\x0a\x05final']
        streams = []
        class Stream:
            def __init__(self, data):
                self.data = data; self.sent = None; self.closed = False
            def settimeout(self, timeout):
                self.timeout = timeout
            def sendall(self, data):
                self.sent = data
            def recv(self, maximum):
                assert len(streams) == 2 and all(s.sent for s in streams)
                size = min(maximum, 2)
                data, self.data = self.data[:size], self.data[size:]
                return data
            def close(self):
                self.closed = True
        def connect(address, timeout):
            self.assertEqual(address, ('127.0.0.1', 12345))
            self.assertGreater(timeout, 0)
            stream = Stream(expected[len(streams)]); streams.append(stream)
            return stream
        run = types.SimpleNamespace(manifest={'validators':[{'abci_address':'127.0.0.1:12345'}]})
        result = {}
        with patch.object(p1.socket, 'create_connection', side_effect=connect):
            p1.abci_socket_probe(run, result)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual((result['verified_frames'], result['echo_frames'], result['flush_frames']), (8, 6, 2))
        self.assertEqual(result['closed_connections'], 2)
        self.assertTrue(all(s.closed for s in streams))
        self.assertIn(b'first', streams[0].sent)
        self.assertIn(b'second', streams[0].sent)
        self.assertNotIn(b'first', streams[1].sent)
        self.assertNotIn(b'first', p1.encode(p1.safe_abci_probe({**result, 'private':'first'})))

    def test_smoke_abci_probe_rejects_reordered_echo_and_closes_both_sockets(self):
        first = Mock(); second = Mock()
        first.recv.return_value = b'\x09\x12\x07\x0a\x05third'
        run = types.SimpleNamespace(manifest={'validators':[{'abci_address':'127.0.0.1:12345'}]})
        result = {}
        with patch.object(p1.socket, 'create_connection', side_effect=[first, second]):
            with self.assertRaisesRegex(p1.Refused, '^ABCI_PROBE_FIFO_RESPONSE$'):
                p1.abci_socket_probe(run, result)
        first.close.assert_called_once(); second.close.assert_called_once()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['verified_frames'], 0)
        self.assertEqual(result['closed_connections'], 2)

    def test_smoke_abci_probe_connect_failure_closes_already_open_connection(self):
        first = Mock(); result = {}
        original = OSError('private socket failure sentinel')
        run = types.SimpleNamespace(manifest={'validators':[{'abci_address':'127.0.0.1:12345'}]})
        with patch.object(p1.socket, 'create_connection', side_effect=[first, original]):
            with self.assertRaises(OSError) as caught:
                p1.abci_socket_probe(run, result)
        self.assertIs(caught.exception, original)
        first.close.assert_called_once()
        self.assertEqual(result['opened_connections'], 1)
        self.assertEqual(result['closed_connections'], 1)
        self.assertNotIn(b'private', p1.encode(result))

    def synthetic_fault(self, phase, exit_code=None, occurrences=1, start_error=None, stop_error=None, term_timeout=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); evidence = root/'evidence'; evidence.mkdir(mode=0o700)
            image = root/'bin/p1-fault-node'; image.parent.mkdir(); image.write_bytes(b'public synthetic test image')
            target = dict(operator_id='slot0', node_config='validators/slot0/node.json',
                api_address='synthetic loopback', engine_rpc='synthetic loopback')
            other = dict(operator_id='slot1', node_config='validators/slot1/node.json')
            normal_launch = Mock(side_effect=lambda operator, kind:['normal-'+kind, operator['operator_id']])
            run = types.SimpleNamespace(path=root, manifest={'validators':[target, other]}, launch_arguments=normal_launch,
                stop=Mock(return_value={'status':'STOPPED'}), verify=Mock(return_value={'height':3}))
            if stop_error:
                run.stop.side_effect = [{'status':'STOPPED'}, stop_error]
            expected_code = 86 if phase == 'stage' else 87
            child = Mock(pid=123); child.poll.return_value = expected_code if exit_code is None else exit_code
            child.wait.return_value = child.poll.return_value
            if start_error:
                child.poll.side_effect = [None, 0]
                child.wait.side_effect = [p1.subprocess.TimeoutExpired('owned test child', 5), 0] if term_timeout else [0]
            event = dict(phase='AFTER_DURABLE_STAGE' if phase == 'stage' else 'AFTER_DURABLE_COMMIT_BEFORE_REPLY',
                height=2, state_hash='a'*64, entry_count=1, committed_height=1,
                committed_state_hash='b'*64, crash=True, exit_code=expected_code)
            if phase == 'commit':
                event.update(staged_height=2, staged_state_hash='a'*64)
            calls = []
            def popen(argv, **kwargs):
                calls.append((argv, kwargs))
                Path(kwargs['env']['CEC_P1_NATIVE_FAULT_EVENTS']).write_bytes(p1.encode(event))
                return child
            def start():
                argv = run.launch_arguments(target, 'node')
                other_argv = run.launch_arguments(other, 'node')
                self.assertEqual(other_argv, ['normal-node','slot1'])
                engine_argv = run.launch_arguments(target, 'engine')
                self.assertEqual(engine_argv, ['normal-engine','slot0'])
                if argv[0] == str(image):
                    p1.subprocess.Popen(argv, env={'RAYON_NUM_THREADS':'1'}, start_new_session=True)
                    if start_error:
                        raise start_error
                return {'ready':True}
            run.start = Mock(side_effect=start)
            def request(_address, body, **_):
                height = body['height']
                return dict(height=height, replay={'state_hash_hex':('b' if height == 1 else 'a')*64})
            lab = types.SimpleNamespace(subprocess=p1.subprocess, request=request)
            row = dict(tx_id_hex='c'*64, sha256='d'*64)
            summary = dict(image_sha256=p1.sha(image)); error = None
            with patch.object(p1.subprocess, 'Popen', side_effect=popen) as original_popen,                     patch.object(p1, 'initial_census', return_value={row['tx_id_hex']:{'initial_classification':'KNOWN_UNCHECKPOINTED'}}),                     patch.object(p1, 'submit', return_value={'admitted':True}),                     patch.object(p1, 'checkpointed', return_value={row['tx_id_hex']:2}),                     patch.object(p1, 'native_entry_occurrences', return_value=occurrences), \
                    patch.object(p1.os, 'killpg') as kill:
                try:
                    p1.fault_phase(lab, run, image, row, root, evidence, phase, summary)
                except Exception as caught:
                    error = caught
                self.assertIs(run.launch_arguments, normal_launch)
                self.assertIs(p1.subprocess.Popen, original_popen)
                run.mock_kill_calls = kill.call_args_list
            return error, summary, calls, child, run

    def test_smoke_faults_use_only_slot0_and_restore_original_launch_and_state(self):
        for phase in ('stage','commit'):
            error, summary, calls, child, run = self.synthetic_fault(phase)
            self.assertIsNone(error)
            self.assertEqual(summary['status'], 'PASS')
            self.assertEqual(summary['fault_events'], 1)
            self.assertEqual(summary['native_occurrences'], 1)
            self.assertEqual(summary['checkpoint_height'], 2)
            self.assertEqual(run.start.call_count, 2)
            self.assertEqual(run.stop.call_count, 2)
            self.assertEqual(len(calls), 1)
            argv, kwargs = calls[0]
            self.assertEqual(argv[1:], ['--ignored','--exact','p1_native_fault_tests::native_fault_node_entry',
                                      '--nocapture','--test-threads=1'])
            self.assertTrue(kwargs['start_new_session'])
            self.assertEqual(kwargs['env']['RAYON_NUM_THREADS'], '1')
            self.assertEqual(kwargs['env']['CEC_P1_NATIVE_FAULT_PHASE'], phase)
            self.assertEqual(kwargs['env']['CEC_P1_NATIVE_FAULT_ENTRY_SHA256'], 'd'*64)
            self.assertTrue(kwargs['env']['CEC_P1_NATIVE_FAULT_CONFIG'].endswith('/validators/slot0/node.json'))
            self.assertTrue(child.wait.called)
            self.assertNotIn(b'node.json', p1.encode(p1.safe_fault_phase(summary)))
            self.assertNotIn(('d'*64).encode(), p1.encode(p1.safe_fault_phase(summary)))

    def test_wrong_fault_exit_stops_and_reaps_without_recovery_or_reset(self):
        error, summary, _, child, run = self.synthetic_fault('stage', exit_code=88)
        self.assertEqual(str(error), 'FAULT_EXIT_CODE')
        self.assertEqual(summary['status'], 'FAIL')
        self.assertEqual(summary['observed_exit_code'], 88)
        self.assertEqual(summary['fault_events'], 0)
        self.assertEqual(run.stop.call_count, 2)
        self.assertEqual(run.start.call_count, 1)
        self.assertTrue(child.wait.called)
        run.verify.assert_not_called()

    def test_fault_launch_record_failure_independently_terminates_unrecorded_child(self):
        original = OSError('private process-record failure sentinel')
        error, summary, _, child, run = self.synthetic_fault('stage', start_error=original)
        self.assertIs(error, original)
        self.assertEqual(run.stop.call_count, 2)
        self.assertEqual(run.mock_kill_calls, [unittest.mock.call(123, p1.signal.SIGTERM)])
        child.wait.assert_called_once_with(timeout=5)
        self.assertEqual(summary['tracked_fault_survivors'], 0)
        self.assertEqual(summary['status'], 'FAIL')

    def test_tracked_unrecorded_python_child_is_terminated_and_reaped(self):
        # Harmless owned OS child; no node, engine, signing or network execution.
        child = p1.subprocess.Popen([p1.sys.executable, '-c', 'import time; time.sleep(30)'],
            stdin=p1.subprocess.DEVNULL, stdout=p1.subprocess.DEVNULL, stderr=p1.subprocess.DEVNULL,
            start_new_session=True)
        try:
            self.assertIsNone(child.poll())
            p1.settle_fault_child(child)
            self.assertEqual(child.returncode, -p1.signal.SIGTERM)
            self.assertEqual(child.wait(timeout=1), -p1.signal.SIGTERM)
        finally:
            if child.poll() is None:
                child.kill(); child.wait(timeout=5)

    def test_fault_stop_failure_still_kills_and_reaps_unrecorded_child_preserving_start_error(self):
        original = OSError('private process-record failure sentinel')
        error, summary, _, child, run = self.synthetic_fault('commit', start_error=original,
            stop_error=RuntimeError('private stop failure sentinel'), term_timeout=True)
        self.assertIs(error, original)
        self.assertEqual(run.mock_kill_calls, [unittest.mock.call(123, p1.signal.SIGTERM),
                                             unittest.mock.call(123, p1.signal.SIGKILL)])
        self.assertEqual(child.wait.call_args_list, [unittest.mock.call(timeout=5), unittest.mock.call(timeout=5)])
        self.assertTrue(summary['cleanup_failed'])
        self.assertEqual(summary['tracked_fault_survivors'], 0)
        self.assertNotIn(b'private', p1.encode(p1.safe_fault_phase(summary)))

    def test_fault_recovery_duplicate_entry_remains_failure_with_actual_count(self):
        error, summary, _, _, _ = self.synthetic_fault('commit', occurrences=2)
        self.assertEqual(str(error), 'FAULT_RECOVERY_DUPLICATE_ENTRY')
        self.assertEqual(summary['status'], 'FAIL')
        self.assertEqual(summary['native_occurrences'], 2)
        self.assertEqual(p1.safe_fault_phase(summary)['native_occurrences'], 2)

    def test_fault_event_rejects_hash_height_phase_and_extra_private_fields(self):
        base = dict(phase='AFTER_DURABLE_STAGE', height=2, state_hash='a'*64, entry_count=1,
                    committed_height=1, committed_state_hash='b'*64, crash=True, exit_code=86)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'event.jsonl'
            for update in ({'committed_height':2}, {'state_hash':'unsafe'}, {'phase':'commit'}, {'private':'sentinel'}):
                path.write_bytes(p1.encode({**base, **update}))
                with self.assertRaises(p1.Refused):
                    p1.fault_event(path, 'stage')

    def test_native_entry_occurrences_counts_actual_receipt_bytes_across_blocks(self):
        entry = b'public synthetic receipt'; other = b'other public entry'
        run = types.SimpleNamespace(manifest={'validators':[{'engine_rpc':'synthetic loopback'}]})
        row = dict(sha256=p1.hashlib.sha256(entry).hexdigest())
        responses = [{'block':{'data':{'txs':[p1.base64.b64encode(value).decode() for value in entries]}}}
                     for entries in ([other],[entry],[])]
        with patch.object(p1, 'rpc', side_effect=responses):
            self.assertEqual(p1.native_entry_occurrences(run, row, 3), 1)
        with self.assertRaises(p1.Refused):
            p1.native_entry_occurrences(run, row, 65)

    def test_initial_status_allowlist_rejects_wrong_identity_and_bad_checkpoint_shape(self):
        tx = 'a'*64
        run = types.SimpleNamespace(manifest={'validators':[{'api_address':'synthetic loopback'}]})
        for reply in [dict(tx_id_hex='b'*64, status='PENDING_UNKNOWN', checkpoint_height=None),
                      dict(tx_id_hex=tx, status='CHECKPOINTED', checkpoint_height=None),
                      dict(tx_id_hex=tx, status='PRIVATE_UNRESTRICTED_STATUS', checkpoint_height=4)]:
            lab = types.SimpleNamespace(request=lambda *_args, **_kwargs:reply, LabError=RuntimeError)
            census = p1.initial_census(lab, run, [tx], p1.time.monotonic_ns()+1_000_000_000)
            self.assertEqual(census[tx]['initial_classification'], 'UNAVAILABLE')
            self.assertIsNone(census[tx]['initial_api_status'])

    def test_proc_accounting_excludes_waited_child_totals(self):
        value = p1.proc_sample(os.getpid())
        self.assertIsNotNone(value)
        self.assertIn('user_ticks', value)
        self.assertNotIn('waited_child_user_ticks', value)
        self.assertNotIn('waited_child_system_ticks', value)


class RecheckProbeTests(unittest.TestCase):
    def cli(self, kind='measured', enabled=True, worker=False):
        args = ['cec-p1-native.py','run','--repository',str(ROOT),'--artifact-build','a'*64,
            '--auxiliary-build','b'*64,'--run-dir',str(ROOT/'.local/synthetic-probe'),
            '--engine-guard-candidate','synthetic-public-guard','--arm','candidate','--kind',kind]
        if enabled:
            args.append('--post-measurement-recheck-probe')
        if worker:
            args.append('--worker')
        return args

    def test_cli_flag_default_false_and_worker_propagation(self):
        for enabled in (False,True):
            with patch.object(p1.sys,'argv',self.cli(enabled=enabled,worker=True)), patch.object(p1,'worker',return_value=0) as worker:
                self.assertEqual(p1.main(),0)
                self.assertIs(worker.call_args.args[0].post_measurement_recheck_probe,enabled)
        process = Mock(); process.wait.return_value = 0; process.poll.return_value = 0
        with patch.object(p1.sys,'argv',self.cli()), patch.object(p1,'preflight'), \
                patch.object(p1.subprocess,'Popen',return_value=process) as popen:
            self.assertEqual(p1.main(),0)
        argv = popen.call_args.args[0]
        self.assertEqual(argv.count('--post-measurement-recheck-probe'),1)
        self.assertEqual(argv[-1],'--worker')
        self.assertTrue(popen.call_args.kwargs['start_new_session'])

    def test_smoke_probe_flag_rejected_before_preflight_or_worker(self):
        with patch.object(p1.sys,'argv',self.cli(kind='smoke',worker=True)), patch.object(p1,'preflight') as preflight, \
                patch.object(p1,'worker') as worker, patch('builtins.print') as output:
            self.assertEqual(p1.main(),1)
        preflight.assert_not_called(); worker.assert_not_called()
        self.assertEqual(json.loads(output.call_args.args[0])['failure_code'],'RECHECK_MEASURED_KIND_REQUIRED')

    def test_measurement_and_resource_functions_remain_exactly_bound(self):
        source = (ROOT/'scripts/cec-p1-native.py').read_text()
        # Prospective NSR capacity and endpoint bindings. Historical P1 binaries
        # and their recorded hashes remain unchanged in the artifact store.
        expected = dict(make_plan='4f304c1fdb2e98cfc52b49db8e11564eba48e6447e79077fa6c4fa4c8a995f96',
            validate_plan='d428a416fa0d19c09146d03bfcd6bde31d65508635b24f3c2d04c093de4ed6e2',
            submit='ee2d285194a8a38a877f5272c8bfb0fbf725b2043a0642394d8d2f3910936827',
            Sampler='44f3fef596b8dedec1b7ac703268c3b2d4c4630be17997a7a3e21ef13c1be28a',
            measure='b3f1ac9dba12008bf354e52635f9428cb5ea17fe35c9cd8721afc17c63f5daf5')
        nodes = {n.name:n for n in ast.parse(source).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
        self.assertEqual({name:p1.hashlib.sha256(ast.get_source_segment(source,nodes[name]).encode()).hexdigest()
            for name in expected},expected)
        worker = ast.get_source_segment(source,nodes['worker'])
        self.assertLess(worker.index('= measure('),worker.index('= verify_after_measurement('))
        self.assertLess(worker.index('= verify_after_measurement('),worker.index('retain_recheck_probe('))

    def test_canonical_v038_request_response_and_parser_rejections(self):
        self.assertEqual(p1.recheck_request(b'abc',False),b'\x07\x42\x05\x0a\x03abc')
        self.assertEqual(p1.recheck_request(b'abc',True),b'\x09\x42\x07\x0a\x03abc\x10\x01')
        self.assertEqual(p1.recheck_response(b'\x4a\x02\x08\x01'),1)
        self.assertEqual(p1.recheck_response(b'\x4a\x00'),0)
        self.assertIsNone(p1.recheck_response(b'\x1a\x00',flush=True))
        for value in (b'\x0a\x00',b'\x4a\x02\x08',b'\x4a\x04\x08\x01\x08\x01',
                      b'\x4a\x03\x08\x81\x00',b'\x4a\x02\x48\x01',b'\x4a\x00\x1a\x00',
                      b'\x4a\x01\x0f',b'\x4a\x02\x0a\x00'):
            with self.assertRaises(p1.Refused):
                p1.recheck_response(value)
        for value in (b'\x1a\x01x',b'\x4a\x00'):
            with self.assertRaises(p1.Refused):
                p1.recheck_response(value,flush=True)
        with self.assertRaises(p1.Refused):
            p1.recheck_request(b'x'*p1.LIMITS['max_frame_bytes'],False)
        for value in (b'\x80\x00',b'\xff'*10+b'\x01',b'\x80'):
            with self.assertRaises(p1.Refused):
                p1.protobuf_uint(value)

    def socket_probe(self, data, recheck=False):
        class Stream:
            def __init__(self):
                self.data=data; self.sent=None; self.closed=False; self.timeouts=[]
            def settimeout(self, timeout):
                self.timeouts.append(timeout)
            def sendall(self, value):
                self.sent=value
            def recv(self, maximum):
                size=min(1,maximum); value,self.data=self.data[:size],self.data[size:]
                return value
            def close(self):
                self.closed=True
        stream=Stream(); run=types.SimpleNamespace(manifest={'validators':[{'abci_address':'127.0.0.1:12345'}]})
        result={};error=None
        with patch.object(p1.socket,'create_connection',return_value=stream) as connect:
            try:
                p1.recheck_socket_exchange(run,b'abc',recheck,result)
            except Exception as caught:
                error=caught
        self.assertEqual(connect.call_args.args[0],('127.0.0.1',12345))
        self.assertTrue(stream.closed)
        self.assertTrue(all(0 < value <= 5 for value in stream.timeouts))
        self.assertEqual(result['closed_connections'],1)
        return error,result,stream

    def test_fragmented_checktx_and_flush_socket_ordering(self):
        error,result,stream=self.socket_probe(b'\x04\x4a\x02\x08\x01\x02\x1a\x00',True)
        self.assertIsNone(error)
        self.assertEqual(stream.sent,p1.recheck_request(b'abc',True)+b'\x02\x12\x00')
        self.assertEqual(result['code'],1)
        self.assertTrue(result['checktx_verified']);self.assertTrue(result['flush_verified'])

    def test_socket_rejects_oversize_noncanonical_truncated_reordered_and_accepted(self):
        for data,code in [(p1.protobuf_varint(65537),'RECHECK_RESPONSE_FRAME_BOUND'),
                          (b'\x80'*5,'RECHECK_RESPONSE_FRAME_BOUND'),
                          (b'\x84\x00','RECHECK_PROTOBUF_VARINT'),
                          (b'\x04\x4a','RECHECK_SOCKET_EOF'),
                          (b'\x02\x1a\x00','RECHECK_RESPONSE_TYPE'),
                          (b'\x02\x4a\x00\x02\x1a\x00','RECHECK_INCLUDED_RECEIPT_ACCEPTED')]:
            error,result,_=self.socket_probe(data)
            self.assertEqual(str(error),code)
            self.assertEqual(result['opened_connections'],1)
        self.assertEqual(result['code'],0)
        self.assertTrue(result['flush_verified'])

    def test_socket_absolute_timeout_and_nonloopback_refusal(self):
        run=types.SimpleNamespace(manifest={'validators':[{'abci_address':'127.0.0.1:12345'}]})
        stream=Mock();result={}
        with patch.object(p1.socket,'create_connection',return_value=stream), \
                patch.object(p1.time,'monotonic_ns',side_effect=[0,1,5_000_000_000]), \
                self.assertRaisesRegex(p1.Refused,'^RECHECK_SOCKET_DEADLINE$'):
            p1.recheck_socket_exchange(run,b'abc',False,result)
        stream.close.assert_called_once();stream.sendall.assert_not_called()
        for address in ('localhost:12345','192.0.2.1:80','127.0.0.1:0'):
            run.manifest['validators'][0]['abci_address']=address
            with patch.object(p1.socket,'create_connection') as connect,self.assertRaises(p1.Refused):
                p1.recheck_socket_exchange(run,b'abc',False,{})
            connect.assert_not_called()

    def test_missing_metrics_remain_unknown_and_stop_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);token=root/'validators/slot0/metrics-token'
            token.parent.mkdir(parents=True);token.write_text('disposable synthetic token')
            run=types.SimpleNamespace(path=root,manifest={'validators':[dict(operator_id='slot0',api_address='synthetic')]})
            lab=types.SimpleNamespace(request=Mock(return_value={'verification':{'proof_checks':0,'hits':3}}))
            result={}
            with self.assertRaisesRegex(p1.Refused,'^RECHECK_METRICS_UNAVAILABLE$'):
                p1.recheck_metrics(lab,run,result)
            self.assertEqual(result['proof_checks'],0);self.assertEqual(result['hits'],3)
            self.assertIsNone(result['authorization_checks']);self.assertIsNone(result['abci_state_rechecks'])
            self.assertNotIn(b'token',p1.encode(result))

    def test_reference_metrics_without_cache_gauges_are_usable_and_unknown(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);token=root/'validators/slot0/metrics-token'
            token.parent.mkdir(parents=True);token.write_text('disposable synthetic token')
            run=types.SimpleNamespace(path=root,manifest={'validators':[dict(operator_id='slot0',api_address='synthetic')]})
            verification={key:0 for key in p1.RECHECK_COUNTERS[3:]}
            verification.update(requests=17,parses=17,state_rechecks=17,proof_checks=17,authorization_checks=51,misses=17)
            lab=types.SimpleNamespace(request=Mock(return_value={'verification':verification,
                'abci':{'calls':{'check_tx_new':{'count':2},'check_tx_recheck':{'count':1}},'state_rechecks':3}}))
            result={};p1.recheck_metrics(lab,run,result)
            self.assertEqual(result['proof_checks'],17);self.assertEqual(result['authorization_checks'],51)
            self.assertEqual(result['check_tx_new'],2);self.assertEqual(result['check_tx_recheck'],1)
            self.assertIsNone(result['cache_items']);self.assertIsNone(result['cache_bytes'])
            self.assertNotIn(b'token',p1.encode(result))

    def test_probe_selects_reference_genesis_and_candidate_shared_callback_verifier(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);token=root/'validators/slot0/metrics-token'
            token.parent.mkdir(parents=True);token.write_text('disposable synthetic token')
            run=types.SimpleNamespace(path=root,manifest={'validators':[dict(operator_id='slot0',api_address='synthetic')]})
            writer={key:7 for key in p1.RECHECK_COUNTERS[3:]};writer.update(cache_items=2,cache_bytes=123)
            genesis={key:17 for key in p1.RECHECK_COUNTERS[3:]}
            base={'verification':writer,'abci':{'calls':{'check_tx_new':{'count':2},'check_tx_recheck':{'count':1}},'state_rechecks':3}}
            for response,source,expected in ((base,'verification',7),({**base,'admission_verification':genesis},'admission_verification',17)):
                lab=types.SimpleNamespace(request=Mock(return_value=response));result={}
                p1.recheck_metrics(lab,run,result)
                self.assertEqual(result['proof_checks'],expected);self.assertEqual(result['state_rechecks'],expected)
                self.assertEqual(result['verifier_source'],source)
                if source=='admission_verification':self.assertIsNone(result['cache_bytes'])
            lab=types.SimpleNamespace(request=Mock(return_value={**base,'admission_verification':None}));result={}
            with self.assertRaisesRegex(p1.Refused,'^RECHECK_METRICS_UNAVAILABLE$'):
                p1.recheck_metrics(lab,run,result)
            self.assertIsNone(result['proof_checks']);self.assertEqual(result['verifier_source'],'admission_verification')

    def synthetic_probe(self, restart=False, proof_misses=False, socket_error=None, verify_error=None):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();corpus_dir=root/'corpus';corpus_dir.mkdir();evidence=root/'evidence';evidence.mkdir()
            corpus={'entries':[]}
            for index in range(2):
                data=b'public synthetic corpus '+bytes([index]);file=f'entry-{index:02}.bin'
                (corpus_dir/file).write_bytes(data)
                corpus['entries'].append(dict(file=file,tx_id_hex=str(index)*64,native_bytes=len(data),sha256=p1.sha(corpus_dir/file)))
            run=types.SimpleNamespace(stop=Mock(return_value={'status':'STOPPED'}),start=Mock(return_value={'ready':not restart}))
            lab=types.SimpleNamespace(LabError=RuntimeError);result=p1.pending_recheck_probe();calls=[]
            counters={key:0 for key in p1.RECHECK_COUNTERS+p1.RECHECK_GAUGES}
            def metrics(_lab,_run,summary):
                summary.update(counters)
            def exchange(_run,receipt,recheck,summary):
                calls.append((receipt[-1],recheck))
                if socket_error:
                    raise socket_error
                summary.update(code=1,checktx_verified=True,flush_verified=True,opened_connections=1,closed_connections=1)
                for key in ('check_tx_recheck' if recheck else 'check_tx_new','abci_state_rechecks','requests','parses','state_rechecks'):
                    counters[key]+=1
                for key in (('proof_checks','authorization_checks','misses') if proof_misses else ('hits',)):
                    counters[key]+=1
            def verify(_lab,_run,summary):
                summary.update(status='FAIL' if verify_error else 'PASS')
                if verify_error:
                    raise verify_error
                return self.verified(height=13)
            error=None
            with patch.object(p1,'recheck_head',return_value={'economic':'public synthetic'}), \
                    patch.object(p1,'recheck_prefix',return_value=[b'public prefix']*9), \
                    patch.object(p1,'checkpointed',return_value={'0'*64:11,'1'*64:12}), \
                    patch.object(p1,'recheck_metrics',side_effect=metrics), \
                    patch.object(p1,'recheck_socket_exchange',side_effect=exchange), \
                    patch.object(p1,'verify_after_measurement',side_effect=verify):
                try:
                    p1.retain_recheck_probe(lab,run,corpus,corpus_dir,evidence,self.verified(),result)
                except Exception as caught:
                    error=caught
            retained=p1.read(evidence/'post-measurement-recheck-probe.json')
            self.assertEqual(retained,result)
            return error,result,calls,run

    def test_full_probe_reuses_state_and_two_distinct_receipts_with_actual_cache_counts(self):
        for proof_misses in (False,True):
            error,result,calls,run=self.synthetic_probe(proof_misses=proof_misses)
            self.assertIsNone(error);self.assertEqual(result['status'],'PASS')
            self.assertEqual(calls,[(0,False),(1,True),(0,False),(1,True)]*2)
            run.stop.assert_called_once_with();run.start.assert_called_once_with()
            self.assertEqual(result['post_restart_height'],13)
            self.assertTrue(result['signed_prefix_unchanged']);self.assertTrue(result['economic_state_unchanged'])
            self.assertEqual(result['post_restart']['requests'][0]['delta']['proof_checks'],int(proof_misses))
            self.assertEqual(result['post_restart']['requests'][0]['delta']['hits'],int(not proof_misses))
            self.assertEqual(result['final_verification']['status'],'PASS')

    def test_restart_failure_retains_warm_pass_and_postrestart_pending(self):
        error,result,calls,run=self.synthetic_probe(restart=True)
        self.assertEqual(str(error),'RECHECK_RESTART_FAILED');self.assertEqual(result['status'],'FAIL')
        self.assertEqual(result['warm']['status'],'PASS');self.assertEqual(result['post_restart']['status'],'PENDING')
        self.assertFalse(result['restart_ready']);self.assertIsNone(result['restart_replay'])
        self.assertEqual(len(calls),4);run.start.assert_called_once()
        self.assertIsInstance(result['phase_finished_ns'],int)

    def test_socket_and_strict_replay_failure_evidence_retained_without_private_text(self):
        original=OSError('private socket sentinel')
        error,result,calls,run=self.synthetic_probe(socket_error=original)
        self.assertIs(error,original);self.assertEqual(result['status'],'FAIL')
        self.assertEqual(result['warm']['status'],'FAIL');run.start.assert_not_called()
        self.assertIsNone(result['warm']['requests'][0]['delta']['proof_checks'])
        self.assertNotIn(b'private',p1.encode(p1.safe_recheck_probe(result)))
        original=RuntimeError('private strict replay sentinel')
        error,result,_,_=self.synthetic_probe(verify_error=original)
        self.assertIs(error,original);self.assertEqual(result['restart_verification']['status'],'FAIL')
        self.assertEqual(result['post_restart']['status'],'PENDING')

    def test_retention_write_failure_preserves_primary_probe_error(self):
        result=p1.pending_recheck_probe();original=OSError('private probe sentinel')
        with patch.object(p1,'post_measurement_recheck_probe',side_effect=original), \
                patch.object(p1,'write',side_effect=OSError('private disk sentinel')),self.assertRaises(OSError) as caught:
            p1.retain_recheck_probe(None,None,None,None,Path('/synthetic'),None,result)
        self.assertIs(caught.exception,original)

    def test_pending_failed_exports_allowlist_scope_and_unknowns(self):
        pending=p1.pending_recheck_probe();pending['private']='private sentinel'
        safe=p1.safe_recheck_probe(pending)
        self.assertEqual(safe['status'],'PENDING');self.assertIsNone(safe['restart_ready'])
        self.assertIn('externally dispatched',safe['scope']);self.assertFalse(safe['engine_originated'])
        self.assertIn('outside measurement/resource',safe['scope'])
        self.assertNotIn(b'private',p1.encode(safe))
        raw=dict(schema='cec-p1-native-result-v1',status='FAIL',arm='candidate',kind='measured',
            artifact_build='a'*64,auxiliary_build='b'*64,supervisor_sha256='c'*64,source_head=None,
            host_preflight={'memory_bytes':{}},resources=p1.RESOURCES,limits=p1.LIMITS,
            post_measurement_recheck_probe=pending)
        self.assertEqual(p1.safe_result(raw)['post_measurement_recheck_probe']['status'],'PENDING')
        with self.assertRaises(p1.Refused):
            p1.safe_recheck_probe({**pending,'status':'PRIVATE_STATUS'})

    def verified(self, height=12):
        return dict(status='PASS',height=height,validators=9,verified=dict(state_hash_hex='a'*64,
            root_hex='b'*64,tree_size=32,spent_count=16,issued_atomic='1000',burned_atomic='15'))

    def test_head_allows_only_bounded_empty_extensions_and_same_economic_content(self):
        verified=self.verified();status=HarnessTests.readiness_status()
        for node in status['nodes']:
            node['health'].update(height=13,state_hash_hex='c'*64)
        run=types.SimpleNamespace(status=lambda:status,manifest={'validators':[dict(api_address='synthetic') for _ in range(9)]})
        block=dict(result={'block':{'header':{'height':'13'},'data':{'txs':None}}})
        reply=dict(height=13,replay={'root_hex':'b'*64,'tree_size':32},block_json_b64=p1.base64.b64encode(p1.encode(block)).decode())
        lab=types.SimpleNamespace(request=Mock(return_value=reply))
        identity=p1.recheck_head(lab,run,verified)
        self.assertEqual(identity,dict(root_hex='b'*64,tree_size=32,spent_count=16,issued_atomic='1000',burned_atomic='15'))
        self.assertEqual(lab.request.call_count,9)
        for update,code in [({'replay':{'root_hex':'d'*64,'tree_size':32}},'RECHECK_APPLICATION_STATE_CHANGED'),
                            ({'block_json_b64':p1.base64.b64encode(p1.encode(dict(result={'block':{'header':{'height':'13'},'data':{'txs':['public tx']}}}))).decode()},'RECHECK_NONEMPTY_EXTENSION')]:
            lab.request.return_value={**reply,**update}
            with self.assertRaisesRegex(p1.Refused,'^'+code+'$'):
                p1.recheck_head(lab,run,verified)
        for height,halted in ((11,False),(45,False),(13,True)):
            status['nodes'][0]['health'].update(height=height,signing_halted=halted)
            with self.assertRaisesRegex(p1.Refused,'^RECHECK_COMMITTED_STATE_OR_HALT$'):
                p1.recheck_head(lab,run,verified)

    def test_prefix_binds_successful_retained_replay_files_and_allows_proof_witness_variation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();evidence=root/'evidence'/'verified';evidence.mkdir(parents=True,mode=0o700)
            nodes=[dict(operator_id=f'slot{i}') for i in range(9)]
            verified=dict(status='PASS',height=1,validators=9,evidence='evidence/verified',commands=[])
            block=dict(result={'block_id':{'hash':'c'*64},'block':{'header':{'height':'1'},'data':{'txs':None}}})
            commit=dict(result={'signed_header':{'commit':{'height':'1','round':0,'block_id':{'hash':'c'*64},'signatures':['public signature']}}})
            for node in nodes:
                directory=evidence/node['operator_id'];directory.mkdir(mode=0o700)
                (directory/'block-1.json').write_bytes(p1.encode(block))
                (directory/'commit-1.json').write_bytes(p1.encode(commit))
                log=evidence/(node['operator_id']+'-observer.log');log.write_bytes(b'public synthetic observer result')
                verified['commands'].append(dict(exit_code=0,log_sha256=p1.sha(log)))
            (evidence/'result.json').write_bytes(p1.encode(verified))
            run=types.SimpleNamespace(path=root,manifest={'validators':nodes});lab=types.SimpleNamespace(request=Mock())
            prefix=p1.recheck_prefix(lab,run,1,verified)
            self.assertEqual(len(prefix),9);lab.request.assert_not_called()
            changed=dict(result={'canonical':True,'signed_header':{'commit':{'height':'1','round':0,'block_id':{'hash':'c'*64},'signatures':['other public signature']}}})
            last=evidence/'slot8';(last/'commit-1.json').write_bytes(p1.encode(changed))
            self.assertEqual(p1.recheck_prefix(lab,run,1,verified),prefix)
            changed_block=dict(result={**block['result'],'block':{**block['result']['block'],'data':{'txs':['changed public tx']}}})
            (last/'block-1.json').write_bytes(p1.encode(changed_block))
            self.assertNotEqual(p1.recheck_prefix(lab,run,1,verified),prefix)
            (last/'block-1.json').write_bytes(p1.encode(block))
            for malformed in ({'result':None},{'result':{'signed_header':[]}},
                              {'result':{'signed_header':{'commit':{'block_id':None}}}}):
                (last/'commit-1.json').write_bytes(p1.encode(malformed))
                with self.assertRaisesRegex(p1.Refused,'^RECHECK_PREFIX_PROOF_SHAPE$'):
                    p1.recheck_prefix(lab,run,1,verified)
            (last/'commit-1.json').write_bytes(p1.encode(commit))
            (evidence/'slot8-observer.log').write_bytes(b'changed public synthetic observer result')
            with self.assertRaisesRegex(p1.Refused,'^RECHECK_REPLAY_LOG_BINDING$'):
                p1.recheck_prefix(lab,run,1,verified)
            for altered in ({**verified,'status':'FAIL'},{**verified,'evidence':'../elsewhere'},
                            {**verified,'height':0}):
                with self.assertRaises(p1.Refused):
                    p1.recheck_prefix(lab,run,1,altered)

    def test_malformed_empty_extension_keeps_fixed_failure_and_unknown_observation(self):
        verified=self.verified();status=HarnessTests.readiness_status()
        for node in status['nodes']:
            node['health'].update(height=13,state_hash_hex='c'*64)
        run=types.SimpleNamespace(status=lambda:status,manifest={'validators':[dict(api_address='synthetic') for _ in range(9)]})
        for malformed in ({'result':None},{'result':{'block':None}},
                          {'result':{'block':{'header':None,'data':{'txs':None}}}}):
            reply=dict(height=13,replay={'root_hex':'b'*64,'tree_size':32},
                       block_json_b64=p1.base64.b64encode(p1.encode(malformed)).decode())
            lab=types.SimpleNamespace(request=Mock(return_value=reply))
            with self.assertRaisesRegex(p1.Refused,'^RECHECK_EMPTY_BLOCK_SHAPE$'):
                p1.recheck_head(lab,run,verified)



if __name__ == '__main__':
    unittest.main()
