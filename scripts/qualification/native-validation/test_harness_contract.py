#!/usr/bin/env python3
"""Deterministic public W07 evidence path; component coverage only, no native run.

Coverage ledger:
* Actual code: W07Coordinator.after_driver_start, Outage._event/close_measurement/
  restart, validate_w07_generations, w07_post_driver_drain,
  validate_w07_dispatch, validate_w07_recovery_join, stopped collection inputs,
  write_candidate, and W07 closeout validation.
* Inert doubles: peer socket/proc identity, daemon launch/reap, live process census,
  ready-evidence validator, monotonic clock/sleep, and collection/scan/physical
  records supplied by the existing public closeout fixture. No initializer,
  wallet, private evidence, native process, Cargo build, or acceptance claim is involved.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NS = 1_000_000_000
RUN_ID = 'a' * 32
RUN_MANIFEST_SHA = 'b' * 64


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def module(name: str, relative: str):
    return load(name, ROOT / relative)


def encoded(value) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def write_json(path: Path, value, *, mode=0o600) -> Path:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(encoded(value))
    path.chmod(mode)
    return path


SMOKE_FIXTURES = module('harness_contract_smoke_fixtures',
    'scripts/qualification/native-validation/test_smokes.py')
SMOKES = SMOKE_FIXTURES.S
EXPORT_FIXTURES = module('harness_contract_w07_export_fixtures',
    'crates/cec-lab/tests/w07_export_contract.py')
EXPORT = EXPORT_FIXTURES.X
COORDINATOR_FIXTURES = module('harness_contract_w07_coordinator_fixtures',
    'crates/cec-lab/tests/w07_coordinator_contract.py')
OUTAGE = module('harness_contract_w07_outage_producer', 'scripts/cec-benchmark-outage.py')
NATIVE_EXPORT = module('harness_contract_native_export',
    'scripts/qualification/native-validation/export.py')


def persist_outage_events(seed, lifecycle, retained, evidence: Path):
    """Use Outage's event, closure, restart, and fault-file producers on public inputs."""
    run = types.SimpleNamespace(
        path=evidence.parent.parent,
        manifest={'run_id': RUN_ID, 'mode': 'cec',
            'validators': [{'operator_id': f'v{i:03}'} for i in range(4)],
            'resources': {'node_proof_threads': 1, 'engine_workers': 1}},
        native_preflight=lambda _operator: {'height': 18},
        launch_arguments=lambda _operator, kind: ['/public/' + kind],
        save_native_guard=lambda *_args: None,
        save_processes=lambda _records: None)
    row_times = [row['event']['at_ns'] for row in seed['events']]
    row_times[4] += 10_000_000  # Closure follows the last synthetic sample below.
    outage = object.__new__(OUTAGE.Outage)
    outage.S = types.SimpleNamespace(
        DIRECTORY=evidence,
        PLAN={'work_deadline_ns': 800 * NS,
              'clock': {'clock_name': 'CLOCK_MONOTONIC', 'boot_id': 'public-fixture-boot',
                        'time_namespace': 42},
              'input': {'binary_sha256': {'node': 'c' * 64, 'engine_guard': 'd' * 64}}},
        now_ns=lambda: row_times[min(len(outage.events), len(row_times) - 1)],
        deadline_scope=lambda _deadline: contextlib.nullcontext(),
        encoded=encoded,
        sha=sha,
        read=lambda path, _maximum: Path(path).read_bytes(),
        save=lambda name, value: write_json(evidence / name, value),
        start_exec=None)
    outage.run = run
    outage.B = types.SimpleNamespace(NETWORK_CPUS=frozenset(range(8)),
        DRIVER_CPUS=frozenset(range(8, 12)), launch_affinity=lambda *_args, **_kwargs:
            contextlib.nullcontext())
    outage.items = [{'native_record': {}} for _ in range(8)]
    outage.restarted = []
    outage.restart_bindings = []
    outage.net_fds, outage.user_fd = {'v003': 17}, 18
    outage.cleanup = types.SimpleNamespace(authorize_restart=lambda: None)
    outage.accounting = types.SimpleNamespace(tag=lambda *_args: None)
    outage.observe_heads = lambda roles, _deadline: {
        role: {'height': 18, 'app_hash': 'e' * 64} for role in roles}
    outage.events = []
    outage.failed = False
    outage.state = 'INITIAL'
    outage.event_observer = None
    outage.restart_observer = None
    outage.start_ns = seed['measurement_start_ns']
    outage.cutoff_ns = seed['measurement_cutoff_ns']
    outage.continuity = lambda: None
    outage._live = lambda _item: None

    def start_exec(label, _net_fd, _user_fd, argv, _binary_sha, **_kwargs):
        index = len(outage.restarted)
        pid = 900 + index
        return {'child': types.SimpleNamespace(pid=pid, returncode=None),
            'record': {'start_ticks': 9000 + index},
            'stdout': types.SimpleNamespace(name=str(run.path / 'logs' / (label + '.log'))),
            'pidfd': 90 + index, 'native_record': None, 'argv': argv}

    outage.S.start_exec = start_exec

    def save(name, value):
        return write_json(evidence / name, value)

    outage.S.save = save

    # Seeded values come from the existing public exporter fixture; production
    # Outage methods serialize each row to a new file in this connected evidence root.
    for index in range(4):
        event = seed['events'][index]['event']
        extra = {key: value for key, value in event.items()
                 if key not in {'sequence', 'event', 'at_ns', 'run_id', 'mode'}}
        OUTAGE.Outage._event(outage, event['event'], **extra)
    outage.state = 'MEASURING'
    closed = seed['events'][4]['event']
    # Copy the authenticated public reference payloads from the fixture directory.
    # They contain only structural evidence references and no wallet material.
    for name in ('warmup.json', 'census.json', 'terminal_resources.json'):
        source = Path(seed['_fixture_base']) / name
        shutil.copyfile(source, evidence / name)
        (evidence / name).chmod(0o600)
    census_ref = closed['census']
    resources_ref = closed['terminal_resources']
    OUTAGE.Outage.close_measurement(outage, seed['measurement_cutoff_ns'], census_ref, resources_ref)
    OUTAGE.Outage.restart(outage, 800 * NS)

    wrapped = []
    for event in outage.events:
        event_path = evidence / f"w07-fault-event-{event['sequence']:02d}.json"
        wrapped.append({'event': event, 'sha256': sha(event_path.read_bytes())})
    projection = {key: copy.deepcopy(value) for key, value in seed.items()
                  if key not in {'_fixture_base'}}
    projection['events'] = wrapped
    projection['generations'] = copy.deepcopy(seed['generations'])
    write_json(evidence / 'w07-generations.json', projection)
    return outage, projection, lifecycle, retained


def produce_coordinator_dispatch(evidence: Path, cap):
    """Run the actual coordinator producer with the existing inert peer fixture."""
    fixture = COORDINATOR_FIXTURES.CoordinatorTests('runTest')
    fixture.setUp()
    fixture_new_file = fixture.S.new_file
    def owner_only_new_file(path, raw, **kwargs):
        fixture_new_file(path, raw, **kwargs)
        path.chmod(0o600)
    fixture.S.new_file = owner_only_new_file
    fixture.directory = evidence
    fixture.owned.manifest.update(run_id=RUN_ID, mode='cec')
    fixture.leader = types.SimpleNamespace(pid=708, returncode=None, cec_accounting_index=8)
    fixture.process = {'pid': 708, 'start_ticks': 108}
    fixture.ready = {
        'run_id': RUN_ID, 'mode': 'cec',
        'driver': {'pid': 850, 'start_ticks': 300, 'uid': os.geteuid()},
        'concurrent_plan_sha256': 'f' * 64,
        'clock_bridge': {'monotonic_before_ns': 500 * NS,
            'monotonic_after_ns': 500 * NS + 1, 'rust_relative_marker_ns': 0,
            'clock_name': 'CLOCK_MONOTONIC', 'boot_id': 'public-boot',
            'time_namespace_inode': 42},
        'hold_deadline_relative_ns': 100 * NS}
    ready_path = evidence / 'driver/warmup-terminal.json'
    fixture.ready_sha = sha(ready_path.read_bytes())
    fixture.cap.cutoff_ns = 650 * NS
    fixture.S.now_ns = lambda: 501 * NS
    fixture.S.remaining = lambda *_args: 100
    clock = {'clock_name': 'CLOCK_MONOTONIC', 'boot_id': 'public-boot', 'time_namespace': 42}
    fixture.S.clock = lambda: dict(clock)
    fixture.S.PLAN = {'clock': dict(clock)}
    fixture.B.validate_w07_ready = lambda *_args: (fixture.ready, fixture.ready_sha)
    fixture.outage.arm = lambda reference, deadline: (
        fixture.events.append('arm') or
        (fixture.assertEqual(reference, {'path': 'w07-warmup-terminal.json',
                                         'sha256': fixture.ready_sha}) or
         {'start_ns': 500 * NS, 'cutoff_ns': 650 * NS}))
    peer = COORDINATOR_FIXTURES.FakePeer(fixture.events, fixture.ready_sha)
    peer.release = lambda command, remaining: (
        peer.sendall(json.dumps(command).encode() + b'\n'),
        peer.shutdown(COORDINATOR_FIXTURES.M.socket.SHUT_WR),
        {'sent_monotonic_ns': 501 * NS, 'finished_monotonic_ns': 501 * NS})[-1]
    fixture.sock = peer
    fixture.hook.directory = evidence
    fixture.hook.accounting = cap
    fixture.hook.peer = peer
    fixture.hook.authenticate = lambda _peer=None: [
        {'pid': 850, 'start_ticks': 300, 'parent_pid': 708},
        {'pid': 708, 'start_ticks': 108, 'parent_pid': 123}]
    try:
        fixture.start()
        return fixture
    except BaseException:
        fixture.doCleanups()
        raise


def build_connected(root: Path):
    """Make one public evidence root shared by every producer and consumer."""
    run = root / '.local/runs/nv-w07-fixture'
    evidence = run / 'evidence/concurrent-nv-w07-fixture'
    evidence.mkdir(mode=0o700, parents=True)
    (evidence / 'driver').mkdir(mode=0o700)

    export_fixture = EXPORT_FIXTURES.W07ExportContract('runTest')
    export_fixture.setUp()
    try:
        seed, lifecycle, retained = export_fixture.generation_fixture()
        seed['_fixture_base'] = str(export_fixture.base)
        driver_row = next(row for row in lifecycle['direct_children'] if row['role'] == 'driver')
        driver_row.update(terminal_observed_ns=540_502_783_028,
                          wait_finished_ns=540_502_783_029)
        EXPORT.lifecycle_projection(lifecycle)
        for name in ('warmup.json', 'census.json', 'terminal_resources.json'):
            source = export_fixture.base / name
            shutil.copyfile(source, evidence / name)
            (evidence / name).chmod(0o600)
        outage, projection, lifecycle, retained = persist_outage_events(
            seed, lifecycle, retained, evidence)
        export_fixture.base = evidence
        cap = export_fixture.context(projection, lifecycle, retained)
    except BaseException:
        export_fixture.doCleanups()
        raise

    ready = {'run_id': RUN_ID, 'mode': 'cec'}
    ready_path = write_json(evidence / 'driver/warmup-terminal.json', ready)
    coordinator = produce_coordinator_dispatch(evidence, cap)
    ready_sha = SMOKES.file_sha(ready_path)
    release = {'schema': 'cec-w07-driver-release-v1', 'ready_sha256': ready_sha,
        'start_monotonic_ns': cap.start_ns,
        'arrival_end_monotonic_ns': cap.start_ns + 30 * NS,
        'cutoff_monotonic_ns': cap.cutoff_ns,
        'received_monotonic_ns': 501 * NS}
    release_path = write_json(evidence / 'driver/w07-release.json', release)
    trace_doc = {'w07_release': release, 'finished_ns': NS}
    write_json(evidence / 'driver/trace.json', trace_doc)
    write_json(evidence / 'driver/summary.json', {'w07_release': release})
    dispatch_path = evidence / 'w07-dispatch.json'
    dispatch_sha = SMOKES.file_sha(dispatch_path)
    recovery = {'evidence': evidence, 'trace': trace_doc,
        'driver': {'v3': {'w07': {'ready_sha256': ready_sha,
            'release_sha256': SMOKES.file_sha(release_path),
            'dispatch_sha256': dispatch_sha, 'release': release}}},
        'result': {'run_id': RUN_ID, 'mode': 'cec',
            'w07_fault_events': json.loads((evidence / 'fault-events.json').read_bytes())}}
    joined = SMOKES.validate_w07_recovery_join({}, recovery['result'], evidence,
        recovery['trace'], recovery['driver'])
    dispatch_hash = EXPORT.S.validate_w07_dispatch(evidence, coordinator.plan,
        coordinator.ready, release, trace_doc, cap)
    return {'root': root, 'run': run, 'evidence': evidence, 'recovery': recovery,
        'projection': projection, 'lifecycle': lifecycle, 'retained': retained,
        'capability': cap, 'export_fixture': export_fixture, 'coordinator': coordinator,
        'outage': outage, 'smoke_join': joined, 'dispatch_hash': dispatch_hash}


class HarnessContractTests(unittest.TestCase):
    def fresh_root(self):
        base = Path(__file__).resolve().parents[3] / '.local'
        base.mkdir(mode=0o700, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='w07-harness-contract-', dir=base)
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    def register_fixture_cleanup(self, fixture):
        self.addCleanup(fixture['export_fixture'].doCleanups)
        self.addCleanup(fixture['coordinator'].doCleanups)

    def test_connected_public_w07_evidence_reaches_stopped_export_and_closeout(self):
        fixture = build_connected(self.fresh_root())
        self.register_fixture_cleanup(fixture)
        evidence = fixture['evidence']
        recovery = fixture['recovery']
        cap = fixture['capability']
        self.assertEqual(fixture['smoke_join']['measurement_start_ns'], cap.start_ns)
        self.assertEqual(fixture['smoke_join']['measurement_cutoff_ns'], cap.cutoff_ns)
        self.assertEqual(fixture['dispatch_hash'], recovery['driver']['v3']['w07']['dispatch_sha256'])
        self.assertTrue((evidence / 'w07-dispatch.json').is_file())
        self.assertFalse((evidence / 'driver/w07-dispatch.json').exists())

        # The production post-driver loop continues actual continuity/census calls
        # on synthetic clocks until the authenticated cutoff, despite early driver exit.
        cap.measurement_census = lambda _records, _check: {
            'live_records': [{'pid': i, 'start_ticks': 1000 + i,
                'kind': 'node' if i < 3 else 'engine', 'operator': f'v{i:03}'}
                for i in range(6)],
            'terminal_records': [{'pid': 300 + i, 'start_ticks': 2000 + i,
                'kind': kind, 'generation': 0} for i, kind in enumerate(('node', 'engine'))]}
        continuity_calls = []
        hook = types.SimpleNamespace(continuity=lambda: continuity_calls.append('checked'))
        origin_ns, now = 400 * NS, [550 * NS]
        process_samples = []

        def observe(_census, began):
            now[0] += 5_000_000
            row = {'elapsed_ns': began - origin_ns,
                'sample_finished_elapsed_ns': now[0] - origin_ns}
            process_samples.append(row)
            return row

        def advance(seconds):
            now[0] += int(round(seconds * NS))

        closed_at = cap.events[4]['event']['at_ns']
        cutoff_observed = EXPORT.S.w07_post_driver_drain(cap, hook, [], lambda _record: True,
            start_ns=400 * NS, work_deadline_ns=700 * NS,
            observe=observe, cancelled=lambda: None,
            now_ns=lambda: now[0], sleep=advance)
        driver = next(row for row in fixture['lifecycle']['direct_children']
            if row['role'] == 'driver')
        self.assertLess(driver['wait_finished_ns'], cap.cutoff_ns)
        self.assertGreater(origin_ns + process_samples[0]['elapsed_ns'], driver['wait_finished_ns'])
        self.assertGreaterEqual(cutoff_observed, cap.cutoff_ns)
        self.assertGreater(len(process_samples), 100)
        self.assertGreaterEqual(origin_ns + process_samples[-1]['sample_finished_elapsed_ns'], cap.cutoff_ns)
        self.assertLessEqual(origin_ns + process_samples[-1]['sample_finished_elapsed_ns'], closed_at)
        self.assertGreaterEqual(len(continuity_calls), 2 * len(process_samples))
        EXPORT.storage_process_observation_binding(process_samples, driver, origin_ns,
            fixture['lifecycle'], w07=cap)
        self.assertGreaterEqual(closed_at, cap.cutoff_ns)

        before_window = copy.deepcopy(process_samples)
        before_window[0] = {'elapsed_ns': cap.start_ns - origin_ns - 1,
            'sample_finished_elapsed_ns': cap.start_ns - origin_ns - 1}
        with self.assertRaisesRegex(EXPORT.Failure, '^STORAGE_W07_PROCESS_ORIGIN_BINDING$'):
            EXPORT.storage_process_observation_binding(before_window, driver, origin_ns,
                fixture['lifecycle'], w07=cap)
        after_closure = copy.deepcopy(process_samples)
        after_closure[-1]['sample_finished_elapsed_ns'] = closed_at - origin_ns + 1
        with self.assertRaisesRegex(EXPORT.Failure, '^STORAGE_W07_PROCESS_ORIGIN_BINDING$'):
            EXPORT.storage_process_observation_binding(after_closure, driver, origin_ns,
                fixture['lifecycle'], w07=cap)
        short_drain = copy.deepcopy(process_samples)
        short_drain[-1] = {'elapsed_ns': cap.cutoff_ns - origin_ns - 2,
            'sample_finished_elapsed_ns': cap.cutoff_ns - origin_ns - 1}
        with self.assertRaisesRegex(EXPORT.Failure, '^STORAGE_W07_FIXED_CUTOFF$'):
            EXPORT.storage_process_observation_binding(short_drain, driver, origin_ns,
                fixture['lifecycle'], w07=cap)

        # The same post-driver samples remain outside the ordinary driver lifetime.
        with self.assertRaisesRegex(EXPORT.Failure, '^STORAGE_PROCESS_ORIGIN_BINDING$'):
            EXPORT.storage_process_observation_binding(process_samples, driver, origin_ns,
                fixture['lifecycle'])
        ordinary = [{'elapsed_ns': driver['launch_started_ns'] - origin_ns,
            'sample_finished_elapsed_ns': driver['wait_finished_ns'] - origin_ns}]
        EXPORT.storage_process_observation_binding(ordinary, driver, origin_ns,
            fixture['lifecycle'])

        # A real verified generation capability refuses closure after the stopped
        # lifecycle after-snapshot, even when the W07 cutoff itself was observed.
        late_lifecycle = copy.deepcopy(fixture['lifecycle'])
        late_lifecycle['after']['started_ns'] = closed_at - 1
        late_cap = fixture['export_fixture'].context(
            fixture['projection'], late_lifecycle, fixture['retained'])
        with self.assertRaisesRegex(EXPORT.Failure, '^STORAGE_W07_WINDOW_BINDING$'):
            EXPORT.storage_process_observation_binding(process_samples, driver, origin_ns,
                late_lifecycle, w07=late_cap)

        manifest = {'run_id': RUN_ID, 'mode': 'cec'}
        traced = {**recovery['result'], 'manifest_sha256': RUN_MANIFEST_SHA,
            'kind': 'real_wallet'}
        trace = {'run_id': RUN_ID, 'run_manifest_sha256': RUN_MANIFEST_SHA,
            'mode': 'cec', 'kind': 'real_wallet'}
        self.assertTrue(SMOKES.native_run_trace_identity_join(
            traced, manifest, RUN_MANIFEST_SHA, trace))
        self.assertFalse(SMOKES.native_run_trace_identity_join(
            {**traced, 'run_id': 'c' * 32}, manifest, RUN_MANIFEST_SHA, trace))
        self.assertFalse(SMOKES.native_run_trace_identity_join(
            traced, manifest, '0' * 64, trace))

        manifest_path = fixture['root'] / '.local/private-manifest/manifest.json'
        manifest_doc = {'schema': 'cec-lab-manifest-v0', 'run_id': RUN_ID,
            'code_commit': '1' * 40}
        write_json(manifest_path, manifest_doc)
        run = types.SimpleNamespace(path=manifest_path.parent,
            manifest={'run_id': RUN_ID}, manifest_hash=sha(manifest_path.read_bytes()))
        bound, _raw = NATIVE_EXPORT.read_bound_run_manifest(run,
            {'source_commit': '1' * 40})
        self.assertEqual(bound['code_commit'], '1' * 40)
        manifest_doc['code_commit'] = '9' * 40
        write_json(manifest_path, manifest_doc)
        run.manifest_hash = sha(manifest_path.read_bytes())
        with self.assertRaisesRegex(NATIVE_EXPORT.Refused, '^RUN_MANIFEST_IDENTITY$'):
            NATIVE_EXPORT.read_bound_run_manifest(run, {'source_commit': '1' * 40})

        # Persisted stopped-run inputs flow through the actual exporter reader.
        manifest_for_export = {'run_id': RUN_ID, 'mode': 'cec'}
        supervisor = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS',
            'driver_exit_code': 0, 'run_id': RUN_ID, 'manifest_sha256': RUN_MANIFEST_SHA,
            'mode': 'cec', 'cgroup_io_mode': 'unavailable',
            'lifecycle_task_io': {'complete': True}}
        supervisor_path = write_json(evidence / 'result.json', supervisor)
        stopped = {'schema': 'cec-concurrent-closeout-v1', 'status': 'PASS',
            'supervisor_result_status': 'PASS', 'run_id': RUN_ID,
            'result_sha256': sha(supervisor_path.read_bytes()), 'cgroup_io_mode': 'unavailable',
            'lifecycle_accounting_complete': True,
            'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING'}
        stopped_path = write_json(evidence / 'closeout.json', stopped)
        public_run = types.SimpleNamespace(manifest=manifest_for_export,
            manifest_hash=RUN_MANIFEST_SHA)
        export_inputs, _read_supervisor, hashes = EXPORT.collection_inputs(
            public_run, evidence, 'concurrent')
        self.assertEqual(hashes['supervisor_result'], sha(supervisor_path.read_bytes()))
        self.assertEqual(hashes['closeout'], sha(stopped_path.read_bytes()))
        export_inputs.check()

        # Export preparation persists exact W07 projection bytes and a hash table.
        payloads = EXPORT.export_payloads('concurrent', w07=True)
        bundle = {name: encoded({'schema': 'public-w07-export-fixture-v1',
            'run_id': RUN_ID, 'mode': 'cec', 'payload': name}) for name in payloads}
        bundle['w07.json'] = encoded(fixture['projection'])
        bundle['trace.json'] = (evidence / 'driver/trace.json').read_bytes()
        candidate = evidence / 'candidate-summary-connected'
        EXPORT.write_candidate(candidate, bundle)
        table_raw = (candidate / 'files-sha256.json').read_bytes()
        table = EXPORT.H.parse(table_raw)
        self.assertEqual(table['files_sha256']['w07.json'], sha(bundle['w07.json']))
        self.assertEqual((candidate / 'w07.json').read_bytes(), bundle['w07.json'])
        self.assertEqual(set(table['files_sha256']), payloads)

        # The existing closeout fixture adds serialized result, descriptor,
        # privacy, and physical records to this same run and dispatch evidence.
        closeout_fixture = SMOKE_FIXTURES.w07_closeout_fixture(fixture['root'], recovery)
        checker = SMOKE_FIXTURES.SmokeGateTests()
        final = checker.check_closeout(closeout_fixture)
        self.assertEqual(final['state'], 'PASS')
        original_route = copy.deepcopy(closeout_fixture['route'])
        closeout_fixture['route']['source_map_sha256'] = '0' * 64
        with self.assertRaises(SMOKES.Refused):
            checker.check_closeout(closeout_fixture)
        closeout_fixture['route'] = original_route
        network_path = Path(closeout_fixture['functional']['descriptors']['network']['path'])
        original_network = network_path.read_bytes()
        write_json(network_path, {'binaries': {}})
        with self.assertRaisesRegex(SMOKES.Refused, '^PINNED_FILE_HASH$'):
            checker.check_closeout(closeout_fixture)
        network_path.write_bytes(original_network)
        network_path.chmod(0o600)

    def test_recovery_smoke_refuses_missing_truncated_and_wrongly_bound_public_evidence(self):
        fixture = build_connected(self.fresh_root())
        self.register_fixture_cleanup(fixture)
        evidence, recovery = fixture['evidence'], fixture['recovery']
        fault_path = evidence / 'fault-events.json'
        fault_raw = fault_path.read_bytes()
        fault_path.unlink()
        with self.assertRaisesRegex(SMOKES.Refused, '^PINNED_FILE_MISSING$'):
            SMOKES.validate_w07_recovery_join({}, recovery['result'], evidence,
                recovery['trace'], recovery['driver'])
        fault_path.write_bytes(fault_raw)
        fault_path.chmod(0o600)
        generation_path = evidence / 'w07-generations.json'
        generation_raw = generation_path.read_bytes()
        generation_path.write_bytes(b'{"schema":')
        generation_path.chmod(0o600)
        with self.assertRaisesRegex(SMOKES.Refused, '^PINNED_JSON_INVALID$'):
            SMOKES.validate_w07_recovery_join({}, recovery['result'], evidence,
                recovery['trace'], recovery['driver'])
        generation_path.write_bytes(generation_raw)
        generation_path.chmod(0o600)
        wrong_result = {**recovery['result'], 'run_id': 'c' * 32}
        with self.assertRaisesRegex(SMOKES.Refused, '^W07_FAULT_EVENT_RESULT_JOIN$'):
            SMOKES.validate_w07_recovery_join({}, wrong_result, evidence,
                recovery['trace'], recovery['driver'])
        wrong_driver = copy.deepcopy(recovery['driver'])
        wrong_driver['v3']['w07']['dispatch_sha256'] = '0' * 64
        with self.assertRaisesRegex(SMOKES.Refused, '^PINNED_FILE_HASH$'):
            SMOKES.validate_w07_recovery_join({}, recovery['result'], evidence,
                recovery['trace'], wrong_driver)

    def test_stopped_export_rejects_missing_closeout_and_incomplete_process_accounting(self):
        fixture = build_connected(self.fresh_root())
        self.register_fixture_cleanup(fixture)
        evidence = fixture['evidence']
        run = types.SimpleNamespace(manifest={'run_id': RUN_ID, 'mode': 'cec'},
            manifest_hash=RUN_MANIFEST_SHA)
        supervisor = {'schema': 'cec-concurrent-supervisor-v1', 'status': 'PASS',
            'driver_exit_code': 0, 'run_id': RUN_ID, 'manifest_sha256': RUN_MANIFEST_SHA,
            'mode': 'cec', 'cgroup_io_mode': 'unavailable',
            'lifecycle_task_io': {'complete': True}}
        result_path = write_json(evidence / 'result.json', supervisor)
        closeout = {'schema': 'cec-concurrent-closeout-v1', 'status': 'PASS',
            'supervisor_result_status': 'PASS', 'run_id': RUN_ID,
            'result_sha256': sha(result_path.read_bytes()), 'cgroup_io_mode': 'unavailable',
            'lifecycle_accounting_complete': True,
            'resource_accounting_disposition': 'MATCHING_LIFECYCLE_ACCOUNTING'}
        closeout_path = write_json(evidence / 'closeout.json', closeout)
        closeout_raw = closeout_path.read_bytes()
        closeout_path.unlink()
        with self.assertRaisesRegex(EXPORT.Failure, '^EXPORT_INPUT_READ$'):
            EXPORT.collection_inputs(run, evidence, 'concurrent')
        closeout_path.write_bytes(closeout_raw)
        closeout_path.chmod(0o600)
        bad = {**supervisor, 'lifecycle_task_io': {'complete': False}}
        write_json(result_path, bad)
        closeout['result_sha256'] = sha(result_path.read_bytes())
        write_json(closeout_path, closeout)
        with self.assertRaisesRegex(EXPORT.Failure, '^COMPLETE_COLLECTION_REQUIRED$'):
            EXPORT.collection_inputs(run, evidence, 'concurrent')


if __name__ == '__main__':
    unittest.main(verbosity=2)
