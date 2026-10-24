#!/usr/bin/env python3
"""Fresh Ironwood collector outage using the unchanged outage scenario oracle.

No project source, run, child or socket is accessed on import. This is a local
OPS-VERTICAL/partial-collector-availability case, not pre-PC P08 or an A4 gate.
Root supplies a reviewed exact input only after a new two-note initialization.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import types

ROOT = Path(os.environ.get('CEC_LAB_REPOSITORY', str(Path(__file__).absolute().parents[3])))
SUPPORT = ROOT.parent / 'cec-support'
Q = SUPPORT / 'evidence/ironwood-migration/qualification-01'
PREFIX = 'crates/cec-lab/tests/'
SELF = PREFIX + 'ironwood_outage.py'
UTILITY = PREFIX + 'ironwood_native_sync.py'
BASE = PREFIX + 'ironwood_vertical_smoke.py'
SERVICE = PREFIX + 'ironwood_publication_conflict.py'
SOURCE_PINS = {
    UTILITY: '3ea93ac9d6524e13e9c51a719084d27720fd4b3cd3578bcf9a28fc1ca94caabe',
    BASE: '3ee22d2611467d348eace583c47411056ac5899e2eb86fe3ddefc9411690a6c5',
    SERVICE: '4bd047561aff5f94f1965848a4ae492fc37f5398bdb2638f539cce90abc10aef',
    PREFIX + 'cold_backup.py': '8f797eaeed98895c945c2214356028f3811a932a43355b0c7fd6f0c0e4f3ecbf',
    PREFIX + 'native_history_faults.py': 'fe154c72a155595d13bd7331ff58c5b95b442192cf74eb9f6ea37e95feeecd1c',
    PREFIX + 'mode_replay.py': '3b7d0613445fb4f04bd6664da091603153ef875a0fe07a0d606b9eea0076ff2b',
    'scripts/cec-lab': '34c465fd660e4bab2040861c2dc61267f210bfc29de7a3ed48dacca60c9ffe12',
    'scripts/cec-scenarios.py': 'bff97a0e7235a5653427943af59d3997d6ec3da088446a7d42d8e605309c9f06',
    'scripts/cec-ram-only.py': '02e195c7c7c73809277ff6ebbda04a5ac59ef3b06a69301e4788292575f06228',
}
BUILD = {'path': str(Q / 'smoke-build-freeze-02.json'),
         'sha256': '0761f150b55a1459bcc4ef6c14b1200d56ba9784a823129c22fed8174fc7e114'}
PLAN = {
    'schema': 'cec-lab-plan-v0', 'mode': 'cec', 'validator_count': 4,
    'wallets': [{'name': 'alice', 'allocations_atomic': ['50', '50']},
                {'name': 'recipient', 'allocations_atomic': []},
                {'name': 'bob', 'allocations_atomic': []}],
    'fixed_fee_atomic': '1',
    'consensus_limits': {'max_transaction_bytes': 10000, 'max_frame_bytes': 65536,
                         'max_checkpoint_bytes': 65536, 'max_checkpoint_transactions': 16},
    'local': {'checkpoint_interval_ms': 15000, 'proof_workers': 1, 'verification_workers': 1,
              'node_proof_threads': 1, 'collector_workers': 1, 'max_pending': 32,
              'max_per_peer': 4, 'request_timeout_ms': 2000, 'engine_workers': 1},
}
STAGES = (('verified_fresh_genesis', 90), ('initial_native_start', 195),
          ('unchanged_outage_scenario', 300), ('retained_collector_restart', 195),
          ('four_node_convergence', 60), ('four_independent_signed_replays', 120),
          ('normal_owned_stop', 45), ('immutable_identity_and_retained_history', 30))
OUTAGE_CHECKS = (
    'ONE_OUTAGE_WITHIN_F_N4', 'SENDER_EXITED_WITH_RETAINED_PENDING_BYTES',
    'COLLECTOR_LOSS_BEFORE_CHECKPOINT', 'EXACT_OWNED_COLLECTOR_PROCESSES',
    'COLLECTOR_AND_ONE_NATIVE_VALIDATOR_STOPPED',
    'RECEIPT_STILL_PRECHECKPOINT_AFTER_CONFIRMED_COLLECTOR_STOP',
    'RECEIPT_AVAILABLE_AFTER_SENDER_AND_COLLECTOR_EXIT',
    'EXACT_BYTES_RETRY_THROUGH_ANOTHER_COLLECTOR', 'NEW_PAYMENT_ADMITTED_WITH_F_OFFLINE',
    'NEW_QUORUM_RECEIPT_NATIVE_VALIDATION_WITH_F_OFFLINE',
)
ORIGINAL_FAILURES = frozenset((*OUTAGE_CHECKS, 'CHECKPOINT_CLOCK_DID_NOT_ADVANCE',
    'RECEIPT_NOT_REPLICATED_BEFORE_COLLECTOR_LOSS', 'RETAINED_RECEIPT_DID_NOT_CHECKPOINT_AFTER_LOSS',
    'NEW_QUORUM_RECEIPT_WITH_F_OFFLINE_UNAVAILABLE', 'NEW_PAYMENT_DID_NOT_CHECKPOINT_WITH_F_OFFLINE'))
IDENTITY_FIELDS = ('operator', 'kind', 'pid', 'start_ticks', 'boot_id', 'executable', 'argv', 'log')
SCOPE = ('OPS-VERTICAL plus partial collector availability: already replicated full receipt, '
         'exact retry and second payment with f=1 offline, retained-history restart and four signed replays; '
         'not pre-PC P08, a full A4 verdict, a benchmark or a disposition of publication run02')


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def hex_id(value, size=64):
    return type(value) is str and re.fullmatch('[0-9a-f]{' + str(size) + '}', value) is not None


def validate_plan(value):
    # JSON canonical bytes distinguish booleans/floats from integer limits.
    need(json.dumps(value, sort_keys=True, allow_nan=False) == json.dumps(PLAN, sort_keys=True),
         'OUTAGE_EXACT_TWO_NOTE_PLAN')
    return value


def require_run_disk_floor(path, enforcement):
    disk = os.statvfs(path)
    available = disk.f_bavail * disk.f_frsize
    enforcement.validate_disk_floor(available)
    return available


def bootstrap():
    """Load the pinned utility from one bounded stable no-follow source read."""
    path, started = ROOT / UTILITY, time.monotonic()
    parent, fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC), None
    version = lambda m: (m.st_dev, m.st_ino, m.st_size, m.st_mode, m.st_uid,
                         m.st_nlink, m.st_mtime_ns, m.st_ctime_ns)
    try:
        for part in path.parent.parts[1:]:
            need(time.monotonic() - started < 5, 'OUTAGE_BOOTSTRAP_DEADLINE')
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent)
            parent = child
        opened_parent = os.fstat(parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink == 1
             and 0 < before.st_size <= 4 * 1024**2, 'OUTAGE_BOOTSTRAP_FILE')
        raw = bytearray()
        while len(raw) < before.st_size:
            need(time.monotonic() - started < 5, 'OUTAGE_BOOTSTRAP_DEADLINE')
            chunk = os.read(fd, min(65536, before.st_size - len(raw)))
            need(chunk, 'OUTAGE_BOOTSTRAP_CHANGED')
            raw.extend(chunk)
        named_parent = path.parent.stat(follow_symlinks=False)
        need(not os.read(fd, 1) and version(before) == version(os.fstat(fd))
             == version(os.stat(path.name, dir_fd=parent, follow_symlinks=False))
             and (opened_parent.st_dev, opened_parent.st_ino) == (named_parent.st_dev, named_parent.st_ino),
             'OUTAGE_BOOTSTRAP_CHANGED')
        raw = bytes(raw)
        need(hashlib.sha256(raw).hexdigest() == SOURCE_PINS[UTILITY], 'OUTAGE_UTILITY_PIN')
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)
    value = types.ModuleType('ironwood_outage_io')
    value.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    return value, len(raw), started


def validate_input(value, U):
    fields = {'schema', 'run', 'run_id', 'manifest_sha256', 'sentinel_sha256', 'config_hash_hex',
              'profile_identity', 'source_sha256', 'binary_sha256', 'candidate_lock_sha256',
              'plan_sha256', 'evidence_directory', 'unit', 'build_record', 'cpus'}
    need(type(value) is dict and set(value) == fields and value['schema'] == 'cec-ironwood-outage-input-v1',
         'OUTAGE_INPUT_SCHEMA')
    need(hex_id(value['run_id'], 32) and all(hex_id(value[k]) for k in
         ('manifest_sha256', 'sentinel_sha256', 'config_hash_hex', 'plan_sha256')), 'OUTAGE_INPUT_IDENTITIES')
    need(value['profile_identity'] == U.PROFILE and value['candidate_lock_sha256'] == U.CANDIDATE
         and value['build_record'] == BUILD, 'OUTAGE_QUALIFIED_BUILD_PROFILE')
    wanted = {**U.BINARIES, 'driver': SOURCE_PINS['scripts/cec-lab'], 'scenario': SOURCE_PINS['scripts/cec-scenarios.py']}
    need(value['binary_sha256'] == wanted and type(value['source_sha256']) is dict
         and set(value['source_sha256']) == {*SOURCE_PINS, SELF}
         and all(value['source_sha256'][k] == v for k, v in SOURCE_PINS.items())
         and hex_id(value['source_sha256'][SELF]), 'OUTAGE_EXACT_SOURCE_IMAGE_PINS')
    run, output = Path(value['run']), Path(value['evidence_directory'])
    need(run.is_absolute() and '..' not in run.parts and run.parent == ROOT / '.local/runs'
         and re.fullmatch(r'ironwood-n4-cec-outage-[0-9]{2}', run.name)
         and output.parent == run / 'evidence' and re.fullmatch(r'ironwood-outage-[0-9]{2}', output.name),
         'OUTAGE_FRESH_DEDICATED_PATHS')
    need(type(value['unit']) is str and re.fullmatch(r'cec-ironwood-outage-[a-z0-9][a-z0-9-]{0,47}\.service', value['unit']),
         'OUTAGE_DEDICATED_UNIT')
    cpus = value['cpus']
    need(type(cpus) is list and len(cpus) == 12 and all(type(v) is int and 0 <= v < 4096 for v in cpus)
         and cpus == sorted(set(cpus)), 'OUTAGE_CPU_BOUND')
    return value


def owned_match(children, record):
    matches = [(p, r) for p, r in children if all(r.get(k) == record.get(k) for k in IDENTITY_FIELDS)]
    need(len(matches) == 1 and matches[0][1] is record, 'OUTAGE_ONLY_DIRECT_RETAINED_HANDLE')
    return matches[0]


def scenario_class(original, experiment, S):
    class Scenario(original.Scenario):
        def wallet(self, name, command, *options, api_index=0, expected_error=None):
            need(expected_error is None and name in ('alice', 'bob', 'recipient')
                 and command in ('address', 'send', 'receive', 'retry', 'scan', 'status'), 'OUTAGE_WALLET_CALL_SCOPE')
            argv = [self.run.binary('wallet'), command, '--config', str(self.config(name, api_index)), *map(str, options)]
            log = experiment.directory / 'private' / f'wallet-{len(experiment.commands.rows):02}.log'
            started = time.monotonic_ns()
            experiment.command(argv, log, 120, 1)
            value = S.json_file(log, 65536, owner_private=True, check_time=experiment.budget.remaining)
            need(type(value) is dict, 'OUTAGE_WALLET_JSON_OBJECT')
            # Raw native output, addresses, amounts and balances remain private.
            self.event('wallet_command', command=command, duration_ns=time.monotonic_ns() - started)
            return value
    return Scenario


def experiment_class(S, original):
    class Experiment(S.Experiment):
        def __init__(self, *args):
            super().__init__(*args)
            self.stage_rows = [{'name': n, 'status': 'NOT_RUN', 'limit_seconds': t} for n, t in STAGES]
            self.original_processes = self.run.processes
            self.original_terminate = self.run.terminate
            self.run.processes = self.processes
            self.run.terminate = self.terminate
            self.scenario = None
            self.outage_stopping = False
            self.victim_state = None

        def processes(self):
            # Never adopt another launch from a pathname or PID. The unchanged
            # driver sees only the same objects retained with our Popen handles.
            need(self.original_processes() == self.owned.records, 'OUTAGE_PROCESS_LEDGER_CHANGED')
            return self.owned.records

        def spawn(self, operator, kind, records):
            need(records is self.owned.records, 'OUTAGE_OWNED_PROCESS_LIST')
            prior = self.run.latest(records, operator['operator_id'], kind)
            if prior is not None and self.run.check_process(prior):
                process, _ = owned_match(self.owned.children, prior)
                need(process.poll() is None, 'OUTAGE_SURVIVOR_EXITED')
                return prior
            need(len(self.owned.children) < 10, 'OUTAGE_INITIAL_EIGHT_PLUS_TWO_RESTARTS')
            return super().spawn(operator, kind, records)

        def terminate(self, record):
            process, owned = owned_match(self.owned.children, record)
            if self.outage_stopping:
                need(record['operator'] == 'v000' and record['kind'] in ('engine', 'node'), 'OUTAGE_EXACT_COLLECTOR_TARGET')
            self.budget.remaining()
            need(process.poll() is None and self.run.check_process(owned), 'OUTAGE_LIVE_OWNED_TARGET')
            self.original_terminate(owned)  # Existing identity/pidfd/stop bounds.
            owned['exit_code'] = process.wait(timeout=min(2, self.budget.remaining()))
            owned['terminal'] = 'OWNED_CHILD_REAPED'
            self.run.save_processes(self.owned.records)
            need(owned['exit_code'] == 0 and owned.get('termination_signal') == 'SIGTERM'
                 and S.identity_absent(owned), 'OUTAGE_NORMAL_COLLECTOR_STOP')

        def outage(self):
            need(not any((self.run.path / 'evidence').glob('outage-*/result.json')), 'OUTAGE_ORACLE_MUST_NOT_HAVE_RUN')
            with self.run.lock():
                self.scenario = scenario_class(original, self, S)(self.lab, self.run, 'outage')
                self.outage_stopping = True
                try:
                    self.scenario.run_outage()  # Exact pinned original body.
                finally:
                    self.outage_stopping = False
                need(self.scenario.checks == [{'name': n, 'status': 'PASS'} for n in OUTAGE_CHECKS], 'OUTAGE_ALL_ORIGINAL_ASSERTIONS')
                self.scenario.wallet('bob', 'scan', api_index=1)
                bob = self.scenario.wallet('bob', 'status', api_index=1)
                recipient = self.scenario.wallet('recipient', 'status', api_index=2)
                need(int(bob['balances_atomic']['SPENDABLE']) == 30
                     and int(recipient['balances_atomic']['SPENDABLE']) == 13, 'OUTAGE_LOCAL_RECEIVED_VALUES')
                engine = self.run.latest(self.owned.records, 'v000', 'engine')
                self.victim_state = self.run.native_preflight(self.run.manifest['validators'][0])
                need(engine['native_signing_state_after_stop'] == self.victim_state
                     and len(self.owned.children) == 8
                     and sum(p.poll() is None for p, _ in self.owned.children) == 6, 'OUTAGE_RETAINED_STOPPED_HISTORY')
            return {'status': 'PASS', 'original_checks': list(OUTAGE_CHECKS), 'received_values_verified_locally': True,
                    'scope': 'already replicated full receipt; not pre-PC P08'}

        def restart_collector(self):
            need(self.scenario is not None and self.scenario.restart_required and self.victim_state is not None,
                 'OUTAGE_RESTART_ONLY_AFTER_CONFIRMED_STOP')
            status = self.run.start()  # Outside the scenario lease, as required.
            self.scenario.checked('OWNED_VALIDATOR_RESTARTED_FROM_RETAINED_HISTORY', status['ready'])
            self.scenario.event('validator_rejoined')
            need(len(self.owned.children) == 10 and sum(p.poll() is None for p, _ in self.owned.children) == 8,
                 'OUTAGE_EXACT_RESTART_CENSUS')
            engine = self.run.latest(self.owned.records, 'v000', 'engine')
            need(engine['native_signing_state_before'] == self.victim_state, 'OUTAGE_EXACT_RESTART_HISTORY')
            self.health()

    return Experiment


def validate_run(value, run, U):
    m = run.manifest
    need(run.manifest_hash == value['manifest_sha256'] and m['run_id'] == value['run_id']
         and m['sentinel_sha256'] == value['sentinel_sha256'] and m['config_hash_hex'] == value['config_hash_hex']
         and m['mode'] == 'cec' and m['profile_id_hex'] == U.PROFILE['profile_id_hex']
         and m['guarded_engine']['candidate_lock_sha256'] == U.CANDIDATE
         and {k: v['sha256'] for k, v in m['binaries'].items()} == value['binary_sha256'], 'OUTAGE_FROZEN_RUN_CONTEXT')
    need([v['operator_id'] for v in m['validators']] == [f'v{i:03}' for i in range(4)]
         and not m.get('native_peer_proxies') and not m.get('network_namespace')
         and all(type(m['resources'].get(k)) is int and m['resources'][k] == v for k, v in PLAN['local'].items()),
         'OUTAGE_DIRECT_N4_RESOURCE_PLAN')
    need(not run.processes() and not any((run.path / name).exists() or (run.path / name).is_symlink()
         for name in ('LOCAL-APP-TEST.json', 'INIT-FAILED.json', 'NATIVE-SYNC-TEST.json',
                      'PUBLICATION-CONFLICT-TEST.json', 'PUBLICATION-AVAILABILITY-TEST.json', 'OUTAGE-TEST.json')),
         'OUTAGE_NEVER_STARTED_UNMARKED_RUN')


def execute(experiment, generated, initial, S):
    result = {}
    with experiment.stage('verified_fresh_genesis', 90):
        output = experiment.directory / 'private/verified-genesis.log'
        experiment.command([experiment.run.binary('generator'), '__validate', str(experiment.run.path)], output, 90)
        value = S.json_file(output, 65536, owner_private=True, check_time=experiment.budget.remaining)
        need(value.get('status') == 'VALIDATED' and value.get('validators') == 4
             and value.get('config_hash_hex') == experiment.contract['config_hash_hex']
             and value.get('genesis_state_hash_hex') == generated['genesis_state_hash_hex'], 'OUTAGE_GENESIS_VALIDATION')
    with experiment.stage('initial_native_start', 195):
        experiment.start()
    with experiment.stage('unchanged_outage_scenario', 300):
        result['outage'] = experiment.outage()
    with experiment.stage('retained_collector_restart', 195):
        experiment.restart_collector()
    with experiment.stage('four_node_convergence', 60):
        experiment.wait_ready(above=experiment.victim_state['height'])
    with experiment.stage('four_independent_signed_replays', 120):
        result['signed_replay'] = experiment.verify(generated)
    with experiment.stage('normal_owned_stop', 45):
        experiment.stop_owned()
    with experiment.stage('immutable_identity_and_retained_history', 30):
        need(experiment.lab.Run(experiment.run.path).manifest_hash == experiment.contract['manifest_sha256'], 'OUTAGE_IMMUTABLE_RUN')
        need(all(state['key_sha256'] == initial[name]['key_sha256']
                 and state['height'] >= result['signed_replay']['height']
                 and state['private_journal']['bytes'] > initial[name]['private_journal']['bytes']
                 for name, state in experiment.stopped_states.items()), 'OUTAGE_IDENTITY_HISTORY_RETAINED')
        need(experiment.scenario.checks == [{'name': n, 'status': 'PASS'} for n in
             (*OUTAGE_CHECKS, 'OWNED_VALIDATOR_RESTARTED_FROM_RETAINED_HISTORY')], 'OUTAGE_FINAL_ORIGINAL_ASSERTIONS')
    return result


def main():
    need(ROOT.is_absolute() and ROOT == ROOT.resolve(strict=True)
         and Path(__file__).absolute() == ROOT / SELF, 'OUTAGE_EXACT_EXECUTED_SOURCE_PATH')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--input-sha256', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    sys.dont_write_bytecode = True
    os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
    U, bootstrap_bytes, started = bootstrap()
    bootstrap_budget = U.Budget()
    bootstrap_budget.started, bootstrap_budget.work_until = started, started + 535
    bootstrap_budget.phase_until, bootstrap_budget.read_bytes = started + 535, bootstrap_bytes
    S = U.module_from('outage_reviewed_vertical', ROOT / BASE, SOURCE_PINS[BASE], bootstrap_budget)
    budget = S.Budget()
    budget.started, budget.work_until, budget.phase_until = started, started + 535, started + 535
    budget.read_bytes = bootstrap_budget.read_bytes
    signals, images = U.Signals(), U.Images(budget)
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(number, signals)
    signal.setitimer(signal.ITIMER_REAL, budget.remaining())
    experiment = capture = directory = service = ram = value = None
    result = {'schema': 'cec-ironwood-outage-result-v1', 'status': 'FAIL', 'scope': SCOPE,
              'error': None, 'cleanup_errors': [], 'preflight': 'NOT_RUN', 'external_closeout': 'REQUIRED_NOT_RUN',
              'stages': [{'name': n, 'status': 'NOT_RUN', 'limit_seconds': t} for n, t in STAGES]}
    try:
        need(hex_id(args.input_sha256), 'OUTAGE_REVIEWED_INPUT_HASH')
        value = validate_input(U.parse(U.consume(args.input.absolute(), 65536, budget, private=True,
                                               expected=args.input_sha256)[0]), U)
        need(value['source_sha256'][SELF] == hashlib.sha256(U.consume(ROOT / SELF, 4 * 1024**2, budget)[0]).hexdigest(),
             'OUTAGE_EXECUTED_SOURCE_PIN')
        load = lambda name, path: U.module_from(name, ROOT / path, SOURCE_PINS[path], budget)
        sources = {k: U.consume(ROOT / k, 4 * 1024**2, budget, expected=v)[0] for k, v in SOURCE_PINS.items()}
        build = U.public_json(Path(BUILD['path']), BUILD['sha256'], budget)
        need(build['source_commit'] == 'b438dc44cf7774141451b499d3b65281484616aa'
             and build['driver_sha256'] == SOURCE_PINS['scripts/cec-lab'], 'OUTAGE_QUALIFIED_RUNTIME_RECORD')
        for binary, role in (('cec-node', 'node'), ('cec-wallet', 'wallet'), ('cec-lab', 'generator')):
            need(build['binary_files'][binary]['sha256'] == U.BINARIES[role], 'OUTAGE_RUNTIME_RECORD_IMAGE')
        path, proposed = Path(value['run']), Path(value['evidence_directory'])
        os.close(U.open_directory(path, True))
        os.close(U.open_directory(proposed.parent, True))
        need(not proposed.exists() and not proposed.is_symlink(), 'OUTAGE_FRESH_EVIDENCE_DIRECTORY')
        lab = load('outage_reviewed_lab', 'scripts/cec-lab')
        original = load('outage_original_scenario', 'scripts/cec-scenarios.py')
        ownership = load('outage_owned_daemons', PREFIX + 'native_history_faults.py')
        commands = load('outage_owned_helpers', PREFIX + 'mode_replay.py')
        cold = load('outage_private_files', PREFIX + 'cold_backup.py')
        enforcement = load('outage_reviewed_service', SERVICE)
        result['free_disk_bytes_before_launch'] = require_run_disk_floor(path, enforcement)
        ram = load('outage_ram_observation', 'scripts/cec-ram-only.py')
        U.consume(path / 'RUN-SENTINEL.json', 65536, budget, private=True, expected=value['sentinel_sha256'], contents=False)
        U.consume(path / 'manifest.json', 4 * 1024**2, budget, private=True, expected=value['manifest_sha256'], contents=False)
        run = lab.Run(path)
        run.lab = lab
        validate_run(value, run, U)
        raw = U.consume(path / 'input-plan.json', 65536, budget, private=True, expected=value['plan_sha256'])[0]
        validate_plan(U.parse(raw))
        generated = U.parse(U.consume(path / 'generated-public.json', 65536, budget, private=True)[0])
        need(generated['issued_atomic'] == '100' and generated['wallet_names'] == ['alice', 'recipient', 'bob'], 'OUTAGE_GENESIS_CONTEXT')
        with run.lock():
            validate_run(value, run, U)
            initial = {v['operator_id']: run.native_preflight(v) for v in run.manifest['validators']}
            need(all(s['height'] == s['round'] == s['step'] == 0 for s in initial.values()), 'OUTAGE_PRISTINE_NATIVE_HISTORY')
        proposed.mkdir(mode=0o700)
        directory = proposed
        (directory / 'private').mkdir(mode=0o700)
        capture = U.capture_class(commands, cold, directory / 'private', signals, budget, images,
                                  value['unit'], Path(run.binary('generator')))
        lab.subprocess = U.RunFacade(lab.subprocess, capture)
        service = enforcement.service_limits(value, capture, ram, budget)
        for role, expected in U.BINARIES.items():
            images.add(Path(run.binary(role)), expected)
        owned, helpers = U.owned_classes(ownership, commands, signals, budget, images)
        experiment = experiment_class(S, original)(value, run, directory,
            types.SimpleNamespace(OwnedProcesses=owned), types.SimpleNamespace(Commands=helpers), budget)
        result.update(run_id=value['run_id'], manifest_sha256=value['manifest_sha256'], input_sha256=args.input_sha256,
                      profile_identity=value['profile_identity'], source_sha256=value['source_sha256'],
                      binary_sha256=value['binary_sha256'], build_record=BUILD, stages=experiment.stage_rows,
                      service=service, preflight='PASS')
        with run.lock():
            run.require_reference_signing()  # Unchanged genuine compiled query, owned by capture.
            S.write_new(path / 'OUTAGE-TEST.json', U.encoded({'schema': 'cec-ironwood-outage-marker-v1',
                'run_id': value['run_id'], 'manifest_sha256': value['manifest_sha256'], 'input_sha256': args.input_sha256}))
        result.update(execute(experiment, generated, initial, S))
        for relative, expected in value['source_sha256'].items():
            U.consume(ROOT / relative, 4 * 1024**2, budget, expected=expected, contents=False)
        images.final()
        result['status'] = 'PASS'
    except BaseException as error:
        result['error'] = str(error) if str(error) in ORIGINAL_FAILURES else 'OUTAGE_CONTROLLER_OR_STAGE_FAILED'
        if result['preflight'] != 'PASS':
            result['preflight'] = 'FAIL'
    finally:
        signals.cleaning = True
        budget.begin_cleanup()
        for label, action in ([('OUTAGE_HELPER_CLEANUP', experiment.commands.cleanup)] if experiment else []) + \
                             ([('OUTAGE_CAPTURE_CLEANUP', capture.cleanup)] if capture else []):
            try:
                budget.cleanup_remaining()
                action()
            except BaseException:
                result['cleanup_errors'].append(label)
        if experiment:
            try:
                experiment.stop_owned(final=True)
            except BaseException:
                result['cleanup_errors'].append('OUTAGE_NATIVE_CLEANUP')
                try:
                    experiment.emergency_stop()
                except BaseException:
                    result['cleanup_errors'].append('OUTAGE_EMERGENCY_CLEANUP')
            result['processes'] = [S.public_process(r) for _, r in experiment.owned.children]
            result['helpers'] = [S.public_process(r) for _, r in experiment.commands.children]
            result['health_observations'] = experiment.health_rows
        groups = ([] if experiment is None else [experiment.owned.children, experiment.commands.children])
        groups += [] if capture is None else [capture.children]
        try:
            need(all(p.returncode is not None and S.identity_absent(r) for group in groups for p, r in group), 'OUTAGE_OWNED_ABSENCE')
            result['owned_identity_absence'] = 'PASS'
            if service:
                service['ram_only']['after_cleanup'] = ram.zero_swap_snapshot(service['properties']['ControlGroup'])
                service['ram_only']['after_cleanup_status'] = 'PASS'
                cgroup = Path('/sys/fs/cgroup') / service['properties']['ControlGroup'].lstrip('/')
                need(S.read_small_kernel(cgroup / 'cgroup.procs').splitlines() == [str(os.getpid())], 'OUTAGE_CGROUP_DESCENDANTS')
        except BaseException:
            result['owned_identity_absence'] = 'FAIL'
            result['cleanup_errors'].append('OUTAGE_FINAL_OWNERSHIP_OR_SWAP')
        images.close()
        if result['cleanup_errors'] or signals.received:
            result['status'] = 'FAIL'
        if experiment and experiment.scenario:
            try:
                experiment.scenario.finish('PASS' if result['status'] == 'PASS' else 'FAIL', result['error'])
            except BaseException:
                result['status'] = 'FAIL'
                result['cleanup_errors'].append('OUTAGE_SCENARIO_RESULT_PRESERVATION')
        result.update(signals=signals.received, additional_signal_count=signals.coalesced,
                      duration_seconds=time.monotonic() - started, work_bound_seconds=535,
                      cleanup_bound_seconds=50, whole_service_bound_seconds=600)
        if directory:
            try:
                S.write_new(directory / 'result.json', U.encoded(result))
            except BaseException:
                result['status'] = 'FAIL'
                result['cleanup_errors'].append('OUTAGE_RESULT_PRESERVATION')
        print(json.dumps({'schema': result['schema'], 'status': result['status'], 'error': result['error'],
                          'run_id': result.get('run_id'), 'cleanup_errors': result['cleanup_errors'],
                          'result': str(directory / 'result.json') if directory else None,
                          'external_closeout': 'REQUIRED_NOT_RUN'}, sort_keys=True), flush=True)
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        print('{"schema":"cec-ironwood-outage-result-v1","status":"FAIL","error":"OUTAGE_BOOTSTRAP_FAILED"}', flush=True)
        raise SystemExit(1)
