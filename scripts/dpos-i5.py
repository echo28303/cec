#!/usr/bin/env python3
"""One isolated R3 I5 native journey; maintained components own money and authority."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import signal
import socket
import subprocess
import threading
import tempfile
import time
import urllib.request
import importlib.machinery
from datetime import datetime
import sys

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/CEC-DPoS/S04-I5/run-r3-01'
CANONICAL_CHECKOUT = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source')
OWNER_DECISION = CHECKOUT / '.local/dpos-i5-r3-owner-decision-01.json'
OWNER_DECISION_SHA256 = 'e885d28da20491e33a53dc98ad61ed9822d30504a52fa233f2401b84289ad876'
REVIEW_GATE = CHECKOUT / '.local/dpos-i5-r3-reviewed.json'
CONSUMED = CHECKOUT / '.local/dpos-i5-r3-fixture-consumed.json'
RUNTIME_ROLES = frozenset(('engine', 'helper', 'engine_guard', 'generator', 'node',
                           'wallet', 'driver', 'artifact_helper'))
WORKER_ROLES = frozenset(('provider', 'archive', 'envelope', 'seal', 'contact',
                          'verifier', 'current_discovery'))
FUNDED_SECONDS = 604800
MAX_JSON = 4 * 1024 * 1024
HEX = re.compile(r'[0-9a-f]{64}')


class Refused(ValueError):
    """Fixed codes only; never print private input values."""


def need(value, code):
    if not value:
        raise Refused(code)


def check_native_fee_disposition(replay, expected_subsidy_atoms, expected_fee_atoms):
    """Check accountant output; callers authenticate replay and subsidy context."""
    maximum = (1 << 128)-1
    need(type(expected_subsidy_atoms) is int and type(expected_fee_atoms) is int
         and 0 <= expected_subsidy_atoms <= maximum
         and 0 <= expected_fee_atoms <= maximum
         and expected_subsidy_atoms+expected_fee_atoms <= maximum//4096,
         'NATIVE_FEE_DISPOSITION_NUMERIC_BOUND')

    def amount(value):
        if type(value) is str:
            need(0 < len(value) <= 39 and value.isascii() and value.isdecimal()
                 and (value == '0' or value[0] != '0'),
                 'NATIVE_FEE_DISPOSITION_NUMERIC_BOUND')
            value = int(value)
        need(type(value) is int and 0 <= value <= maximum,
             'NATIVE_FEE_DISPOSITION_NUMERIC_BOUND')
        return value

    need(type(replay) is dict and type(replay.get('staking')) is dict,
         'NATIVE_FEE_DISPOSITION_ACCOUNTANT_REQUIRED')
    stake = replay['staking']
    need(stake.get('evidence_complete') is True, 'NATIVE_FEE_DISPOSITION_INCOMPLETE_EVIDENCE')
    collected = amount(replay.get('collected_fees_atomic'))
    outstanding = amount(replay.get('outstanding_fee_holdings_atomic'))
    funded = amount(stake.get('funded_rewards_quanta'))
    # crates/cec-ledger/src/state_view.rs credits/consumes the exact block holding;
    # staking/scheduler.rs funds subsidy+fees; staking/codec.rs checks durable totals.
    need(collected == outstanding == 0
         and funded == (expected_subsidy_atoms+expected_fee_atoms)*4096,
         'EXACT_ONCE_FEE_DISPOSITION')
    return {'subsidy_atoms': str(expected_subsidy_atoms), 'fee_atoms': str(expected_fee_atoms),
            'funded_rewards_quanta': str(funded), 'collected_fees_atomic': str(collected),
            'outstanding_fee_holdings_atomic': str(outstanding)}


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def read_json(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(),
         'CANONICAL_INPUT_REQUIRED')
    info = path.stat()
    need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_JSON, 'INPUT_BOUND')
    def pairs(rows):
        value = {}
        for key, item in rows:
            need(key not in value, 'DUPLICATE_JSON_FIELD')
            value[key] = item
        return value
    return json.loads(path.read_bytes(), object_pairs_hook=pairs)


def retained_sha(path, *, allow_empty=False):
    path = Path(path)
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and info.st_uid == os.getuid() and (0 < info.st_size or allow_empty and info.st_size == 0)
         and info.st_size <= MAX_JSON,
         'RETAINED_FILE_REQUIRED')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def windows(scale):
    need(type(scale) is int and scale == 60, 'OWNER_AUTHORIZED_TIME_WINDOWS')
    return dict(trust_seconds=5*scale, evidence_seconds=6*scale, unbonding_seconds=7*scale)


def journey_plan(scale=60):
    """Public prospective R3 parameters; no selected heights, times or settlements."""
    return {
        'schema': 'cec-dpos-i5-journey-plan-v1', 'root': str(ROOT),
        'native': {'validator_count': 1, 'initial_height': 1, 'epoch_blocks': 240,
                   'maximum_height': 4096, 'checkpoint_interval_ms': 2000,
                   'node_readiness_seconds': 300,
                   'loopback_only': True,
                   'topology_scope': 'development; no Byzantine resilience assertion'},
        'staking': {'protocol_minimum': 1_000_000, **windows(scale)},
        'genesis_atoms': {'liquid': 151_000_000_000_000,
                          'operator_self_bond': 3_000_000_000_000,
                          'delegator_bond': 1_000_000_000_000,
                          'locked': 45_000_000_000_000,
                          'issued': 200_000_000_000_000,
                          'future_unissued': 800_000_000_000_000},
        'exit': {'requested_units': '2048000000000001', 'quantum_denominator': 4096,
                 'selection': 'half of initial delegator units plus one ownership quantum'},
        'reward_atoms_per_eligible_block': 4_000_000,
        'onward': {'recipient_atoms': 100, 'fee_atoms': 7},
        'authority': {'descriptor': 'cec-network-dpos-i5-local-v1',
                      'permit': 'cec-dpos-i5-local-network-authorization-v1',
                      'native_time': 'actual finalized block time',
                      'restart': 'same guarded state after committed E reserve',
                      'recovery': 'original saved kit; clean owner; authenticated PNDR and history'},
    }


def artifact_module():
    source = CHECKOUT / 'scripts/cec_artifacts.py'
    spec = importlib.util.spec_from_file_location('dpos_i5_artifacts', source)
    need(spec is not None and spec.loader is not None, 'ARTIFACT_HELPER_REQUIRED')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def owner_decision():
    need(retained_sha(OWNER_DECISION) == OWNER_DECISION_SHA256, 'EXACT_R3_OWNER_DECISION')
    decision = read_json(OWNER_DECISION)
    need(decision.get('schema') == 'cec-dpos-i5-r3-owner-decision-v1'
         and decision.get('fixture_root') == str(ROOT)
         and decision.get('authorized_fresh_fixtures') == 1
         and decision.get('fixture_allowance_consumed') is False
         and decision.get('fresh_fixture_created') is False
         and decision.get('repaired_verifier_from_first_enrollment') is True
         and decision.get('loopback_synthetic_only') is True
         and decision.get('same_profile_quotas_and_native_height_limits') is True
         and decision.get('time_windows_seconds') == {'trust': 300, 'evidence': 360, 'unbonding': 420},
         'R3_OWNER_DECISION_SCOPE')
    return decision


def initialization_plan(profile, plan, identities):
    native = read_json((CHECKOUT/'crates/cec-lab/examples/local-plan.json').resolve())
    native.update(validator_count=1, wallets=['alice', 'bob', 'carol'], nam_owners=identities['owners'],
                  nam_admission_key_hex=identities['admission_key_hex'], pndr_local_authorization=True,
                  dpos_i5={'initial_height': 1, **plan['staking'],
                           'local_profile_hex': profile['dpos_i5_local_profile_hex']})
    native['consensus_limits'].update(max_transaction_bytes=67000, max_frame_bytes=131072,
                                     max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
    native['local'].update(checkpoint_interval_ms=plan['native']['checkpoint_interval_ms'],
                           initializer_proof_threads=2)
    return native


def prospective_configuration(lab, store, runtime, plan):
    # Public structural placeholders exercise the actual compiled plan validator
    # before any owner/admission/signing identity exists. Generation receives
    # independently fresh public identities after the exclusive consumption.
    profile, command, _ = lab.reference_profile_identity(
        store.object(runtime['roles']['generator']['sha256']),
        runtime['roles']['generator']['sha256'])
    identities = {'owners': {name: bytes([index])*32 for index, name in
                            enumerate(('alice', 'bob', 'carol', 'reserve'), 1)},
                  'admission_key_hex': 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'}
    identities['owners'] = {name: raw.hex() for name, raw in identities['owners'].items()}
    template = initialization_plan(profile, plan, identities)
    raw = encoded(template)
    with tempfile.TemporaryDirectory(prefix='cec-dpos-i5-public-plan-') as temporary:
        source = Path(temporary).resolve()/'plan.json'
        put(source, raw)
        normalized, _ = lab.validated_local_plan(
            store.object(runtime['roles']['generator']['sha256']), command['binary_sha256'], source, raw)
    capacity = lab.capacity_report(normalized)
    from cec_resource_policy import load_policy, cpu_envelope, select_threads
    policy = load_policy()
    select_threads(policy, 'initializer_proof_threads', 2)
    envelope = cpu_envelope(policy)
    return profile, {'normalized_template_sha256': hashlib.sha256(encoded(normalized)).hexdigest(),
                     'public_placeholder_owners_only': True, 'capacity': capacity,
                     'resource_config_sha256': policy['config_sha256'],
                     'selected_cpus': envelope['selected_cpus']}


def check_entrypoints(build, roles, exact):
    entrypoints = build.get('provenance', {}).get('entrypoints')
    need(type(entrypoints) is dict and set(entrypoints) == set(roles)
         and all(type(value) is str and re.fullmatch(r'[a-zA-Z0-9_.-]+', value)
                 for value in entrypoints.values())
         and all(entrypoints.get(role) == value for role, value in exact.items()),
         'EXACT_BUILD_ENTRYPOINTS')


def check_provider_entrypoint(path):
    # The correct wrapper refuses no-argument input before opening any service.
    probe = subprocess.run([str(path)], cwd=CHECKOUT, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=30, check=False,
        env={**os.environ, 'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '2'})
    need(probe.returncode == 1 and probe.stdout == b''
         and probe.stderr == b'S17_MAILBOX_DRIVER FAIL 2\n', 'CURRENT_PROVIDER_ENTRYPOINT_PROBE')


def check_fresh_ancestors():
    for path in (CHECKOUT/'.local', CHECKOUT/'.local/CEC-DPoS', ROOT.parent):
        if not os.path.lexists(path):
            need(path != CHECKOUT/'.local', 'CANONICAL_OWNED_LOCAL_ANCESTOR')
            continue
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
             and info.st_uid == os.getuid()
             and (path == CHECKOUT/'.local' or info.st_mode & 0o077 == 0),
             'CANONICAL_OWNED_LOCAL_ANCESTOR')


def preflight(runtime_build, worker_build, engine_guard_candidate, *, scale=60):
    """Prospective public checks only; create no fixture, keys or services."""
    need(CHECKOUT == CANONICAL_CHECKOUT and CHECKOUT.resolve() == CHECKOUT,
         'EXACT_RETAINED_CHECKOUT_REQUIRED')
    plan = journey_plan(scale)
    need(not os.path.lexists(ROOT), 'ONE_FRESH_JOURNEY_ROOT_REQUIRED')
    need(not os.path.lexists(CONSUMED), 'ONE_R3_FIXTURE_ALLOWANCE_ALREADY_CONSUMED')
    check_fresh_ancestors()
    decision = owner_decision()
    need(runtime_build is not None and worker_build is not None and engine_guard_candidate is not None,
         'COMPLETE_JOURNEY_ARTIFACTS_REQUIRED')
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'CLEAN_COMMITTED_SOURCE_REQUIRED')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    need(subprocess.run(['git', 'merge-base', '--is-ancestor', decision['source_baseline'], revision],
                        cwd=CHECKOUT, capture_output=True, check=False).returncode == 0,
         'OWNER_DECISION_SOURCE_ANCESTRY')
    artifacts = artifact_module()
    store = artifacts.Store(create=False)
    need(store.root == Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'),
         'CANONICAL_ARTIFACT_STORE_REQUIRED')
    build_id, runtime = store.select(runtime_build)
    worker_id, workers = store.select(worker_build)
    need(set(runtime['roles']) == RUNTIME_ROLES and set(workers['roles']) == WORKER_ROLES,
         'EXACT_CURRENT_ROLE_SETS')
    need(all(build.get('provenance', {}).get('source_revision') == revision
             and build['provenance'].get('source_dirty') is False
             for build in (runtime, workers)), 'COHERENT_CLEAN_BUILD_SOURCE')
    check_entrypoints(runtime, RUNTIME_ROLES, {'wallet': 'cec-wallet'})
    check_entrypoints(workers, WORKER_ROLES, {'provider': 's17-coordinator',
        'archive': 's17-archive-owner', 'verifier': 'pndr-archive-verifier',
        'envelope': 'pndr-nd1-worker'})
    for role, source in [('driver', CHECKOUT/'scripts/cec-lab'),
                         ('artifact_helper', CHECKOUT/'scripts/cec_artifacts.py')]:
        need(hashlib.sha256(source.read_bytes()).hexdigest() == runtime['roles'][role]['sha256'],
             'MAINTAINED_RUNTIME_BINDING')
    lab = load_lab()
    _, candidate = lab.reference_guard_candidate(engine_guard_candidate, dpos_i5=True)
    need(runtime['roles']['engine_guard']['sha256'] == candidate['binary_sha256'],
         'ARTIFACT_BUILD_GUARD_BINDING')
    profile, configuration = prospective_configuration(lab, store, runtime, plan)
    check_provider_entrypoint(store.object(workers['roles']['provider']['sha256']))
    result = {'schema': 'cec-dpos-i5-r3-preflight-v1', 'status': 'PREFLIGHT_ONLY',
              'runtime_build': build_id, 'worker_build': worker_id, 'source_revision': revision,
              'owner_decision_sha256': OWNER_DECISION_SHA256, 'plan': plan, 'profile': profile,
              'configuration': configuration, 'native_started': False, 'proofs_generated': 0}
    return result, store, runtime, workers, lab


def consume_fixture(preflight):
    gate_sha = retained_sha(REVIEW_GATE)
    gate = read_json(REVIEW_GATE)
    need(gate.get('schema') == 'cec-dpos-i5-r3-reviewed-v1'
         and gate.get('review') == gate.get('focused_checks') == 'PASS'
         and gate.get('source_revision') == preflight['source_revision']
         and gate.get('runtime_build') == preflight['runtime_build']
         and gate.get('worker_build') == preflight['worker_build']
         and gate.get('fixture_root') == str(ROOT)
         and gate.get('owner_decision_sha256') == OWNER_DECISION_SHA256
         and gate.get('controller_sha256') == hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
         and gate.get('normalized_template_sha256') == preflight['configuration']['normalized_template_sha256'],
         'FOCUSED_REVIEW_AND_ARTIFACT_GATE')
    owner_decision()
    need(not os.path.lexists(ROOT), 'ONE_FRESH_JOURNEY_ROOT_REQUIRED')
    check_fresh_ancestors()
    save(CONSUMED, {'schema': 'cec-dpos-i5-r3-fixture-consumed-v1',
                   'source_revision': preflight['source_revision'], 'review_gate_sha256': gate_sha,
                   'owner_decision_sha256': OWNER_DECISION_SHA256,
                   'runtime_build': preflight['runtime_build'], 'worker_build': preflight['worker_build'],
                   'fixture_root': str(ROOT), 'unix_seconds': int(time.time()),
                   'fresh_fixture_allowance_consumed': 1, 'automatic_retry_authorized': False})


def load_lab():
    previous = os.environ.get('CEC_LAB_REPOSITORY')
    os.environ['CEC_LAB_REPOSITORY'] = str(CHECKOUT)
    try:
        loader = importlib.machinery.SourceFileLoader('dpos_i5_lab', str(CHECKOUT/'scripts/cec-lab'))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        sys.modules[loader.name] = module
        loader.exec_module(module)
        return module
    finally:
        if previous is None:
            os.environ.pop('CEC_LAB_REPOSITORY', None)
        else:
            os.environ['CEC_LAB_REPOSITORY'] = previous


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    need(path.resolve() == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, 'PRIVATE_JOURNEY_DIRECTORY')


def put(path, raw):
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, value):
    put(path, encoded(value))


class Capture:
    def __init__(self):
        self.ordinal = 0
        self.processes = []

    def call(self, label, argv, timeout=1800, *, native_ready=None, native_ready_deadline_ns=None):
        parent = child = None
        deadline_ns = None
        launch_env = {**os.environ, 'CEC_LAB_REPOSITORY': str(CHECKOUT),
                      'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '2'}
        for name in ('CEC_DPOS_NATIVE_READY_FD', 'CEC_DPOS_NATIVE_READY_DEADLINE_NS'):
            launch_env.pop(name, None)
        need(native_ready is not None or native_ready_deadline_ns is None,
             'NATIVE_READY_CALLBACK_REQUIRED')
        if native_ready is not None:
            need(callable(native_ready) and timeout == 2400 and len(argv) == 5
                 and [str(value) for value in argv[1:3]] == ['dpos-journey', 'continue-onward'],
                 'ONLY_ORIGINAL_CONTINUATION_NATIVE_HANDOFF')
            now = time.monotonic_ns()
            deadline_ns = now + 1800_000_000_000 if native_ready_deadline_ns is None else native_ready_deadline_ns
            need(type(deadline_ns) is int and 0 < deadline_ns-now <= 1800_000_000_000,
                 'FIXED_NATIVE_READY_PARENT_REQUIRED')
        self.ordinal += 1
        folder = ROOT/'captures'/f'{self.ordinal:03}-{label}'
        private_dir(folder)
        try:
            if native_ready is not None:
                parent, child = socket.socketpair()
                launch_env['CEC_DPOS_NATIVE_READY_FD'] = str(child.fileno())
                launch_env['CEC_DPOS_NATIVE_READY_DEADLINE_NS'] = str(deadline_ns)
            with (folder/'stdout').open('xb') as stdout, (folder/'stderr').open('xb') as stderr:
                for path in (folder/'stdout', folder/'stderr'):
                    path.chmod(0o600)
                try:
                    process = subprocess.Popen([str(x) for x in argv], cwd=CHECKOUT,
                        stdout=stdout, stderr=stderr, start_new_session=True, env=launch_env,
                        pass_fds=() if child is None else (child.fileno(),))
                finally:
                    if child is not None:
                        child.close()
                        child = None
                # Register ownership before any fallible capture-record write.
                self.processes.append((process, stdout, stderr))
                try:
                    save(folder/'process.json', {'pid': process.pid, 'argv': [str(x) for x in argv]})
                    if parent is not None:
                        while True:
                            need(process.poll() is None, 'NATIVE_READY_OWNER_TERMINATED')
                            left = (deadline_ns-time.monotonic_ns())/1_000_000_000
                            need(left > 0, 'FIXED_NATIVE_READY_PARENT_EXPIRED')
                            parent.settimeout(min(.25, left))
                            try:
                                ready = parent.recv(1)
                            except socket.timeout:
                                continue
                            if ready == b'':
                                # Let terminal actor diagnostics finish before
                                # owned cleanup; EOF never activates native.
                                try:
                                    process.wait(timeout=min(2, max(.001, left)))
                                except subprocess.TimeoutExpired:
                                    pass
                            need(ready == b'R', 'NATIVE_READY_HANDOFF_REFUSED')
                            break
                        need(deadline_ns > time.monotonic_ns() and process.poll() is None,
                             'FIXED_NATIVE_READY_PARENT_EXPIRED')
                        native_ready(deadline_ns/1_000_000_000)
                        left = (deadline_ns-time.monotonic_ns())/1_000_000_000
                        need(left > 0 and process.poll() is None, 'FIXED_NATIVE_READY_PARENT_EXPIRED')
                        parent.settimeout(left)
                        parent.sendall(b'G')
                    wait = timeout if deadline_ns is None else max(.001, (deadline_ns-time.monotonic_ns())/1_000_000_000)
                    code = process.wait(timeout=wait)
                except BaseException:
                    if parent is not None:
                        parent.close()  # Refuse before TCP when startup fails.
                        parent = None
                    self.terminate(process, 10)
                    raise
            save(folder/'result.json', {'exit_code': code})
            need(code == 0, 'PHASE_FAILED_SEE_PRIVATE_CAPTURE')
            need((folder/'stdout').stat().st_size <= MAX_JSON, 'PHASE_PUBLIC_RESULT_BOUND')
            return json.loads((folder/'stdout').read_bytes())
        finally:
            if child is not None:
                child.close()
            if parent is not None:
                parent.close()

    def spawn(self, label, argv):
        folder = ROOT/'captures'/label
        private_dir(folder)
        stdout = (folder/'stdout').open('xb'); stderr = (folder/'stderr').open('xb')
        (folder/'stdout').chmod(0o600); (folder/'stderr').chmod(0o600)
        process = subprocess.Popen([str(x) for x in argv], cwd=CHECKOUT,
            stdout=stdout, stderr=stderr, start_new_session=True,
            env={**os.environ, 'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '2'})
        self.processes.append((process, stdout, stderr))
        save(folder/'process.json', {'pid': process.pid, 'argv': [str(x) for x in argv]})
        return process

    @staticmethod
    def terminate(process, timeout):
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=10)

    def stop(self):
        results = []
        failed = False
        for process, stdout, stderr in reversed(self.processes):
            try:
                self.terminate(process, 30)
            except BaseException:
                failed = True
            finally:
                stdout.close(); stderr.close()
            results.append({'pid': process.pid, 'exit_code': process.returncode})
        need(not failed, 'OWNED_CAPTURE_STOP_INCOMPLETE')
        return results


class Journey:
    def __init__(self, capture, lab, run, roles):
        self.capture, self.lab, self.run, self.roles = capture, lab, run, roles
        self.counter = 0
        self.stop_clock = threading.Event()
        self.clock_error = None
        self.clock_thread = None
        self.provider = None
        self.service_origin = None

    def until(self, action, predicate, code, seconds=1800):
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            need(self.clock_error is None, 'REAL_CLOCK_FAILED')
            need(self.provider is None or self.provider.poll() is None, 'OWNED_PROVIDER_STOPPED')
            try:
                value = action()
            except (OSError, self.lab.LabError):
                time.sleep(.25)
                continue
            if predicate(value):
                return value
            time.sleep(.25)
        raise Refused(code)

    def api(self, operation, **data):
        return self.run.public_request(self.run.manifest['validators'][0]['api_address'],
                                       {'operation': operation, **data}, timeout=5)

    def height(self):
        height = self.api('get_health')['height']
        need(type(height) is int and 0 <= height <= 4096, 'FINITE_NATIVE_HEIGHT')
        return height

    def history(self, through):
        need(type(through) is int and 0 < through <= 4096, 'FINITE_AUTHENTICATED_PREFIX')
        for height in range(1, through+1):
            block_path = ROOT/'history'/f'block-{height}.json'
            commit_path = ROOT/'history'/f'commit-{height}.json'
            need(block_path.exists() == commit_path.exists(), 'PARTIAL_RETAINED_NATIVE_PREFIX')
            if block_path.exists():
                continue
            checkpoint = self.api('get_checkpoint', height=height)
            need(type(checkpoint) is self.lab.checkpoints.Checkpoint
                 and checkpoint.height == height, 'CURRENT_NATIVE_CHECKPOINT')
            put(block_path, checkpoint.block); put(commit_path, checkpoint.commit)
            block = json.loads(checkpoint.block)
            if 'result' in block:
                block = block['result']
            header = block['block']['header']
            if header['next_validators_hash'] != header['validators_hash']:
                native = self.run.manifest['validators'][0]['engine_rpc']
                request = urllib.request.Request(f'http://{native}/validators?height={height+1}')
                with self.lab.OPENER.open(request, timeout=10) as response:
                    raw = response.read(1024*1024+1)
                need(0 < len(raw) <= 1024*1024, 'NATIVE_VALIDATOR_CAPTURE_BOUND')
                put(ROOT/'history'/f'validators-{height+1}.json', raw)

    def current(self):
        height = self.height()
        self.history(height)
        return height

    def time_hint(self):
        # A wake-up hint only. The owner's signed replay and closure checks
        # independently authenticate the actual maturity before any release.
        height = self.height()
        checkpoint = self.api('get_checkpoint', height=height)
        block = json.loads(checkpoint.block)
        if 'result' in block:
            block = block['result']
        stamp = block['block']['header']['time']
        return int(datetime.fromisoformat(stamp.replace('Z', '+00:00')).timestamp())

    def phase(self, stage, *, owner=2, restored=False, height=None, request=None, payout=None, output=None, transaction=None, native_ready=None, native_ready_deadline_ns=None):
        self.check_clock()
        need(native_ready is not None or native_ready_deadline_ns is None,
             'NATIVE_READY_CALLBACK_REQUIRED')
        if native_ready is not None:
            # A genuine already captured height avoids starting consensus just
            # to discover a target before the deferred release-time callback.
            need(stage == 'continue-onward' and owner == 2 and restored is True
                 and type(height) is int and 1452 <= height <= 4096,
                 'EXPLICIT_RETAINED_CONTINUATION_HEIGHT_REQUIRED')
        height = self.current() if height is None else height
        self.counter += 1
        path = ROOT/'captures'/f'journey-input-{self.counter:03}.json'
        target = output or ROOT/'captures'/f'journey-output-{self.counter:03}.json'
        save(path, {'height': height, 'owner': owner, 'restored': restored,
                    'request': request, 'payout_nullifier': payout, 'transaction': transaction,
                    'receive': owner == 1 or stage == 'contacts',
                    'envelope_worker': self.roles['envelope']})
        self.capture.call('owner-'+stage, [self.roles['wallet']['path'], 'dpos-journey', stage, path, target],
                          7200 if stage == 'restore' else 2400, native_ready=native_ready,
                          native_ready_deadline_ns=native_ready_deadline_ns)
        result = read_json(target)
        return result, target

    def owner(self, config, command):
        self.check_clock()
        self.counter += 1
        path = ROOT/'captures'/f'claim-input-{self.counter:03}.json'
        save(path, command)
        return self.capture.call('claim-'+command['op'], [self.roles['wallet']['path'], 'dpos-owner', config, path], 2400)

    def operation(self, config, command, *, confirm=True):
        planned = self.owner(config, command)
        proof = self.owner(config, {'op': 'prove', 'plan': planned['plan']})
        self.owner(config, {'op': 'submit', 'plan': planned['plan']})
        transaction = proof['transaction']
        observation = self.until(lambda: self.api('get_payment_status', tx_id_hex=transaction),
            lambda row: row.get('status') == 'CHECKPOINTED', 'CLAIM_NATIVE_INCLUSION')
        height = observation['checkpoint_height']
        if not confirm:
            # Promptly make the original device unavailable. Public collection
            # and authenticated confirmation follow from the clean owner later.
            return {'planned': planned, 'transaction': transaction, 'height': height, 'confirmed': None}
        self.until(self.height, lambda tip: tip >= height+1, 'CLAIM_NATIVE_FOLLOW_ON')
        current = self.current()
        result = None
        if confirm:
            self.owner(config, {'op': 'sync', 'height': current})
            result = self.owner(config, {'op': 'confirm', 'plan': planned['plan']})
        return {'planned': planned, 'transaction': transaction, 'height': height, 'confirmed': result}

    def advance_clock(self, previous):
        now = int(time.time())
        need(now >= previous >= self.service_origin, 'REAL_CLOCK_REWIND')
        need(now < self.service_origin+FUNDED_SECONDS-1, 'ORIGINAL_SERVICE_FUNDING_EXPIRED')
        temporary = ROOT/'clock-next'
        put(temporary, now.to_bytes(8, 'big'))
        os.replace(temporary, ROOT/'clock')
        directory = os.open(ROOT, os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return now

    def check_clock(self):
        need(self.clock_error is None and self.service_origin is not None, 'REAL_CLOCK_FAILED')
        need(read_json(ROOT/'service-origin.json') == {
            'unix_seconds': self.service_origin, 'source': 'actual system UTC seconds'},
            'ORIGINAL_SERVICE_ORIGIN_CHANGED')
        path = ROOT/'clock'
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_size == 8,
             'EXACT_CURRENT_CLOCK_REQUIRED')
        previous = int.from_bytes(path.read_bytes(), 'big')
        now = int(time.time())
        need(self.service_origin <= previous <= now, 'REAL_CLOCK_REWIND')
        need(now < self.service_origin+FUNDED_SECONDS-1, 'ORIGINAL_SERVICE_FUNDING_EXPIRED')

    def clock(self):
        self.service_origin = int(time.time())
        need(self.service_origin > 0, 'ACTUAL_UTC_ORIGIN_REQUIRED')
        save(ROOT/'service-origin.json', {'unix_seconds': self.service_origin, 'source': 'actual system UTC seconds'})
        put(ROOT/'clock', self.service_origin.to_bytes(8, 'big'))
        def tick():
            previous = self.service_origin
            try:
                while not self.stop_clock.wait(.25):
                    previous = self.advance_clock(previous)
            except BaseException:
                self.clock_error = True
        self.clock_thread = threading.Thread(target=tick, daemon=True)
        self.clock_thread.start()

    def check_funding_origin(self):
        path = ROOT/'funding-origin'
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_size == 8,
             'FRESH_SIGNED_FUNDING_ORIGIN_REQUIRED')
        funding = int.from_bytes(path.read_bytes(), 'big')
        now = int.from_bytes((ROOT/'clock').read_bytes(), 'big')
        need(self.service_origin <= funding <= now < self.service_origin+FUNDED_SECONDS-1,
             'ORIGINAL_SERVICE_AND_FUNDING_HORIZONS')

    def providers(self):
        def blob(path):
            raw = os.fsencode(path)
            return len(raw).to_bytes(4, 'big')+raw
        raw = b'PNDRCURRENTD\x01\x01'
        for path in [ROOT, ROOT/'clock', Path(self.roles['archive']['path'])]:
            raw += blob(path)
        raw += bytes.fromhex(self.roles['archive']['sha256_hex'])
        for name in ('p', 'q', 'r'):
            owner = ROOT/'w'/name
            for path in [owner/'original', owner/'recovery-backend', owner/'receive-key.cipher', owner/'change-key.cipher']:
                raw += blob(path)
        put(ROOT/'provider-plan', raw)
        self.provider = self.capture.spawn('providers', [self.roles['provider']['path'], '--local-current', ROOT/'provider-plan'])
        self.until(lambda: all((ROOT/name/'c.sock').is_socket() for name in ('p', 'q', 'r')),
                   bool, 'AUTHENTICATED_PROVIDER_STARTUP', 900)
        self.check_funding_origin()

    def take_original_owner_offline(self, effective):
        # Quiesce the sole producer before the unbounded-by-height inventory.
        # The live CEC node still serves local GetHealth while its engine is off.
        with self.run.lock():
            need(len(self.run.manifest['validators']) == 1, 'ONE_GUARDED_NATIVE_PRODUCER_REQUIRED')
            operator = self.run.manifest['validators'][0]
            processes = self.run.processes()
            engine = self.run.latest(processes, operator['operator_id'], 'engine')
            node = self.run.latest(processes, operator['operator_id'], 'node')
            need(engine is not None and node is not None
                 and self.run.check_process(engine) and self.run.check_process(node)
                 and [row for row in processes if row['kind'] == 'engine' and self.run.check_process(row)] == [engine],
                 'EXACT_LIVE_ENGINE_AND_NODE_REQUIRED')
            self.run.terminate(engine)
            need(engine.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED'
                 and not self.run.check_process(engine), 'OBSERVED_ENGINE_EXIT_REQUIRED')
            self.run.guard_stopped(engine)
            self.run.save_processes(processes)
            stopped = engine['native_signing_state_after_stop']
            ceiling = stopped['height']
            # A returned native signature is persisted before it is exposed.
            # This ceiling also excludes an E certificate queued toward ABCI;
            # a merely lagging GetHealth response cannot establish that bound.
            need(type(ceiling) is int and type(effective) is int and 0 < ceiling < effective <= 4096,
                 'STOPPED_SIGNER_NOT_BEFORE_E')
            context = {name: self.run.manifest[name] for name in
                       ('network_id_hex', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')}
            context['chain_id'] = read_json(ROOT/'native/generated-public.json')['chain_id']

            def paused_head():
                current = self.run.processes()
                need(self.run.latest(current, operator['operator_id'], 'engine') == engine
                     and self.run.latest(current, operator['operator_id'], 'node') == node
                     and self.run.check_process(node)
                     and not any(self.run.check_process(row) for row in current if row['kind'] == 'engine'),
                     'PAUSED_ENGINE_OR_NODE_CHANGED')
                need(self.run.native_preflight(operator) == stopped, 'STOPPED_SIGNING_STATE_CHANGED')
                health = self.api('get_health')
                need(type(health.get('height')) is int and 0 < health['height'] <= ceiling
                     and health['height'] < effective
                     and health.get('config_hash_hex') == context['config_hash_hex']
                     and health.get('profile_id_hex') == context['profile_id_hex']
                     and type(health.get('state_hash_hex')) is str
                     and HEX.fullmatch(health['state_hash_hex']), 'PAUSED_LOCAL_HEAD_NOT_BEFORE_E')
                return {name: health[name] for name in
                        ('height', 'state_hash_hex', 'config_hash_hex', 'profile_id_hex')}

            def next_head(previous):
                current = paused_head()
                need(current['height'] >= previous['height']
                     and (current['height'] != previous['height']
                          or current['state_hash_hex'] == previous['state_hash_hex']),
                     'PAUSED_LOCAL_HEAD_REWOUND_OR_CHANGED')
                return current

            self.check_clock()
            before = paused_head()
            inventory, _ = self.phase('inventory', height=before['height'])
            need(inventory['boundary'] == 'before-loss' and 0 < inventory['height'] <= before['height']
                 and inventory['source_objects'] >= 2*inventory['height']
                 and inventory['source_bytes'] <= inventory['source_bytes_cap'],
                 'COMPLETE_ORIGINAL_PUBLIC_SOURCES_BEFORE_LOSS')
            terminal = []
            for folder in sorted((ROOT/'captures').iterdir()):
                if not re.fullmatch(r'\d+-(owner|claim)-.+', folder.name):
                    continue
                result, process = read_json(folder/'result.json'), read_json(folder/'process.json')
                need(type(result.get('exit_code')) is int, 'ORIGINAL_OWNER_COMMAND_NOT_TERMINAL')
                proc = Path('/proc')/str(process['pid'])
                try:
                    fields = (proc/'stat').read_text().rsplit(')', 1)[1].split()
                    argv = (proc/'cmdline').read_bytes().split(b'\0')[:-1]
                    need(fields[0] == 'Z' or argv != [arg.encode() for arg in process['argv']],
                         'ORIGINAL_OWNER_COMMAND_STILL_RUNNING')
                except FileNotFoundError:
                    pass
                terminal.append({'capture': folder.name, 'exit_code': result['exit_code']})
            need(len(terminal) >= 2 and terminal[-2]['capture'].endswith('-claim-submit')
                 and terminal[-1]['capture'].endswith('-owner-inventory')
                 and terminal[-2]['exit_code'] == terminal[-1]['exit_code'] == 0, 'ORIGINAL_REQUEST_SUBMIT_TERMINAL')
            cold = ROOT/'offline-owner'
            private_dir(cold)
            need(not os.path.lexists(cold/'r'), 'ABSENT_ORIGINAL_OWNER_RETENTION')
            records = []
            for name in ('wallet', 'keyring', 'public-pages'):
                source = ROOT/'w/r'/name
                info = source.lstat()
                need(stat.S_ISDIR(info.st_mode) and not source.is_symlink()
                     and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                     'EXACT_INACTIVE_ORIGINAL_OWNER')
                records.append({'name': name, 'device': info.st_dev, 'inode': info.st_ino})
            # Already signed pre-stop commits may finish in the CEC node.
            # Every such height is still bounded by S<E, without assuming drain.
            before_rename = next_head(before)
            observation = {'schema': 'cec-dpos-i5-offline-quiescence-v1',
                'status': 'OWNER_LOSS_UNVERIFIED', 'run_id': self.run.manifest['run_id'],
                'manifest_sha256': self.run.manifest_hash, 'context': context,
                'preserved_inodes': records, 'restoration_receives_cold_path': False,
                'terminal_owner_commands': terminal, 'scheduled_effective_height': effective,
                'engine_quiescence': {'pid': engine['pid'], 'start_ticks': engine['start_ticks'],
                    'terminal': engine['terminal'], 'executable': engine['executable'],
                    'stopped_signer_height': ceiling,
                    'stopped_state_sha256': hashlib.sha256(encoded(stopped)).hexdigest(),
                    'node_pid': node['pid'], 'node_start_ticks': node['start_ticks']},
                'local_before_inventory': before, 'local_before_rename': before_rename,
                'local_after_rename': None,
                'authentication': 'provisional local state; final signed replay required'}
            try:
                # One inode-preserving move also removes the setup credentials.
                # Restore never receives this retained cold path.
                os.rename(ROOT/'w/r', cold/'r')
                for row in records:
                    info = (cold/'r'/row['name']).lstat()
                    need((info.st_dev, info.st_ino) == (row['device'], row['inode']),
                         'EXACT_RETAINED_ORIGINAL_OWNER_INODE')
                for parent in (ROOT/'w', cold):
                    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                self.check_clock()
                after = next_head(before_rename)
                observation['local_after_rename'] = after
                observation['status'] = 'ORIGINAL_WORKING_DEVICE_UNAVAILABLE'
                save(ROOT/'original-owner-offline.json', observation)
            except BaseException as error:
                observation['status'] = 'OWNER_LOSS_UNVERIFIED'
                observation['observation_error'] = str(error) if isinstance(error, Refused) else type(error).__name__
                # Preserve uncertain move evidence; never restart on this path.
                if not os.path.lexists(ROOT/'original-owner-offline.json'):
                    save(ROOT/'original-owner-offline.json', observation)
                raise
        return observation

    def bind_offline_replay(self, offline, replay, effective):
        # This runs only after the existing full signed verifier has accepted
        # this same transcript. Header H+1 commits application state after H.
        need(offline.get('schema') == 'cec-dpos-i5-offline-quiescence-v1'
             and offline.get('status') == 'ORIGINAL_WORKING_DEVICE_UNAVAILABLE'
             and offline.get('run_id') == self.run.manifest['run_id']
             and offline.get('manifest_sha256') == self.run.manifest_hash
             and offline.get('scheduled_effective_height') == effective,
             'EXACT_OFFLINE_QUIESCENCE_EVIDENCE_REQUIRED')
        context = offline['context']
        need(all(context.get(name) == self.run.manifest[name] for name in
                 ('network_id_hex', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256'))
             and context.get('chain_id') == read_json(ROOT/'native/generated-public.json')['chain_id'],
             'OFFLINE_REPLAY_CONTEXT_CHANGED')
        head = offline['local_after_rename']
        ceiling = offline['engine_quiescence']['stopped_signer_height']
        heads = [offline['local_before_inventory'], offline['local_before_rename'], head]
        need(type(ceiling) is int and ceiling < effective
             and all(type(row['height']) is int and 0 < row['height'] <= ceiling
                     and row['config_hash_hex'] == context['config_hash_hex']
                     and row['profile_id_hex'] == context['profile_id_hex'] for row in heads)
             and all(right['height'] >= left['height']
                     and (right['height'] != left['height'] or right['state_hash_hex'] == left['state_hash_hex'])
                     for left, right in zip(heads, heads[1:]))
             and replay.get('status') == 'VERIFIED_SIGNED_FULL_REPLAY'
             and replay.get('engine_genesis_sha256') == context['engine_genesis_sha256']
             and type(replay.get('height')) is int and head['height']+1 <= replay['height'],
             'SIGNED_REPLAY_OFFLINE_BOUNDARY_REQUIRED')
        block = read_json(ROOT/'history'/f'block-{head["height"]+1}.json')
        if 'result' in block:
            block = block['result']
        header = block['block']['header']
        need(header['height'] == str(head['height']+1)
             and header['chain_id'] == context['chain_id']
             and type(header.get('app_hash')) is str
             and header['app_hash'].lower() == head['state_hash_hex'],
             'SIGNED_REPLAY_BINDS_BEFORE_E_LOCAL_STATE')
        return {'height': head['height'], 'signed_header_height': head['height']+1,
                'state_hash_hex': head['state_hash_hex'], 'engine_genesis_sha256': context['engine_genesis_sha256']}

    def execute(self):
        self.run.start()
        self.until(self.height, lambda height: height >= 2, 'INITIAL_NATIVE_HISTORY')
        self.clock()
        self.phase('create')
        self.providers()
        self.phase('protect')
        self.phase('contacts')
        _, config = self.phase('config')
        generated = read_json(ROOT/'native/generated-public.json')
        owners = read_json(ROOT/'identities.json')['owners']
        entitlements = [row for row in generated['genesis_entitlements']
                        if row['owner_hex'] == owners['carol'] and row['role'] == 'delegation']
        need(len(entitlements) == 1, 'EXACT_GENESIS_DELEGATOR_ENTITLEMENT')
        adoption = self.operation(config, {'op': 'adopt', 'fee': 0, 'entitlement': entitlements[0]['identity_hex']})
        request = self.operation(config, {'op': 'request', 'fee': 0, 'claim': adoption['planned']['outputs'][0],
                                         'units': 2048000000000001}, confirm=False)
        parameters = read_json(ROOT/'prospective-plan.json')['native']
        initial, epoch = parameters['initial_height'], parameters['epoch_blocks']
        need(type(request['height']) is int and initial <= request['height'] <= 4096, 'FINITE_REQUEST_INCLUSION_HINT')
        # Same initial-height/epoch rule as staking::is_snapshot. The original
        # plan is pinned at entry; actual request and E are authenticated below.
        snapshot = ((request['height']-initial+1+epoch-1)//epoch)*epoch+initial-1
        effective = snapshot+2
        offline = self.take_original_owner_offline(effective)
        self.check_clock()
        # The successful move evidence is durable and run.lock is released.
        # Ordinary start reuses the live node and validates retained signing state.
        self.run.start()
        # No owner command follows submission until original-kit restore. Native
        # observation never opens the original owner or supplies private claims.
        request_id = request['planned']['inputs'][0]
        self.until(self.height, lambda height: height >= effective+1, 'ACTUAL_H_PLUS_TWO_EXIT')
        before = self.current()
        stop = self.run.stop()
        save(ROOT/'guarded-interruption.json', {'after_height': before, 'request': request_id, 'owned_stop': stop})
        self.run.start()
        self.until(self.height, lambda height: height >= before+1, 'SAME_GUARDED_NATIVE_RESTART')
        self.current()
        return self.finish_after_request(adoption, request, request_id, snapshot, effective, offline)

    def finish_after_request(self, adoption, request, request_id, snapshot, effective, offline):
        self.phase('restore', output=ROOT/'restore-result.json')
        _, restored_config = self.phase('config', restored=True)
        self.owner(restored_config, {'op': 'sync', 'height': self.current()})
        recovered_request = self.owner(restored_config, {'op': 'confirm', 'plan': request['planned']['plan']})
        need(recovered_request['transaction'] == request['transaction']
             and recovered_request['height'] == request['height'], 'AUTHENTICATED_ORIGINAL_REQUEST_INCLUSION')
        observed, _ = self.phase('status', restored=True, request=request_id)
        result = observed['exit_result']
        need(result is not None and result['effective_height'] == effective
             and result['requested_units'] == 2048000000000001
             and result['reserve_quanta'] % 4096 != 0, 'AUTHENTICATED_FRACTIONAL_EXIT')
        realization = self.operation(restored_config, {'op': 'realize', 'fee': 0, 'claim': request['planned']['outputs'][-1]})
        maturity = int(result['maturity_seconds'])
        self.until(self.time_hint, lambda seconds: seconds >= maturity, 'NATIVE_MATURITY_OBSERVATION', 7200)
        self.owner(restored_config, {'op': 'sync', 'height': self.current()})
        mature, _ = self.phase('status', restored=True, request=request_id)
        need(mature['native_seconds'] >= maturity and mature['exit_result'] == result,
             'AUTHENTICATED_ORIGINAL_MATURITY_AND_RESULT')
        closure = self.operation(restored_config, {'op': 'close', 'fee': 0, 'claim': realization['planned']['outputs'][0]})
        redemption = self.operation(restored_config, {'op': 'redeem', 'fee': 0, 'claim': closure['planned']['outputs'][0]})
        return self.finish_after_redemption(adoption, request, recovered_request, request_id,
            snapshot, effective, offline, result, realization, closure, redemption)

    def finish_after_redemption(self, adoption, request, recovered_request, request_id,
                                snapshot, effective, offline, result, realization, closure, redemption):
        payout = redemption['confirmed']['payout_nullifier']
        need(type(payout) is str and HEX.fullmatch(payout), 'EXACT_REDEEMED_NATIVE_NOTE')
        onward, _ = self.phase('send', restored=True, payout=payout)
        observation = self.until(lambda: self.api('get_payment_status', tx_id_hex=onward['transaction']),
            lambda row: row.get('status') == 'CHECKPOINTED', 'ONWARD_NATIVE_INCLUSION')
        self.until(self.height, lambda height: height >= observation['checkpoint_height']+1, 'ONWARD_NATIVE_FOLLOW_ON')
        self.phase('receive', owner=1)
        final_height = self.current()
        sender, _ = self.phase('status', restored=True, height=final_height, request=request_id, transaction=onward['transaction'])
        recipient, _ = self.phase('status', owner=1, height=final_height, transaction=onward['transaction'])
        replay = self.capture.call('authenticated-replay', [self.run.binary('generator'), '__replay', ROOT/'native', ROOT/'history', final_height], 1800)
        need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY', 'FINAL_SIGNED_REPLAY')
        offline_binding = self.bind_offline_replay(offline, replay, effective)
        need(sender['exit_result'] == result, 'FINAL_ORIGINAL_EXIT_RESULT_UNCHANGED')
        payment = sender['payment']
        need(payment is not None and payment['ordinary_transfer'] is True and payment['fee'] == 7
             and payment['nullifiers'] == [payout] and len(payment['outputs']) == 2,
             'ACTUAL_REDEEMED_NOTE_ORDINARY_SPEND')
        received = [n for n in recipient['notes'] if n['origin'] == onward['transaction']]
        change = [n for n in sender['notes'] if n['origin'] == onward['transaction']]
        payout_atoms = redemption['confirmed']['payout_atoms']
        need(len(received) == len(change) == 1 and received[0]['amount'] == 100
             and change[0]['amount'] == payout_atoms-107
             and all(n['eligible'] and not n['spent'] for n in received+change),
             'ACTUAL_RECIPIENT_AND_CHANGE_SPENDABILITY')
        # The native supply gate below independently verifies this fixture's subsidy total.
        fee_disposition = check_native_fee_disposition(replay, final_height*4_000_000, 7)
        stake = replay['staking']
        liquid_new = received[0]['amount']+change[0]['amount']
        total_quanta = (151_000_000_000_000+45_000_000_000_000+liquid_new)*4096 + stake['backing_quanta']+stake['reserve_quanta']
        need(total_quanta == int(replay['issued_atomic'])*4096 and stake['reserve_quanta'] % 4096 != 0,
             'FULL_NATIVE_CONSERVATION_AND_OWNER_CARRY')
        supply = sender['native_supply']
        need(sender['height'] == final_height and int(supply['eligible_rewards']) == final_height
             and int(supply['future_issued']) == final_height*4_000_000
             and int(supply['burned']) == 0, 'ACTUAL_FINALIZED_SUBSIDY_COUNTERS')
        empty = 0
        for height in range(1, final_height+1):
            block = read_json(ROOT/'history'/f'block-{height}.json')
            if 'result' in block:
                block = block['result']
            empty += not bool(block['block']['data']['txs'])
        need(0 < empty < final_height, 'ACTUAL_EMPTY_AND_NONEMPTY_REWARDED_BLOCKS')
        return {'schema': 'cec-dpos-i5-native-journey-result-v1', 'status': 'NATIVE_JOURNEY_EXECUTED',
                'request_height': request['height'], 'snapshot_height': snapshot, 'effective_height': effective,
                'original_owner_offline': offline, 'before_e_signed_replay_binding': offline_binding,
                'immutable_exit': result, 'adoption': adoption, 'request': request, 'recovered_request': recovered_request,
                'realization': realization, 'closure': closure, 'redemption': redemption,
                'onward': onward, 'sender': sender, 'recipient': recipient, 'replay': replay,
                'fee_disposition': fee_disposition,
                'empty_native_blocks': empty, 'nonempty_native_blocks': final_height-empty,
                'conserved_quanta': str(total_quanta)}


def execute(args):
    result, store, runtime, workers, lab = preflight(args.artifact_build, args.worker_build,
        args.engine_guard_candidate, scale=args.window_scale_seconds)
    # O_EXCL + file/directory fsync is the single fresh-fixture allowance
    # boundary, before the first identity, network or proof operation.
    consume_fixture(result)
    for path in [CHECKOUT/'.local/CEC-DPoS', ROOT.parent]:
        private_dir(path)
    ROOT.mkdir(mode=0o700)
    for name in ('captures', 'history'):
        private_dir(ROOT/name)
    save(ROOT/'prospective-plan.json', result['plan'])
    save(ROOT/'preflight.json', result)
    roles = {name: {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
             for name, row in {**runtime['roles'], **workers['roles']}.items()}
    save(ROOT/'runtime.json', {'schema': 'cec-dpos-i5-runtime-v1', 'native_directory': str(ROOT/'native'),
                              'runtime_build': result['runtime_build'], 'worker_build': result['worker_build'], 'roles': roles})
    save(ROOT/'identity-input.json', {'schema': 'cec-dpos-i5-identity-v1', 'root': str(ROOT)})
    capture = Capture()
    journey = None
    success = False
    error = None
    try:
        capture.call('identities', [roles['wallet']['path'], 'dpos-genesis', 'identity', ROOT/'identity-input.json', ROOT/'identities.json'], 300)
        identities = read_json(ROOT/'identities.json')
        plan = initialization_plan(result['profile'], result['plan'], identities)
        save(ROOT/'plan.json', plan)
        capture.call('initialize', [sys.executable, '-B', CHECKOUT/'scripts/cec-lab', 'init',
            '--artifact-build', result['runtime_build'], '--engine-guard-candidate', args.engine_guard_candidate,
            '--input', ROOT/'plan.json', '--run', ROOT/'native'], 3600)
        run = lab.Run(ROOT/'native')
        journey = Journey(capture, lab, run, roles)
        run.enforce_workload_envelope()
        outcome = journey.execute()
        save(ROOT/'result.json', outcome)
        success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome.json')


def stop_owned_journey(capture, journey, success, error, outcome_path):
    stopped = None
    cleanup_errors = []
    if journey is not None:
        try:
            stopped = journey.run.stop()
        except BaseException as cleanup_error:
            cleanup_errors.append(type(cleanup_error).__name__)
        finally:
            journey.stop_clock.set()
            if journey.clock_thread is not None:
                journey.clock_thread.join(timeout=5)
    try:
        processes = capture.stop()
    except BaseException as cleanup_error:
        processes = None
        cleanup_errors.append(type(cleanup_error).__name__)
    save(outcome_path, {'success': success, 'error': error,
        'native_stop': stopped, 'owned_children': processes,
        'cleanup_errors': cleanup_errors,
        'real_clock_error': None if journey is None else journey.clock_error,
        'retained_same_journey': True, 'automatic_retry_authorized': False})
    need(not cleanup_errors, 'OWNED_PROCESS_CLEANUP_INCOMPLETE')



def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'preflight', 'run'))
    parser.add_argument('--artifact-build')
    parser.add_argument('--worker-build')
    parser.add_argument('--engine-guard-candidate', type=Path)
    parser.add_argument('--window-scale-seconds', type=int, default=60,
                        help='owner-authorized 300/360/420 actual seconds')
    args = parser.parse_args()
    if args.action == 'plan':
        result = journey_plan(args.window_scale_seconds)
    elif args.action == 'run':
        result = execute(args)
    else:
        result, _, _, _, _ = preflight(args.artifact_build, args.worker_build,
            args.engine_guard_candidate, scale=args.window_scale_seconds)
    print(encoded(result).decode(), end='')


if __name__ == '__main__':
    try:
        main()
    except (Refused, OSError, ValueError) as error:
        code = str(error) if isinstance(error, Refused) else type(error).__name__
        print('DPOS_I5_REFUSED '+code, file=sys.stderr)
        raise SystemExit(1)
