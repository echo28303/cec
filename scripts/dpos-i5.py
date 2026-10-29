#!/usr/bin/env python3
"""One isolated I5 native journey; maintained components own money and authority."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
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
import time
import base64
import urllib.request
import importlib.machinery
from datetime import datetime
import sys

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/CEC-DPoS/S04-I5/run-r1-01'
R1_GATE = CHECKOUT / '.local/dpos-i5-r1-reviewed.json'
R1_CONSUMED = CHECKOUT / '.local/dpos-i5-r1-fixture-consumed.json'
CANONICAL_CHECKOUT = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source')
RUNTIME_ROLES = frozenset(('engine', 'helper', 'engine_guard', 'generator', 'node',
                           'wallet', 'driver', 'artifact_helper'))
MAX_JSON = 4 * 1024 * 1024
HEX = re.compile(r'[0-9a-f]{64}')
# Appointed only after independent review of the clean wallet-only build.
REVIEWED_WALLET_SELECTION_SHA256 = '6fba71dc3290afae04d4e6727bc079bf3584fe33223b736a57152eb1c52ee4a2'
REVIEWED_WALLET_SELECTION02_SHA256 = 'c557085c3ec8a7f05804d5f6f58f2092c3ee2c9f405772f68d3c448a22ffe9de'
REVIEWED_WALLET_SELECTION03_SHA256 = '2ee9992a0e5083afac88489c5831f9854f318f1f61e0990ba2eb266abebc1f9e'
REVIEWED_WALLET_SELECTION04_SHA256 = '7331eba7b99e3c5a7404976731251c9d163f6c62f0327595521a42b10fd67c27'
REVIEWED_WALLET_SELECTION05_SHA256 = 'a1a3b0f8a1356e6fe821830d8a0fb919e09c1a9475553d1e7c9cb1d8362b6ed5'
REVIEWED_WALLET_SELECTION06_SHA256 = '3865450e1339010dc8fdba8e05aff2304a80da790f5ecebce3fc723407823f8a'
# Appointed only after independent review of the exact wallet07 build.
REVIEWED_WALLET_SELECTION07_SHA256 = '555f09c2213e5eb4b226e7b4429e4b9d97fe8e2908e7317df898811c5aa29f46'
REVIEWED_WALLET_SELECTION08_SHA256 = None
REVIEWED_PROVIDER_SELECTION01_SHA256 = 'a99fe3521565c2d8f454470c105e99a97bab6d6fb48bcc0539582547f719a066'
_INITIAL_PROTECTION_CONTINUATION = object()
_INITIAL_ADOPTION_CONTINUATION = object()
_ADOPTION_RECONCILIATION_CONTINUATION = object()
_ADOPTION_CONFIRMATION_CONTINUATION = object()
_GUARD_REPAIR_CONFIRMATION_CONTINUATION = object()
_HISTORY_REPAIR_CONTINUATION = object()
_HISTORY_REPAIR02_CONTINUATION = object()
ORIGINAL_ADOPTION_PLAN = 'd460af1fb83ea296e2507aa4cc27560cd77a750833808752e0e28dc2b52ddbd5'
ORIGINAL_ADOPTION_TX = 'd1388a4ff5888ab3e68acb965880a4ca60e6560092c42b1ed7010d45a09db1e4'
ORIGINAL_ADOPTION_CANDIDATE_SHA256 = 'f7367eea41add9414ea15b417e6ada2eecbddef0085ea76812a27097a562ba84'


class Refused(ValueError):
    """Fixed codes only; never print private input values."""


def need(value, code):
    if not value:
        raise Refused(code)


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


def retained_clock():
    need(retained_sha(ROOT/'service-origin.json') == '842a939203efbc10f90878d13fc74d8c7167213775ec450926fa7dca8889f568',
         'ORIGINAL_SERVICE_ORIGIN_REQUIRED')
    origin = read_json(ROOT/'service-origin.json')
    need(origin == {'unix_seconds': 1793209284, 'source': 'actual system UTC seconds'},
         'ORIGINAL_SERVICE_CLOCK_CONTEXT')
    path = ROOT/'clock'
    need(path.is_file() and not path.is_symlink() and path.stat().st_size == 8,
         'ORIGINAL_SERVICE_CLOCK_REQUIRED')
    previous = int.from_bytes(path.read_bytes(), 'big')
    now = int(time.time())
    need(1793209320 <= previous <= now < origin['unix_seconds']+604800-1,
         'ORIGINAL_SERVICE_CLOCK_OR_FUNDING_HORIZON')
    need(not os.path.lexists(ROOT/'clock-next'), 'UNCERTAIN_ORIGINAL_CLOCK_UPDATE')
    return previous


def _validate_r1_clock(origin, previous, funding_origin, now, *, startup_repair=False, entry_repair=False, history_repair=False, published_repair=False):
    need((not entry_repair or startup_repair) and (not history_repair or entry_repair)
         and (not published_repair or history_repair), 'R1_ENTRY_RETAINS_STARTUP_CONTEXT')
    need(origin == {'unix_seconds': 1793238372, 'source': 'actual system UTC seconds'}
         and funding_origin == 1793238391 and type(previous) is type(now) is int
         and (1793255405 if published_repair else (1793253929 if history_repair else (1793253020 if entry_repair else (1793241124 if startup_repair else 1793239040)))) <= previous <= now < origin['unix_seconds']+604800-1,
         'R1_RETAINED_CLOCK_OR_ORIGINAL_FUNDING_HORIZON')
    # Preserve the initial service-origin interval, which ends nineteen seconds
    # before the actual original funding interval. Signed service checks remain
    # separate in the maintained provider/owner paths.
    return previous, origin['unix_seconds']+604800-1


def retained_r1_clock(*, startup_repair=False, entry_repair=False, history_repair=False, published_repair=False):
    hashes = {**_R1_POSTFENCE_HASHES, **(_R1_STARTUP_HASHES if startup_repair else {}),
              **(_R1_ENTRY_HASHES if entry_repair else {}), **(_R1_HISTORY_HASHES if history_repair else {}),
              **(_R1_PUBLISHED_HASHES if published_repair else {})}
    need(ROOT == CANONICAL_CHECKOUT/'.local/CEC-DPoS/S04-I5/run-r1-01'
         and all(retained_sha(ROOT/name) == hashes[name]
                 for name in ('service-origin.json', 'clock', 'funding-origin')),
         'R1_ORIGINAL_CLOCK_BINDINGS')
    need((ROOT/'clock').stat().st_size == (ROOT/'funding-origin').stat().st_size == 8
         and not os.path.lexists(ROOT/'clock-next'), 'R1_NO_UNCERTAIN_CLOCK_UPDATE')
    return _validate_r1_clock(read_json(ROOT/'service-origin.json'),
        int.from_bytes((ROOT/'clock').read_bytes(), 'big'),
        int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big'), int(time.time()),
        startup_repair=startup_repair, entry_repair=entry_repair, history_repair=history_repair, published_repair=published_repair)


def credential_bytes(path):
    path = Path(path); info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and not path.is_symlink()
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0 and 0 < info.st_size <= 65536,
         'EXACT_PRIVATE_CREDENTIAL_INPUT')
    with path.open('rb') as stream:
        raw = stream.read(65537)
        after = os.fstat(stream.fileno())
    need(len(raw) == info.st_size and (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
         == (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns), 'CREDENTIAL_INPUT_CHANGED')
    return raw


def imported_provider_inputs():
    """Same SHA256/length framing as the maintained provider; r comes only from imported kit inputs."""
    need(retained_sha(ROOT/'provider-plan') == 'f73f57099d8c49e09b2cb13117285688b1d61ab95ca2dbdfde27f1a6b52b9113'
         and retained_sha(ROOT/'provider-setup-inputs') == '491f4980da97ce9aa434d32fc89dd3a7beea9a070c4fb93a428f8cf0e3040522',
         'ORIGINAL_PRE_LOSS_PROVIDER_BINDING')
    inputs = ROOT/'recovery/r/original-inputs'
    readback = ROOT/'recovery/kit-check-resume-01/original-inputs-readback'
    names = {'change-discovery', 'change-key-cipher', 'enrollment', 'history-trust', 'kit-materialized',
             'original', 'owner-bootstrap', 'receive-discovery', 'receive-key-cipher', 'service-recovery', 'software-backend'}
    need({path.name for path in inputs.iterdir()} == {path.name for path in readback.iterdir()} == names,
         'EXACT_AUTHENTICATED_IMPORT_AND_PRIOR_KIT_READBACK')
    need(all(credential_bytes(inputs/name) == credential_bytes(readback/name) for name in names),
         'IMPORTED_ORIGINAL_INPUTS_CHANGED_SINCE_AUTHENTICATED_CHECK')
    original_names = ('original', 'recovery-backend', 'receive-key.cipher', 'change-key.cipher')
    imported_names = ('original', 'software-backend', 'receive-key-cipher', 'change-key-cipher')
    digest = hashlib.sha256((ROOT/'provider-plan').read_bytes())
    imported_hashes = {}
    for owner in ('p', 'q', 'r'):
        for old, imported in zip(original_names, imported_names):
            path = ROOT/'recovery/r/original-inputs'/imported if owner == 'r' else ROOT/'w'/owner/old
            raw = credential_bytes(path)
            digest.update(len(raw).to_bytes(4, 'big')); digest.update(raw)
            if owner == 'r':
                imported_hashes[old] = hashlib.sha256(raw).hexdigest()
    expected = credential_bytes(ROOT/'provider-setup-inputs')
    need(len(expected) == 32 and digest.digest() == expected, 'IMPORTED_KIT_INPUTS_MATCH_ORIGINAL_PROVIDER_DIGEST')
    return {'provider_setup_inputs_hex': expected.hex(), 'imported_sha256': imported_hashes}


def windows(scale):
    need(type(scale) is int and 1 <= scale <= 86400, 'WINDOW_SCALE')
    return dict(trust_seconds=5*scale, evidence_seconds=6*scale, unbonding_seconds=7*scale)


def journey_plan(scale=60):
    """Public prospective parameters; no selected heights, times or settlements."""
    return {
        'schema': 'cec-dpos-i5-journey-plan-v1', 'root': str(ROOT),
        'native': {'validator_count': 1, 'initial_height': 1, 'epoch_blocks': 240,
                   'maximum_height': 4096, 'checkpoint_interval_ms': 2000,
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


def preflight(runtime_build, *, scale=60):
    """Read-only. Select/hash immutable executables once; create no keys or run."""
    need(CHECKOUT == CANONICAL_CHECKOUT and CHECKOUT.resolve() == CHECKOUT,
         'EXACT_RETAINED_CHECKOUT_REQUIRED')
    plan = journey_plan(scale)
    need(not os.path.lexists(ROOT), 'ONE_FRESH_JOURNEY_ROOT_REQUIRED')
    need(not os.path.lexists(R1_CONSUMED), 'ONE_R1_FIXTURE_ALLOWANCE_ALREADY_CONSUMED')
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT),
         'R1_CLEAN_COMMITTED_SOURCE_REQUIRED')
    artifacts = artifact_module()
    store = artifacts.Store(create=False)
    expected_store = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store')
    need(store.root == expected_store, 'CANONICAL_ARTIFACT_STORE_REQUIRED')
    build_id, build = store.select(runtime_build)
    need(set(build['roles']) == RUNTIME_ROLES, 'EXACT_RUNTIME_ROLE_SET')
    for role, source in [('driver', CHECKOUT/'scripts/cec-lab'),
                         ('artifact_helper', CHECKOUT/'scripts/cec_artifacts.py')]:
        need(hashlib.sha256(source.read_bytes()).hexdigest() == build['roles'][role]['sha256'],
             'MAINTAINED_RUNTIME_BINDING')
    return {'schema': 'cec-dpos-i5-preflight-v1', 'status': 'PREFLIGHT_ONLY',
            'runtime_build': build_id, 'plan': plan,
            'native_started': False, 'proofs_generated': 0}, store, build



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

    def call(self, label, argv, timeout=1800):
        self.ordinal += 1
        folder = ROOT/'captures'/f'{self.ordinal:03}-{label}'
        private_dir(folder)
        with (folder/'stdout').open('xb') as stdout, (folder/'stderr').open('xb') as stderr:
            for path in (folder/'stdout', folder/'stderr'):
                path.chmod(0o600)
            process = subprocess.Popen([str(x) for x in argv], cwd=CHECKOUT,
                stdout=stdout, stderr=stderr, start_new_session=True,
                env={**os.environ, 'CEC_LAB_REPOSITORY': str(CHECKOUT),
                     'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '2'})
            save(folder/'process.json', {'pid': process.pid, 'argv': [str(x) for x in argv]})
            try:
                code = process.wait(timeout=timeout)
            except BaseException:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
                raise
        save(folder/'result.json', {'exit_code': code})
        need(code == 0, 'PHASE_FAILED_SEE_PRIVATE_CAPTURE')
        need((folder/'stdout').stat().st_size <= MAX_JSON, 'PHASE_PUBLIC_RESULT_BOUND')
        return json.loads((folder/'stdout').read_bytes())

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

    def stop(self):
        results = []
        for process, stdout, stderr in reversed(self.processes):
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
            stdout.close(); stderr.close()
            results.append({'pid': process.pid, 'exit_code': process.returncode})
        return results


class Journey:
    def __init__(self, capture, lab, run, roles, *, claim_wallet=None, provider_server=None):
        self.capture, self.lab, self.run, self.roles = capture, lab, run, roles
        self.claim_wallet = roles['wallet'] if claim_wallet is None else claim_wallet
        self.restored_config = None
        self.provider_server = roles['provider'] if provider_server is None else provider_server
        self.counter = 0
        self.stop_clock = threading.Event()
        self.clock_error = None
        self.clock_thread = None
        self.provider = None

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

    def phase(self, stage, *, owner=2, restored=False, height=None, request=None, payout=None, output=None, transaction=None):
        height = self.current() if height is None else height
        if restored and self.claim_wallet != self.roles['wallet'] and stage in ('status', 'send', 'receive'):
            need(self.restored_config is not None, 'R1_RESTORED_CONFIG_BEFORE_SNAPSHOT')
            # The reused journey executable has an offline embedded Sync. First
            # select this SAME pinned height using the corrected owner, so a
            # newer node tip cannot introduce a second missing-cache suffix.
            synced = self.owner(self.restored_config, {'op': 'sync', 'height': height})
            need(synced == {'height': height}, 'R1_EXACT_PREFETCHED_SNAPSHOT_HEIGHT')
        self.counter += 1
        path = ROOT/'captures'/f'journey-input-{self.counter:03}.json'
        target = output or ROOT/'captures'/f'journey-output-{self.counter:03}.json'
        save(path, {'height': height, 'owner': owner, 'restored': restored,
                    'request': request, 'payout_nullifier': payout, 'transaction': transaction,
                    'receive': owner == 1 or stage == 'contacts'})
        self.capture.call('owner-'+stage, [self.roles['wallet']['path'], 'dpos-journey', stage, path, target], 7200 if stage in ('restore', 'resume-restore', 'resume-restore-02', 'resume-restore-03', 'resume-restore-04', 'resume-restore-r1', 'resume-restore-r1-history', 'resume-restore-r1-published') else 2400)
        result = read_json(target)
        if restored and stage == 'config':
            self.restored_config = target
        return result, target

    def owner(self, config, command):
        self.counter += 1
        path = ROOT/'captures'/f'claim-input-{self.counter:03}.json'
        save(path, command)
        return self.capture.call('claim-'+command['op'], [self.claim_wallet['path'], 'dpos-owner', config, path], 2400)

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

    def clock(self, *, resume=False, r1=False, startup_repair=False, entry_repair=False, history_repair=False, published_repair=False, recovered_repair=False, unsealed_repair=False, terminal_repair=False, wallet_boundary=False):
        need((not terminal_repair or unsealed_repair) and (not unsealed_repair or recovered_repair) and (not recovered_repair or published_repair) and (not r1 or resume) and (not startup_repair or r1)
             and (not entry_repair or startup_repair) and (not history_repair or entry_repair)
             and (not published_repair or history_repair), 'R1_RETAINS_EXISTING_CLOCK_ONLY')
        need(not wallet_boundary or (r1 and resume), 'WALLET_BOUNDARY_RETAINS_ORIGINAL_CLOCK')
        funding_deadline = 1793209284+604800-1
        if wallet_boundary:
            origin, funding_deadline = retained_r1_wallet_boundary_clock()
        elif unsealed_repair:
            origin, funding_deadline = retained_r1_unsealed_clock(terminal=terminal_repair)
        elif recovered_repair:
            origin, funding_deadline = retained_r1_recovered_clock()
        elif r1:
            origin, funding_deadline = retained_r1_clock(startup_repair=startup_repair, entry_repair=entry_repair, history_repair=history_repair, published_repair=published_repair)
        elif resume:
            origin = retained_clock()
        else:
            origin = int(time.time())
            save(ROOT/'service-origin.json', {'unix_seconds': origin, 'source': 'actual system UTC seconds'})
            put(ROOT/'clock', origin.to_bytes(8, 'big'))
        def advance(previous):
            now = int(time.time())
            need(now >= previous, 'REAL_CLOCK_REWIND')
            if resume:
                need(now < funding_deadline, 'ORIGINAL_SERVICE_FUNDING_EXPIRED')
            temporary = ROOT/'clock-next'
            put(temporary, now.to_bytes(8, 'big'))
            os.replace(temporary, ROOT/'clock')
            return now
        if resume:
            origin = advance(origin)
        def tick():
            previous = origin
            try:
                while not self.stop_clock.wait(.25):
                    previous = advance(previous)
            except BaseException:
                self.clock_error = True
        self.clock_thread = threading.Thread(target=tick, daemon=True)
        self.clock_thread.start()

    def providers(self, *, resume=False, label=None):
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
        if resume:
            need((ROOT/'provider-plan').read_bytes() == (ROOT/'provider-setup-plan').read_bytes() == raw,
                 'IDENTICAL_ORIGINAL_PROVIDER_PLAN_REQUIRED')
        else:
            put(ROOT/'provider-plan', raw)
        need(label is None or (resume and label in ('providers-adoption-repair-01', 'providers-reconciliation-01', 'providers-confirmation-01', 'providers-guard-repair-01', 'providers-restore-repair-01', 'providers-rebind-repair-01', 'providers-history-repair-01', 'providers-history-repair-02', 'providers-r1-successor', 'providers-r1-startup', 'providers-r1-entry', 'providers-r1-history', 'providers-r1-published', 'providers-r1-recovered', 'providers-r1-unsealed', 'providers-r1-coldstart', 'providers-r1-terminal', 'providers-r1-wallet-boundary')), 'EXACT_PROVIDER_CAPTURE_LABEL')
        label = label or ('providers-protection-repair-01' if resume else 'providers')
        self.provider = self.capture.spawn(label, [self.provider_server['path'], '--local-current', ROOT/'provider-plan'])
        self.until(lambda: all((ROOT/name/'c.sock').is_socket() for name in ('p', 'q', 'r')),
                   bool, 'AUTHENTICATED_PROVIDER_STARTUP', 900)

    def take_original_owner_offline(self, effective):
        # Preserve the original device data at an unpassed cold location. Restore
        # receives only its saved kit/card and the authenticated service/history
        # endpoints; its old wallet, keyring and public view are unavailable.
        inventory, _ = self.phase('inventory', height=self.height())
        need(inventory['boundary'] == 'before-loss' and inventory['source_objects'] >= 2*inventory['height']
             and inventory['source_bytes'] <= inventory['source_bytes_cap'], 'COMPLETE_ORIGINAL_PUBLIC_SOURCES_BEFORE_LOSS')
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
        # One inode-preserving move also makes every original setup secret and
        # recovery credential unavailable. No lost-device path reaches restore.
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
        observation = {'status': 'ORIGINAL_WORKING_DEVICE_UNAVAILABLE', 'preserved_inodes': records,
                       'restoration_receives_cold_path': False, 'terminal_owner_commands': terminal,
                       'scheduled_effective_height': effective, 'native_after_rename': None}
        try:
            operator = self.run.manifest['validators'][0]
            engine = self.run.latest(self.run.processes(), operator['operator_id'], 'engine')
            need(engine is not None and self.run.check_process(engine), 'ORIGINAL_NATIVE_ENGINE_NOT_RUNNING')
            request = urllib.request.Request(f'http://{operator["engine_rpc"]}/status')
            with self.lab.OPENER.open(request, timeout=10) as response:
                raw = response.read(MAX_JSON+1)
            need(0 < len(raw) <= MAX_JSON, 'NATIVE_STATUS_BOUND')
            status = json.loads(raw)['result']
            info, sync = status['node_info'], status['sync_info']
            height = int(sync['latest_block_height'])
            observation['native_after_rename'] = {'height': height, 'block_hash': sync['latest_block_hash'],
                'native_time': sync['latest_block_time'], 'chain_id': info['network'], 'node_id': info['id'],
                'status_sha256': hashlib.sha256(raw).hexdigest(), 'engine_pid': engine['pid'],
                'engine_executable': engine['executable']}
            need(info['network'] == read_json(ROOT/'native/generated-public.json')['chain_id']
                 and info['id'] == operator['engine_node_id'] and sync['catching_up'] is False
                 and str(height) == sync['latest_block_height'] and 0 < height < effective <= 4096
                 and type(sync['latest_block_hash']) is str and re.fullmatch(r'[0-9A-Fa-f]{64}', sync['latest_block_hash'])
                 and self.run.check_process(engine), 'ORIGINAL_DEVICE_NOT_OBSERVED_BEFORE_E')
        except BaseException as error:
            observation['observation_error'] = str(error) if isinstance(error, Refused) else type(error).__name__
            save(ROOT/'original-owner-offline.json', observation)
            raise
        save(ROOT/'original-owner-offline.json', observation)
        return observation

    def make_original_credentials_unavailable(self):
        imported = imported_provider_inputs()
        source = ROOT/'w/r'; cold = ROOT/'offline-owner/r-credentials'
        need(not os.path.lexists(cold), 'FRESH_CREDENTIAL_RETENTION_DIRECTORY_REQUIRED')
        records = []; moved = []
        with self.run.lock(), contextlib.ExitStack() as held:
            for name in ('original', 'recovery-backend', 'receive-key.cipher', 'change-key.cipher'):
                path = source/name; info = path.lstat()
                raw = credential_bytes(path)
                need(info.st_nlink == 1 and hashlib.sha256(raw).hexdigest() == imported['imported_sha256'][name],
                     'ORIGINAL_CREDENTIAL_MUST_MATCH_AUTHENTICATED_IMPORT')
                stream = held.enter_context(os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC), 'rb'))
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX|fcntl.LOCK_NB)
                need(os.path.samestat(info, os.fstat(stream.fileno())), 'ORIGINAL_CREDENTIAL_IDENTITY_CHANGED')
                records.append({'name': name, 'device': info.st_dev, 'inode': info.st_ino, 'bytes': info.st_size,
                    'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
                    'mtime_ns': info.st_mtime_ns, 'sha256': imported['imported_sha256'][name]})
            refs = artifact_module().process_references(source, [(row['device'], row['inode']) for row in records])
            need(not refs['active_pids'], 'ORIGINAL_CREDENTIAL_FILES_STILL_REFERENCED')
            # Unrelated unreadable processes do not imply host-wide absence.
            # A visible reference from such a PID to these exact owner inputs refuses.
            for pid in refs['unreadable_pids']:
                proc = Path('/proc')/str(pid)
                try:
                    argv = (proc/'cmdline').read_bytes().split(b'\0')
                except (FileNotFoundError, PermissionError, OSError):
                    argv = []
                related = any(arg == os.fsencode(source) or arg.startswith(os.fsencode(source)+b'/') for arg in argv)
                try: links = [proc/'cwd', proc/'exe'] + list((proc/'fd').iterdir())
                except (FileNotFoundError, PermissionError, OSError): links = [proc/'cwd', proc/'exe']
                for item in links:
                    try:
                        target = item.readlink(); info = item.stat()
                        related |= (target == source or source in target.parents
                                    or (info.st_dev, info.st_ino) in {(row['device'], row['inode']) for row in records})
                    except (FileNotFoundError, PermissionError, OSError): pass
                need(not related, 'ORIGINAL_CREDENTIAL_PROCESS_VISIBILITY_UNCERTAIN')
            intent = {'schema': 'cec-dpos-i5-credential-unavailability-intent-v1', 'files': records,
                'retention_directory': str(cold), 'imported_binding': imported,
                'original_wallet_offline_record_sha256': '4bdb744225e4880a562362262669edaedaa4c5b7af4bc109ecffd4361dbef2f8',
                'created_unix_seconds': int(time.time()), 'unrelated_unreadable_processes': len(refs['unreadable_pids'])}
            save(ROOT/'owner-credential-unavailability-intent-01.json', intent)
            observation = {'schema': 'cec-dpos-i5-credential-unavailability-v1', 'files': moved,
                           'restoration_receives_cold_path': False, 'native_after_rename': None,
                           'original_wallet_offline_record_sha256': intent['original_wallet_offline_record_sha256']}
            try:
                private_dir(cold)
                for row in records:
                    path = source/row['name']; target = cold/row['name']; info = path.lstat()
                    need((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) ==
                         (row['device'], row['inode'], row['bytes'], row['mtime_ns']) and not os.path.lexists(target),
                         'ORIGINAL_CREDENTIAL_CHANGED_BEFORE_RENAME')
                    os.rename(path, target)
                    for directory in (source, cold):
                        fd = os.open(directory, os.O_RDONLY|os.O_DIRECTORY)
                        try: os.fsync(fd)
                        finally: os.close(fd)
                    after = target.lstat()
                    need((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, stat.S_IMODE(after.st_mode), after.st_uid, after.st_gid)
                         == (row['device'], row['inode'], row['bytes'], row['mtime_ns'], row['mode'], row['uid'], row['gid'])
                         and retained_sha(target) == row['sha256'], 'ORIGINAL_CREDENTIAL_RENAME_IDENTITY')
                    moved.append(row)
                need(imported_provider_inputs() == imported, 'IMPORTED_INPUTS_CHANGED_DURING_CREDENTIAL_LOSS')
                operator = self.run.manifest['validators'][0]
                engine = self.run.latest(self.run.processes(), operator['operator_id'], 'engine')
                need(engine is not None and self.run.check_process(engine), 'CREDENTIAL_LOSS_NATIVE_ENGINE_REQUIRED')
                with self.lab.OPENER.open(urllib.request.Request(f'http://{operator["engine_rpc"]}/status'), timeout=10) as response:
                    raw = response.read(MAX_JSON+1)
                need(0 < len(raw) <= MAX_JSON, 'CREDENTIAL_LOSS_NATIVE_STATUS_BOUND')
                status = json.loads(raw)['result']; info = status['node_info']; sync = status['sync_info']
                height = int(sync['latest_block_height'])
                need(info['network'] == read_json(ROOT/'native/generated-public.json')['chain_id'] and info['id'] == operator['engine_node_id']
                     and sync['catching_up'] is False and str(height) == sync['latest_block_height'] and 0 < height <= 4096
                     and type(sync['latest_block_hash']) is str and re.fullmatch(r'[0-9A-Fa-f]{64}', sync['latest_block_hash'])
                     and self.run.check_process(engine), 'CREDENTIAL_LOSS_ACTUAL_NATIVE_CONTEXT')
                observation.update(status='ORIGINAL_CREDENTIAL_PATHS_UNAVAILABLE', observed_unix_seconds=int(time.time()),
                    native_after_rename={'height': height, 'native_time': sync['latest_block_time'], 'block_hash': sync['latest_block_hash'],
                        'chain_id': info['network'], 'node_id': info['id'], 'engine_pid': engine['pid'],
                        'engine_executable': engine['executable'], 'status_sha256': hashlib.sha256(raw).hexdigest()})
            except BaseException as error:
                observation.update(status='CREDENTIAL_UNAVAILABILITY_UNCERTAIN', observation_error=str(error) if isinstance(error, Refused) else type(error).__name__)
                save(ROOT/'owner-credential-unavailability-01.json', observation)
                raise
            save(ROOT/'owner-credential-unavailability-01.json', observation)

    def reconcile_adoption(self, config):
        planned = read_json(ROOT/'captures/014-claim-adopt/stdout')
        proof = read_json(ROOT/'captures/015-claim-prove/stdout')
        need(planned['plan'] == proof['plan'] == ORIGINAL_ADOPTION_PLAN
             and proof['transaction'] == ORIGINAL_ADOPTION_TX, 'ORIGINAL_PROVED_ADOPTION_ONLY')
        observed, _ = self.phase('status', transaction=ORIGINAL_ADOPTION_TX)
        plans = observed['claims']['plans']
        need(len(plans) == 1 and plans[0]['plan'] == ORIGINAL_ADOPTION_PLAN
             and plans[0]['tx'] == ORIGINAL_ADOPTION_TX, 'ORIGINAL_PRIVATE_ADOPTION_PLAN_AND_CANDIDATE')
        payment = observed['payment']
        save(ROOT/'adoption-reconciliation-01.json', {
            'schema': 'cec-dpos-i5-adoption-reconciliation-v1', 'plan': ORIGINAL_ADOPTION_PLAN,
            'transaction': ORIGINAL_ADOPTION_TX, 'authenticated_height': observed['height'],
            'included': payment is not None, 'payment': payment})
        if payment is None:
            checked = self.owner(config, {'op': 'check', 'plan': ORIGINAL_ADOPTION_PLAN})
            need(set(checked) == {'plan', 'transaction', 'candidate_sha256', 'height', 'eligible'}
                 and checked['plan'] == ORIGINAL_ADOPTION_PLAN and checked['transaction'] == ORIGINAL_ADOPTION_TX
                 and type(checked['candidate_sha256']) is str and HEX.fullmatch(checked['candidate_sha256'])
                 and checked['eligible'] is True and type(checked['height']) is int
                 and observed['height'] <= checked['height'] <= 4096, 'ORIGINAL_CANDIDATE_CURRENT_ELIGIBILITY')
            with self.run.lock():
                # No-overwrite creation plus file/directory fsync consumes the
                # one allowance before the submit process can produce HTTP effects.
                save(ROOT/'adoption-corrected-send-01.json', {
                    'schema': 'cec-dpos-i5-original-candidate-corrected-send-v1',
                    'plan': ORIGINAL_ADOPTION_PLAN, 'transaction': ORIGINAL_ADOPTION_TX,
                    'candidate_sha256': checked['candidate_sha256'], 'checked_height': checked['height'],
                    'check_result_sha256': hashlib.sha256(encoded(checked)).hexdigest(),
                    'original_submission_capture_sha256': '7238d29b99e105a036346ba5b33f785a15fb2fd3dad1396200b67ef7c8650c75',
                    'original_send_attempts': 1, 'corrected_send_allowance_consumed': 1,
                    'maximum_corrected_sends': 1, 'automatic_retry_authorized': False})
                submitted = self.owner(config, {'op': 'submit', 'plan': ORIGINAL_ADOPTION_PLAN})
            need(submitted['plan'] == ORIGINAL_ADOPTION_PLAN and submitted['transaction'] == ORIGINAL_ADOPTION_TX
                 and submitted['candidate_sha256'] == checked['candidate_sha256'], 'BYTE_IDENTICAL_ORIGINAL_CANDIDATE_DISPATCH')
            hint = self.until(lambda: self.api('get_payment_status', tx_id_hex=ORIGINAL_ADOPTION_TX),
                lambda row: row.get('status') == 'CHECKPOINTED', 'CORRECTED_ORIGINAL_ADOPTION_INCLUSION_HINT')
            included_height = hint['checkpoint_height']
        else:
            need(payment['transaction'] == ORIGINAL_ADOPTION_TX and payment['ordinary_transfer'] is False
                 and payment['fee'] == 0 and payment['nullifiers'] == [] and payment['outputs'] == [],
                 'AUTHENTICATED_EXACT_ADOPTION_INCLUSION')
            included_height = payment['height']
        self.until(self.height, lambda height: height >= included_height+1, 'ORIGINAL_ADOPTION_NATIVE_FOLLOW_ON')
        self.owner(config, {'op': 'sync', 'height': self.current()})
        confirmed = self.owner(config, {'op': 'confirm', 'plan': ORIGINAL_ADOPTION_PLAN})
        need(confirmed['plan'] == ORIGINAL_ADOPTION_PLAN and confirmed['transaction'] == ORIGINAL_ADOPTION_TX
             and confirmed['height'] == included_height,
             'AUTHENTICATED_ORIGINAL_ADOPTION_CONFIRMATION')
        save(ROOT/'adoption-reconciliation-confirmed-01.json', {
            'schema': 'cec-dpos-i5-original-adoption-confirmed-v1', 'plan': ORIGINAL_ADOPTION_PLAN,
            'transaction': ORIGINAL_ADOPTION_TX, 'height': confirmed['height'],
            'original_send_attempts': 1, 'corrected_send_attempts': int(payment is None)})
        return {'planned': planned, 'transaction': ORIGINAL_ADOPTION_TX,
                'height': confirmed['height'], 'confirmed': confirmed}

    def confirm_original_adoption(self, config):
        """The corrected allowance is consumed; this path can only confirm inclusion."""
        planned = read_json(ROOT/'captures/014-claim-adopt/stdout')
        observed, _ = self.phase('status', transaction=ORIGINAL_ADOPTION_TX)
        plans = observed['claims']['plans']
        payment = observed['payment']
        need(len(plans) == 1 and plans[0]['plan'] == ORIGINAL_ADOPTION_PLAN
             and plans[0]['tx'] == ORIGINAL_ADOPTION_TX and payment is not None
             and payment['transaction'] == ORIGINAL_ADOPTION_TX and payment['height'] == 226
             and observed['height'] >= 227 and payment['ordinary_transfer'] is False
             and payment['fee'] == 0 and payment['nullifiers'] == [] and payment['outputs'] == [],
             'FRESH_AUTHENTICATED_ORIGINAL_ADOPTION_INCLUSION_REQUIRED')
        confirmed = self.owner(config, {'op': 'confirm', 'plan': ORIGINAL_ADOPTION_PLAN})
        need(confirmed['plan'] == planned['plan'] == ORIGINAL_ADOPTION_PLAN
             and confirmed['transaction'] == ORIGINAL_ADOPTION_TX and confirmed['height'] == 226
             and confirmed['payout_atoms'] == 0 and confirmed['payout_nullifier'] is None,
             'AUTHENTICATED_ORIGINAL_ADOPTION_CONFIRMATION')
        save(ROOT/'adoption-reconciliation-confirmed-01.json', {
            'schema': 'cec-dpos-i5-original-adoption-confirmed-v1', 'plan': ORIGINAL_ADOPTION_PLAN,
            'transaction': ORIGINAL_ADOPTION_TX, 'height': confirmed['height'],
            'authenticated_height': observed['height'], 'original_send_attempts': 1, 'corrected_send_attempts': 1})
        return {'planned': planned, 'transaction': ORIGINAL_ADOPTION_TX, 'height': confirmed['height'], 'confirmed': confirmed}

    def execute(self, *, _resume=None):
        need(_resume is None or _resume is _INITIAL_PROTECTION_CONTINUATION or _resume is _INITIAL_ADOPTION_CONTINUATION
             or _resume is _ADOPTION_RECONCILIATION_CONTINUATION or _resume is _ADOPTION_CONFIRMATION_CONTINUATION
             or _resume is _GUARD_REPAIR_CONFIRMATION_CONTINUATION,
             'EXACT_ORIGINAL_JOURNEY_CONTINUATION_ONLY')
        resume = _resume is not None
        adoption_resume = _resume is _INITIAL_ADOPTION_CONTINUATION
        reconcile = _resume is _ADOPTION_RECONCILIATION_CONTINUATION
        guard_repair = _resume is _GUARD_REPAIR_CONFIRMATION_CONTINUATION
        confirm_only = _resume is _ADOPTION_CONFIRMATION_CONTINUATION or guard_repair
        self.run.start()
        self.until(self.height, lambda height: height >= 2, 'INITIAL_NATIVE_HISTORY')
        self.clock(resume=resume)
        if not resume:
            self.phase('create')
        provider_label = None
        if guard_repair:
            provider_label = 'providers-guard-repair-01'
        elif confirm_only:
            provider_label = 'providers-confirmation-01'
        elif reconcile:
            provider_label = 'providers-reconciliation-01'
        elif adoption_resume:
            provider_label = 'providers-adoption-repair-01'
        self.providers(resume=resume, label=provider_label)
        if reconcile or confirm_only:
            config = ROOT/'captures/journey-output-005.json'
        elif adoption_resume:
            config = ROOT/'captures/journey-output-005.json'
            self.owner(config, {'op': 'sync', 'height': self.current()})
        else:
            self.phase('protect')
            self.phase('contacts')
            height = self.current()
            _, config = self.phase('config', height=height)
        generated = read_json(ROOT/'native/generated-public.json')
        owners = read_json(ROOT/'identities.json')['owners']
        entitlements = [row for row in generated['genesis_entitlements']
                        if row['owner_hex'] == owners['carol'] and row['role'] == 'delegation']
        need(len(entitlements) == 1, 'EXACT_GENESIS_DELEGATOR_ENTITLEMENT')
        if confirm_only:
            adoption = self.confirm_original_adoption(config)
        elif reconcile:
            adoption = self.reconcile_adoption(config)
        else:
            adoption = self.operation(config, {'op': 'adopt', 'entitlement': entitlements[0]['identity_hex']})
        request = self.operation(config, {'op': 'request', 'claim': adoption['planned']['outputs'][0],
                                         'units': 2048000000000001}, confirm=False)
        parameters = read_json(ROOT/'prospective-plan.json')['native']
        initial, epoch = parameters['initial_height'], parameters['epoch_blocks']
        need(type(request['height']) is int and initial <= request['height'] <= 4096, 'FINITE_REQUEST_INCLUSION_HINT')
        # Same initial-height/epoch rule as staking::is_snapshot. The original
        # plan is pinned at entry; actual request and E are authenticated below.
        snapshot = ((request['height']-initial+1+epoch-1)//epoch)*epoch+initial-1
        effective = snapshot+2
        offline = self.take_original_owner_offline(effective)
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

    def resume_original_restore(self, *, imported_rebind=False, imported_history=False, metadata_repair=None):
        history02 = metadata_repair is _HISTORY_REPAIR02_CONTINUATION
        need(metadata_repair is None or (history02 and imported_history), 'EXACT_METADATA_REPAIR_CONTINUATION')
        need(not (imported_rebind and imported_history), 'EXACT_ORIGINAL_RESTORE_MODE')
        self.run.start()
        self.until(self.height, lambda height: height >= (579 if history02 else (557 if imported_history else 484)), 'ORIGINAL_POST_EXIT_NATIVE_HISTORY')
        self.clock(resume=True)
        if imported_rebind:
            self.make_original_credentials_unavailable()
        self.providers(resume=True, label='providers-history-repair-02' if history02 else ('providers-history-repair-01' if imported_history else ('providers-rebind-repair-01' if imported_rebind else 'providers-restore-repair-01')))
        evidence = read_json(CHECKOUT/'.local/dpos-i5-exit-inclusion484-01.json')
        adoption = {'planned': read_json(ROOT/'captures/014-claim-adopt/stdout'),
                    'transaction': ORIGINAL_ADOPTION_TX, 'height': 226,
                    'confirmed': read_json(ROOT/'captures/022-claim-confirm/stdout')}
        request = {'planned': read_json(ROOT/'captures/023-claim-request/stdout'),
                   'transaction': evidence['transaction'], 'height': evidence['height'], 'confirmed': None}
        result = self.finish_after_request(adoption, request, request['planned']['inputs'][0],
            evidence['snapshot_height'], evidence['effective_height'], read_json(ROOT/'original-owner-offline.json'),
            restore_stage='resume-restore-04' if history02 else ('resume-restore-03' if imported_history else ('resume-restore-02' if imported_rebind else 'resume-restore')))
        if imported_rebind or imported_history:
            loss = read_json(ROOT/'owner-credential-unavailability-01.json')
            native = loss['native_after_rename']
            block = read_json(ROOT/'history'/f'block-{native["height"]}.json')
            if 'result' in block:
                block = block['result']
            need(block['block_id']['hash'].lower() == native['block_hash'].lower()
                 and block['block']['header']['chain_id'] == native['chain_id'], 'SIGNED_REPLAY_BINDS_ADDITIONAL_CREDENTIAL_LOSS')
            result['additional_credential_unavailability'] = loss
        return result

    def finish_after_request(self, adoption, request, request_id, snapshot, effective, offline, *, restore_stage='restore'):
        need(restore_stage is None or restore_stage in ('restore', 'resume-restore', 'resume-restore-02', 'resume-restore-03', 'resume-restore-04', 'resume-restore-r1', 'resume-restore-r1-history', 'resume-restore-r1-published'), 'EXACT_ORIGINAL_RESTORE_STAGE')
        if restore_stage is not None:
            self.phase(restore_stage, output=ROOT/'restore-result.json')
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
        realization = self.operation(restored_config, {'op': 'realize', 'claim': request['planned']['outputs'][-1]})
        maturity = int(result['maturity_seconds'])
        self.until(self.time_hint, lambda seconds: seconds >= maturity, 'NATIVE_MATURITY_OBSERVATION', 7200)
        self.owner(restored_config, {'op': 'sync', 'height': self.current()})
        mature, _ = self.phase('status', restored=True, request=request_id)
        need(mature['native_seconds'] >= maturity and mature['exit_result'] == result,
             'AUTHENTICATED_ORIGINAL_MATURITY_AND_RESULT')
        closure = self.operation(restored_config, {'op': 'close', 'claim': realization['planned']['outputs'][0]})
        redemption = self.operation(restored_config, {'op': 'redeem', 'claim': closure['planned']['outputs'][0]})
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
        observed_native = offline['native_after_rename']
        block = read_json(ROOT/'history'/f'block-{observed_native["height"]}.json')
        if 'result' in block:
            block = block['result']
        need(block['block_id']['hash'].lower() == observed_native['block_hash'].lower()
             and int(block['block']['header']['height']) == observed_native['height'] < effective
             and block['block']['header']['chain_id'] == observed_native['chain_id'],
             'SIGNED_REPLAY_BINDS_BEFORE_E_NATIVE_OBSERVATION')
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
        need(int(replay['collected_fees_atomic']) == 7
             and int(replay['outstanding_fee_holdings_atomic']) == 0, 'EXACT_ONCE_FEE_DISPOSITION')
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
                'original_owner_offline': offline,
                'immutable_exit': result, 'adoption': adoption, 'request': request, 'recovered_request': recovered_request,
                'realization': realization, 'closure': closure, 'redemption': redemption,
                'onward': onward, 'sender': sender, 'recipient': recipient, 'replay': replay,
                'empty_native_blocks': empty, 'nonempty_native_blocks': final_height-empty,
                'conserved_quanta': str(total_quanta)}


def execute(args):
    result, store, runtime = preflight(args.artifact_build, scale=args.window_scale_seconds)
    need(args.worker_build is not None and args.engine_guard_candidate is not None, 'COMPLETE_JOURNEY_ARTIFACTS_REQUIRED')
    worker_id, workers = store.select(args.worker_build)
    worker_roles = {'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier', 'current_discovery'}
    need(set(workers['roles']) == worker_roles, 'EXACT_CURRENT_WORKER_ROLE_SET')
    lab = load_lab()
    lab.reference_guard_candidate(args.engine_guard_candidate, dpos_i5=True)
    gate = read_json(R1_GATE)
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    need(gate.get('schema') == 'cec-dpos-i5-r1-reviewed-v1'
         and gate.get('review') == 'PASS' and gate.get('focused_checks') == 'PASS'
         and gate.get('source_revision') == revision
         and gate.get('runtime_build') == result['runtime_build']
         and gate.get('worker_build') == worker_id
         and gate.get('fixture_root') == str(ROOT), 'R1_FOCUSED_REVIEW_AND_ARTIFACT_GATE')
    need(all(build.get('provenance', {}).get('source_revision') == revision
             and build['provenance'].get('source_dirty') is False
             for build in (runtime, workers)), 'R1_COHERENT_CLEAN_BUILD_SOURCE')
    save(R1_CONSUMED, {'schema': 'cec-dpos-i5-r1-fixture-consumed-v1',
                      'source_revision': revision, 'review_gate_sha256': retained_sha(R1_GATE),
                      'fixture_root': str(ROOT), 'unix_seconds': int(time.time())})
    # Complete all known configuration/artifact checks before this one fresh
    # identity boundary. A retained root is never automatically retried.
    ancestor = CHECKOUT/'.local'
    info = ancestor.lstat()
    need(ancestor.resolve() == ancestor and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid(), 'CANONICAL_OWNED_LOCAL_ANCESTOR')
    for path in [CHECKOUT/'.local/CEC-DPoS', ROOT.parent, ROOT]:
        private_dir(path)
    for name in ('captures', 'history'):
        private_dir(ROOT/name)
    save(ROOT/'prospective-plan.json', result['plan'])
    roles = {name: {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
             for name, row in {**runtime['roles'], **workers['roles']}.items()}
    save(ROOT/'runtime.json', {'schema': 'cec-dpos-i5-runtime-v1', 'native_directory': str(ROOT/'native'),
                              'runtime_build': result['runtime_build'], 'worker_build': worker_id, 'roles': roles})
    save(ROOT/'identity-input.json', {'schema': 'cec-dpos-i5-identity-v1', 'root': str(ROOT)})
    capture = Capture()
    journey = None
    success = False
    error = None
    try:
        capture.call('identities', [roles['wallet']['path'], 'dpos-genesis', 'identity', ROOT/'identity-input.json', ROOT/'identities.json'], 300)
        identities = read_json(ROOT/'identities.json')
        profile = capture.call('compiled-profile', [roles['generator']['path'], '__profile_identity'], 300)
        plan = read_json((CHECKOUT/'crates/cec-lab/examples/local-plan.json').resolve())
        plan.update(validator_count=1, wallets=['alice', 'bob', 'carol'], nam_owners=identities['owners'],
                    nam_admission_key_hex=identities['admission_key_hex'], pndr_local_authorization=True,
                    dpos_i5={'initial_height': 1, **result['plan']['staking'],
                             'local_profile_hex': profile['dpos_i5_local_profile_hex']})
        plan['consensus_limits'].update(max_transaction_bytes=67000, max_frame_bytes=131072,
                                       max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
        plan['local'].update(checkpoint_interval_ms=result['plan']['native']['checkpoint_interval_ms'],
                             initializer_proof_threads=2)
        save(ROOT/'plan.json', plan)
        capture.call('initialize', [sys.executable, '-B', CHECKOUT/'scripts/cec-lab', 'init',
            '--artifact-build', result['runtime_build'], '--engine-guard-candidate', args.engine_guard_candidate,
            '--input', ROOT/'plan.json', '--run', ROOT/'native'], 3600)
        run = lab.Run(ROOT/'native')
        run.enforce_workload_envelope()
        journey = Journey(capture, lab, run, roles)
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



def continue_r1_preprovision(args):
    """Finish only the consumed R1 fixture's diagnosed pristine init prefix."""
    runtime_id = 'ccacafbf676fa3d1e16d012fb960c1d5f5d20b21d80c6ad7182bc854621ecc6c'
    worker_id = '987db8bf15bbea4a050cc72e88e49c845fb33d2933d923925f4ee48fb6a9fa80'
    need(CHECKOUT == CANONICAL_CHECKOUT and ROOT == CHECKOUT/'.local/CEC-DPoS/S04-I5/run-r1-01'
         and args.artifact_build == runtime_id and args.worker_build == worker_id
         and args.window_scale_seconds == 60, 'EXACT_R1_PRISTINE_CONTINUATION')
    consumed = read_json(R1_CONSUMED)
    need(consumed.get('source_revision') == 'f868184c7e9165e050f567578312d5bf85bf6907'
         and consumed.get('fixture_root') == str(ROOT)
         and consumed.get('review_gate_sha256') == retained_sha(R1_GATE), 'ORIGINAL_R1_CONSUMPTION_RETAINED')
    need(retained_sha(ROOT/'runtime.json') == 'a13e3111b3ffc75e9f5a78a4ae6cecd8ad30b782a64427cd02221a83dcbbaaec'
         and retained_sha(ROOT/'execution-outcome.json') == '8f75eb644bded3b7c2889b1a9907c8b280f98d3a4c86bb952f09acc2cee3c7d6',
         'ORIGINAL_R1_BINDING_AND_FAILURE_RETAINED')
    labels = {'001-identities', '002-compiled-profile', '003-initialize'}
    need({p.name for p in (ROOT/'captures').iterdir() if p.is_dir()} == labels, 'R1_NO_UNCERTAIN_LATER_PHASE')
    for label, code in [('001-identities', 0), ('002-compiled-profile', 0), ('003-initialize', 1)]:
        need(read_json(ROOT/'captures'/label/'result.json') == {'exit_code': code}, 'R1_ORIGINAL_PHASE_RESULTS')
    failure = b''.join((ROOT/'captures/003-initialize'/name).read_bytes() for name in ('stdout', 'stderr'))
    need(json.loads(failure) == {'status': 'FAIL', 'error': 'DPOS_I5_EXACT_FRESH_ROOT_REQUIRED'}, 'R1_EXACT_PRISTINE_INIT_FAILURE')
    for name in ('service-origin.json', 'clock', 'provider-plan', 'saved-recovery', 'recovery', 'result.json',
                 'execution-outcome-r1-preprovision-01.json'):
        need(not os.path.lexists(ROOT/name), 'R1_PREPROVISION_ONLY')
    runtime = read_json(ROOT/'runtime.json')
    need(runtime.get('runtime_build') == runtime_id and runtime.get('worker_build') == worker_id,
         'R1_ORIGINAL_RUNTIME_IDS')
    store = artifact_module().Store(create=False)
    _, workers = store.select(worker_id)
    need(workers.get('provenance', {}).get('source_revision') == 'f868184c7e9165e050f567578312d5bf85bf6907'
         and set(workers['roles']) == {'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier', 'current_discovery'},
         'R1_ORIGINAL_WORKERS')
    roles = runtime['roles']
    need(set(roles) == RUNTIME_ROLES | set(workers['roles']) and all(
         roles[name] == {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
         for name, row in workers['roles'].items()), 'R1_ORIGINAL_WORKER_ROLE_BYTES')
    capture = Capture(); capture.ordinal = 3
    journey = None; success = False; error = None
    try:
        completion, frozen, run = load_lab().complete_dpos_i5_r1_preprovision(ROOT/'native')
        folder = ROOT/'captures/004-r1-preprovision-completion'; private_dir(folder)
        capture.ordinal = 4
        save(folder/'result.json', {'exit_code': 0, 'completion': completion})
        run.enforce_workload_envelope()
        journey = Journey(capture, frozen, run, roles)
        outcome = journey.execute(); save(ROOT/'result.json', outcome); success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-r1-preprovision-01.json')


_R1_POSTFENCE_HASHES = {
    'service-origin.json': 'a7d57fbebf0a5f5ce8696221d6e0cdf4efc5cec98011e8065d632827815e69c5',
    'clock': 'b457da7ea4e48f165fa0f05cead5dfe67496c438ea579ac403f778edcf5db259',
    'funding-origin': 'ba80c3f4c1cc0505b51d73b7a0b8b8e4ddf705b74f0efcd5d3fd48583911b4df',
    'runtime.json': 'a13e3111b3ffc75e9f5a78a4ae6cecd8ad30b782a64427cd02221a83dcbbaaec',
    'execution-outcome-r1-preprovision-01.json': 'b0038b2f32197fa12fa62e1c8f5f2fc931f0daf6eef0a35279bf22a11e432a90',
    'native/manifest.json': 'e6dc4053b353cff8c7d5c843882eab108b66ee7e1f1dab5af1079c0795564656',
    'native/processes.json': '82d75cc567017c77863b406eb30dbbc319703732101a1a6c45ccfc9b948ac8d5',
    'native/native-signing-guards/v000.json': '7a37e1990f2c9aba6779f2b827b16ff5dce82d66c5285ef94012cb3fc9bd68bc',
    'captures/018-owner-restore/stderr': '7e2e23734ef4ada5c0f662a78ec4483e18e3bd38d6b034f4fd2686cf999ff8f0',
    'captures/018-owner-restore/process.json': 'b93ee2bb5c573a7628de08e7f5ae612473dc8cf0efbfebba3c5300b47de9e76d',
    'captures/providers/stderr': '0df225558f30b119c7939122577f836c3cc101f94da63e0aedb36577b7b6126c',
    'original-owner-offline.json': '7e8f4f762a4e4e85c6354e78c0b95486525e02eef4496aa02f623c92cac51444',
    'original-public-bindings': '32f8d61c17f3df211bf998977cd6e10f380a488b468d1bbdbd2dd50a7ea4ddde',
    'recovery/r/same-pair-fence': 'df0baf386e85c9f89d36927c0c877d70b01e01b2bdf05d33128a48524c9ba1a5',
    'recovery/r/writer-context': '550245af21c33d6024516aee2442c95c4c74a124b64fdfeb92d40be391a2546e',
    'recovery/r/restored/keyring/current-head': '9b7c1d8ecbdd46709f26f1f0a045b252aa4e81be782546f539f9e73643b992e2',
    'recovery/r/restored/keyring/pndr-restore-incomplete': '3f1530ce23ba3504eadc2291d9d52008d3450786bd98a5b07d1f8b8fd0d5888b',
    'recovery/r/restored/keyring/pndr-prepared-history-9b7c1d8ecbdd46709f26f1f0a045b252aa4e81be782546f539f9e73643b992e2': '8769226641c07b00c6e06881968c4d38a764301f477dce6c24399bade921fa80',
    'r/send/native-15/native-binding': 'd8b3b9cf1a1a1c8c9bd89ceea0d75037e626aa93689263b5c74e8ebcc5d8dbc3',
    'r/send/native-15/archive': '90908d5214de09d047d360dea46500ebbc2a52e8ad74be8207c9ef4dd12f57ba',
    'r/send/native-15/descriptor': '9dd6338825e8bb4bfde7fd9341d44e519585c5023174afa72a9b48e9f3cf72e5',
}
_R1_PENDING_NAMES = {'archive', 'capsule', 'descriptor', 'native-binding', 'parent-committed',
    'restored-archive', 'restored-descriptor', 'stream', 'writer-0', 'writer-1'} | {
    f'owner-{role}.{suffix}' for role in (2, 3) for suffix in ('exit', 'request', 'stderr', 'stdout')}

# The first diagnosed continuation stopped at provider inventory before capture019.
# These append-only bindings replace only its advanced clock/native highwater;
# every original recovery/candidate binding above remains mandatory.
_R1_STARTUP_HASHES = {
    'clock': '39103d465e30c0828a9e353e3ca059b3f4a5c2b17723716f0c7ed4746a1ee179',
    'native/processes.json': 'ce68884d01fd50ccaaa915c1d42071f89ffaff133cb1c83666bf9522b873d526',
    'native/native-signing-guards/v000.json': 'ffba40062a45df9257b5cbe66994f8d440cc8416aaa5db17b47966bd59ebe070',
    'r1-successor-selection.json': 'df02122386d7b0eb7a9002d0211f8091c525c52c7f296200b0ab2ab794eedda2',
    'r1-successor-continuation.json': 'af9c7a58b70e9a6ce41765ec90543fa62b129ef4f74e447b52bf6698f96338b2',
    'execution-outcome-r1-successor-01.json': 'c776eb8f4105098304b2a3c3171d159be293cc0719f0a741bf80194790a26288',
    'captures/providers-r1-successor/stderr': '01fee70b1fd1c26c7059f7c3ca91e9d2857f51dc99daa0976a3b3e3b035212fb',
    'captures/providers-r1-successor/process.json': '46ccbe438ff6ff2be2d2bd13983fb50bc4b56919d349df449ea1ab4ab3b130ef',
}


_R1_ENTRY_HASHES = {
    'clock': '604cf5f7be2adf35a68906f6d3de40d99f5b29636e2434d3f018eb3da17e6504',
    'native/processes.json': '8fa57673c35a326079f17dd7f8b23656ec51454ebee9fd527832ae0d64d7b17d',
    'r1-startup-selection.json': '6625af5833828b280aeff72ae0b6a962df991491e317be7c03d033679ed8fc16',
    'r1-startup-continuation.json': '9b4f5da81c81ecafeeb543795ea74988f1cad023d2a5516787b0c40cec21da05',
    'execution-outcome-r1-startup-01.json': '3f830d11510f50bae8cdfb1be33f89b8680fc7002c2b48be6748979679435bbf',
    'captures/providers-r1-startup/stderr': '38069eb07301fd4aba9206048420a2a3141566d47971aa69ef865a20de4d4f9b',
    'captures/providers-r1-startup/process.json': '85e52496629a0c647802351bda9527d4a7c2f44ce6f8f7a48fe3beb36036d8fe',
}


_R1_HISTORY_HASHES = {
    'clock': '3f0696fb8c4b53883448b7ae6588198bf454387c4e4177570b8cb9bc22258a53',
    'native/processes.json': '53bc35e1696051340228ff605149757a23742dae552611aed8bdc63c3b70aaac',
    'native/native-signing-guards/v000.json': 'e0db00bf36918a5c765a88f1ea7d75d69aa7b21277251ffa7613b6824ab7b33c',
    'r1-entry-selection.json': '3cc32def3838c3b0deb10d73fbd237f03f70ba49e7277471f34914699315cd4f',
    'r1-entry-continuation.json': '9d464cb81d2167e5d19f5add2d346550b4bc469f8fa3ce8b081bc507b94d0d37',
    'execution-outcome-r1-entry-01.json': 'fd2fa71269acdb05c3598f8ed1747921d8be047cc4bcdd9a6fe5c6b0538d790a',
    'captures/providers-r1-entry/stderr': 'e04a0b7fd5bf6d29af75501e8298f3c25f714b69681e159e9e4d73a6223c8a33',
    'captures/providers-r1-entry/process.json': '910332bdb98cdc9deee19486e30926e9ed5950c5deb823d7445fd0022372e1fc',
    'captures/019-owner-resume-restore-r1/stderr': 'f3d833b507ddc1fc3667f2e72676bcb3f149e9c483df32d0daa8a83d97d9e48b',
    'captures/019-owner-resume-restore-r1/process.json': 'a03f8aac05715aba5dc53770129ebf4d2bd5f70dfa025624b0a748d1ec8839c1',
    'captures/019-owner-resume-restore-r1/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f',
}


_R1_PUBLISHED_HASHES = {
    'clock': 'c53c72b4344148eddd88687b05a83996f32c478838f487047bbd5b63c99a8e22',
    'native/processes.json': '5b421460fd86653e231eb09944ab7cbf755d3b74d393d66dacc018c40dd001ae',
    'native/native-signing-guards/v000.json': '5c66b1dbafb202b72736e844a5c73bd5c02c7426e8619528e49815a6b82cfa05',
    'r1-history-selection.json': 'ea93fe697069885ac02830f6a70f4f21aa4f15f2fe77e63b757ed987a9e6fa6d',
    'r1-history-continuation.json': '730b9c99779cd417e6d72b0506d29e7826ebbdc94862c3a0c032e98478df5a1a',
    'execution-outcome-r1-history-01.json': 'f0df10f73f5b24a80b0f98ec06d4f6acde8c05f394aad1e03769f71a20d358e2',
    'captures/providers-r1-history/stderr': '02ef37e5b75131e44fb9bc9ec29adbb93d7d8b4d5a9a97841b88f325e1c093eb',
    'captures/providers-r1-history/process.json': '2834d106991edab4d8ea0389575dc8f738a26de14180eb33f0bc026aeb64f05f',
    'captures/020-owner-resume-restore-r1-history/stderr': '32ad4d5fa850161138a7dd3de00819611702d77487e9dc0e95d667a33e56db40',
    'captures/020-owner-resume-restore-r1-history/process.json': '53850ddbcac45d0fef3201cd22ef037c330a064950f14062ae35b6ec4c777133',
    'captures/020-owner-resume-restore-r1-history/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f',
    'recovery/r/restored/keyring/current-head': '5ebe73eaa9b2af66ed6c08dc15ba3d0ac6d1f716d70ff82aec65adec6af4b319',
    'r/send/native-15/committed': '2bf84742a9871681b7c81780f23248251a44d77e5493a2d05f4a379b958a8e00',
    'r/send/native-16/committed': '6fb238affb5bfaca6e82f4bc0188a3dde5f8f0c66df54052926d2e43e46ec9f3',
    'r/send/native-16/native-binding': '9d22265feafed3457116ce53bbb3fe27f8c9da73e84854e43c73d4459c612204',
    'r/send/native-16/archive': 'ecf31d23ed5b2bde7ede34e9989e815b21e9200448bbe271a9ed212bc43d76c9',
    'r/send/native-16/descriptor': '9490246ec7152b98e47df21215e14f81474dad9e15f030ef2b474b5eba98d63e',
}


def _r1_continuation_names(startup_repair, entry_repair=False, history_repair=False, published_repair=False):
    need((not entry_repair or startup_repair) and (not history_repair or entry_repair)
         and (not published_repair or history_repair), 'R1_ENTRY_RETAINS_STARTUP_CONTEXT')
    label = 'r1-published' if published_repair else ('r1-history' if history_repair else ('r1-entry' if entry_repair else ('r1-startup' if startup_repair else 'r1-successor')))
    return label, f'{label}-selection.json', f'{label}-continuation.json', f'execution-outcome-{label}-01.json'


def _check_r1_provider_entrypoint(path):
    # With no arguments the maintained wrapper refuses before reading any plan
    # or opening a service. This verifies the actual executable, not its label.
    probe = subprocess.run([str(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=10, check=False)
    need(probe.returncode == 1 and probe.stdout == b''
         and probe.stderr == b'S17_MAILBOX_DRIVER FAIL 2\n', 'R1_EXACT_S17_PROVIDER_ENTRYPOINT')


def _validate_r1_postfence_shape(capture_labels, pending_names, absent, *, startup_repair=False, entry_repair=False, history_repair=False, published_repair=False):
    expected = {'providers'} | {f'{n:03}-{label}' for n, label in enumerate((
        'identities', 'compiled-profile', 'initialize', 'r1-preprovision-completion', 'owner-create',
        'owner-protect', 'owner-contacts', 'owner-config', 'claim-adopt', 'claim-prove', 'claim-submit',
        'claim-sync', 'claim-confirm', 'claim-request', 'claim-prove', 'claim-submit', 'owner-inventory',
        'owner-restore'), 1)}
    if startup_repair:
        expected.add('providers-r1-successor')
    if entry_repair:
        need(startup_repair, 'R1_ENTRY_RETAINS_STARTUP_CONTEXT')
        expected.add('providers-r1-startup')
    if history_repair:
        need(entry_repair, 'R1_ENTRY_RETAINS_STARTUP_CONTEXT')
        expected.update(('providers-r1-entry', '019-owner-resume-restore-r1'))
    if published_repair:
        need(history_repair, 'R1_ENTRY_RETAINS_STARTUP_CONTEXT')
        expected.update(('providers-r1-history', '020-owner-resume-restore-r1-history'))
    need(capture_labels == expected and (pending_names is None if published_repair else pending_names == _R1_PENDING_NAMES) and all(absent),
         'EXACT_R1_POST_FENCE_FAILURE_ONLY')


def prepare_r1_successor(args, *, startup_repair=False, entry_repair=False, history_repair=False, published_repair=False):
    """Read-only admission of this one stopped pending publication and two roles."""
    need(CHECKOUT == CANONICAL_CHECKOUT and ROOT.name == 'run-r1-01'
         and args.artifact_build == 'ccacafbf676fa3d1e16d012fb960c1d5f5d20b21d80c6ad7182bc854621ecc6c'
         and args.worker_build == '987db8bf15bbea4a050cc72e88e49c845fb33d2933d923925f4ee48fb6a9fa80'
         and args.window_scale_seconds == 60 and args.successor_build is not None,
         'EXACT_R1_SUCCESSOR_CONTINUATION')
    hashes = {**_R1_POSTFENCE_HASHES, **(_R1_STARTUP_HASHES if startup_repair else {}),
              **(_R1_ENTRY_HASHES if entry_repair else {}), **(_R1_HISTORY_HASHES if history_repair else {}),
              **(_R1_PUBLISHED_HASHES if published_repair else {})}
    need(all(retained_sha(ROOT/name) == digest for name, digest in hashes.items()),
         'R1_POST_FENCE_RETAINED_BYTES')
    retained_clock_seconds, funding_deadline = retained_r1_clock(startup_repair=startup_repair, entry_repair=entry_repair, history_repair=history_repair, published_repair=published_repair)
    label, selection_name, continuation_name, outcome_name = _r1_continuation_names(startup_repair, entry_repair, history_repair, published_repair)
    checking_workspace = 'recovery/kit-check-r1-published' if published_repair else ('recovery/kit-check-r1-history' if history_repair else 'recovery/kit-check-r1-successor')
    if published_repair:
        # Controller admission only; signed CURRENT/local/WAL/replay/private
        # binding is independently established by the maintained restore path.
        need({p.name for p in (ROOT/'r/send').glob('native-*')} == {f'native-{i}' for i in range(1,17)},
             'R1_EXACT_COMPLETED_PUBLICATION_PREFIX')
    _validate_r1_postfence_shape(
        {p.name for p in (ROOT/'captures').iterdir() if p.is_dir()},
        None if published_repair else {p.name for p in (ROOT/'r/send/native-15').iterdir()},
        [not os.path.lexists(ROOT/name) for name in ('w/r', 'result.json', 'restore-result.json',
            selection_name, continuation_name, 'recovery/r/restore-complete',
            checking_workspace, outcome_name)], startup_repair=startup_repair, entry_repair=entry_repair, history_repair=history_repair, published_repair=published_repair)
    need(read_json(ROOT/'captures/018-owner-restore/result.json') == {'exit_code': 1}, 'R1_CAPTURE018_RETAINED_FAIL')
    parent = (ROOT/'r/send/native-15/parent-committed').read_bytes()
    need(parent == (ROOT/'recovery/r/same-pair-fence').read_bytes(), 'R1_EXACT_RETAINED_FENCE_PARENT')
    prior_outcome = ('execution-outcome-r1-history-01.json' if published_repair else ('execution-outcome-r1-entry-01.json' if history_repair else
        ('execution-outcome-r1-startup-01.json' if entry_repair else
        ('execution-outcome-r1-successor-01.json' if startup_repair else 'execution-outcome-r1-preprovision-01.json'))))
    outcome = read_json(ROOT/prior_outcome)
    need(outcome['native_stop']['status'] == 'STOPPED' and outcome['cleanup_errors'] == []
         and outcome['real_clock_error'] is None
         and ([p['exit_code'] for p in outcome['owned_children']] == ([0] if history_repair else [1]) if startup_repair
              else all(p['exit_code'] == 0 for p in outcome['owned_children'])),
         'R1_ALL_OWNED_SERVICES_STOPPED')
    if startup_repair:
        need(outcome['success'] is False and outcome['error'] == ('PHASE_FAILED_SEE_PRIVATE_CAPTURE' if history_repair else 'OWNED_PROVIDER_STOPPED'),
             'R1_DIAGNOSED_STARTUP_FAILURE_ONLY')
    consumed = read_json(R1_CONSUMED)
    need(consumed['fixture_root'] == str(ROOT) and consumed['source_revision'] == 'f868184c7e9165e050f567578312d5bf85bf6907',
         'R1_ORIGINAL_FIXTURE_RETAINED')
    store = artifact_module().Store(create=False)
    _, build = store.select(args.successor_build)
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=CHECKOUT, text=True).strip()
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT)
         and set(build['roles']) == {'provider', 'wallet'}
         and build['provenance'].get('schema') == 'cec-dpos-i5-r1-successor-build-v1'
         and build['provenance'].get('source_revision') == revision
         and build['provenance'].get('source_tree') == tree
         and build['provenance'].get('source_dirty') is False
         and build['provenance'].get('original_runtime') == args.artifact_build
         and build['provenance'].get('original_workers') == args.worker_build
         and build['provenance'].get('entrypoints') == {'provider': 's17-coordinator', 'wallet': 'cec-wallet'}
         and build['provenance'].get('focused_checks') == 'PASS'
         and build['provenance'].get('bounded_review') == 'PASS', 'R1_REVIEWED_COMMITTED_CORRECTIVE_ROLES')
    if startup_repair:
        need(build['provenance'].get('repair_stage') == ('owned-published-restore' if published_repair else ('retained-history-data' if history_repair else ('coordinator-entry' if entry_repair else 'bare-history-startup')))
             and build['provenance'].get('prior_correction') == ('79dc238c63eb42f452590c2bf6b31a2b6e29ec77f0e478401089a872dbaf52b3' if published_repair else ('d6328ead84f90da394eb54ff886be62b39eb7e2dd8df551f74dbb3a60deeb1bc' if history_repair else ('2e8f38daf30ad01cff82941f8c03a1c04614fa66060a55d2a0185d1087781491' if entry_repair else '965b7f28daab0f71f2ff3d550aba918c273e074292a56999a23e61621d54f704'))),
             'R1_SOURCE_BOUND_STARTUP_CORRECTION')
    original = read_json(ROOT/'runtime.json')['roles']
    replacements = {name: {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
                    for name, row in build['roles'].items()}
    need(all(replacements[name] != original[name] for name in replacements), 'R1_ONLY_CORRECTIVE_ROLES')
    _check_r1_provider_entrypoint(replacements['provider']['path'])
    lab = load_lab()
    frozen = lab._load_dpos_i5_frozen_module('cec_dpos_i5_r1_successor_original_lab',
        ROOT/'native/bin/cec-lab-driver.py', 'a4af3d635b4a27f0ae2bed9c3e7129641cf476316f3d65729cded8127c2aef5c')
    run = frozen.Run(ROOT/'native')
    processes = run.processes()
    need(run.manifest['run_id'] == 'c722be6738b24f25ab61583bb9d8d6f1'
         and all(not run.check_process(record) for record in processes), 'R1_IDENTICAL_STOPPED_NATIVE_CONTEXT')
    refs = artifact_module().process_references(ROOT, [])
    need(not refs['active_pids'], 'R1_OWNED_PREFIX_MUST_BE_STOPPED')
    selection = {'schema': 'cec-dpos-i5-r1-successor-selection-v1', 'run_id': run.manifest['run_id'],
        'original_runtime_sha256': retained_sha(ROOT/'runtime.json'), 'manifest_sha256': run.manifest_hash,
        'original_roles': original, 'replacement_roles': replacements,
        'source_revision': revision, 'source_tree': tree, 'artifact_build': args.successor_build,
        'prior_outcome_sha256': retained_sha(ROOT/prior_outcome),
        'helper_sha256': retained_sha(CHECKOUT/'scripts/dpos-i5.py'),
        'original_clock_origin_sha256': _R1_POSTFENCE_HASHES['service-origin.json'],
        'retained_clock_sha256': hashes['clock'],
        'retained_clock_seconds': retained_clock_seconds, 'original_funding_deadline': funding_deadline}
    if startup_repair:
        selection.update({'repair_stage': 'bare-history-startup',
            'prior_selection_sha256': _R1_STARTUP_HASHES['r1-successor-selection.json'],
            'prior_continuation_sha256': _R1_STARTUP_HASHES['r1-successor-continuation.json']})
    if entry_repair:
        selection.update({'repair_stage': 'coordinator-entry',
            'prior_startup_selection_sha256': _R1_ENTRY_HASHES['r1-startup-selection.json'],
            'prior_startup_continuation_sha256': _R1_ENTRY_HASHES['r1-startup-continuation.json']})
    if history_repair:
        selection.update({'repair_stage': 'retained-history-data',
            'prior_entry_selection_sha256': _R1_HISTORY_HASHES['r1-entry-selection.json'],
            'prior_entry_continuation_sha256': _R1_HISTORY_HASHES['r1-entry-continuation.json']})
    if published_repair:
        selection.update({'repair_stage': 'owned-published-restore',
            'prior_history_selection_sha256': _R1_PUBLISHED_HASHES['r1-history-selection.json'],
            'prior_history_continuation_sha256': _R1_PUBLISHED_HASHES['r1-history-continuation.json']})
    return selection, frozen, run


def continue_r1_successor(args, *, startup_repair=False, entry_repair=False, history_repair=False, published_repair=False):
    selection, frozen, run = prepare_r1_successor(args, startup_repair=startup_repair, entry_repair=entry_repair, history_repair=history_repair, published_repair=published_repair)
    label, selection_name, continuation_name, outcome_name = _r1_continuation_names(startup_repair, entry_repair, history_repair, published_repair)
    capture = Capture(); capture.ordinal = 20 if published_repair else (19 if history_repair else 18)
    journey = None; success = False; error = None
    # Exclusive append-only records precede any service launch. The failed WAL
    # and capture018 are never removed, selected afresh, or copied from the loss.
    with (ROOT/f'{label}-completion.lock').open('xb') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        save(ROOT/selection_name, selection)
        save(ROOT/continuation_name, {'schema': 'cec-dpos-i5-r1-same-publication-continuation-v1',
            'run_id': selection['run_id'], 'selection_sha256': retained_sha(ROOT/selection_name),
            'original_fixture_consumption_sha256': retained_sha(R1_CONSUMED), 'created_unix_seconds': int(time.time())})
        try:
            roles = {**selection['original_roles'], **selection['replacement_roles']}
            run.enforce_workload_envelope()
            journey = Journey(capture, frozen, run, roles); journey.counter = 16 if published_repair else (15 if history_repair else 14)
            run.start(); journey.until(journey.height, lambda height: height >= 258, 'RETAINED_POST_EXIT_NATIVE_HISTORY')
            journey.clock(resume=True, r1=True, startup_repair=startup_repair, entry_repair=entry_repair, history_repair=history_repair, published_repair=published_repair)
            journey.providers(resume=True, label='providers-r1-published' if published_repair else ('providers-r1-history' if history_repair else ('providers-r1-entry' if entry_repair else ('providers-r1-startup' if startup_repair else 'providers-r1-successor'))))
            adoption = {'planned': read_json(ROOT/'captures/009-claim-adopt/stdout'),
                'transaction': read_json(ROOT/'captures/010-claim-prove/stdout')['transaction'],
                'confirmed': read_json(ROOT/'captures/013-claim-confirm/stdout')}
            adoption['height'] = adoption['confirmed']['height']
            tx = read_json(ROOT/'captures/015-claim-prove/stdout')['transaction']
            observed = journey.until(lambda: journey.api('get_payment_status', tx_id_hex=tx),
                lambda row: row.get('status') == 'CHECKPOINTED', 'RETAINED_ORIGINAL_REQUEST_INCLUSION_HINT')
            request = {'planned': read_json(ROOT/'captures/014-claim-request/stdout'),
                'transaction': tx, 'height': observed['checkpoint_height'], 'confirmed': None}
            plan = read_json(ROOT/'prospective-plan.json')['native']; initial, epoch = plan['initial_height'], plan['epoch_blocks']
            snapshot = ((request['height']-initial+1+epoch-1)//epoch)*epoch+initial-1
            offline = read_json(ROOT/'original-owner-offline.json')
            need(snapshot+2 == offline['scheduled_effective_height'], 'UNCHANGED_ORIGINAL_EXIT_SCHEDULE')
            outcome = journey.finish_after_request(adoption, request, request['planned']['inputs'][0], snapshot,
                snapshot+2, offline, restore_stage='resume-restore-r1-published' if published_repair else ('resume-restore-r1-history' if history_repair else 'resume-restore-r1'))
            save(ROOT/'result.json', outcome); success = True
            return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
        except BaseException as caught:
            error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
            raise
        finally:
            stop_owned_journey(capture, journey, success, error, ROOT/outcome_name)



_R1_RECOVERED_HASHES = {
    'clock': 'c43ad1a69e2cad760e3545c89288aaecc2bee55777f74257fd1b77bbcc94ea6a',
    'native/processes.json': '892cc76a960d5cda7c30f58cfb7c98b1c5a71724fb8c0f067adda387a676a04f',
    'native/native-signing-guards/v000.json': '350de352a74c7ee5e2a613095345039cb457ea474955886b949f8cf7472a0d29',
    'r1-published-selection.json': '65775638cd86fee7b2e9c569950a0e4f8a3cf063f3f501092b7b9701c0731255',
    'r1-published-continuation.json': 'e2fe207abc292b90575ea7b48a84c7d8b2fd034b14cc1236f153febbe7050e67',
    'execution-outcome-r1-published-01.json': 'd35cfab9287b1fd538106430366ddbe92673a65f7fdaab177fbba183668df918',
    'restore-result.json': 'c38ce737eca2d8dc6b0e845e7cf6e7b0047c1775d0b04fbeea8eee3325e840ea',
    'recovery/r/restore-complete': '2a3d7e5f09ed8bbaddc74fee11e198165a152618c631ca5a9ad0d8921c94294b',
    'recovery/r/restored/keyring/current-head': 'f3ec44daaac9ac4d0d7dcaa0588902bf36acd8e1f7f0421cd8253570cf29cde0',
    'captures/021-owner-resume-restore-r1-published/result.json': 'd24219f6de94b955cf36d25bd2aca88e2d35eef45b9317b7083f55ec8fe9653c',
    'captures/022-owner-config/result.json': 'd24219f6de94b955cf36d25bd2aca88e2d35eef45b9317b7083f55ec8fe9653c',
    'captures/023-claim-sync/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f',
    'captures/023-claim-sync/stderr': 'fc617d088a2a21453b05ebcdaf0b642d56b59db0c8b3656b1248fb7d5310e2bc',
}


def retained_r1_recovered_clock():
    hashes = {**_R1_POSTFENCE_HASHES, **_R1_RECOVERED_HASHES}
    need(all(retained_sha(ROOT/name) == hashes[name]
             for name in ('service-origin.json', 'clock', 'funding-origin')),
         'R1_RECOVERED_ORIGINAL_CLOCK_BINDINGS')
    need(not os.path.lexists(ROOT/'clock-next'), 'R1_NO_UNCERTAIN_CLOCK_UPDATE')
    return _validate_r1_clock(read_json(ROOT/'service-origin.json'),
        int.from_bytes((ROOT/'clock').read_bytes(), 'big'),
        int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big'), int(time.time()),
        startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)


def prepare_r1_recovered(args):
    """One stopped, restored owner; DATA fingerprints never grant authority."""
    need(CHECKOUT == CANONICAL_CHECKOUT and ROOT == CANONICAL_CHECKOUT/'.local/CEC-DPoS/S04-I5/run-r1-01'
         and args.artifact_build == 'ccacafbf676fa3d1e16d012fb960c1d5f5d20b21d80c6ad7182bc854621ecc6c'
         and args.worker_build == '987db8bf15bbea4a050cc72e88e49c845fb33d2933d923925f4ee48fb6a9fa80'
         and args.window_scale_seconds == 60 and args.successor_build is not None,
         'EXACT_R1_RECOVERED_CONTINUATION')
    hashes = {**_R1_POSTFENCE_HASHES, **_R1_STARTUP_HASHES, **_R1_ENTRY_HASHES,
              **_R1_HISTORY_HASHES, **_R1_PUBLISHED_HASHES, **_R1_RECOVERED_HASHES}
    # Successful restore retires only this expected incomplete marker.
    hashes.pop('recovery/r/restored/keyring/pndr-restore-incomplete')
    need(all(retained_sha(ROOT/name) == digest for name, digest in hashes.items()),
         'R1_RECOVERED_RETAINED_BYTES')
    previous, end = retained_r1_recovered_clock()
    extra = {'providers-r1-published', '021-owner-resume-restore-r1-published', '022-owner-config', '023-claim-sync'}
    labels = {p.name for p in (ROOT/'captures').iterdir() if p.is_dir()}
    need(extra <= labels, 'R1_RETAINED_RESTORE_AND_SYNC_FAILURE')
    _validate_r1_postfence_shape(labels-extra, None,
        [not os.path.lexists(ROOT/name) for name in ('w/r', 'result.json', 'r1-recovered-selection.json',
            'r1-recovered-continuation.json', 'r1-recovered-completion.lock', 'execution-outcome-r1-recovered-01.json',
            'recovery/r/restored/keyring/pndr-restore-incomplete')],
        startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)
    outcome = read_json(ROOT/'execution-outcome-r1-published-01.json')
    need(outcome == {'automatic_retry_authorized': False, 'cleanup_errors': [],
         'error': 'PHASE_FAILED_SEE_PRIVATE_CAPTURE', 'native_stop': {
             'history_preserved': True, 'process_records': 14,
             'run_id': 'c722be6738b24f25ab61583bb9d8d6f1', 'status': 'STOPPED'},
         'owned_children': [{'exit_code': 0, 'pid': 3118132}], 'real_clock_error': None,
         'retained_same_journey': True, 'success': False}, 'R1_RECOVERED_CLEAN_STOP')
    need(read_json(R1_CONSUMED)['source_revision'] == 'f868184c7e9165e050f567578312d5bf85bf6907'
         and read_json(R1_CONSUMED)['fixture_root'] == str(ROOT), 'R1_ORIGINAL_FIXTURE_RETAINED')
    store = artifact_module().Store(create=False)
    need(store.root == Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'), 'CANONICAL_ARTIFACT_STORE_REQUIRED')
    _, build = store.select(args.successor_build)
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=CHECKOUT, text=True).strip()
    provenance = build['provenance']
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT)
         and set(build['roles']) == {'wallet'}
         and provenance.get('schema') == 'cec-dpos-i5-r1-recovered-wallet-build-v1'
         and provenance.get('source_revision') == revision and provenance.get('source_tree') == tree
         and provenance.get('source_dirty') is False
         and provenance.get('prior_correction') == '4ddd28f8017174b84af285f4392f21e76e2d7971fdc4087f2e67f506ec6211e3'
         and provenance.get('original_runtime') == args.artifact_build
         and provenance.get('original_workers') == args.worker_build
         and provenance.get('repair_stage') == 'restored-owner-suffix'
         and provenance.get('focused_checks') == provenance.get('bounded_review') == 'PASS',
         'R1_REVIEWED_COMMITTED_SUFFIX_WALLET')
    # Only dpos-owner uses the correction. The unchanged journey phases and
    # provider retain their already-reviewed published-state role selection.
    prior = read_json(ROOT/'r1-published-selection.json')
    _, previous_build = store.select(prior['artifact_build'])
    roles = {**prior['original_roles'], **prior['replacement_roles']}
    need(prior['artifact_build'] == provenance['prior_correction']
         and all(prior['replacement_roles'][name] == {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
                 for name, row in previous_build['roles'].items()), 'R1_UNCHANGED_JOURNEY_ROLES')
    row = build['roles']['wallet']
    claim_wallet = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    need(claim_wallet != roles['wallet'], 'R1_CORRECTED_CLAIM_ROLE_ONLY')
    _check_r1_provider_entrypoint(roles['provider']['path'])
    frozen = load_lab()._load_dpos_i5_frozen_module('cec_dpos_i5_r1_recovered_original_lab',
        ROOT/'native/bin/cec-lab-driver.py', 'a4af3d635b4a27f0ae2bed9c3e7129641cf476316f3d65729cded8127c2aef5c')
    run = frozen.Run(ROOT/'native')
    need(run.manifest['run_id'] == 'c722be6738b24f25ab61583bb9d8d6f1'
         and run.manifest_hash == prior['manifest_sha256']
         and all(not run.check_process(record) for record in run.processes())
         and not artifact_module().process_references(ROOT, [])['active_pids'], 'R1_IDENTICAL_STOPPED_NATIVE_CONTEXT')
    return {'schema': 'cec-dpos-i5-r1-recovered-selection-v1', 'run_id': run.manifest['run_id'],
        'source_revision': revision, 'source_tree': tree, 'artifact_build': args.successor_build,
        'journey_roles': roles, 'claim_wallet': claim_wallet, 'retained_hashes': hashes,
        'retained_clock_seconds': previous, 'original_funding_deadline': end,
        'original_fixture_consumption_sha256': retained_sha(R1_CONSUMED),
        'helper_sha256': retained_sha(CHECKOUT/'scripts/dpos-i5.py')}, frozen, run


def continue_r1_recovered(args):
    selection, frozen, run = prepare_r1_recovered(args)
    capture = Capture(); capture.ordinal = 23
    journey = None; success = False; error = None
    with (ROOT/'r1-recovered-completion.lock').open('xb') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        save(ROOT/'r1-recovered-selection.json', selection)
        save(ROOT/'r1-recovered-continuation.json', {
            'schema': 'cec-dpos-i5-r1-recovered-continuation-v1',
            'run_id': selection['run_id'], 'selection_sha256': retained_sha(ROOT/'r1-recovered-selection.json'),
            'created_unix_seconds': int(time.time())})
        try:
            run.enforce_workload_envelope()
            journey = Journey(capture, frozen, run, selection['journey_roles'], claim_wallet=selection['claim_wallet'])
            journey.counter = 19
            run.start()
            journey.until(journey.height, lambda height: height >= 436, 'RETAINED_RECOVERED_NATIVE_HISTORY')
            journey.clock(resume=True, r1=True, startup_repair=True, entry_repair=True,
                          history_repair=True, published_repair=True, recovered_repair=True)
            journey.providers(resume=True, label='providers-r1-recovered')
            adoption = {'planned': read_json(ROOT/'captures/009-claim-adopt/stdout'),
                'transaction': read_json(ROOT/'captures/010-claim-prove/stdout')['transaction'],
                'confirmed': read_json(ROOT/'captures/013-claim-confirm/stdout')}
            adoption['height'] = adoption['confirmed']['height']
            tx = read_json(ROOT/'captures/015-claim-prove/stdout')['transaction']
            observed = journey.until(lambda: journey.api('get_payment_status', tx_id_hex=tx),
                lambda row: row.get('status') == 'CHECKPOINTED', 'RETAINED_ORIGINAL_REQUEST_INCLUSION_HINT')
            request = {'planned': read_json(ROOT/'captures/014-claim-request/stdout'),
                'transaction': tx, 'height': observed['checkpoint_height'], 'confirmed': None}
            plan = read_json(ROOT/'prospective-plan.json')['native']
            snapshot = ((request['height']-plan['initial_height']+plan['epoch_blocks'])//plan['epoch_blocks'])*plan['epoch_blocks']+plan['initial_height']-1
            offline = read_json(ROOT/'original-owner-offline.json')
            need(snapshot+2 == offline['scheduled_effective_height'], 'UNCHANGED_ORIGINAL_EXIT_SCHEDULE')
            outcome = journey.finish_after_request(adoption, request, request['planned']['inputs'][0],
                snapshot, snapshot+2, offline, restore_stage=None)
            save(ROOT/'result.json', outcome); success = True
            return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
        except BaseException as caught:
            error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
            raise
        finally:
            stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-r1-recovered-01.json')



_R1_UNSEALED_HASHES = {
    'clock': '1e8d1bdf5d0f7a395a0a517e7237d1d98913328f2eddb35036f768ff8907cbda',
    'native/processes.json': '372f4e672772ef20897511d15587fd73b8252e716f215c8ed1d19bdb57fe2179',
    'native/native-signing-guards/v000.json': '3d877c5687cc73cb5404e3ba6d0f9174dd741b5a1470a11ed97b057cc5c04da0',
    'recovery/r/restored/keyring/current-head': '172e072bcd2289599a95fe4cff4031475af71a4ce8f34724874bc706e7d29829',
    'r1-recovered-selection.json': '715ce57c2d0f0a2b0e2909c1aa51b7b589538d63762b47e91aefe4c75340c391',
    'r1-recovered-continuation.json': '08be14a2489099f660091e72924af7407163a12fc1f556a75abbb64999b16afd',
    'execution-outcome-r1-recovered-01.json': 'e557f0fb2156a1cd0fcf9d53b249207b541deb79b5b3420f5160e4f48d7fb72c',
    'r/send/native-33/native-binding': '1eb8a28bf4844c87249ce8ffab1f0cad4f0736f3b496d2d602705704af4016e3',
    'r/send/native-33/descriptor': '63ff05bfe0d714639f2b0e5ccba86e562ba370fdc5acc73aea79e21ecc921e20',
    'r/send/native-32/committed': '9de307ae36f217e5593b6797208432d4cba7fac25fc089478ef64d253c720c91',
}
_R1_UNSEALED_CAPTURE_HASHES = {'captures/026-claim-confirm/stdout': '89246c67a95e0111489383334f1ee3109376b7a72588b74235bb7af848454410', 'captures/028-owner-status/stdout': '412834f1622bd540f7f3bdd49556cbc12c0e737e4458bcc72a3d08ad2a4b4fd0', 'captures/029-claim-realize/stdout': 'af96fa8b23784572bcac913d3692b36b616b3bf8e957c8ff3e42bb8a08fccd2e', 'captures/030-claim-prove/stdout': 'f5d0ec0d4f68d3ce7cd5790a072179926e13363b12e716f9cb290ac66bc778b9', 'captures/033-claim-confirm/stdout': '984b7402f049f29a09f0c4bd45012dcc5e301cba5cb9455cf54e32c2c7c26413', 'captures/036-owner-status/stdout': '364aca28b50185e40c6719014db134eb0f477eabbfd637187efe83cf02359e94', 'captures/037-claim-close/stdout': '35e38917308e33fffccee69496d915499e0993ef4466748265fcda96559e9a7f', 'captures/038-claim-prove/stdout': '400771f6008f6897971f6d22610bbd12469e15c2a35eac7e3cd9544916f07644', 'captures/041-claim-confirm/stdout': '9782ab9f28bc506f05a101de65df8579949b794390d1d31c6f55f91144ecde50', 'captures/042-claim-redeem/stdout': 'aca619f8ecd7a4b11696bd644c8386deaa3967d5d964af35a8286e5b18a409e4', 'captures/043-claim-prove/stdout': '805490d37ab3b1ac397bc442481b818cb6a315c6f1596a27a8655a4ea3da548d', 'captures/044-claim-submit/stdout': '9653c871d03fa1ed73666996b431b3bab6462bebaec9599c7af31a99c058d436', 'captures/045-claim-sync/stderr': '260b2937cbf04927e9918122bc959ccb2f50b071a4dcb479855723765247cab9', 'captures/045-claim-sync/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f', 'captures/claim-input-041.json': 'b78b5a302692ed062c2c7df5f068ed7bdca6c73d9a335340941d099ddd58497d'}


_R1_UNSEALED_LARGE_HASHES = {
    'r/send/native-33/archive': (7302997, 'aa1d2e64d48350dbdb5157c3f1af63062ca1a004e632b9fbbf0385613a0225f3'),
    'recovery/r/restored/keyring/pndr-prepared-history-172e072bcd2289599a95fe4cff4031475af71a4ce8f34724874bc706e7d29829':
        (7305749, '88f9184b9a50918d5c05c6c80ec67aafbec06f859b38e56776aecbbff3aa9279'),
}


def retained_r1_unsealed_clock(*, terminal=False):
    need(all(retained_sha(ROOT/name) == digest for name, digest in {
        'clock': (_R1_TERMINAL_HASHES if terminal else _R1_UNSEALED_HASHES)['clock'],
        'funding-origin': _R1_POSTFENCE_HASHES['funding-origin'],
        'service-origin.json': _R1_POSTFENCE_HASHES['service-origin.json']}.items()), 'R1_UNSEALED_ORIGINAL_CLOCK_BINDINGS')
    need(not os.path.lexists(ROOT/'clock-next'), 'R1_NO_UNCERTAIN_CLOCK_UPDATE')
    return _validate_r1_clock(read_json(ROOT/'service-origin.json'),
        int.from_bytes((ROOT/'clock').read_bytes(), 'big'),
        int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big'), int(time.time()),
        startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)



_R1_COLDSTART_HASHES = {
    'native/processes.json': 'aa23b54874cf5bdb824f814921283f6e5ceab2b65a9cca39e2d2c4d89e610bc6',
    'r1-unsealed-selection.json': '637eaabff55c74a26aff6856c9a2650478d6ac571efaad0aa85b8943e3cb98db',
    'r1-unsealed-continuation.json': '6fe9f184dfc28cab8d0e785cab54f489ec3100c336733cac02355023b2e13c8f',
    'execution-outcome-r1-unsealed-01.json': '615c923eb95d479da31256401953aff4ef5dd19e0b8503c1da951c0d603ba1c8',
}



_R1_TERMINAL_HASHES = {
    'clock': 'efc2ead84026de322c57c9b6a96e5cc48e78ba99710f15cf7c2a8c2e40509054',
    'native/processes.json': '22b89938b9b574eee53bef12df4a1131b7516b3422efdc8cd1ea081691feb16d',
    'native/native-signing-guards/v000.json': '19089c673197065f3f099aba8bc7e259da4921089fda0db9ed43175c994041ac',
    'r1-coldstart-selection.json': '00e9e7f65a64e9d21152b15a70f90096a454909c762ef8299ec575efbd585ef7',
    'r1-coldstart-continuation.json': '0031a905d37c50922a0110a0ac3e093c809570fa1797ad43fad51aa0831dc42e',
    'execution-outcome-r1-coldstart-01.json': '066c442ddecc03d6314185ff18da81ffbc1ca03b419340842e7e2d73740af24b',
    'native-coldstart-observation-01.jsonl': '41c55984db1b6e69e0fd4dd2dffb3223815f975b6aee5fbee246da77a079e696',
    'native-coldstart-observation-result-01.json': '8b7581c2e94b0a8e8eb04f7ef7b3ca057790bfa94f55b2171b0fa30094cb4dbd',
    'captures/providers-r1-coldstart/stderr': '485dfb4284444f2dff7cae4c77a87d493556ffeedf1a2d99b54d40a9a8546e1d',
    'captures/providers-r1-coldstart/process.json': '1f14a3a02aa5fe81e8269af0a984ce068c80c320a645ca524af25806623ce7b1',
}


def cold_node_sample(pid, start_ticks):
    proc=Path('/proc')/str(pid)
    fields=(proc/'stat').read_text().rsplit(')',1)[1].split()
    need(fields[19]==str(start_ticks), 'COLD_NODE_PROCESS_IDENTITY_CHANGED')
    status=(proc/'status').read_text().splitlines()
    rss=next((int(line.split()[1]) for line in status if line.startswith('VmRSS:')),0)
    io={k:int(v) for k,v in (line.split(':',1) for line in (proc/'io').read_text().splitlines())}
    return {'cpu_ticks':int(fields[11])+int(fields[12]),'threads':int(fields[17]),
            'rss_kib':rss,'read_bytes':io.get('read_bytes',0),'write_bytes':io.get('write_bytes',0)}


def observe_retained_cold_node(run, *, observation="01", wallet_boundary=False):
    """One original managed node; no engine starts until real ABCI readiness."""
    need((observation in ('01','02') and not wallet_boundary)
         or (observation == '03' and wallet_boundary), 'EXACT_OBSERVED_STARTUP_SLOT')
    if wallet_boundary:
        need(ROOT == CANONICAL_CHECKOUT/'.local/CEC-DPoS/S04-I5/run-r1-01'
             and run.manifest['run_id'] == 'c722be6738b24f25ab61583bb9d8d6f1',
             'EXACT_WALLET_BOUNDARY_OBSERVATION')
    operators=run.manifest['validators']
    need(len(operators)==1, 'EXACT_ONE_I5_COLD_NODE')
    operator=operators[0];host,port=operator['abci_address'].rsplit(':',1)
    need(host=='127.0.0.1' and 0<int(port)<65536, 'ORIGINAL_LOOPBACK_ABCI_REQUIRED')
    path=ROOT/f'native-coldstart-observation-{observation}.jsonl'
    with run.lock():
        run.require_reference_signing()
        processes=run.processes()
        need(not any(run.check_process(record) for record in processes), 'COLD_NODE_REQUIRES_STOPPED_PREFIX')
        run.enforce_workload_envelope()
        run._prepare_s28_node(processes)
        run.native_preflight(operator)
        # Uses the same maintained spawn, durable process record and executable
        # as frozen Run.start. The latter reuses this node after it truly binds.
        record=run.spawn(operator,'node',processes)
        start=time.monotonic();end=start+300
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as samples:
            while time.monotonic()<end:
                need(run.check_process(record), 'OBSERVED_COLD_NODE_EXITED')
                sample=cold_node_sample(record['pid'],record['start_ticks'])
                sample.update(elapsed_ms=int((time.monotonic()-start)*1000),pid=record['pid'],
                              start_ticks=record['start_ticks'])
                samples.write(encoded(sample));samples.flush()
                try:
                    with socket.create_connection((host,int(port)),timeout=.2):
                        pass
                except OSError:
                    time.sleep(min(1,max(0,end-time.monotonic())))
                    continue
                os.fsync(samples.fileno())
                save(ROOT/f'native-coldstart-observation-result-{observation}.json',{
                    'status':'ORIGINAL_ABCI_SOCKET_OPEN','watchdog_seconds':300,
                    'original_frozen_abci_watchdog_seconds':75,'cpu_ticks_per_second':os.sysconf('SC_CLK_TCK'),
                    'final_sample':sample,'engine_started_during_observation':False,
                    'financial_service_proof_height_limits_changed':False})
                return
        raise Refused('OBSERVED_COLD_NODE_300_SECOND_BOUND')


def prepare_r1_unsealed(args, *, coldstart=False, terminal=False):
    need(not terminal or coldstart, 'TERMINAL_COMPLETION_RETAINS_COLD_CONTEXT')
    need(CHECKOUT == CANONICAL_CHECKOUT and ROOT == CANONICAL_CHECKOUT/'.local/CEC-DPoS/S04-I5/run-r1-01'
         and args.artifact_build == 'ccacafbf676fa3d1e16d012fb960c1d5f5d20b21d80c6ad7182bc854621ecc6c'
         and args.worker_build == '987db8bf15bbea4a050cc72e88e49c845fb33d2933d923925f4ee48fb6a9fa80'
         and args.window_scale_seconds == 60 and args.successor_build is not None,
         'EXACT_R1_UNSEALED_CONTINUATION')
    hashes = {**_R1_POSTFENCE_HASHES, **_R1_STARTUP_HASHES, **_R1_ENTRY_HASHES,
              **_R1_HISTORY_HASHES, **_R1_PUBLISHED_HASHES, **_R1_RECOVERED_HASHES, **_R1_UNSEALED_HASHES, **_R1_UNSEALED_CAPTURE_HASHES, **(_R1_COLDSTART_HASHES if coldstart else {}), **(_R1_TERMINAL_HASHES if terminal else {})}
    hashes.pop('recovery/r/restored/keyring/pndr-restore-incomplete')
    need(all(retained_sha(ROOT/name) == digest for name, digest in hashes.items()), 'R1_EXACT_UNSEALED_RETAINED_PREFIX')
    for name, (size, digest) in _R1_UNSEALED_LARGE_HASHES.items():
        path = ROOT/name
        need(path.lstat().st_size == size and path.lstat().st_mode & 0o077 == 0
             and artifact_module().observe(path)[0] == digest, 'R1_EXACT_RETAINED_LARGE_INTENT')
    clock, end = retained_r1_unsealed_clock(terminal=terminal)
    label='r1-terminal' if terminal else ('r1-coldstart' if coldstart else 'r1-unsealed')
    observation='02' if terminal else '01'
    need({p.name for p in (ROOT/'r/send').glob('native-*')} == {f'native-{i}' for i in range(1,34)}
         and {p.name for p in (ROOT/'r/send/native-33').iterdir()} == {'archive','descriptor','native-binding'},
         'R1_EXACT_UNADMITTED_HISTORY_PREFIX')
    need(all(not os.path.lexists(ROOT/name) for name in ('w/r','result.json','onward-intent.json',
        f'{label}-selection.json',f'{label}-continuation.json',f'{label}-completion.lock',
        f'execution-outcome-{label}-01.json','recovery/r/restored/keyring/pndr-restore-incomplete',
        f'native-coldstart-observation-{observation}.jsonl',f'native-coldstart-observation-result-{observation}.json')),
        'R1_UNSTARTED_ONWARD_AND_ONE_CONTINUATION_ONLY')
    captures = {p.name for p in (ROOT/'captures').iterdir() if p.is_dir()}
    new = {p for p in captures if p[:3].isdigit() and int(p[:3]) >= 24}
    need({int(p[:3]) for p in new} == set(range(24,46)) and len(new) == 22
         and 'providers-r1-recovered' in captures and '045-claim-sync' in new, 'R1_EXACT_CLOSED_RECOVERED_CAPTURE_PREFIX')
    for name in new:
        need(read_json(ROOT/'captures'/name/'result.json') == {'exit_code': 1 if name=='045-claim-sync' else 0},
             'R1_RETAINED_CLOSED_NATIVE_OUTCOMES')
    outcome = read_json(ROOT/'execution-outcome-r1-recovered-01.json')
    need(outcome['success'] is False and outcome['error']=='PHASE_FAILED_SEE_PRIVATE_CAPTURE'
         and outcome['cleanup_errors']==[] and outcome['real_clock_error'] is None
         and outcome['native_stop']=={'history_preserved':True,'process_records':16,
             'run_id':'c722be6738b24f25ab61583bb9d8d6f1','status':'STOPPED'}
         and outcome['owned_children']==[{'exit_code':0,'pid':3127070}], 'R1_UNSEALED_CLEAN_STOP')
    if coldstart:
        failed=read_json(ROOT/'execution-outcome-r1-unsealed-01.json')
        need(failed=={'automatic_retry_authorized':False,'cleanup_errors':[],'error':'LabError',
             'native_stop':{'history_preserved':True,'process_records':17,
                'run_id':'c722be6738b24f25ab61583bb9d8d6f1','status':'STOPPED'},'owned_children':[],
             'real_clock_error':None,'retained_same_journey':True,'success':False}, 'R1_EXACT_PRE_PROVIDER_COLD_START_FAILURE')
        need(not os.path.lexists(ROOT/'captures/providers-r1-unsealed'), 'R1_NO_UNSEALED_PROVIDER_OR_FINANCIAL_LAUNCH')
    if terminal:
        failed=read_json(ROOT/'execution-outcome-r1-coldstart-01.json')
        need(failed=={'automatic_retry_authorized':False,'cleanup_errors':[],'error':'OWNED_PROVIDER_STOPPED',
             'native_stop':{'history_preserved':True,'process_records':19,
                'run_id':'c722be6738b24f25ab61583bb9d8d6f1','status':'STOPPED'},
             'owned_children':[{'exit_code':1,'pid':3216429}],
             'real_clock_error':None,'retained_same_journey':True,'success':False}, 'R1_EXACT_CLOSED_TERMINAL_DISCOVERY_FAILURE')
    prior = read_json(ROOT/'r1-recovered-selection.json')
    store = artifact_module().Store(create=False)
    need(store.root == Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'), 'CANONICAL_ARTIFACT_STORE_REQUIRED')
    _, previous = store.select('dc1e6161a6c4e77c4744b67af176f5d17c2a012abaf8f392a221b5fc8de34e3f')
    need(prior['artifact_build']=='dc1e6161a6c4e77c4744b67af176f5d17c2a012abaf8f392a221b5fc8de34e3f'
         and prior['claim_wallet']=={'path':str(store.object(previous['roles']['wallet']['sha256'])),
                                    'sha256_hex':previous['roles']['wallet']['sha256']}, 'R1_UNCHANGED_CLAIM_WALLET')
    _, build = store.select(args.successor_build)
    revision = subprocess.check_output(['git','rev-parse','HEAD'],cwd=CHECKOUT,text=True).strip()
    tree = subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=CHECKOUT,text=True).strip()
    p = build['provenance']
    need(not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=CHECKOUT)
         and set(build['roles'])=={'provider'} and p.get('schema')=='cec-dpos-i5-r1-unsealed-provider-build-v1'
         and p.get('source_revision')==revision and p.get('source_tree')==tree and p.get('source_dirty') is False
         and p.get('original_runtime')==args.artifact_build and p.get('original_workers')==args.worker_build
         and p.get('prior_correction')==prior['artifact_build'] and p.get('focused_checks')==p.get('bounded_review')=='PASS',
         'R1_REVIEWED_COMMITTED_UNSEALED_PROVIDER')
    if coldstart and not terminal:
        need(p.get('observed_node_startup_seconds')==300
             and p.get('provider_compile_source_revision')=='a5ec3ef6ad9634acc54575a1e242c78e50b517a6'
             and p.get('reused_provider_build')=='8a2ec2af70ad89598ffa412c72560fe69ec3dff198eb1930c2b589c96dbe7a41',
             'R1_REVIEWED_OBSERVED_COLD_NODE_POLICY')
    row=build['roles']['provider']; server={'path':str(store.object(row['sha256'])),'sha256_hex':row['sha256']}
    if terminal:
        need(p.get('repair_stage')=='complete-existing-terminal-prefix'
             and p.get('observed_node_startup_seconds')==300
             and server!=read_json(ROOT/'r1-coldstart-selection.json')['provider_server'],
             'R1_SOURCE_BOUND_TERMINAL_COMPLETION_PROVIDER')
    elif coldstart:
        need(server==read_json(ROOT/'r1-unsealed-selection.json')['provider_server'], 'R1_BYTE_EXACT_PROVIDER_REUSE')
    _check_r1_provider_entrypoint(server['path'])
    frozen=load_lab()._load_dpos_i5_frozen_module('cec_dpos_i5_r1_unsealed_original_lab',ROOT/'native/bin/cec-lab-driver.py',
        'a4af3d635b4a27f0ae2bed9c3e7129641cf476316f3d65729cded8127c2aef5c')
    run=frozen.Run(ROOT/'native')
    need(run.manifest['run_id']=='c722be6738b24f25ab61583bb9d8d6f1'
         and all(not run.check_process(record) for record in run.processes())
         and not artifact_module().process_references(ROOT,[])['active_pids'], 'R1_IDENTICAL_STOPPED_NATIVE_CONTEXT')
    return {'schema':'cec-dpos-i5-r1-unsealed-selection-v1','run_id':run.manifest['run_id'],
        'source_revision':revision,'source_tree':tree,'artifact_build':args.successor_build,
        'journey_roles':prior['journey_roles'],'claim_wallet':prior['claim_wallet'],'provider_server':server,
        'retained_hashes':hashes,'retained_large_hashes':_R1_UNSEALED_LARGE_HASHES,
        'prior_outcome_sha256':retained_sha(ROOT/('execution-outcome-r1-coldstart-01.json' if terminal else ('execution-outcome-r1-unsealed-01.json' if coldstart else 'execution-outcome-r1-recovered-01.json'))),
        'retained_clock_seconds':clock,'original_funding_deadline':end,
        'helper_sha256':retained_sha(CHECKOUT/'scripts/dpos-i5.py'),'observed_cold_start':coldstart,'complete_existing_terminals':terminal},frozen,run


def continue_r1_unsealed(args, *, coldstart=False, terminal=False):
    selection,frozen,run=prepare_r1_unsealed(args,coldstart=coldstart,terminal=terminal)
    label='r1-terminal' if terminal else ('r1-coldstart' if coldstart else 'r1-unsealed')
    capture=Capture();capture.ordinal=45
    journey=None;success=False;error=None
    with (ROOT/f'{label}-completion.lock').open('xb') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        save(ROOT/f'{label}-selection.json',selection)
        save(ROOT/f'{label}-continuation.json',{'schema':'cec-dpos-i5-r1-unsealed-continuation-v1',
            'run_id':selection['run_id'],'selection_sha256':retained_sha(ROOT/f'{label}-selection.json'),
            'created_unix_seconds':int(time.time())})
        try:
            run.enforce_workload_envelope()
            journey=Journey(capture,frozen,run,selection['journey_roles'],claim_wallet=selection['claim_wallet'],
                            provider_server=selection['provider_server']);journey.counter=41
            if coldstart:
                observe_retained_cold_node(run,observation='02' if terminal else '01')
            run.start();journey.until(journey.height,lambda h:h>=1385,'RETAINED_REDEEM_NATIVE_HISTORY')
            journey.clock(resume=True,r1=True,startup_repair=True,entry_repair=True,history_repair=True,
                          published_repair=True,recovered_repair=True,unsealed_repair=True,terminal_repair=terminal)
            journey.providers(resume=True,label='providers-r1-terminal' if terminal else ('providers-r1-coldstart' if coldstart else 'providers-r1-unsealed'))
            _,config=journey.phase('config',restored=True)
            # Opening the maintained owner reconciles the exact existing WAL.
            # Do not prepare/prove/submit redeem again, even after a lost reply.
            need(journey.owner(config,{'op':'sync','height':1385})=={'height':1385}, 'R1_ORIGINAL_PENDING_HISTORY_SELECTED')
            redeem_plan=read_json(ROOT/'captures/042-claim-redeem/stdout')
            confirmed=journey.owner(config,{'op':'confirm','plan':redeem_plan['plan']})
            tx=read_json(ROOT/'captures/043-claim-prove/stdout')['transaction']
            need(confirmed['transaction']==tx,'R1_ORIGINAL_REDEEM_CONFIRMED')
            redemption={'planned':redeem_plan,'transaction':tx,'height':confirmed['height'],'confirmed':confirmed}
            request={'planned':read_json(ROOT/'captures/014-claim-request/stdout'),
                'transaction':read_json(ROOT/'captures/015-claim-prove/stdout')['transaction'],
                'height':read_json(ROOT/'captures/026-claim-confirm/stdout')['height'],'confirmed':None}
            adoption={'planned':read_json(ROOT/'captures/009-claim-adopt/stdout'),
                'transaction':read_json(ROOT/'captures/010-claim-prove/stdout')['transaction'],
                'confirmed':read_json(ROOT/'captures/013-claim-confirm/stdout')}
            adoption['height']=adoption['confirmed']['height']
            def prior_operation(label,proof,confirmation):
                c=read_json(ROOT/f'captures/{confirmation}/stdout')
                return {'planned':read_json(ROOT/f'captures/{label}/stdout'),
                        'transaction':read_json(ROOT/f'captures/{proof}/stdout')['transaction'],
                        'height':c['height'],'confirmed':c}
            result=read_json(ROOT/'captures/036-owner-status/stdout')['exit_result']
            offline=read_json(ROOT/'original-owner-offline.json')
            need(result==read_json(ROOT/'captures/028-owner-status/stdout')['exit_result']
                 and result['effective_height']==offline['scheduled_effective_height']==242,
                 'R1_ORIGINAL_REALIZED_CLOSED_RESULT_RETAINED')
            outcome=journey.finish_after_redemption(adoption,request,read_json(ROOT/'captures/026-claim-confirm/stdout'),
                request['planned']['inputs'][0],240,242,offline,result,
                prior_operation('029-claim-realize','030-claim-prove','033-claim-confirm'),
                prior_operation('037-claim-close','038-claim-prove','041-claim-confirm'),redemption)
            save(ROOT/'result.json',outcome);success=True
            return {'status':outcome['status'],'root':str(ROOT),'height':outcome['replay']['height']}
        except BaseException as caught:
            error=str(caught) if isinstance(caught,Refused) else type(caught).__name__
            raise
        finally:
            stop_owned_journey(capture,journey,success,error,ROOT/f'execution-outcome-{label}-01.json')


_R1_WALLET_BOUNDARY_HASHES = {
    'native/processes.json': 'ef81ac63173329e2500cbda17c2ec962519dd3b15c4b6b32a6a766793b1e13ff',
    'native/native-signing-guards/v000.json': '142b0671d7df31e4bc09c9f7b6f1bf7c8ad119f7b04956892f34ce370465a9db',
    'clock': 'a0715a1ee5f71e05d3b7b3d416444df2f59027c5215fd4f1658b6ef5219ef457',
    'r1-terminal-selection.json': '7990ee97d16b031283402d8f34df2431701b986038241ed34d755dbe470d9647',
    'r1-terminal-continuation.json': 'add025e277769c089b1542414b963e1c88d126b52f3da371e4f0daf72bf3436e',
    'execution-outcome-r1-terminal-01.json': '75b9ffa619de8ae9e229edbaaeccd005dc1877903a41cbc852b076f70bbe7307',
    'captures/claim-input-045.json': 'b4bb402712a4bb32ceaca691b2ab181274abac4261e8dfa48e313f7880156ea9',
    'captures/048-claim-confirm/stdout': '900e45578d3fdb14c3aecee578289dfd37af6126f39ba2010e2daf634e335e66',
    'captures/048-claim-confirm/result.json': 'd24219f6de94b955cf36d25bd2aca88e2d35eef45b9317b7083f55ec8fe9653c',
    'captures/048-claim-confirm/process.json': '6bb6b36628c6115f975c54b75aee28bafe1090185035156d74329254e9aa5185',
    'captures/049-claim-sync/stdout': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'captures/049-claim-sync/stderr': '258af8d5f87617878f347814c1f8289bee194354d7beef73b3c0f1675bb764b8',
    'captures/049-claim-sync/process.json': '685bc52ad0877870e87c83f2e0aef40953962cc1ddfe803f0bcc271fe90f0ced',
    'captures/049-claim-sync/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f',
    'r/send/native-34/native-binding': '7bac2675d8ed317a9467ccf9f404add1b5a89adc617dd5141d941b6bc358c0b5',
    'r/send/native-34/descriptor': 'dc3d8c2ff4e56bf6c2a8fd67556da392b74e37d07e2affc38e9757696721522c',
    'r/send/native-34/committed': '71c40a8120c87d46db4bf3d501db23ef736c1e082c5981d2166ff870a0a5296b',
    'recovery/r/restored/keyring/current-head': '7de6d86b027374af8c52b9f9decdecd278762d969f076c3d38a71c49cb386064',
    'publication-verifier-0a490c9c3f27257c70240172fa71fe96/archive-check-566811967ace4fb898222d80e9b3022a.status': 'c305d066eac81c3330c8d6636de49a43f9a4d52baecaa2b9f76c52d109cc8665',
}
_R1_WALLET_BOUNDARY_COMMANDS = ({'op': 'sync', 'height': 1385}, {'op': 'sync', 'height': 1766})


def retained_r1_wallet_boundary_clock():
    for name, digest in {'clock': _R1_WALLET_BOUNDARY_HASHES['clock'],
                         'service-origin.json': _R1_POSTFENCE_HASHES['service-origin.json'],
                         'funding-origin': _R1_POSTFENCE_HASHES['funding-origin']}.items():
        need(retained_sha(ROOT/name) == digest, 'R1_WALLET_BOUNDARY_ORIGINAL_CLOCK')
    need(not os.path.lexists(ROOT/'clock-next'), 'R1_NO_UNCERTAIN_CLOCK_UPDATE')
    previous = int.from_bytes((ROOT/'clock').read_bytes(), 'big')
    need(previous == 1793277473, 'R1_WALLET_BOUNDARY_CLOSED_HIGHWATER')
    return _validate_r1_clock(read_json(ROOT/'service-origin.json'), previous,
        int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big'), int(time.time()),
        startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)


def _validate_wallet_boundary_prefix(captures, outcome):
    numbered = {name for name in captures if name[:3].isdigit()}
    need(len(numbered) == 49 and {int(name[:3]) for name in numbered} == set(range(1, 50))
         and {name for name in numbered if int(name[:3]) >= 46} == {
             '046-owner-config', '047-claim-sync', '048-claim-confirm', '049-claim-sync'},
         'R1_WALLET_BOUNDARY_CLOSED049_ONLY')
    need(captures-numbered == {'providers', 'providers-r1-successor', 'providers-r1-startup',
         'providers-r1-entry', 'providers-r1-history', 'providers-r1-published',
         'providers-r1-recovered', 'providers-r1-coldstart', 'providers-r1-terminal'},
         'R1_WALLET_BOUNDARY_NO_UNREVIEWED_PROVIDER_CAPTURE')
    need(outcome == {'automatic_retry_authorized': False, 'cleanup_errors': [],
        'error': 'PHASE_FAILED_SEE_PRIVATE_CAPTURE', 'native_stop': {'history_preserved': True,
        'process_records': 21, 'run_id': 'c722be6738b24f25ab61583bb9d8d6f1', 'status': 'STOPPED'},
        'owned_children': [{'exit_code': 0, 'pid': 3225311}], 'real_clock_error': None,
        'retained_same_journey': True, 'success': False}, 'R1_WALLET_BOUNDARY_EXACT_CLEAN_STOP')


def prepare_r1_wallet_boundary(args):
    """One stopped Sync049 diagnosis; retained byte pins provide no authority."""
    need(CHECKOUT == CANONICAL_CHECKOUT and ROOT == CANONICAL_CHECKOUT/'.local/CEC-DPoS/S04-I5/run-r1-01'
         and args.artifact_build == 'ccacafbf676fa3d1e16d012fb960c1d5f5d20b21d80c6ad7182bc854621ecc6c'
         and args.worker_build == '987db8bf15bbea4a050cc72e88e49c845fb33d2933d923925f4ee48fb6a9fa80'
         and args.successor_build is not None and args.window_scale_seconds == 60, 'EXACT_R1_WALLET_BOUNDARY_ONLY')
    hashes = {**_R1_WALLET_BOUNDARY_HASHES, **{name: _R1_POSTFENCE_HASHES[name] for name in (
        'runtime.json', 'native/manifest.json', 'original-public-bindings', 'original-owner-offline.json')}}
    need(all(retained_sha(ROOT/name, allow_empty=name.endswith('/stdout')) == digest
             for name, digest in hashes.items()), 'R1_WALLET_BOUNDARY_RETAINED_IDENTITIES')
    _validate_wallet_boundary_prefix({p.name for p in (ROOT/'captures').iterdir() if p.is_dir()},
                                    read_json(ROOT/'execution-outcome-r1-terminal-01.json'))
    need({p.name for p in (ROOT/'r/send').glob('native-*')} == {f'native-{i}' for i in range(1, 35)},
         'R1_WALLET_BOUNDARY_ORIGINAL34_ONLY')
    label = 'r1-wallet-boundary'
    need(all(not os.path.lexists(ROOT/name) for name in ('w/r', 'onward-intent.json', 'result.json',
        f'{label}-selection.json', f'{label}-continuation.json', f'{label}-completion.lock', f'{label}-result.json',
        f'execution-outcome-{label}-01.json', 'captures/providers-r1-wallet-boundary',
        'native-coldstart-observation-03.jsonl', 'native-coldstart-observation-result-03.json',
        'captures/journey-input-046.json', 'captures/journey-output-046.json',
        'captures/claim-input-047.json', 'captures/claim-input-048.json')), 'R1_WALLET_BOUNDARY_ONE_USE_NO_ONWARD')
    need(read_json(ROOT/'captures/claim-input-045.json') == _R1_WALLET_BOUNDARY_COMMANDS[1]
         and read_json(ROOT/'captures/049-claim-sync/result.json')['exit_code'] == 1
         and all(read_json(ROOT/f'captures/{name}/result.json')['exit_code'] == 0 for name in (
             '046-owner-config', '047-claim-sync', '048-claim-confirm')), 'R1_EXACT_ORIGINAL_SYNC049')
    confirmed = read_json(ROOT/'captures/048-claim-confirm/stdout')
    need(confirmed['transaction'] == read_json(ROOT/'captures/043-claim-prove/stdout')['transaction']
         and confirmed['height'] == 1384 and confirmed['payout_atoms'] == 500120500000
         and type(confirmed['payout_nullifier']) is str and HEX.fullmatch(confirmed['payout_nullifier']),
         'R1_ORIGINAL_REDEMPTION_CONFIRMED_NO_REPROOF')
    binding = (ROOT/'r/send/native-34/native-binding').read_bytes()
    need(len(binding) == 201 and binding[160] == 1 and binding[32:64].hex()
         == hashes['recovery/r/restored/keyring/current-head'], 'R1_SELECTED_ORIGINAL_PRIVATE_CONFIRM34')
    clock, end = retained_r1_wallet_boundary_clock()
    store = artifact_module().Store(create=False)
    need(store.root == Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'), 'CANONICAL_ARTIFACT_STORE_REQUIRED')
    prior = read_json(ROOT/'r1-terminal-selection.json')
    provider_build = '35cde9f50feaaa523d177984fa07b2921905393e3c40b61278ecfe303b4fd758'
    _, provider = store.select(provider_build)
    row = provider['roles']['provider']
    server = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    need(prior['artifact_build'] == provider_build and set(provider['roles']) == {'provider'}
         and server == prior['provider_server'] and row['sha256']
         == 'e433b27a23e036db73c9fd87c922c2bbc91b286cd8144356a006db2483c2c557', 'R1_BYTE_EXACT_TERMINAL_PROVIDER')
    _, build = store.select(args.successor_build)
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=CHECKOUT, text=True).strip()
    tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=CHECKOUT, text=True).strip()
    p = build['provenance']
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=CHECKOUT)
         and set(build['roles']) == {'wallet'} and p.get('schema') == 'cec-dpos-i5-r1-wallet-boundary-build-v1'
         and p.get('source_revision') == revision and p.get('source_tree') == tree and p.get('source_dirty') is False
         and p.get('original_runtime') == args.artifact_build and p.get('original_workers') == args.worker_build
         and p.get('retained_provider_build') == provider_build
         and p.get('prior_terminal_selection_sha256') == hashes['r1-terminal-selection.json']
         and p.get('repair_stage') == 'sync049-fixed-stage-attribution'
         and p.get('diagnostic_commands') == list(_R1_WALLET_BOUNDARY_COMMANDS)
         and p.get('focused_checks') == p.get('bounded_review') == 'PASS', 'R1_REVIEWED_COMMITTED_DIAGNOSTIC_WALLET')
    row = build['roles']['wallet']
    wallet = {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
    need(wallet != prior['claim_wallet'], 'R1_NEW_DIAGNOSTIC_CLAIM_ROLE_ONLY')
    # These two directly executed original roles are checked once at startup.
    for name in ('wallet', 'provider'):
        role = prior['journey_roles'][name]
        need(str(store.verify(role['sha256_hex'])) == role['path'], 'R1_UNCHANGED_JOURNEY_CLIENT_ROLE')
    frozen = load_lab()._load_dpos_i5_frozen_module('cec_dpos_i5_r1_boundary_original_lab',
        ROOT/'native/bin/cec-lab-driver.py', 'a4af3d635b4a27f0ae2bed9c3e7129641cf476316f3d65729cded8127c2aef5c')
    run = frozen.Run(ROOT/'native')
    records = run.processes()
    need(run.manifest['run_id'] == prior['run_id'] == 'c722be6738b24f25ab61583bb9d8d6f1'
         and len(records) == 21 and all(not run.check_process(record) for record in records)
         and not artifact_module().process_references(ROOT, [])['active_pids'], 'R1_WALLET_BOUNDARY_STOPPED_SAME_NATIVE')
    return {'schema': 'cec-dpos-i5-r1-wallet-boundary-selection-v1', 'run_id': prior['run_id'],
        'source_revision': revision, 'source_tree': tree, 'artifact_build': args.successor_build,
        'journey_roles': prior['journey_roles'], 'claim_wallet': wallet, 'provider_server': server,
        'retained_hashes': hashes, 'retained_clock_seconds': clock, 'original_funding_deadline': end,
        'helper_sha256': retained_sha(CHECKOUT/'scripts/dpos-i5.py'),
        'diagnostic_commands': list(_R1_WALLET_BOUNDARY_COMMANDS)}, frozen, run


def continue_r1_wallet_boundary(args):
    selection, frozen, run = prepare_r1_wallet_boundary(args)
    capture = Capture(); capture.ordinal = 49
    journey = None; success = False; error = None
    label = 'r1-wallet-boundary'
    with (ROOT/f'{label}-completion.lock').open('xb') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        save(ROOT/f'{label}-selection.json', selection)
        save(ROOT/f'{label}-continuation.json', {'schema': 'cec-dpos-i5-r1-wallet-boundary-continuation-v1',
            'run_id': selection['run_id'], 'selection_sha256': retained_sha(ROOT/f'{label}-selection.json'),
            'prior_terminal_consumption_sha256': _R1_WALLET_BOUNDARY_HASHES['r1-terminal-continuation.json'],
            'created_unix_seconds': int(time.time())})
        try:
            run.enforce_workload_envelope()
            journey = Journey(capture, frozen, run, selection['journey_roles'],
                claim_wallet=selection['claim_wallet'], provider_server=selection['provider_server'])
            journey.counter = 45
            observe_retained_cold_node(run, observation='03', wallet_boundary=True)
            run.start(); journey.until(journey.height, lambda h: h >= 1385, 'RETAINED_REDEEM_NATIVE_HISTORY')
            journey.clock(resume=True, r1=True, wallet_boundary=True)
            journey.providers(resume=True, label='providers-r1-wallet-boundary')
            _, config = journey.phase('config', restored=True, height=1385)
            for command in _R1_WALLET_BOUNDARY_COMMANDS:
                need(journey.owner(config, command) == {'height': command['height']}, 'R1_DIAGNOSTIC_EXACT_SYNC_HEIGHT')
            result = {'status': 'WALLET_BOUNDARY_DIAGNOSTIC_COMPLETED',
                'commands': list(_R1_WALLET_BOUNDARY_COMMANDS), 'new_financial_operations': 0,
                'native_acceptance_claimed': False}
            save(ROOT/f'{label}-result.json', result); success = True
            return result
        except BaseException as caught:
            error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
            raise
        finally:
            stop_owned_journey(capture, journey, success, error, ROOT/f'execution-outcome-{label}-01.json')


def retained_runtime_roles(args):
    """Original immutable role bindings shared by diagnosed continuations."""
    runtime_id = '326215e1cce04d2f62cb3dc2f229f89da94de2c0a6e539c378891f0c49506f3d'
    worker_id = '27598a481e24924876dd5feaf0cecd3d54b0589a601171dd59cfbc184c1bc3cb'
    need(CHECKOUT == CANONICAL_CHECKOUT and CHECKOUT.resolve() == CHECKOUT
         and args.artifact_build == runtime_id and args.worker_build == worker_id
         and args.window_scale_seconds == 60, 'EXACT_ORIGINAL_INITIALIZATION_CONTINUATION')
    private_dir(ROOT)
    need(read_json(ROOT/'prospective-plan.json') == journey_plan(60), 'ORIGINAL_PROSPECTIVE_PLAN')
    artifacts = artifact_module()
    store = artifacts.Store(create=False)
    need(store.root == Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'),
         'CANONICAL_ARTIFACT_STORE_REQUIRED')
    _, runtime = store.select(runtime_id)
    _, workers = store.select(worker_id)
    need(set(runtime['roles']) == RUNTIME_ROLES
         and set(workers['roles']) == {'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier', 'current_discovery'},
         'EXACT_ORIGINAL_ARTIFACT_ROLES')
    roles = {name: {'path': str(store.object(row['sha256'])), 'sha256_hex': row['sha256']}
             for name, row in {**runtime['roles'], **workers['roles']}.items()}
    need(read_json(ROOT/'runtime.json') == {'schema': 'cec-dpos-i5-runtime-v1',
         'native_directory': str(ROOT/'native'), 'runtime_build': runtime_id,
         'worker_build': worker_id, 'roles': roles}, 'ORIGINAL_RUNTIME_BINDING')
    return roles


def continue_bound_initialization(args):
    """One diagnosed prelaunch tail; never reenter the financial initializer."""
    roles = retained_runtime_roles(args)
    original = read_json(ROOT/'execution-outcome.json')
    need(original == {'success': False, 'error': 'PHASE_FAILED_SEE_PRIVATE_CAPTURE',
         'native_stop': None, 'owned_children': [], 'cleanup_errors': [],
         'real_clock_error': None, 'retained_same_journey': True,
         'automatic_retry_authorized': False}, 'EXACT_STOPPED_PRELAUNCH_FAILURE')
    labels = {'001-identities', '002-compiled-profile', '003-initialize'}
    need({p.name for p in (ROOT/'captures').iterdir() if p.is_dir()} == labels,
         'NO_LATER_OR_UNCERTAIN_OWNER_PHASE')
    for label, code in [('001-identities', 0), ('002-compiled-profile', 0), ('003-initialize', 1)]:
        need(read_json(ROOT/'captures'/label/'result.json') == {'exit_code': code},
             'ORIGINAL_INITIALIZATION_PHASE_RESULTS')
    failure = b''
    for name in ('stdout', 'stderr'):
        path = ROOT/'captures/003-initialize'/name
        need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_JSON,
             'ORIGINAL_INITIALIZATION_ERROR_CAPTURE')
        failure += path.read_bytes()
    need(json.loads(failure) == {'status': 'FAIL', 'error': 'PNDR_LOCAL_COMPLETE_TOPOLOGY_REQUIRED'},
         'EXACT_TOPOLOGY_REFUSAL_REQUIRED')
    for name in ('service-origin.json', 'clock', 'provider-plan', 'saved-recovery', 'recovery',
                 'result.json', 'execution-outcome-continuation-01.json'):
        need(not os.path.lexists(ROOT/name), 'PRELAUNCH_CONTINUATION_ONLY')
    for role in ('p', 'q', 'r'):
        need(not os.path.lexists(ROOT/'w'/role/'setup-command')
             and not os.path.lexists(ROOT/'w'/role/'identity-ready'), 'OWNER_NOT_YET_ENROLLED')
    capture = Capture()
    capture.ordinal = 3
    journey = None
    success = False
    error = None
    try:
        completion, original_lab, run = load_lab().complete_dpos_i5_bound_initialization(ROOT/'native')
        capture.ordinal += 1
        folder = ROOT/'captures'/'004-initializer-tail'
        private_dir(folder)
        save(folder/'result.json', {'exit_code': 0, 'completion': completion})
        run.enforce_workload_envelope()
        journey = Journey(capture, original_lab, run, roles)
        outcome = journey.execute()
        save(ROOT/'result.json', outcome)
        success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-continuation-01.json')


def continue_repaired_node(args):
    """Exact stopped assembly failure; same initialized network and journey."""
    roles = retained_runtime_roles(args)
    run_id = 'f707c04f21984727b7eaf12f6a2c321f'
    need(read_json(ROOT/'execution-outcome-node-repair-01.json') == {
        'success': False, 'error': 'LabError', 'cleanup_errors': [],
        'native_stop': {'status': 'STOPPED', 'history_preserved': True,
                        'process_records': 2, 'run_id': run_id},
        'owned_children': [], 'real_clock_error': None,
        'retained_same_journey': True, 'automatic_retry_authorized': False},
        'EXACT_STOPPED_NODE_ASSEMBLY_FAILURE')
    labels = {'001-identities', '002-compiled-profile', '003-initialize', '004-initializer-tail', '005-node-admission'}
    need({p.name for p in (ROOT/'captures').iterdir() if p.is_dir()} == labels,
         'NO_LATER_OR_UNCERTAIN_JOURNEY_PHASE')
    completed = read_json(ROOT/'captures/004-initializer-tail/result.json')
    need(completed['exit_code'] == 0 and completed['completion']['status'] == 'INITIALIZED'
         and completed['completion']['run_id'] == run_id, 'ORIGINAL_TAIL_COMPLETED')
    records = read_json(ROOT/'native/processes.json')
    need(records['run_id'] == run_id and len(records['processes']) == 2,
         'EXACT_TWO_FAILED_NODE_PROCESSES')
    expected_config = str(ROOT/'native/validators/v000/node.json')
    previous_node = '991db34bdb0626eac63aabfd9c02ac33e8dba782a9e1ce7e462f31c96045e7de'
    previous_build = '0d8e2adf32125bfecd86a709af1ebbed10492c5bd4072d302b39823bfc374f5e'
    expected_failures = [
        ('cec-node', 'logs/v000-node-5bf8d51e249d448e83dcec573a687826.log', b'SAFETY_HALT\n'),
        ('cec-node-i5-'+previous_node, 'logs/v000-node-b74af959355b4b3fb3bf47090a52d872.log', b'STORAGE_FAILURE\n'),
    ]
    for node, (name, log, failure) in zip(records['processes'], expected_failures):
        executable = str(ROOT/'native/bin'/name)
        need(node['kind'] == 'node' and node['operator'] == 'v000'
             and node['executable'] == executable
             and node['argv'] == [executable, '--config', expected_config]
             and node['terminal'] == 'NOT_RUNNING_EXIT_UNOBSERVED'
             and node['log'] == log and (ROOT/'native'/log).read_bytes() == failure,
             'EXACT_RETAINED_NODE_FAILURES')
    need(read_json(ROOT/'captures/005-node-admission/result.json') == {
        'exit_code': 0, 'node_build': previous_build, 'node_sha256': previous_node},
        'PREVIOUS_NODE_ADMISSION_PASSED')
    for name in ('service-origin.json', 'clock', 'provider-plan', 'saved-recovery', 'recovery',
                 'result.json', 'execution-outcome-node-repair-02.json'):
        need(not os.path.lexists(ROOT/name), 'NODE_REPAIR_BEFORE_OWNER_PHASES_ONLY')
    for role in ('p', 'q', 'r'):
        need(not os.path.lexists(ROOT/'w'/role/'setup-command')
             and not os.path.lexists(ROOT/'w'/role/'identity-ready'), 'OWNER_NOT_YET_ENROLLED')
    need({p.name for p in (ROOT/'native/validators/v000/comet-home/data').iterdir()}
         == {'priv_validator_state.json'}, 'NO_NATIVE_ENGINE_HISTORY_YET')
    selection = read_json(CHECKOUT/'.local/dpos-i5-node-selection-02.json')
    capture = Capture()
    capture.ordinal = 5
    journey = None
    success = False
    error = None
    try:
        original_lab, run = load_lab().select_dpos_i5_repaired_node(ROOT/'native', selection)
        folder = ROOT/'captures/006-node-assembly'
        private_dir(folder)
        save(folder/'result.json', {'exit_code': 0, 'node_build': selection['node_build_id'],
                                   'node_sha256': selection['node_sha256']})
        capture.ordinal = 6
        journey = Journey(capture, original_lab, run, roles)
        outcome = journey.execute()
        save(ROOT/'result.json', outcome)
        success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-node-repair-02.json')


def _select_repaired_wallet(roles, selection_number, *, _reuse_confirmation=False, _prepare_history=False, _history_continuation=None):
    """Fixed reviewed wallets;07/08 install only for the consumed exact continuation."""
    need(type(selection_number) is int and selection_number in (1, 2, 3, 4, 5, 6, 7, 8), 'EXACT_ORIGINAL_WALLET_SELECTION')
    history_install = (_history_continuation is _HISTORY_REPAIR_CONTINUATION and selection_number == 7) or (_history_continuation is _HISTORY_REPAIR02_CONTINUATION and selection_number == 8)
    need(_history_continuation is None or history_install, 'EXACT_HISTORY_CONTINUATION_TOKEN')
    need(type(_prepare_history) is bool and not (_prepare_history and history_install)
         and (selection_number in (7, 8)) == (_prepare_history or history_install), 'WALLET07_EXACT_MODE')
    if history_install:
        if selection_number == 7:
            require_history_consumption()
        else:
            require_history_consumption02()
    need(_reuse_confirmation is False or (_reuse_confirmation is True and selection_number == 4), 'EXACT_INSTALLED_CONFIRMATION_WALLET_ONLY')
    if selection_number == 1:
        pin = REVIEWED_WALLET_SELECTION_SHA256
        prior_outcome = 'execution-outcome-node-repair-02.json'
        prior_outcome_sha = 'cc0252dfc8114356c5f0e272bc2cb39b0f6385472a6451af29c43b46a9ea64ab'
        ancestor = '0a6c2838bdfc99769f28c9a1289f91cffcdcd4cb'
    elif selection_number == 2:
        pin = REVIEWED_WALLET_SELECTION02_SHA256
        prior_outcome = 'execution-outcome-protection-repair-01.json'
        prior_outcome_sha = 'e8f84fb3e72b393cea1aa269f33b80a832eba6837e1b6aa3aa698ec427a1b21d'
        ancestor = '143a6cd504baaeb732ed4b90e3d7134ea05c6c39'
    elif selection_number == 3:
        pin = REVIEWED_WALLET_SELECTION03_SHA256
        prior_outcome = 'execution-outcome-adoption-repair-01.json'
        prior_outcome_sha = '47579fb9aae6589a29a3e8fd0ab15a8b4f380dcceeb7b3a482616c3c1096665e'
        ancestor = 'c2e59742010648d87b25302b7a3ade2e5a459662'
    elif selection_number == 4:
        pin = REVIEWED_WALLET_SELECTION04_SHA256
        prior_outcome = 'execution-outcome-adoption-reconciliation-01.json'
        prior_outcome_sha = '65a0db4eaedd27993e02888b9bd9c5dc352b6546cf327ab524612043530b434e'
        ancestor = '4be1194f9904f1611f3a35a57544e1ce1fcd6e6f'
    elif selection_number == 5:
        pin = REVIEWED_WALLET_SELECTION05_SHA256
        prior_outcome = 'execution-outcome-guard-repair-01.json'
        prior_outcome_sha = '1238e4a2941600d7eab88f3f43e95f5bf62d6c0cfd20c1d82c345ddb31b25a26'
        ancestor = 'fdfe19ea03d5739560f17e137740a945f63afd8c'
    elif selection_number == 6:
        pin = REVIEWED_WALLET_SELECTION06_SHA256
        prior_outcome = 'execution-outcome-restore-repair-01.json'
        prior_outcome_sha = 'a206da7e898b5c31f70964ed5b28c05065aa6a748dd0c0a6d1a11b8ac450649f'
        ancestor = 'ec553dbb0a3978f15919aeb1be73aedb52d41c84'
    elif selection_number == 7:
        pin = REVIEWED_WALLET_SELECTION07_SHA256
        prior_outcome = 'execution-outcome-rebind-repair-01.json'
        prior_outcome_sha = '52af9dc421e28a2a71db78bfe7c31d65198ad1aaf20a151249bcc2d94e4369eb'
        ancestor = 'fcb72037fabbb95dd5fe1fda614f85b833a48de3'
    else:
        pin = REVIEWED_WALLET_SELECTION08_SHA256
        prior_outcome = 'execution-outcome-history-repair-01.json'
        prior_outcome_sha = '5496c148a2e142e0751fd670fb952501668b6594c7f47d045412e35cb7e38750'
        ancestor = '8bf16c5f5ff96d9833d4996f1151e445ae17042e'
    need(type(pin) is str and HEX.fullmatch(pin), 'REVIEWED_PROTECTION_WALLET_PIN_REQUIRED')
    selected = read_json(ROOT/'wallet-repair-selection-04.json' if _reuse_confirmation else CHECKOUT/'.local'/f'dpos-i5-wallet-selection-{selection_number:02}.json')
    fields = {'schema', 'run_id', 'original_runtime_build', 'original_worker_build',
              'original_runtime_sha256', 'node_selection_sha256', 'prior_outcome_sha256',
              'source_revision', 'source_tree', 'source_expected', 'wallet_build_id',
              'wallet_sha256', 'wallet_bytes', 'features'}
    if selection_number in (2, 3, 4, 5, 6, 7, 8):
        fields.add('predecessor_selection_sha256')
        previous_pin = {2: REVIEWED_WALLET_SELECTION_SHA256, 3: REVIEWED_WALLET_SELECTION02_SHA256,
                        4: REVIEWED_WALLET_SELECTION03_SHA256, 5: REVIEWED_WALLET_SELECTION04_SHA256,
                        6: REVIEWED_WALLET_SELECTION05_SHA256, 7: REVIEWED_WALLET_SELECTION06_SHA256, 8: REVIEWED_WALLET_SELECTION07_SHA256}[selection_number]
        need(retained_sha(ROOT/f'wallet-repair-selection-{selection_number-1:02}.json') == previous_pin,
             'EXACT_INSTALLED_PREDECESSOR_WALLET_SELECTION')
        previous = read_json(ROOT/f'wallet-repair-selection-{selection_number-1:02}.json')
        need(selected.get('predecessor_selection_sha256') == previous_pin
             and selected.get('wallet_sha256') != previous['wallet_sha256'], 'EXACT_WALLET_SELECTION_PREDECESSOR')
    expected_node_selection = 'a547869979a49c4c213bc0cf5e63d00941bb3368df1ece202f7ca1fcac3c5113'
    if selection_number in (5, 6, 7, 8):
        fields.add('guard_selection_sha256')
        need(selected.get('guard_selection_sha256') == retained_sha(ROOT/'native/guard-repair-selection-01.json')
             == '81c72999ee72b17aa307acc9737419d0b5868ae642455be1d5472d07bd980a68', 'EXACT_INSTALLED_GUARD_FOR_RESTORE')
    if selection_number in (3, 4, 5, 6, 7, 8):
        expected_node_selection = '6c497f0a364556c6b996e15d42901a352fb269379535dcd6d1deb259e8730075'
        need(retained_sha(CHECKOUT/'.local/dpos-i5-node-selection-03.json') == expected_node_selection,
             'EXACT_REVIEWED_NODE03_FOR_CURRENT_WALLET')
        if selection_number in (4, 5, 6, 7, 8):
            need(retained_sha(ROOT/'native/node-repair-selection-03.json') == expected_node_selection,
                 'EXACT_INSTALLED_NODE03_FOR_CONFIRMATION')
    if selection_number in (7, 8):
        fields.add('provider_selection_sha256')
        need(selected.get('provider_selection_sha256') == retained_sha(ROOT/'provider-repair-selection-01.json')
             == REVIEWED_PROVIDER_SELECTION01_SHA256, 'HISTORY_WALLET_ORIGINAL_PROVIDER')
        lab = load_lab()
        node = read_json(CHECKOUT/'.local/dpos-i5-node-selection-04.json')
        if _prepare_history:
            if selection_number == 7:
                lab.prepare_dpos_i5_history_node(ROOT/'native', node)
            else:
                lab.prepare_dpos_i5_retained_history_node(ROOT/'native')
        else:
            need(retained_sha(ROOT/'native/node-repair-selection-04.json') == lab._DPOS_I5_REVIEWED_NODE_SELECTION04_SHA256, 'INSTALLED_HISTORY_NODE04')
        expected_node_selection = lab._DPOS_I5_REVIEWED_NODE_SELECTION04_SHA256
        need(node['predecessor_selection_sha256'] == '6c497f0a364556c6b996e15d42901a352fb269379535dcd6d1deb259e8730075'
             and retained_sha(CHECKOUT/'.local/dpos-i5-node-selection-04.json') == expected_node_selection,
             'HISTORY_WALLET_PREPARED_NODE04')
    need(set(selected) == fields and hashlib.sha256(encoded(selected)).hexdigest() == pin,
         'EXACT_REVIEWED_PROTECTION_WALLET_SELECTION')
    need(selected['schema'] == 'cec-dpos-i5-wallet-repair-selection-v1'
         and selected['run_id'] == 'f707c04f21984727b7eaf12f6a2c321f'
         and selected['original_runtime_build'] == '326215e1cce04d2f62cb3dc2f229f89da94de2c0a6e539c378891f0c49506f3d'
         and selected['original_worker_build'] == '27598a481e24924876dd5feaf0cecd3d54b0589a601171dd59cfbc184c1bc3cb'
         and selected['original_runtime_sha256'] == retained_sha(ROOT/'runtime.json') == '0f4ce18f2a048134a2c442cb1593c51a80c3e169568fe11c7b011971c7e56fe6'
         and retained_sha(ROOT/'native/node-repair-selection-02.json') == 'a547869979a49c4c213bc0cf5e63d00941bb3368df1ece202f7ca1fcac3c5113'
         and selected['node_selection_sha256'] == expected_node_selection
         and selected['prior_outcome_sha256'] == retained_sha(ROOT/prior_outcome) == prior_outcome_sha
         and selected['features'] == ['pndr-local-network-candidate']
         and all(type(selected[name]) is str and HEX.fullmatch(selected[name]) for name in ('wallet_build_id', 'wallet_sha256'))
         and selected['wallet_sha256'] != roles['wallet']['sha256_hex']
         and type(selected['wallet_bytes']) is int and 0 < selected['wallet_bytes'] <= 2*1024**3
         and all(type(selected[name]) is str and re.fullmatch('[0-9a-f]{40}', selected[name]) for name in ('source_revision', 'source_tree')),
         'PROTECTION_WALLET_ORIGINAL_CONTEXT')
    source_paths = {'Cargo.lock', 'crates/cec-wallet/src/pndr_send_protection.rs', 'crates/cec-wallet/src/dpos_i5_journey.rs'}
    if selection_number in (2, 3, 4, 5, 6, 7, 8):
        source_paths.add('crates/cec-wallet/src/dpos_owner.rs')
    if selection_number in (3, 4, 5, 6, 7, 8):
        source_paths.update(('crates/cec-abci/src/incremental.rs', 'crates/cec-ledger/src/state_view.rs'))
    if selection_number in (4, 5, 6, 7, 8):
        source_paths.update(('crates/cec-wallet/src/current_wallet.rs', 'crates/cec-ledger/src/paged_state/payment_row.rs'))
    if selection_number in (5, 6, 7, 8):
        source_paths.add('crates/cec-wallet/src/pndr_owner_restore.rs')
    if selection_number in (7, 8):
        source_paths.add('crates/cec-wallet/src/pndr_sender_restore.rs')
        source_paths.update(('crates/cec-wallet/src/runtime_history.rs', 'crates/cec-wallet/src/private_network.rs', 'crates/cec-api/src/lib.rs'))
    if selection_number == 8:
        source_paths.add('crates/cec-core/src/cj.rs')
    need(type(selected['source_expected']) is dict and set(selected['source_expected']) == source_paths
         and all(type(value) is str and HEX.fullmatch(value) for value in selected['source_expected'].values())
         and selected['source_expected']['Cargo.lock'] == '965cc830c78e2101b7c34881da4ad1666f9eb3705153e3ded10c49ecd3e27323',
         'PROTECTION_WALLET_SOURCE_BINDINGS')
    store = artifact_module().Store(create=False)
    need(store.root == Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'), 'CANONICAL_ARTIFACT_STORE_REQUIRED')
    build_id, build = store.select(selected['wallet_build_id'])
    need(build_id == selected['wallet_build_id'] and set(build['roles']) == {'wallet'}
         and build['roles']['wallet'] == {'sha256': selected['wallet_sha256'], 'bytes': selected['wallet_bytes']},
         'EXACT_WALLET_ONLY_REPAIR_ROLE')
    provenance = build['provenance']
    need(type(provenance) is dict and provenance.get('schema') == 'cec-dpos-i5-wallet-repair-build-v1'
         and provenance.get('source_dirty') is False
         and all(provenance.get(name) == selected[name] for name in fields-{'schema', 'wallet_build_id', 'wallet_sha256', 'wallet_bytes'}),
         'PROTECTION_WALLET_BUILD_PROVENANCE')
    tree = subprocess.run(['git', 'rev-parse', selected['source_revision']+'^{tree}'], cwd=CHECKOUT,
                          check=True, capture_output=True, text=True, timeout=15).stdout.strip()
    need(tree == selected['source_tree'], 'PROTECTION_WALLET_COMMITTED_TREE')
    subprocess.run(['git', 'merge-base', '--is-ancestor', ancestor, selected['source_revision']],
                   cwd=CHECKOUT, check=True, capture_output=True, timeout=15)
    for path in sorted(source_paths):
        raw = subprocess.run(['git', 'show', selected['source_revision']+':'+path], cwd=CHECKOUT,
                             check=True, capture_output=True, timeout=15).stdout
        need(hashlib.sha256(raw).hexdigest() == selected['source_expected'][path], 'PROTECTION_WALLET_COMMITTED_SOURCE')
    if not _reuse_confirmation and not _prepare_history:
        save(ROOT/f'wallet-repair-selection-{selection_number:02}.json', selected)
    current_roles = {**roles, 'wallet': {'path': str(store.object(selected['wallet_sha256'])),
                                      'sha256_hex': selected['wallet_sha256']}}
    return current_roles


def prepare_history_data_wallet(roles):
    """Validate external node04/wallet07 selections without installing or running.

    The returned prospective role map is DATA for artifact preparation only;
    no CLI or Journey consumes it. All original installed records remain.
    """
    need(CHECKOUT == CANONICAL_CHECKOUT and ROOT == CHECKOUT/'.local/CEC-DPoS/S04-I5/run-01'
         and retained_sha(ROOT/'runtime.json') == '0f4ce18f2a048134a2c442cb1593c51a80c3e169568fe11c7b011971c7e56fe6'
         and roles == read_json(ROOT/'runtime.json')['roles'], 'HISTORY_PREPARATION_ORIGINAL_ROLES')
    previous_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return _select_repaired_wallet(roles, 7, _prepare_history=True)
    finally:
        sys.dont_write_bytecode = previous_bytecode


def prepare_commit_metadata_wallet(roles):
    """Read-only wallet08 admission against the same installed node04 at H578."""
    need(CHECKOUT == CANONICAL_CHECKOUT and ROOT == CHECKOUT/'.local/CEC-DPoS/S04-I5/run-01'
         and retained_sha(ROOT/'runtime.json') == '0f4ce18f2a048134a2c442cb1593c51a80c3e169568fe11c7b011971c7e56fe6'
         and roles == read_json(ROOT/'runtime.json')['roles'], 'METADATA_HISTORY_ORIGINAL_ROLES')
    previous_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return _select_repaired_wallet(roles, 8, _prepare_history=True)
    finally:
        sys.dont_write_bytecode = previous_bytecode


def select_protection_wallet(roles):
    return _select_repaired_wallet(roles, 1)


def select_adoption_wallet(roles):
    return _select_repaired_wallet(roles, 2)


def select_reconciliation_wallet(roles):
    return _select_repaired_wallet(roles, 3)


def select_confirmation_wallet(roles):
    return _select_repaired_wallet(roles, 4)


def reopen_confirmation_wallet(roles):
    return _select_repaired_wallet(roles, 4, _reuse_confirmation=True)


def select_restore_wallet(roles):
    return _select_repaired_wallet(roles, 5)


def select_rebind_wallet(roles):
    return _select_repaired_wallet(roles, 6)


def select_rebind_provider(roles, *, _installed=False):
    """Select one reviewed coordinator service; all original client workers remain."""
    need(type(_installed) is bool, 'EXACT_RETAINED_PROVIDER_MODE')
    pin = REVIEWED_PROVIDER_SELECTION01_SHA256
    need(type(pin) is str and HEX.fullmatch(pin), 'REVIEWED_REBIND_PROVIDER_PIN_REQUIRED')
    selected = read_json(CHECKOUT/'.local/dpos-i5-provider-selection-01.json')
    fields = {'schema', 'run_id', 'original_runtime_build', 'original_worker_build', 'original_runtime_sha256',
              'node_selection_sha256', 'guard_selection_sha256', 'wallet_selection_sha256', 'prior_outcome_sha256',
              'original_provider_sha256', 'provider_build_id', 'provider_sha256', 'provider_bytes',
              'source_revision', 'source_tree', 'source_expected', 'features'}
    need(set(selected) == fields and hashlib.sha256(encoded(selected)).hexdigest() == pin, 'EXACT_REVIEWED_REBIND_PROVIDER')
    need(selected['schema'] == 'cec-dpos-i5-provider-repair-selection-v1'
         and selected['run_id'] == 'f707c04f21984727b7eaf12f6a2c321f'
         and selected['original_runtime_build'] == '326215e1cce04d2f62cb3dc2f229f89da94de2c0a6e539c378891f0c49506f3d'
         and selected['original_worker_build'] == '27598a481e24924876dd5feaf0cecd3d54b0589a601171dd59cfbc184c1bc3cb'
         and selected['original_runtime_sha256'] == retained_sha(ROOT/'runtime.json') == '0f4ce18f2a048134a2c442cb1593c51a80c3e169568fe11c7b011971c7e56fe6'
         and selected['node_selection_sha256'] == retained_sha(ROOT/'native/node-repair-selection-03.json') == '6c497f0a364556c6b996e15d42901a352fb269379535dcd6d1deb259e8730075'
         and selected['guard_selection_sha256'] == retained_sha(ROOT/'native/guard-repair-selection-01.json') == '81c72999ee72b17aa307acc9737419d0b5868ae642455be1d5472d07bd980a68'
         and selected['wallet_selection_sha256'] == retained_sha(ROOT/'wallet-repair-selection-06.json') == REVIEWED_WALLET_SELECTION06_SHA256
         and selected['prior_outcome_sha256'] == retained_sha(ROOT/'execution-outcome-restore-repair-01.json') == 'a206da7e898b5c31f70964ed5b28c05065aa6a748dd0c0a6d1a11b8ac450649f'
         and selected['original_provider_sha256'] == roles['provider']['sha256_hex'] == '91f2431097dd602b1ff0642b760712d4f91d7d4521540a07dedd7482c770156c'
         and selected['provider_sha256'] != selected['original_provider_sha256'] and selected['features'] == ['s13-coordinator']
         and all(type(selected[name]) is str and HEX.fullmatch(selected[name]) for name in ('provider_build_id', 'provider_sha256'))
         and type(selected['provider_bytes']) is int and 0 < selected['provider_bytes'] <= 2*1024**3
         and all(type(selected[name]) is str and re.fullmatch('[0-9a-f]{40}', selected[name]) for name in ('source_revision', 'source_tree')),
         'REBIND_PROVIDER_ORIGINAL_CONTEXT')
    source_paths = {'Cargo.lock', 'experiments/pndr-mailbox/Cargo.lock'} | {
        'experiments/pndr-mailbox/src/bin/s17_coordinator/'+name for name in ('mod.rs', 'current_local.rs', 's26.rs')}
    need(type(selected['source_expected']) is dict and set(selected['source_expected']) == source_paths
         and all(type(value) is str and HEX.fullmatch(value) for value in selected['source_expected'].values())
         and selected['source_expected']['Cargo.lock'] == '965cc830c78e2101b7c34881da4ad1666f9eb3705153e3ded10c49ecd3e27323'
         and selected['source_expected']['experiments/pndr-mailbox/Cargo.lock'] == 'ecb590891a1fb1bd856f5f0d66c32c413720be3f317ea2f758de66ea04a23d00',
         'REBIND_PROVIDER_SOURCE_BINDINGS')
    store = artifact_module().Store(create=False)
    need(store.root == Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store'), 'CANONICAL_ARTIFACT_STORE_REQUIRED')
    build_id, build = store.select(selected['provider_build_id'])
    need(build_id == selected['provider_build_id'] and set(build['roles']) == {'provider'}
         and build['roles']['provider'] == {'sha256': selected['provider_sha256'], 'bytes': selected['provider_bytes']}, 'EXACT_PROVIDER_SERVICE_ONLY_ROLE')
    provenance = build['provenance']
    need(type(provenance) is dict and provenance.get('schema') == 'cec-dpos-i5-provider-repair-build-v1'
         and provenance.get('source_dirty') is False
         and all(provenance.get(name) == selected[name] for name in fields-{'schema', 'provider_build_id', 'provider_sha256', 'provider_bytes'}),
         'REBIND_PROVIDER_BUILD_PROVENANCE')
    tree = subprocess.run(['git', 'rev-parse', selected['source_revision']+'^{tree}'], cwd=CHECKOUT, check=True,
                          capture_output=True, text=True, timeout=15).stdout.strip()
    need(tree == selected['source_tree'], 'REBIND_PROVIDER_COMMITTED_TREE')
    subprocess.run(['git', 'merge-base', '--is-ancestor', 'ec553dbb0a3978f15919aeb1be73aedb52d41c84', selected['source_revision']],
                   cwd=CHECKOUT, check=True, capture_output=True, timeout=15)
    for path, expected in sorted(selected['source_expected'].items()):
        raw = subprocess.run(['git', 'show', selected['source_revision']+':'+path], cwd=CHECKOUT,
                             check=True, capture_output=True, timeout=15).stdout
        need(hashlib.sha256(raw).hexdigest() == expected, 'REBIND_PROVIDER_COMMITTED_SOURCE')
    if _installed:
        need(retained_sha(ROOT/'provider-repair-selection-01.json') == pin, 'EXACT_INSTALLED_REBIND_PROVIDER')
    else:
        save(ROOT/'provider-repair-selection-01.json', selected)
    return {**roles, 'provider': {'path': str(store.object(selected['provider_sha256'])), 'sha256_hex': selected['provider_sha256']}}


def _original_identity_authority_paths():
    """Exact retained identities and provider authorities of the original I5 run."""
    paths = ['service-a', 'service-b', 'domain-a', 'domain-b', 'session-a', 'session-b', 'session-c',
             'funding-origin', 'provider-plan', 'provider-setup-plan', 'provider-setup-inputs', 'identities.json',
             'w/p/history-trust', 'w/p/protection-context']
    paths += [f'w/{name}/{path}' for name in ('p', 'q', 'r') for path in
              ('original', 'identity-ready', 'recovery-backend', 'receive-key.cipher', 'change-key.cipher',
               'setup-command', 'setup-secrets', 'owner-authorities')]
    paths += [f'{name}/{path}' for name in ('p', 'q', 'r') for path in
              ('archive-worker-pin', 'bootstrap-ready', 'enrollment', 'original', 'original-kit-binding',
               'original-recovery-kit', 'own-receive-enrollment', 'own-receive-original', 'recipient-original',
               'sender-original', 'writer-context')]
    paths += [f'{name}/{namespace}/{path}' for name in ('p', 'q', 'r')
              for namespace in ('sa', 'sb', 'ra', 'rb') for path in ('seed', 'config')]
    return paths


def require_initial_protection_failure(roles):
    """The sole stopped state eligible to skip the already completed owner creation."""
    need(retained_sha(ROOT/'execution-outcome-node-repair-02.json') == 'cc0252dfc8114356c5f0e272bc2cb39b0f6385472a6451af29c43b46a9ea64ab'
         and retained_sha(ROOT/'native/processes.json') == '672dd6baf568c654cb272172cd4d2d24d77042956e8ddad952c8011346784711',
         'EXACT_INITIAL_PROTECTION_STOPPED_OUTCOME')
    labels = {'001-identities', '002-compiled-profile', '003-initialize', '004-initializer-tail',
              '005-node-admission', '006-node-assembly', '007-owner-create', '008-owner-protect', 'providers'}
    need({p.name for p in (ROOT/'captures').iterdir()} == labels | {
        'journey-input-001.json', 'journey-input-002.json', 'journey-output-001.json'},
        'NO_LATER_OR_UNCERTAIN_PROTECTION_PHASE')
    for label, code in [('007-owner-create', 0), ('008-owner-protect', 1)]:
        need(read_json(ROOT/'captures'/label/'result.json') == {'exit_code': code}, 'EXACT_ORIGINAL_OWNER_PHASE_RESULTS')
    need((ROOT/'captures/007-owner-create/stdout').read_bytes() == b'{"owners":3,"status":"OWNERS_AWAITING_REAL_PROTECTION"}\n'
         and (ROOT/'captures/008-owner-protect/stdout').read_bytes() == b''
         and (ROOT/'captures/008-owner-protect/stderr').read_bytes() == b'PNDR_SETUP_PROTECT stage=OUTGOING_PROTECTION class=RECOVERY_NOT_AUTHORIZED_OR_GUARDED\nINVALID_REMOTE_EVIDENCE\n',
         'EXACT_ORIGINAL_PROTECTION_EVIDENCE_REFUSAL')
    for index, stage, height in [(1, 'create', 2), (2, 'protect', 11)]:
        need(read_json(ROOT/'captures'/f'journey-input-{index:03}.json') == {
            'height': height, 'owner': 2, 'restored': False, 'request': None,
            'payout_nullifier': None, 'transaction': None, 'receive': False}, 'EXACT_ORIGINAL_OWNER_INPUTS')
        row = read_json(ROOT/'captures'/('007-owner-create' if index == 1 else '008-owner-protect')/'process.json')
        need(row['argv'] == [roles['wallet']['path'], 'dpos-journey', stage,
             str(ROOT/'captures'/f'journey-input-{index:03}.json'), str(ROOT/'captures'/f'journey-output-{index:03}.json')],
             'ORIGINAL_OWNER_WALLET_EXECUTABLE')
    for name in ('result.json', 'recovery', 'offline-owner', 'original-owner-offline.json', 'guarded-interruption.json',
                 'restore-result.json', 'wallet-repair-selection-01.json', 'execution-outcome-protection-repair-01.json'):
        need(not os.path.lexists(ROOT/name), 'NO_LATER_OWNER_OR_REPAIR_STATE')
    for name in ('saved-recovery', 'public-cards'):
        path = ROOT/name
        need(path.is_dir() and not path.is_symlink() and not any(path.iterdir()), 'NO_SAVED_KIT_OR_PUBLIC_CARD_YET')
    for name in ('p', 'q', 'r'):
        owner = ROOT/'w'/name
        for directory in ('wallet', 'keyring', 'public-pages'):
            path = owner/directory
            need(path.is_dir() and not path.is_symlink() and any(path.iterdir()), 'ORIGINAL_OWNER_PRIVATE_STATE_REQUIRED')
        for path in ('protection-ready', 'receive-bundle', 'change-bundle', 'recovery-kit'):
            need(not os.path.lexists(owner/path), 'OWNER_PROTECTION_NOT_COMPLETED')
        if name != 'p':
            need(not os.path.lexists(owner/'history-trust') and not os.path.lexists(owner/'protection-context'),
                 'EXACT_FIRST_OWNER_PROTECTION_FAILURE')
        for namespace in ('sa', 'sb', 'ra', 'rb'):
            provider = ROOT/name/namespace
            need((provider/'seed').is_file() and (provider/'config').is_file()
                 and (provider/'db').is_dir() and any((provider/'db').iterdir()), 'ORIGINAL_PROVIDER_STATE_REQUIRED')
    paths = _original_identity_authority_paths()
    need(hashlib.sha256(encoded({path: retained_sha(ROOT/path) for path in paths})).hexdigest()
         == 'a300829156c8eff201ca463b7c484217b7b564fbf366f701925219ba0385d78a',
         'ORIGINAL_OWNER_AND_PROVIDER_AUTHORITIES_REQUIRED')
    provider = read_json(ROOT/'captures/providers/process.json')
    need(provider == {'pid': 2593345, 'argv': [roles['provider']['path'], '--local-current', str(ROOT/'provider-plan')]}
         and read_json(ROOT/'execution-outcome-node-repair-02.json')['owned_children'] == [{'pid': provider['pid'], 'exit_code': 0}],
         'ORIGINAL_PROVIDER_EXITED_CLEANLY')
    proc = Path('/proc')/str(provider['pid'])
    try:
        fields = (proc/'stat').read_text().rsplit(')', 1)[1].split()
        need(fields[0] == 'Z' or (proc/'cmdline').read_bytes().split(b'\0')[:-1] != [arg.encode() for arg in provider['argv']],
             'ORIGINAL_PROVIDER_STILL_RUNNING')
    except FileNotFoundError:
        pass
    retained_clock()


def continue_initial_protection(args):
    roles = retained_runtime_roles(args)
    require_initial_protection_failure(roles)
    roles = select_protection_wallet(roles)
    capture = Capture()
    capture.ordinal = 8
    journey = None
    success = False
    error = None
    try:
        original_lab, run = load_lab().reopen_dpos_i5_selected_node(ROOT/'native')
        journey = Journey(capture, original_lab, run, roles)
        journey.counter = 2
        outcome = journey.execute(_resume=_INITIAL_PROTECTION_CONTINUATION)
        save(ROOT/'result.json', outcome)
        success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-protection-repair-01.json')


def _original_checked_protection_paths():
    kits = {f'{owner}-{suffix}' for owner in ('p', 'q', 'r') for suffix in ('original-kit', 'trust.json')}
    cards = {f'{owner}-{suffix}' for owner in ('p', 'q', 'r') for suffix in ('receive', 'change')}
    protected = [f'w/{owner}/{name}' for owner in ('p', 'q', 'r') for name in
                 ('history-trust', 'protection-context', 'protection-ready', 'receive-bundle', 'change-bundle',
                  'saved-kit-checked', 'saved-kit-exported', 'saved-kit-replacement-binding')]
    protected += [f'saved-recovery/{name}' for name in sorted(kits)] + [f'public-cards/{name}' for name in sorted(cards)]
    paths = _original_identity_authority_paths() + protected
    return paths


def require_initial_adoption_failure(roles):
    """Only the observed profile refusal before any claim plan, proof or submission."""
    need(retained_sha(ROOT/'execution-outcome-protection-repair-01.json') == 'e8f84fb3e72b393cea1aa269f33b80a832eba6837e1b6aa3aa698ec427a1b21d'
         and retained_sha(ROOT/'native/processes.json') == 'c0c739b004881c6281f4dbd27fdb5f265d96b38b7d2704a6981962f6b16632ba'
         and retained_sha(ROOT/'wallet-repair-selection-01.json') == REVIEWED_WALLET_SELECTION_SHA256,
         'EXACT_INITIAL_ADOPTION_STOPPED_OUTCOME')
    labels = {'001-identities', '002-compiled-profile', '003-initialize', '004-initializer-tail',
              '005-node-admission', '006-node-assembly', '007-owner-create', '008-owner-protect',
              '009-owner-protect', '010-owner-contacts', '011-owner-config', '012-claim-adopt',
              'providers', 'providers-protection-repair-01'}
    inputs = {f'journey-input-{n:03}.json' for n in range(1, 6)}
    outputs = {f'journey-output-{n:03}.json' for n in (1, 3, 4, 5)}
    need({p.name for p in (ROOT/'captures').iterdir()} == labels | inputs | outputs | {'claim-input-006.json'},
         'NO_LATER_OR_UNCERTAIN_ADOPTION_PHASE')
    previous = read_json(ROOT/'wallet-repair-selection-01.json')
    wallet = str(Path(roles['wallet']['path']).parent/previous['wallet_sha256'])
    for label, stage, index, code in [('009-owner-protect', 'protect', 3, 0),
                                     ('010-owner-contacts', 'contacts', 4, 0),
                                     ('011-owner-config', 'config', 5, 0), ('012-claim-adopt', 'adopt', 6, 1)]:
        need(read_json(ROOT/'captures'/label/'result.json') == {'exit_code': code}, 'EXACT_COMPLETED_OWNER_PHASES')
        argv = [wallet, 'dpos-journey', stage, str(ROOT/'captures'/f'journey-input-{index:03}.json'),
                str(ROOT/'captures'/f'journey-output-{index:03}.json')]
        if stage == 'adopt':
            argv = [wallet, 'dpos-owner', str(ROOT/'captures/journey-output-005.json'), str(ROOT/'captures/claim-input-006.json')]
        need(read_json(ROOT/'captures'/label/'process.json')['argv'] == argv, 'ACTUAL_PRIOR_SELECTED_WALLET_COMMANDS')
    need(read_json(ROOT/'captures/journey-output-003.json') == {'status': 'ORIGINAL_KITS_CHECKED', 'actual_two_copy_protection': True}
         and read_json(ROOT/'captures/journey-output-004.json') == {'status': 'CURRENT_CONTACTS_CHECKED'}
         and retained_sha(ROOT/'captures/journey-output-005.json') == 'b92fa3e4fa95abd19dfd795f4d8ba579463107d91bf727ec3036e72caae01c0b'
         and json.loads((ROOT/'captures/011-owner-config/stdout').read_bytes()) == read_json(ROOT/'captures/journey-output-005.json')
         and (ROOT/'captures/012-claim-adopt/stdout').read_bytes() == b''
         and (ROOT/'captures/012-claim-adopt/stderr').read_bytes() == b'WRONG_NETWORK_OR_PROFILE\n'
         and read_json(ROOT/'captures/claim-input-006.json') == {
             'op': 'adopt', 'entitlement': 'd49655afeb102c6ee670095b7b42cc3f7a44b3ad2456cb4103844824d26e6b1a'},
         'EXACT_PREPARATION_PASSED_ADOPTION_REFUSAL')
    for name in ('result.json', 'recovery', 'offline-owner', 'original-owner-offline.json', 'guarded-interruption.json',
                 'restore-result.json', 'wallet-repair-selection-02.json', 'execution-outcome-adoption-repair-01.json'):
        need(not os.path.lexists(ROOT/name), 'NO_LATER_CLAIM_OR_RECOVERY_STATE')
    kits = {f'{owner}-{suffix}' for owner in ('p', 'q', 'r') for suffix in ('original-kit', 'trust.json')}
    cards = {f'{owner}-{suffix}' for owner in ('p', 'q', 'r') for suffix in ('receive', 'change')}
    need({p.name for p in (ROOT/'saved-recovery').iterdir()} == kits
         and {p.name for p in (ROOT/'public-cards').iterdir()} == cards, 'ORIGINAL_CHECKED_KITS_AND_CARDS_REQUIRED')
    paths = _original_checked_protection_paths()
    need(hashlib.sha256(encoded({path: retained_sha(ROOT/path) for path in paths})).hexdigest()
         == '8b4c806cdac8165374c1be29e180a5ca83a0604527b89751b34de34fa8db5363',
         'ORIGINAL_PROTECTED_OWNERS_AND_AUTHORITIES_REQUIRED')
    for owner in ('p', 'q', 'r'):
        for name in ('wallet', 'keyring', 'public-pages'):
            path = ROOT/'w'/owner/name
            need(path.is_dir() and not path.is_symlink() and any(path.iterdir()), 'ORIGINAL_PROTECTED_OWNER_STATE_REQUIRED')
        for namespace in ('sa', 'sb', 'ra', 'rb'):
            path = ROOT/owner/namespace/'db'
            need(path.is_dir() and not path.is_symlink() and any(path.iterdir()), 'ORIGINAL_PROVIDER_DATABASE_REQUIRED')
    provider = read_json(ROOT/'captures/providers-protection-repair-01/process.json')
    need(provider == {'pid': 2627748, 'argv': [roles['provider']['path'], '--local-current', str(ROOT/'provider-plan')]}
         and read_json(ROOT/'execution-outcome-protection-repair-01.json')['owned_children'] == [{'pid': provider['pid'], 'exit_code': 0}],
         'ORIGINAL_RESUMED_PROVIDER_EXITED_CLEANLY')
    try:
        proc = Path('/proc')/str(provider['pid'])
        fields = (proc/'stat').read_text().rsplit(')', 1)[1].split()
        need(fields[0] == 'Z' or (proc/'cmdline').read_bytes().split(b'\0')[:-1] != [arg.encode() for arg in provider['argv']],
             'ORIGINAL_RESUMED_PROVIDER_STILL_RUNNING')
    except FileNotFoundError:
        pass
    need(retained_clock() >= 1793211241, 'ORIGINAL_POST_CONFIG_CLOCK_HIGH_WATER')


def continue_initial_adoption(args):
    roles = retained_runtime_roles(args)
    require_initial_adoption_failure(roles)
    roles = select_adoption_wallet(roles)
    capture = Capture()
    capture.ordinal = 12
    journey = None
    success = False
    error = None
    try:
        original_lab, run = load_lab().reopen_dpos_i5_selected_node(ROOT/'native')
        journey = Journey(capture, original_lab, run, roles)
        journey.counter = 6
        outcome = journey.execute(_resume=_INITIAL_ADOPTION_CONTINUATION)
        save(ROOT/'result.json', outcome)
        success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-adoption-repair-01.json')


def require_original_adoption_unknown(roles):
    """Bind the original proved candidate; the timeout is UNKNOWN, never rejection."""
    need(retained_sha(ROOT/'execution-outcome-adoption-repair-01.json') == '47579fb9aae6589a29a3e8fd0ab15a8b4f380dcceeb7b3a482616c3c1096665e'
         and retained_sha(ROOT/'native/processes.json') == '8334f2948a90818d677820f89afb431ea7d5302786b5873f257dc320f8a4a8da'
         and retained_sha(ROOT/'wallet-repair-selection-02.json') == REVIEWED_WALLET_SELECTION02_SHA256,
         'EXACT_ORIGINAL_ADOPTION_UNKNOWN_STOPPED_STATE')
    labels = {'001-identities', '002-compiled-profile', '003-initialize', '004-initializer-tail',
              '005-node-admission', '006-node-assembly', '007-owner-create', '008-owner-protect',
              '009-owner-protect', '010-owner-contacts', '011-owner-config', '012-claim-adopt',
              '013-claim-sync', '014-claim-adopt', '015-claim-prove', '016-claim-submit',
              'providers', 'providers-protection-repair-01', 'providers-adoption-repair-01'}
    expected = labels | {f'journey-input-{n:03}.json' for n in range(1, 6)}
    expected |= {f'journey-output-{n:03}.json' for n in (1, 3, 4, 5)} | {f'claim-input-{n:03}.json' for n in range(6, 11)}
    need({p.name for p in (ROOT/'captures').iterdir()} == expected, 'NO_LATER_OR_UNCERTAIN_ORIGINAL_CLAIM_PHASE')
    selected = read_json(ROOT/'wallet-repair-selection-02.json')
    wallet = str(Path(roles['wallet']['path']).parent/selected['wallet_sha256'])
    commands = [('013-claim-sync', 7, {'op': 'sync', 'height': 79}, 0),
                ('014-claim-adopt', 8, {'op': 'adopt', 'entitlement': 'd49655afeb102c6ee670095b7b42cc3f7a44b3ad2456cb4103844824d26e6b1a'}, 0),
                ('015-claim-prove', 9, {'op': 'prove', 'plan': ORIGINAL_ADOPTION_PLAN}, 0),
                ('016-claim-submit', 10, {'op': 'submit', 'plan': ORIGINAL_ADOPTION_PLAN}, 1)]
    for label, index, command, code in commands:
        command_path = ROOT/'captures'/f'claim-input-{index:03}.json'
        need(read_json(command_path) == command and read_json(ROOT/'captures'/label/'result.json') == {'exit_code': code}
             and read_json(ROOT/'captures'/label/'process.json')['argv'] == [wallet, 'dpos-owner', str(ROOT/'captures/journey-output-005.json'), str(command_path)],
             'EXACT_ORIGINAL_PLAN_PROOF_AND_UNKNOWN_SUBMIT')
    need(retained_sha(ROOT/'captures/014-claim-adopt/stdout') == '432a41160acd95dcde860d38e95d5c55500594e20e1a9e0aa5ab7cd4fed5f7a4'
         and retained_sha(ROOT/'captures/015-claim-prove/stdout') == '57a1e5670bbf60e9719065f03bac4c162f3659dd9f35e8e6be72947152e953e4'
         and retained_sha(ROOT/'captures/016-claim-submit/stderr') == '7238d29b99e105a036346ba5b33f785a15fb2fd3dad1396200b67ef7c8650c75'
         and (ROOT/'captures/016-claim-submit/stdout').read_bytes() == b''
         and retained_sha(ROOT/'captures/journey-output-005.json') == 'b92fa3e4fa95abd19dfd795f4d8ba579463107d91bf727ec3036e72caae01c0b',
         'ORIGINAL_PROOF_TRANSACTION_AND_UNKNOWN_CAPTURE_BINDINGS')
    need(hashlib.sha256(encoded({path: retained_sha(ROOT/path) for path in _original_checked_protection_paths()})).hexdigest()
         == '8b4c806cdac8165374c1be29e180a5ca83a0604527b89751b34de34fa8db5363',
         'ORIGINAL_KITS_AND_PRIVATE_AUTHORITIES_RETAINED')
    for name in ('result.json', 'recovery', 'offline-owner', 'original-owner-offline.json', 'guarded-interruption.json',
                 'restore-result.json', 'adoption-reconciliation-01.json', 'adoption-corrected-send-01.json',
                 'adoption-reconciliation-confirmed-01.json', 'wallet-repair-selection-03.json',
                 'execution-outcome-adoption-reconciliation-01.json'):
        need(not os.path.lexists(ROOT/name), 'NO_ADDITIONAL_ORIGINAL_CLAIM_EFFECTS_OR_RETRY')
    provider = read_json(ROOT/'captures/providers-adoption-repair-01/process.json')
    need(provider == {'pid': 2651182, 'argv': [roles['provider']['path'], '--local-current', str(ROOT/'provider-plan')]}
         and read_json(ROOT/'execution-outcome-adoption-repair-01.json')['owned_children'] == [{'pid': 2651182, 'exit_code': 0}],
         'ORIGINAL_PROVED_ADOPTION_PROVIDER_STOPPED')
    need(retained_clock() >= 1793212429, 'ORIGINAL_UNKNOWN_ADOPTION_CLOCK_HIGH_WATER')


def continue_adoption_reconciliation(args):
    roles = retained_runtime_roles(args)
    require_original_adoption_unknown(roles)
    roles = select_reconciliation_wallet(roles)
    selection = read_json(CHECKOUT/'.local/dpos-i5-node-selection-03.json')
    capture = Capture()
    capture.ordinal = 16
    journey = None
    success = False
    error = None
    try:
        original_lab, run = load_lab().select_dpos_i5_preloaded_node(ROOT/'native', selection)
        journey = Journey(capture, original_lab, run, roles)
        journey.counter = 10
        outcome = journey.execute(_resume=_ADOPTION_RECONCILIATION_CONTINUATION)
        save(ROOT/'result.json', outcome)
        success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-adoption-reconciliation-01.json')


def _require_original_confirmation_state(roles, *, startup_failed):
    """Only the two exact original confirmation stop cases; the send is consumed."""
    need(type(startup_failed) is bool, 'EXACT_ORIGINAL_CONFIRMATION_STOP_CASE')
    bindings = {
        'execution-outcome-adoption-reconciliation-01.json': '65a0db4eaedd27993e02888b9bd9c5dc352b6546cf327ab524612043530b434e',
        'native/processes.json': '77cb56d7a3117b8baaff70faa195bbb9b2107ad7bb227799aba0ea4fe0c5b647',
        'native/node-repair-selection-03.json': '6c497f0a364556c6b996e15d42901a352fb269379535dcd6d1deb259e8730075',
        'wallet-repair-selection-03.json': REVIEWED_WALLET_SELECTION03_SHA256,
        'adoption-corrected-send-01.json': '426fcb58015ae8049b01fc8c7c8c35133f5c5629becdf31c48bec25b033802c2',
        'adoption-reconciliation-01.json': '8ca6cb874d1186425718f55016bff7122ba153ec88f33d019fd016fe2bb675a0',
        'captures/014-claim-adopt/stdout': '432a41160acd95dcde860d38e95d5c55500594e20e1a9e0aa5ab7cd4fed5f7a4',
        'captures/015-claim-prove/stdout': '57a1e5670bbf60e9719065f03bac4c162f3659dd9f35e8e6be72947152e953e4',
        'captures/017-owner-status/stdout': 'e546395fdcd774d6d729441051fe5134c2d3650c89f248bb63e58b3c70399d8b',
        'captures/018-claim-check/stdout': '8bd4cb337f9c7c5e61ae2ed49314a3fd0ced95374e94c95e349436d1ba50688c',
        'captures/019-claim-submit/stdout': 'c7ee0ff8c0e615d69164a64f5f8343df4e29274b4c5d242f83084b1fa536e1eb',
        'captures/020-claim-sync/stderr': 'fc617d088a2a21453b05ebcdaf0b642d56b59db0c8b3656b1248fb7d5310e2bc',
        'captures/journey-output-005.json': 'b92fa3e4fa95abd19dfd795f4d8ba579463107d91bf727ec3036e72caae01c0b',
    }
    if startup_failed:
        bindings.update({
            'execution-outcome-adoption-confirmation-01.json': 'ff71bbda8402618247970a2d8d9a1d4f0d0ce9ed92f990a8b6debaf4f7fafada',
            'native/processes.json': 'b71d57bb5522842e0e8d3d2510bcdb490b0862a345e0137da2850556666dd2fa',
            'native/native-signing-guards/v000.json': 'b622a595f3d540afe6facb0f9d91f13b4687cebe28ade6e5b03857a4ddd909c8',
            'wallet-repair-selection-04.json': REVIEWED_WALLET_SELECTION04_SHA256,
            'clock': 'e53c5ce063180229af9ba6cfe0aa7aedcc59590580f1394f45dc5270aa7f8437',
        })
    need(all(retained_sha(ROOT/path) == expected for path, expected in bindings.items()),
         'EXACT_CONSUMED_SEND_AND_COMPLETED_HISTORY_FAILURE')
    labels = {'001-identities', '002-compiled-profile', '003-initialize', '004-initializer-tail',
              '005-node-admission', '006-node-assembly', '007-owner-create', '008-owner-protect',
              '009-owner-protect', '010-owner-contacts', '011-owner-config', '012-claim-adopt',
              '013-claim-sync', '014-claim-adopt', '015-claim-prove', '016-claim-submit',
              '017-owner-status', '018-claim-check', '019-claim-submit', '020-claim-sync',
              'providers', 'providers-protection-repair-01', 'providers-adoption-repair-01', 'providers-reconciliation-01'}
    expected = labels | {f'journey-input-{n:03}.json' for n in (1, 2, 3, 4, 5, 11)}
    expected |= {f'journey-output-{n:03}.json' for n in (1, 3, 4, 5, 11)}
    expected |= {f'claim-input-{n:03}.json' for n in (6, 7, 8, 9, 10, 12, 13, 14)}
    need({p.name for p in (ROOT/'captures').iterdir()} == expected, 'NO_LATER_OR_UNCERTAIN_CONFIRMATION_PHASE')
    previous = read_json(ROOT/'wallet-repair-selection-03.json')
    wallet = str(Path(roles['wallet']['path']).parent/previous['wallet_sha256'])
    need(read_json(ROOT/'captures/017-owner-status/result.json') == {'exit_code': 0}
         and read_json(ROOT/'captures/017-owner-status/process.json')['argv'] == [wallet, 'dpos-journey', 'status',
             str(ROOT/'captures/journey-input-011.json'), str(ROOT/'captures/journey-output-011.json')],
         'ORIGINAL_WALLET03_AUTHENTICATED_STATUS')
    commands = [('018-claim-check', 12, {'op': 'check', 'plan': ORIGINAL_ADOPTION_PLAN}, 0),
                ('019-claim-submit', 13, {'op': 'submit', 'plan': ORIGINAL_ADOPTION_PLAN}, 0),
                ('020-claim-sync', 14, {'op': 'sync', 'height': 227}, 1)]
    for label, index, command, code in commands:
        path = ROOT/'captures'/f'claim-input-{index:03}.json'
        need(read_json(path) == command and read_json(ROOT/'captures'/label/'result.json') == {'exit_code': code}
             and read_json(ROOT/'captures'/label/'process.json')['argv'] == [wallet, 'dpos-owner', str(ROOT/'captures/journey-output-005.json'), str(path)],
             'ORIGINAL_CORRECTED_SEND_AND_FAILED_SYNC_COMMANDS')
    need((ROOT/'captures/020-claim-sync/stdout').read_bytes() == b'', 'ORIGINAL_SYNC_FAILED_BEFORE_RESULT')
    consumed = read_json(ROOT/'adoption-corrected-send-01.json')
    need(consumed['plan'] == ORIGINAL_ADOPTION_PLAN and consumed['transaction'] == ORIGINAL_ADOPTION_TX
         and consumed['candidate_sha256'] == ORIGINAL_ADOPTION_CANDIDATE_SHA256
         and consumed['original_send_attempts'] == consumed['corrected_send_allowance_consumed'] == consumed['maximum_corrected_sends'] == 1
         and consumed['automatic_retry_authorized'] is False, 'ORIGINAL_CORRECTED_SEND_ALLOWANCE_EXHAUSTED')
    # This retained public replay evidence binds the previous observation only.
    # The continuation still requires fresh authenticated owner status/Confirm.
    inclusion_path = CHECKOUT/'.local/dpos-i5-adoption-inclusion227-01.json'
    need(retained_sha(inclusion_path) == '9cd3670c779d5043c965664a9bfaeb586c03e5005609d8c617128029b97237d8',
         'RETAINED_ORIGINAL_SIGNED_REPLAY_INCLUSION_EVIDENCE')
    inclusion = read_json(inclusion_path)
    need(inclusion['transaction'] == ORIGINAL_ADOPTION_TX and inclusion['candidate_sha256'] == ORIGINAL_ADOPTION_CANDIDATE_SHA256
         and inclusion['height'] == 226 and inclusion['follow_on'] == 227, 'ORIGINAL_ADOPTION_INCLUSION_BINDING')
    need(hashlib.sha256(encoded({path: retained_sha(ROOT/path) for path in _original_checked_protection_paths()})).hexdigest()
         == '8b4c806cdac8165374c1be29e180a5ca83a0604527b89751b34de34fa8db5363',
         'ORIGINAL_CHECKED_KITS_AND_AUTHORITIES_REQUIRED')
    absent = ['result.json', 'recovery', 'offline-owner', 'original-owner-offline.json', 'guarded-interruption.json',
              'restore-result.json', 'adoption-reconciliation-confirmed-01.json']
    if startup_failed:
        absent += ['execution-outcome-guard-repair-01.json', 'native/guard-repair-selection-01.json', 'native/guard-repair-candidate-01.json']
        stopped = read_json(ROOT/'execution-outcome-adoption-confirmation-01.json')
        need(stopped['error'] == 'LabError' and stopped['success'] is False
             and stopped['native_stop'] == {'status': 'STOPPED', 'history_preserved': True, 'process_records': 12,
                                           'run_id': 'f707c04f21984727b7eaf12f6a2c321f'}
             and stopped['owned_children'] == [] and stopped['cleanup_errors'] == [] and stopped['real_clock_error'] is None,
             'ORIGINAL_READINESS_FAILURE_BEFORE_OWNER_PROVIDER_CLOCK')
    else:
        absent += ['wallet-repair-selection-04.json', 'execution-outcome-adoption-confirmation-01.json']
    for name in absent:
        need(not os.path.lexists(ROOT/name), 'NO_LATER_ORIGINAL_CLAIM_OR_CONFIRMATION')
    provider = read_json(ROOT/'captures/providers-reconciliation-01/process.json')
    need(provider == {'pid': 2718459, 'argv': [roles['provider']['path'], '--local-current', str(ROOT/'provider-plan')]}
         and read_json(ROOT/'execution-outcome-adoption-reconciliation-01.json')['owned_children'] == [{'pid': 2718459, 'exit_code': 0}],
         'ORIGINAL_RECONCILIATION_PROVIDER_STOPPED')
    need(retained_clock() >= 1793216204, 'ORIGINAL_POST_INCLUSION_CLOCK_HIGH_WATER')


def require_included_adoption_sync_failure(roles):
    _require_original_confirmation_state(roles, startup_failed=False)


def require_guard_readiness_failure(roles):
    _require_original_confirmation_state(roles, startup_failed=True)


def _continue_original_confirmation(args, *, guard_repair):
    roles = retained_runtime_roles(args)
    if guard_repair:
        require_guard_readiness_failure(roles)
        roles = reopen_confirmation_wallet(roles)
        selection = read_json(CHECKOUT/'.local/dpos-i5-guard-selection-01.json')
        outcome_path = ROOT/'execution-outcome-guard-repair-01.json'
    else:
        require_included_adoption_sync_failure(roles)
        roles = select_confirmation_wallet(roles)
        outcome_path = ROOT/'execution-outcome-adoption-confirmation-01.json'
    capture = Capture()
    capture.ordinal = 20
    journey = None
    success = False
    error = None
    try:
        lab = load_lab()
        if guard_repair:
            original_lab, run = lab.select_dpos_i5_repaired_guard(ROOT/'native', selection)
        else:
            original_lab, run = lab.reopen_dpos_i5_preloaded_node(ROOT/'native')
        journey = Journey(capture, original_lab, run, roles)
        journey.counter = 14
        token = _GUARD_REPAIR_CONFIRMATION_CONTINUATION if guard_repair else _ADOPTION_CONFIRMATION_CONTINUATION
        outcome = journey.execute(_resume=token)
        save(ROOT/'result.json', outcome)
        success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, outcome_path)


def continue_adoption_confirmation(args):
    return _continue_original_confirmation(args, guard_repair=False)


def continue_guarded_adoption_confirmation(args):
    return _continue_original_confirmation(args, guard_repair=True)


def _require_original_restore_state(roles, *, rebind_denied):
    """Only the two exact pre-history refusals; the original owner remains offline."""
    need(type(rebind_denied) is bool, 'EXACT_ORIGINAL_RESTORE_STOP_CASE')
    bindings = {
        'execution-outcome-guard-repair-01.json': '1238e4a2941600d7eab88f3f43e95f5bf62d6c0cfd20c1d82c345ddb31b25a26',
        'native/processes.json': '496d172ce48a7fb14659578453a63352b4b1c9f793d5fe33f5cade7d1d22d0c1',
        'native/native-signing-guards/v000.json': 'b76c664ef5938b0f9cfac433a49b791d41e9a207aea0bcce491fcea109adc2ea',
        'native/guard-repair-selection-01.json': '81c72999ee72b17aa307acc9737419d0b5868ae642455be1d5472d07bd980a68',
        'wallet-repair-selection-04.json': REVIEWED_WALLET_SELECTION04_SHA256,
        'adoption-corrected-send-01.json': '426fcb58015ae8049b01fc8c7c8c35133f5c5629becdf31c48bec25b033802c2',
        'adoption-reconciliation-confirmed-01.json': '2bfde94f759bd9696d7ddcfd65d0e4efe644fb64d928cab297d50cc0681f098a',
        'original-owner-offline.json': '4bdb744225e4880a562362262669edaedaa4c5b7af4bc109ecffd4361dbef2f8',
        'guarded-interruption.json': '772aea6d6cb6130d346fd265c4a76cddd47dc28c2d47e78b854e62a5d77827b8',
        'missing-kit-refusal.json': 'c81a9f0d746e789993c03ae8054478476b6a9549c7ff38007881ee502ae8b53e',
        'saved-recovery/r-original-kit': '4204513cba045167811f8c939348f793625d03bd74dd8c77a04df8cbe4a95f41',
        'saved-recovery/r-trust.json': '22fc4833846320676f7b184f7541bdae30117123381422ba65da689e95833a45',
        'captures/022-claim-confirm/stdout': '4433f474de03b8ff0e0d85faf2f1945121e99bed247d9303067d032442949100',
        'captures/023-claim-request/stdout': 'a2c51ffdc4e8b5fc6963db0c9db57635fe12a8c83d5f8c3960c7d0ac0dce567c',
        'captures/024-claim-prove/stdout': 'cb50c6ea4582ece207860147b381cb61128e3fd9b0939765f41a29fa969bfa57',
        'captures/025-claim-submit/stdout': '28018475653b3af6ce5f29d2103f0826507d20a599f7bc5d7846383f32ed03ce',
        'captures/026-owner-restore/stderr': '01da458085b957e16fddf1dba24fe733d4b9a0baa7408bf58f32d1ce24bbda0f',
    }
    if rebind_denied:
        bindings.update({
            'execution-outcome-restore-repair-01.json': 'a206da7e898b5c31f70964ed5b28c05065aa6a748dd0c0a6d1a11b8ac450649f',
            'native/processes.json': 'ae9094b1d0368fe7502de55e7b7f9f1e3fd6b3c7bc8fc1a4cc7fee403bd9b944',
            'native/native-signing-guards/v000.json': 'c7eeb4d48cc1c1ee9bf029380096531b87f1e0b0d4b94022c320fcd4bb706640',
            'wallet-repair-selection-05.json': REVIEWED_WALLET_SELECTION05_SHA256,
            'captures/027-owner-resume-restore/stderr': 'e127314b34c433bb2c9b969bb38868dd7d6bd548d2c13936e9e2bdb735412132',
        })
    need(all(retained_sha(ROOT/path) == value for path, value in bindings.items()), 'EXACT_ORIGINAL_PRE_HISTORY_RESTORE_REFUSAL')
    labels = {'001-identities', '002-compiled-profile', '003-initialize', '004-initializer-tail', '005-node-admission',
              '006-node-assembly', '007-owner-create', '008-owner-protect', '009-owner-protect', '010-owner-contacts',
              '011-owner-config', '012-claim-adopt', '013-claim-sync', '014-claim-adopt', '015-claim-prove', '016-claim-submit',
              '017-owner-status', '018-claim-check', '019-claim-submit', '020-claim-sync', '021-owner-status', '022-claim-confirm',
              '023-claim-request', '024-claim-prove', '025-claim-submit', '026-owner-restore', 'providers',
              'providers-protection-repair-01', 'providers-adoption-repair-01', 'providers-reconciliation-01', 'providers-guard-repair-01'}
    if rebind_denied:
        labels |= {'027-owner-resume-restore', 'providers-restore-repair-01'}
    expected = labels | {f'journey-input-{n:03}.json' for n in (1, 2, 3, 4, 5, 11, 15, 20)}
    expected |= {f'journey-output-{n:03}.json' for n in (1, 3, 4, 5, 11, 15)}
    expected |= {f'claim-input-{n:03}.json' for n in (6, 7, 8, 9, 10, 12, 13, 14, 16, 17, 18, 19)}
    if rebind_denied:
        expected.add('journey-input-021.json')
    need({p.name for p in (ROOT/'captures').iterdir()} == expected, 'NO_LATER_OR_UNKNOWN_RESTORE_PHASE')
    wallet = str(Path(roles['wallet']['path']).parent/read_json(ROOT/'wallet-repair-selection-04.json')['wallet_sha256'])
    for label in ('021-owner-status', '022-claim-confirm', '023-claim-request', '024-claim-prove', '025-claim-submit'):
        need(read_json(ROOT/'captures'/label/'result.json') == {'exit_code': 0}, 'ORIGINAL_FINANCIAL_STAGES_COMPLETED')
    need(read_json(ROOT/'captures/026-owner-restore/result.json') == {'exit_code': 1}
         and (ROOT/'captures/026-owner-restore/stdout').read_bytes() == b''
         and read_json(ROOT/'captures/026-owner-restore/process.json')['argv'] == [wallet, 'dpos-journey', 'restore',
             str(ROOT/'captures/journey-input-020.json'), str(ROOT/'restore-result.json')], 'ORIGINAL_RESTORE_STOPPED_BEFORE_HISTORY')
    if rebind_denied:
        wallet05 = str(Path(roles['wallet']['path']).parent/read_json(ROOT/'wallet-repair-selection-05.json')['wallet_sha256'])
        need(read_json(ROOT/'captures/027-owner-resume-restore/result.json') == {'exit_code': 1}
             and (ROOT/'captures/027-owner-resume-restore/stdout').read_bytes() == b''
             and read_json(ROOT/'captures/027-owner-resume-restore/process.json')['argv'] == [wallet05, 'dpos-journey', 'resume-restore',
                 str(ROOT/'captures/journey-input-021.json'), str(ROOT/'restore-result.json')], 'ORIGINAL_REBIND_DENIED_BEFORE_HISTORY')
    offline = read_json(ROOT/'original-owner-offline.json')
    need(offline['status'] == 'ORIGINAL_WORKING_DEVICE_UNAVAILABLE' and offline['restoration_receives_cold_path'] is False
         and offline['native_after_rename']['height'] == 431 < offline['scheduled_effective_height'] == 482,
         'ORIGINAL_OWNER_WAS_OFFLINE_BEFORE_E')
    for row in offline['preserved_inodes']:
        need(row['name'] in ('wallet', 'keyring', 'public-pages') and not os.path.lexists(ROOT/'w/r'/row['name']), 'ORIGINAL_OWNER_REMAINS_UNAVAILABLE')
        path = ROOT/'offline-owner/r'/row['name']; info = path.lstat()
        need(stat.S_ISDIR(info.st_mode) and not path.is_symlink() and info.st_uid == os.getuid()
             and info.st_mode & 0o077 == 0 and (info.st_dev, info.st_ino) == (row['device'], row['inode']),
             'ORIGINAL_OFFLINE_OWNER_INODES_RETAINED')
    need({p.name for p in (ROOT/'recovery').iterdir()} == ({'kit-check', 'kit-check-resume-01', 'r'} if rebind_denied else {'kit-check', 'r'})
         and {p.name for p in (ROOT/'recovery/r').iterdir()} == {'engine-genesis.json', 'original-inputs'}
         and retained_sha(ROOT/'recovery/r/engine-genesis.json') == retained_sha(ROOT/'native/engine-genesis.json'),
         'EXACT_RETAINED_PRE_HISTORY_RESTORE_DESTINATION')
    # The current restore primitive compares imported original inputs to a fresh
    # authenticated original-kit check; never read the cold wallet or replace them.
    need((ROOT/'recovery/r/original-inputs').is_dir() and not (ROOT/'recovery/r/original-inputs').is_symlink()
         and (ROOT/'recovery/kit-check').is_dir(), 'ORIGINAL_RESTORE_INPUTS_AND_OLD_KIT_CHECK_RETAINED')
    evidence_path = CHECKOUT/'.local/dpos-i5-exit-inclusion484-01.json'
    need(retained_sha(evidence_path) == 'c1c155c32cb63a12048c4d57aa8a0368a7dcfbae20f05991f87afacda70a1e9c', 'ORIGINAL_SIGNED_EXIT_REPLAY_DATA')
    evidence = read_json(evidence_path)
    need(evidence['transaction'] == 'b7511ce395e698506b3c26aa6b32992f7d2728fdbd8876e563528330467189fe'
         and evidence['candidate_sha256'] == '7d452789d8f0d7a86a384a8c0378668968b5429703ff86915e4075390a343992'
         and (evidence['height'], evidence['snapshot_height'], evidence['effective_height']) == (431, 480, 482), 'ORIGINAL_REQUEST_AND_H_PLUS_TWO_DATA')
    absent = ['result.json', 'restore-result.json', 'recovery/missing-kit-check', 'saved-recovery/required-kit-unavailable']
    if rebind_denied:
        absent += ['wallet-repair-selection-06.json', 'provider-repair-selection-01.json', 'execution-outcome-rebind-repair-01.json',
                   'recovery/kit-check-resume-02', 'offline-owner/r-credentials', 'owner-credential-unavailability-intent-01.json',
                   'owner-credential-unavailability-01.json', 'r/send/fence', 'r/fence']
        need(not any(path.name.startswith('rebind-') for path in (ROOT/'r').iterdir()), 'NO_PREVIOUS_REBIND_EFFECTS')
        imported_provider_inputs()
    else:
        absent += ['wallet-repair-selection-05.json', 'execution-outcome-restore-repair-01.json', 'recovery/kit-check-resume-01']
    for name in absent:
        need(not os.path.lexists(ROOT/name), 'RESTORE_CONTINUATION_REQUIRES_ABSENT_LATER_STATE')
    provider_capture, outcome, pid, clock = ('providers-restore-repair-01', 'execution-outcome-restore-repair-01.json', 2825825, 1793222734) if rebind_denied else (
        'providers-guard-repair-01', 'execution-outcome-guard-repair-01.json', 2777427, 1793220931)
    provider = read_json(ROOT/'captures'/provider_capture/'process.json')
    need(provider == {'pid': pid, 'argv': [roles['provider']['path'], '--local-current', str(ROOT/'provider-plan')]}
         and read_json(ROOT/outcome)['owned_children'] == [{'pid': pid, 'exit_code': 0}], 'ORIGINAL_RESTORE_PROVIDER_STOPPED')
    need(retained_clock() >= clock, 'ORIGINAL_PRE_HISTORY_CLOCK_HIGH_WATER')


def require_original_restore_refusal(roles):
    _require_original_restore_state(roles, rebind_denied=False)


def require_original_rebind_refusal(roles):
    _require_original_restore_state(roles, rebind_denied=True)


def continue_original_restore(args):
    roles = retained_runtime_roles(args)
    require_original_restore_refusal(roles)
    roles = select_restore_wallet(roles)
    capture = Capture(); capture.ordinal = 26
    journey = None; success = False; error = None
    try:
        original_lab, run = load_lab().reopen_dpos_i5_repaired_guard(ROOT/'native')
        journey = Journey(capture, original_lab, run, roles); journey.counter = 20
        outcome = journey.resume_original_restore()
        save(ROOT/'result.json', outcome); success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-restore-repair-01.json')


def continue_original_rebind(args):
    need(all(type(pin) is str and HEX.fullmatch(pin) for pin in (REVIEWED_WALLET_SELECTION06_SHA256, REVIEWED_PROVIDER_SELECTION01_SHA256)),
         'REVIEWED_REBIND_ARTIFACT_PINS_REQUIRED')
    roles = retained_runtime_roles(args)
    require_original_rebind_refusal(roles)
    roles = select_rebind_provider(select_rebind_wallet(roles))
    capture = Capture(); capture.ordinal = 27
    journey = None; success = False; error = None
    try:
        original_lab, run = load_lab().reopen_dpos_i5_repaired_guard(ROOT/'native')
        journey = Journey(capture, original_lab, run, roles); journey.counter = 21
        outcome = journey.resume_original_restore(imported_rebind=True)
        save(ROOT/'result.json', outcome); success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-rebind-repair-01.json')


def require_original_history_failure(roles):
    """Only capture028's imported-but-guarded original DATA; no provider authority."""
    bindings = {
        'execution-outcome-rebind-repair-01.json': '52af9dc421e28a2a71db78bfe7c31d65198ad1aaf20a151249bcc2d94e4369eb',
        'native/processes.json': 'cb1725aa9fbd054ca22269d90dd9f96a410f35dfa8cce502664091fccc2a51be',
        'native/native-signing-guards/v000.json': 'a6cf14d28202969633a6b05c033633bac621e7172929ab8d6192f6d123e63423',
        'captures/028-owner-resume-restore-02/process.json': 'e936a153f8c6888fec7d0101caa889f5015abfccd577004f1d83f81f949c198e',
        'captures/028-owner-resume-restore-02/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f',
        'captures/028-owner-resume-restore-02/stderr': '65412a7d234e3c6de91a2f361dd2ff5b6029607484222ee569dde68c75b20974',
        'original-owner-offline.json': '4bdb744225e4880a562362262669edaedaa4c5b7af4bc109ecffd4361dbef2f8',
        'owner-credential-unavailability-01.json': '7d4e07903564f4783965bc8d5236dbec2e1461be25eeb413c71a61bf3fdc1f35',
        'owner-credential-unavailability-intent-01.json': '1091f79099b3765de6bfee9b395b6dc937b9b9b9b57b4eee034630929eff555d',
        'missing-kit-refusal.json': 'c81a9f0d746e789993c03ae8054478476b6a9549c7ff38007881ee502ae8b53e',
        'saved-recovery/r-original-kit': '4204513cba045167811f8c939348f793625d03bd74dd8c77a04df8cbe4a95f41',
        'saved-recovery/r-trust.json': '22fc4833846320676f7b184f7541bdae30117123381422ba65da689e95833a45',
        'adoption-corrected-send-01.json': '426fcb58015ae8049b01fc8c7c8c35133f5c5629becdf31c48bec25b033802c2',
        'adoption-reconciliation-confirmed-01.json': '2bfde94f759bd9696d7ddcfd65d0e4efe644fb64d928cab297d50cc0681f098a',
        'captures/023-claim-request/stdout': 'a2c51ffdc4e8b5fc6963db0c9db57635fe12a8c83d5f8c3960c7d0ac0dce567c',
        'captures/024-claim-prove/stdout': 'cb50c6ea4582ece207860147b381cb61128e3fd9b0939765f41a29fa969bfa57',
        'captures/025-claim-submit/stdout': '28018475653b3af6ce5f29d2103f0826507d20a599f7bc5d7846383f32ed03ce',
        'recovery/r/restored/keyring/current-head': '5257ba706e1dbbe54896b3031347c10670dc182274d81651cda72f7b93a1ad5f',
        'recovery/r/restored/keyring/identity.txt': '839e9bab5622f57db0e082fff078a249f1d0ec646ce3af259b083f18c328baa3',
        'recovery/r/restored/keyring/pndr-restore-incomplete': '3f1530ce23ba3504eadc2291d9d52008d3450786bd98a5b07d1f8b8fd0d5888b',
        'recovery/r/archive-work/archive-owner-98b7c405b50f62ec3f4fb8cf7257f282/native.recovered': '59b23cd70ade9817f66c487c64518a490038df3987b9bd9698a111a676594a63',
        'recovery/r/archive-work/archive-owner-98b7c405b50f62ec3f4fb8cf7257f282/descriptor.recovered': 'd14f6d2466cd5dd67d6844a5399f7622fbfd3ffdcf11648045798bb44be03707',
    }
    need(all(retained_sha(ROOT/path) == value for path, value in bindings.items()), 'EXACT_IMPORTED_GUARDED_HISTORY_FAILURE')
    names = sorted(path.name for path in (ROOT/'captures').iterdir())
    need(hashlib.sha256(encoded(names)).hexdigest() == '2f9e24233bcfd8ea5ae6b524de2101872b497ea2293e9103367c789ce810729f'
         and (ROOT/'captures/028-owner-resume-restore-02/stdout').read_bytes() == b'', 'EXACT_HISTORY_CAPTURE_COUNTER28')
    for name in ('result.json', 'restore-result.json', 'history-repair-consumed-01.json', 'execution-outcome-history-repair-01.json',
                 'wallet-repair-selection-07.json', 'recovery/kit-check-resume-03', 'recovery/r/same-pair-fence',
                 'recovery/r/writer-context', 'recovery/r/owner'):
        need(not os.path.lexists(ROOT/name), 'NO_LATER_OR_UNCERTAIN_HISTORY_CONTINUATION')
    for path, entries in ((ROOT/'recovery', {'kit-check', 'kit-check-resume-01', 'kit-check-resume-02', 'r'}),
                          (ROOT/'recovery/r', {'engine-genesis.json', 'original-inputs', 'archive-work', 'observer-verifier', 'history-cache', 'public-pages', 'restored'})):
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
             and info.st_mode & 0o077 == 0 and {p.name for p in path.iterdir()} == entries, 'EXACT_IMPORTED_GUARDED_LAYOUT')
    offline = read_json(ROOT/'original-owner-offline.json')
    need(offline['native_after_rename']['height'] == 431 < offline['scheduled_effective_height'] == 482
         and offline['restoration_receives_cold_path'] is False, 'ORIGINAL_H431_OWNER_LOSS')
    for row in offline['preserved_inodes']:
        path = ROOT/'offline-owner/r'/row['name']; info = path.lstat()
        need(row['name'] in ('wallet', 'keyring', 'public-pages') and not os.path.lexists(ROOT/'w/r'/row['name'])
             and stat.S_ISDIR(info.st_mode) and not path.is_symlink() and (info.st_dev, info.st_ino) == (row['device'], row['inode']),
             'ORIGINAL_WORKING_OWNER_REMAINS_UNAVAILABLE')
    imported = imported_provider_inputs()
    loss = read_json(ROOT/'owner-credential-unavailability-01.json')
    need(loss['native_after_rename']['height'] == 518 and loss['restoration_receives_cold_path'] is False
         and len(loss['files']) == 4, 'ORIGINAL_H518_CREDENTIAL_LOSS')
    for row in loss['files']:
        need(row['name'] in imported['imported_sha256'] and not os.path.lexists(ROOT/'w/r'/row['name']), 'ORIGINAL_CREDENTIAL_STAYS_UNAVAILABLE')
        path = ROOT/'offline-owner/r-credentials'/row['name']; info = path.lstat()
        need((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
             == (row['device'], row['inode'], row['bytes'], row['mtime_ns'], row['mode'], row['uid'], row['gid'])
             and hashlib.sha256(credential_bytes(path)).hexdigest() == row['sha256'] == imported['imported_sha256'][row['name']],
             'ORIGINAL_CREDENTIAL_RETENTION_AND_IMPORTED_KIT_BINDING')
    for folder in (ROOT/'captures').iterdir():
        process = folder/'process.json'
        if folder.is_dir() and process.is_file():
            recorded = read_json(process)
            try:
                actual = (Path('/proc')/str(recorded['pid'])/'cmdline').read_bytes().split(b'\0')
                need(not any(arg == os.fsencode(ROOT) or arg.startswith(os.fsencode(ROOT)+b'/') for arg in actual),
                     'ORIGINAL_CAPTURED_PROCESS_STILL_LIVE')
            except FileNotFoundError:
                pass
    need(retained_clock() >= 1793225058, 'ORIGINAL_H556_CLOCK_HIGH_WATER')
    # These absent markers identify a guarded partial only. Fresh authenticated
    # discovery/currentness in the wallet, not this gate, decides provider state.


def require_commit_metadata_history_failure(roles):
    """Only capture029's retained imported-guarded DATA; no provider authority."""
    bindings = {
        'execution-outcome-history-repair-01.json': '5496c148a2e142e0751fd670fb952501668b6594c7f47d045412e35cb7e38750',
        'history-repair-consumed-01.json': 'dd7e7383b88e11db8ed46910c0219eab0507fca71217eec20bc296013ac8c194',
        'wallet-repair-selection-07.json': REVIEWED_WALLET_SELECTION07_SHA256,
        'captures/029-owner-resume-restore-03/process.json': '556c87e201f5c9e47eb2da392b4abb1a4deb74281f745194cf091d9f385d4a75',
        'captures/029-owner-resume-restore-03/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f',
        'captures/029-owner-resume-restore-03/stderr': '65412a7d234e3c6de91a2f361dd2ff5b6029607484222ee569dde68c75b20974',
        'recovery/r/history-cache/validators-242.json': '838a6b5090dd2293d7b190d15b3ac4903845e9d7a9ab802a913cbf681078be9b',
        'recovery/r/history-cache/validators-482.json': '79cba6fafa9d47520a79ae860c193a440539d90f9c5ec1c9c5e037650db5e960',
        'recovery/r/history-cache/commit-540.json': '8ec1756aa8631efea02aaeb3aadb5cd976dfbc35eb4fb10c0ed9e97baa9167b4',
        'execution-outcome-rebind-repair-01.json': '52af9dc421e28a2a71db78bfe7c31d65198ad1aaf20a151249bcc2d94e4369eb',
        'native/processes.json': '3d00305cc713b59d27d26d0d25006ae2999b82835e1e9f29c16a77fd3d6bc75e',
        'native/native-signing-guards/v000.json': 'c1544a6f5da4ff4c6db88ec85db8aa8de63a32ddf1307d172713dd946f584754',
        'captures/028-owner-resume-restore-02/process.json': 'e936a153f8c6888fec7d0101caa889f5015abfccd577004f1d83f81f949c198e',
        'captures/028-owner-resume-restore-02/result.json': '1b2f5a083325c33035cb246dcb6ceb08b00a036dfd9bf30e39aa76843a88af4f',
        'captures/028-owner-resume-restore-02/stderr': '65412a7d234e3c6de91a2f361dd2ff5b6029607484222ee569dde68c75b20974',
        'original-owner-offline.json': '4bdb744225e4880a562362262669edaedaa4c5b7af4bc109ecffd4361dbef2f8',
        'owner-credential-unavailability-01.json': '7d4e07903564f4783965bc8d5236dbec2e1461be25eeb413c71a61bf3fdc1f35',
        'owner-credential-unavailability-intent-01.json': '1091f79099b3765de6bfee9b395b6dc937b9b9b9b57b4eee034630929eff555d',
        'missing-kit-refusal.json': 'c81a9f0d746e789993c03ae8054478476b6a9549c7ff38007881ee502ae8b53e',
        'saved-recovery/r-original-kit': '4204513cba045167811f8c939348f793625d03bd74dd8c77a04df8cbe4a95f41',
        'saved-recovery/r-trust.json': '22fc4833846320676f7b184f7541bdae30117123381422ba65da689e95833a45',
        'adoption-corrected-send-01.json': '426fcb58015ae8049b01fc8c7c8c35133f5c5629becdf31c48bec25b033802c2',
        'adoption-reconciliation-confirmed-01.json': '2bfde94f759bd9696d7ddcfd65d0e4efe644fb64d928cab297d50cc0681f098a',
        'captures/023-claim-request/stdout': 'a2c51ffdc4e8b5fc6963db0c9db57635fe12a8c83d5f8c3960c7d0ac0dce567c',
        'captures/024-claim-prove/stdout': 'cb50c6ea4582ece207860147b381cb61128e3fd9b0939765f41a29fa969bfa57',
        'captures/025-claim-submit/stdout': '28018475653b3af6ce5f29d2103f0826507d20a599f7bc5d7846383f32ed03ce',
        'recovery/r/restored/keyring/current-head': '5257ba706e1dbbe54896b3031347c10670dc182274d81651cda72f7b93a1ad5f',
        'recovery/r/restored/keyring/identity.txt': '839e9bab5622f57db0e082fff078a249f1d0ec646ce3af259b083f18c328baa3',
        'recovery/r/restored/keyring/pndr-restore-incomplete': '3f1530ce23ba3504eadc2291d9d52008d3450786bd98a5b07d1f8b8fd0d5888b',
        'recovery/r/archive-work/archive-owner-98b7c405b50f62ec3f4fb8cf7257f282/native.recovered': '59b23cd70ade9817f66c487c64518a490038df3987b9bd9698a111a676594a63',
        'recovery/r/archive-work/archive-owner-98b7c405b50f62ec3f4fb8cf7257f282/descriptor.recovered': 'd14f6d2466cd5dd67d6844a5399f7622fbfd3ffdcf11648045798bb44be03707',
    }
    need(all(retained_sha(ROOT/path) == value for path, value in bindings.items()), 'EXACT_IMPORTED_GUARDED_HISTORY_FAILURE')
    names = sorted(path.name for path in (ROOT/'captures').iterdir())
    need(hashlib.sha256(encoded(names)).hexdigest() == '3753611cc462038813f821ca0fa9318af2df17ac7982b081dcf5b27e7ba820d9'
         and (ROOT/'captures/029-owner-resume-restore-03/stdout').read_bytes() == b'', 'EXACT_HISTORY_CAPTURE_COUNTER29')
    for name in ('result.json', 'restore-result.json', 'history-repair-consumed-02.json', 'execution-outcome-history-repair-02.json',
                 'wallet-repair-selection-08.json', 'recovery/kit-check-resume-04', 'recovery/r/public-pages-resume-01', 'recovery/r/same-pair-fence',
                 'recovery/r/writer-context', 'recovery/r/owner'):
        need(not os.path.lexists(ROOT/name), 'NO_LATER_OR_UNCERTAIN_HISTORY_CONTINUATION')
    for path, entries in ((ROOT/'recovery', {'kit-check', 'kit-check-resume-01', 'kit-check-resume-02', 'kit-check-resume-03', 'r'}),
                          (ROOT/'recovery/r', {'engine-genesis.json', 'original-inputs', 'archive-work', 'observer-verifier', 'history-cache', 'public-pages', 'restored'})):
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
             and info.st_mode & 0o077 == 0 and {p.name for p in path.iterdir()} == entries, 'EXACT_IMPORTED_GUARDED_LAYOUT')
    offline = read_json(ROOT/'original-owner-offline.json')
    need(offline['native_after_rename']['height'] == 431 < offline['scheduled_effective_height'] == 482
         and offline['restoration_receives_cold_path'] is False, 'ORIGINAL_H431_OWNER_LOSS')
    for row in offline['preserved_inodes']:
        path = ROOT/'offline-owner/r'/row['name']; info = path.lstat()
        need(row['name'] in ('wallet', 'keyring', 'public-pages') and not os.path.lexists(ROOT/'w/r'/row['name'])
             and stat.S_ISDIR(info.st_mode) and not path.is_symlink() and (info.st_dev, info.st_ino) == (row['device'], row['inode']),
             'ORIGINAL_WORKING_OWNER_REMAINS_UNAVAILABLE')
    imported = imported_provider_inputs()
    loss = read_json(ROOT/'owner-credential-unavailability-01.json')
    need(loss['native_after_rename']['height'] == 518 and loss['restoration_receives_cold_path'] is False
         and len(loss['files']) == 4, 'ORIGINAL_H518_CREDENTIAL_LOSS')
    for row in loss['files']:
        need(row['name'] in imported['imported_sha256'] and not os.path.lexists(ROOT/'w/r'/row['name']), 'ORIGINAL_CREDENTIAL_STAYS_UNAVAILABLE')
        path = ROOT/'offline-owner/r-credentials'/row['name']; info = path.lstat()
        need((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
             == (row['device'], row['inode'], row['bytes'], row['mtime_ns'], row['mode'], row['uid'], row['gid'])
             and hashlib.sha256(credential_bytes(path)).hexdigest() == row['sha256'] == imported['imported_sha256'][row['name']],
             'ORIGINAL_CREDENTIAL_RETENTION_AND_IMPORTED_KIT_BINDING')
    for folder in (ROOT/'captures').iterdir():
        process = folder/'process.json'
        if folder.is_dir() and process.is_file():
            recorded = read_json(process)
            try:
                actual = (Path('/proc')/str(recorded['pid'])/'cmdline').read_bytes().split(b'\0')
                need(not any(arg == os.fsencode(ROOT) or arg.startswith(os.fsencode(ROOT)+b'/') for arg in actual),
                     'ORIGINAL_CAPTURED_PROCESS_STILL_LIVE')
            except FileNotFoundError:
                pass
    need(retained_clock() >= 1793229394, 'ORIGINAL_H578_CLOCK_HIGH_WATER')
    # These absent markers identify a guarded partial only. Fresh authenticated
    # discovery/currentness in the wallet, not this gate, decides provider state.


def _history_consumption_context():
    node = read_json(CHECKOUT/'.local/dpos-i5-node-selection-04.json')
    wallet = read_json(CHECKOUT/'.local/dpos-i5-wallet-selection-07.json')
    return {'schema': 'cec-dpos-i5-history-repair-consumed-v1', 'run_id': 'f707c04f21984727b7eaf12f6a2c321f',
            'allowance_consumed': True, 'prior_outcome_sha256': '52af9dc421e28a2a71db78bfe7c31d65198ad1aaf20a151249bcc2d94e4369eb',
            'processes_sha256': 'cb1725aa9fbd054ca22269d90dd9f96a410f35dfa8cce502664091fccc2a51be',
            'stopped_guard_sha256': 'a6cf14d28202969633a6b05c033633bac621e7172929ab8d6192f6d123e63423',
            'node_selection_sha256': retained_sha(CHECKOUT/'.local/dpos-i5-node-selection-04.json'),
            'wallet_selection_sha256': REVIEWED_WALLET_SELECTION07_SHA256,
            'provider_selection_sha256': REVIEWED_PROVIDER_SELECTION01_SHA256,
            'node_build_id': node['node_build_id'], 'wallet_build_id': wallet['wallet_build_id'],
            'capture_ordinal': 28, 'phase_counter': 22}


def require_history_consumption():
    expected = _history_consumption_context()
    record = read_json(ROOT/'history-repair-consumed-01.json')
    need(set(record) == set(expected)|{'created_unix_seconds'} and all(record[key] == value for key, value in expected.items())
         and type(record['created_unix_seconds']) is int and 1793225058 <= record['created_unix_seconds'] <= int(time.time()),
         'EXACT_SINGLE_HISTORY_CONTINUATION_CONSUMED')


def _prepare_original_history(args):
    need(ROOT.is_dir() and not ROOT.is_symlink(), 'ORIGINAL_HISTORY_RUN_REQUIRED')
    roles = retained_runtime_roles(args)
    require_original_history_failure(roles)
    prepare_history_data_wallet(roles)
    return roles


def preflight_original_history(args):
    _prepare_original_history(args)
    return {'status': 'PREFLIGHT_ONLY', 'root': str(ROOT), 'stopped_height': 556,
            'process_records': 20, 'capture_ordinal': 28, 'phase_counter': 22,
            'native_started': False, 'restore_started': False, 'allowance_consumed': False,
            'selections': {key: value for key, value in _history_consumption_context().items()
                           if key in ('node_selection_sha256', 'wallet_selection_sha256', 'provider_selection_sha256', 'node_build_id', 'wallet_build_id')}}


def continue_original_history(args):
    roles = _prepare_original_history(args)
    consumption = _history_consumption_context()
    save(ROOT/'history-repair-consumed-01.json', {**consumption, 'created_unix_seconds': int(time.time())})
    capture = Capture(); capture.ordinal = 28
    journey = None; success = False; error = None
    previous_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        original_lab, run = load_lab().select_dpos_i5_history_node(ROOT/'native', read_json(CHECKOUT/'.local/dpos-i5-node-selection-04.json'))
        roles = _select_repaired_wallet(roles, 7, _history_continuation=_HISTORY_REPAIR_CONTINUATION)
        roles = select_rebind_provider(roles, _installed=True)
        journey = Journey(capture, original_lab, run, roles); journey.counter = 22
        outcome = journey.resume_original_restore(imported_history=True)
        save(ROOT/'result.json', outcome); success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        try:
            stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-history-repair-01.json')
        finally:
            sys.dont_write_bytecode = previous_bytecode


def _history_consumption_context02():
    node = read_json(ROOT/'native/node-repair-selection-04.json')
    wallet = read_json(CHECKOUT/'.local/dpos-i5-wallet-selection-08.json')
    return {'schema': 'cec-dpos-i5-history-repair-consumed-v2', 'run_id': 'f707c04f21984727b7eaf12f6a2c321f',
            'allowance_consumed': True, 'prior_outcome_sha256': '5496c148a2e142e0751fd670fb952501668b6594c7f47d045412e35cb7e38750',
            'prior_consumption_sha256': 'dd7e7383b88e11db8ed46910c0219eab0507fca71217eec20bc296013ac8c194',
            'processes_sha256': '3d00305cc713b59d27d26d0d25006ae2999b82835e1e9f29c16a77fd3d6bc75e',
            'stopped_guard_sha256': 'c1544a6f5da4ff4c6db88ec85db8aa8de63a32ddf1307d172713dd946f584754',
            'node_selection_sha256': retained_sha(ROOT/'native/node-repair-selection-04.json'),
            'wallet_selection_sha256': REVIEWED_WALLET_SELECTION08_SHA256,
            'provider_selection_sha256': REVIEWED_PROVIDER_SELECTION01_SHA256,
            'node_build_id': node['node_build_id'], 'wallet_build_id': wallet['wallet_build_id'],
            'capture_ordinal': 29, 'phase_counter': 23}


def require_history_consumption02():
    expected = _history_consumption_context02()
    record = read_json(ROOT/'history-repair-consumed-02.json')
    need(set(record) == set(expected)|{'created_unix_seconds'} and all(record[key] == value for key, value in expected.items())
         and type(record['created_unix_seconds']) is int and 1793229394 <= record['created_unix_seconds'] <= int(time.time()),
         'EXACT_SINGLE_HISTORY_CONTINUATION_CONSUMED')


def _prepare_original_history02(args):
    need(ROOT.is_dir() and not ROOT.is_symlink(), 'ORIGINAL_HISTORY_RUN_REQUIRED')
    roles = retained_runtime_roles(args)
    require_commit_metadata_history_failure(roles)
    prepare_commit_metadata_wallet(roles)
    return roles


def preflight_original_history02(args):
    _prepare_original_history02(args)
    return {'status': 'PREFLIGHT_ONLY', 'root': str(ROOT), 'stopped_height': 578,
            'process_records': 22, 'capture_ordinal': 29, 'phase_counter': 23,
            'native_started': False, 'restore_started': False, 'allowance_consumed': False,
            'selections': {key: value for key, value in _history_consumption_context02().items()
                           if key in ('node_selection_sha256', 'wallet_selection_sha256', 'provider_selection_sha256', 'node_build_id', 'wallet_build_id')}}


def continue_original_history02(args):
    roles = _prepare_original_history02(args)
    consumption = _history_consumption_context02()
    save(ROOT/'history-repair-consumed-02.json', {**consumption, 'created_unix_seconds': int(time.time())})
    capture = Capture(); capture.ordinal = 29
    journey = None; success = False; error = None
    previous_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        original_lab, run = load_lab().reopen_dpos_i5_retained_history_node(ROOT/'native')
        roles = _select_repaired_wallet(roles, 8, _history_continuation=_HISTORY_REPAIR02_CONTINUATION)
        roles = select_rebind_provider(roles, _installed=True)
        journey = Journey(capture, original_lab, run, roles); journey.counter = 23
        outcome = journey.resume_original_restore(imported_history=True, metadata_repair=_HISTORY_REPAIR02_CONTINUATION)
        save(ROOT/'result.json', outcome); success = True
        return {'status': outcome['status'], 'root': str(ROOT), 'height': outcome['replay']['height']}
    except BaseException as caught:
        error = str(caught) if isinstance(caught, Refused) else type(caught).__name__
        raise
    finally:
        try:
            stop_owned_journey(capture, journey, success, error, ROOT/'execution-outcome-history-repair-02.json')
        finally:
            sys.dont_write_bytecode = previous_bytecode


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'preflight', 'run', 'resume-r1-preprovision', 'resume-r1-successor', 'resume-r1-startup', 'resume-r1-entry', 'resume-r1-history-data', 'resume-r1-published', 'resume-r1-recovered', 'resume-r1-unsealed', 'resume-r1-coldstart', 'resume-r1-terminal', 'resume-r1-wallet-boundary', 'resume-initialization', 'resume-node-admission', 'resume-initial-protection', 'resume-initial-adoption', 'resume-adoption-reconciliation', 'resume-adoption-confirmation', 'resume-guarded-adoption-confirmation', 'resume-original-restore', 'resume-original-rebind', 'preflight-original-history', 'resume-original-history', 'preflight-original-history-02', 'resume-original-history-02'))
    parser.add_argument('--artifact-build')
    parser.add_argument('--worker-build')
    parser.add_argument('--successor-build')
    parser.add_argument('--engine-guard-candidate', type=Path)
    parser.add_argument('--window-scale-seconds', type=int, default=60,
                        help='prospective exact 5:6:7 ratio; default 300/360/420 actual seconds')
    args = parser.parse_args()
    if args.action == 'plan':
        result = journey_plan(args.window_scale_seconds)
    else:
        need(args.action in ('run', 'preflight', 'resume-r1-preprovision', 'resume-r1-successor', 'resume-r1-startup', 'resume-r1-entry', 'resume-r1-history-data', 'resume-r1-published', 'resume-r1-recovered', 'resume-r1-unsealed', 'resume-r1-coldstart', 'resume-r1-terminal', 'resume-r1-wallet-boundary'), 'R1_OLD_CONTINUATIONS_DISABLED')
        need(args.artifact_build is not None, 'EXACT_ARTIFACT_BUILD_REQUIRED')
        if args.action == 'run':
            result = execute(args)
        elif args.action == 'resume-r1-preprovision':
            result = continue_r1_preprovision(args)
        elif args.action == 'resume-r1-successor':
            result = continue_r1_successor(args)
        elif args.action == 'resume-r1-startup':
            result = continue_r1_successor(args, startup_repair=True)
        elif args.action == 'resume-r1-entry':
            result = continue_r1_successor(args, startup_repair=True, entry_repair=True)
        elif args.action == 'resume-r1-history-data':
            result = continue_r1_successor(args, startup_repair=True, entry_repair=True, history_repair=True)
        elif args.action == 'resume-r1-terminal':
            result = continue_r1_unsealed(args, coldstart=True, terminal=True)
        elif args.action == 'resume-r1-wallet-boundary':
            result = continue_r1_wallet_boundary(args)
        elif args.action == 'resume-r1-coldstart':
            result = continue_r1_unsealed(args, coldstart=True)
        elif args.action == 'resume-r1-unsealed':
            result = continue_r1_unsealed(args)
        elif args.action == 'resume-r1-recovered':
            result = continue_r1_recovered(args)
        elif args.action == 'resume-r1-published':
            result = continue_r1_successor(args, startup_repair=True, entry_repair=True, history_repair=True, published_repair=True)
        elif args.action == 'resume-initialization':
            result = continue_bound_initialization(args)
        elif args.action == 'resume-node-admission':
            result = continue_repaired_node(args)
        elif args.action == 'resume-initial-protection':
            result = continue_initial_protection(args)
        elif args.action == 'resume-initial-adoption':
            result = continue_initial_adoption(args)
        elif args.action == 'resume-adoption-reconciliation':
            result = continue_adoption_reconciliation(args)
        elif args.action == 'resume-adoption-confirmation':
            result = continue_adoption_confirmation(args)
        elif args.action == 'resume-guarded-adoption-confirmation':
            result = continue_guarded_adoption_confirmation(args)
        elif args.action == 'resume-original-restore':
            result = continue_original_restore(args)
        elif args.action == 'resume-original-rebind':
            result = continue_original_rebind(args)
        elif args.action == 'preflight-original-history':
            result = preflight_original_history(args)
        elif args.action == 'resume-original-history':
            result = continue_original_history(args)
        elif args.action == 'preflight-original-history-02':
            result = preflight_original_history02(args)
        elif args.action == 'resume-original-history-02':
            result = continue_original_history02(args)
        else:
            result, _, _ = preflight(args.artifact_build, scale=args.window_scale_seconds)
    print(encoded(result).decode(), end='')


if __name__ == '__main__':
    try:
        main()
    except (Refused, OSError, ValueError) as error:
        code = str(error) if isinstance(error, Refused) else type(error).__name__
        print('DPOS_I5_REFUSED '+code, file=sys.stderr)
        raise SystemExit(1)
