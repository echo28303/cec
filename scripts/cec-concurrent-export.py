#!/usr/bin/env python3
"""Test-support projection/export for stopped namespace experiments.

Preparation reads recorded evidence only and creates a private candidate. Combine
adds the exact same-run signed-history core export, scans actual non-wallet key
patterns in private staging, then atomically places a new local bundle. Neither
command executes native crypto, changes wallet state, or contacts the network.
Wallet-derived scans remain separate. No historical exporter is modified.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time
import types
import uuid

ROOT = Path(__file__).resolve().parents[1]
_PROJECT_PARENTS = [parent for parent in (ROOT.parent, ROOT.parents[1])
                    if (parent / 'CEC-v0-Specification-Pack').is_dir()
                    and (parent / 'cec-support').is_dir()
                    and (parent / 'IMPLEMENTATION_PROMPT.md').is_file()]
if len(_PROJECT_PARENTS) != 1:
    raise ValueError('CEC_PROJECT_PARENT')
PROJECT_PARENT = _PROJECT_PARENTS[0]
SUPPORT = PROJECT_PARENT / 'cec-support'
PINS = {
    'supervisor': ('scripts/cec-bench-concurrent.py', '486a38e117f43bd916712f06ad2d72ee2e2f8726d2adb02b7d595d1970520771'),
    'network': ('scripts/cec-bench-network.py', '0890d0ffd184ebe2806de8fdd6c253d5f41efc71e8ac276b175d8429d877cdec'),
    'summary': ('scripts/cec-benchmark-summary.py', '42c41187a686ff386f8ec8470247a7507310e29d478a55b73a2480b21eaada6f'),
    'load_summary': ('scripts/cec-load-summary.py', '4d0b5f89a7c4136afbd89917daa363d5b28a72eb7e4994822deed60fce9cbcd3'),
    'load_export': ('scripts/cec-load-export.py', 'cfb7cf9b66ff0b223fb31dad055954f9af6a839eb067d6ea7fccc89933542c36'),
    'storage': ('scripts/cec-storage-metrics.py', 'd80ddff732912fc07801b5c3f9d3f318c97c317d3dc8633b9537ffb84b9dc784'),
    'sampler': ('scripts/cec-bench-storage.py', '9c12cc1383e869f03c11f91738d891df1a5c6d4a8ad5c61128c65f89f3dfc7d7'),
    'native_storage': ('scripts/cec-native-storage-metrics.py', '4f84e525ef0992e4b866371763699a4680cb19fe0ac0db84d7cfc74f5b959073'),
    'sequential': ('scripts/cec-bench-sequential.py', '0f8f37b336f05f26084872a05238ed385e1484791fc8f29e4c68c400dfe73134'),
    # Reviewed f7140e8 component; native freezes remain separately required.
    'sequential_drain': ('scripts/cec-sequential-drain.py', '4e8376bb355ec72a83beadee1cc345e24b08f9e3b0a914a28bee23d4108e8321'),
}
TEMPLATE_SHA = '21ebcb29004d5ab4b5c88fe2718849888d64e7cbe420191df41087d1f19049f6'


def module(name):
    relative, wanted = PINS[name]
    path = ROOT / relative
    # Bootstrap from the same held supervisor bytes that were hashed. All
    # subsequent modules use its bounded no-follow reader, without reopening.
    if name == 'supervisor':
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('REVIEWED_EXPORT_DEPENDENCY_PATH')
        directory, fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC), None
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        try:
            for part in path.parent.parts[1:]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=directory)
                os.close(directory)
                directory = child
            parent = os.fstat(directory)
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=directory)
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                    or before.st_nlink != 1 or not 0 < before.st_size <= 16 * 1024**2):
                raise ValueError('REVIEWED_EXPORT_DEPENDENCY_FILE')
            chunks, remaining = [], before.st_size
            while remaining:
                chunk = os.read(fd, min(remaining, 65536))
                if not chunk:
                    raise ValueError('REVIEWED_EXPORT_DEPENDENCY_CHANGED')
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b''.join(chunks)
            named_parent = path.parent.stat(follow_symlinks=False)
            if (os.read(fd, 1) or identity(before) != identity(os.fstat(fd))
                    or identity(before) != identity(os.stat(path.name, dir_fd=directory, follow_symlinks=False))
                    or (parent.st_dev, parent.st_ino) != (named_parent.st_dev, named_parent.st_ino)
                    or hashlib.sha256(raw).hexdigest() != wanted):
                raise ValueError('REVIEWED_EXPORT_DEPENDENCY_CHANGED')
        finally:
            if fd is not None:
                os.close(fd)
            os.close(directory)
    else:
        raw = MODULES['supervisor'].reviewed_source(path, wanted)
    spec = importlib.util.spec_from_file_location('cec_concurrent_export_' + name, path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    MODULES[name] = value
    return value


MODULES = {}
S, A, H, L, E, M, C, N, V, D = [module(name) for name in PINS]
require, Failure = H.require, H.Invalid
keys, integer, boolean, digest_value, sequence = H.keys, H.integer, H.boolean, H.digest_value, H.sequence
encode, sha = H.encode, H.sha
# The supported schema environment supplies this dependency. Check it before
# opening any run evidence so a mismatched interpreter fails before preparation
# or combine reaches candidate/staging work.
SCHEMA_VALIDATOR_UNAVAILABLE = 'EXPORT_SCHEMA_VALIDATOR_UNAVAILABLE'
PRIVATE_FAILURE = 'CONCURRENT_EXPORT_FAILED_PRIVATE_DETAILS_SUPPRESSED'


def require_schema_validator():
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        raise Failure(SCHEMA_VALIDATOR_UNAVAILABLE) from None
    require(callable(Draft202012Validator), SCHEMA_VALIDATOR_UNAVAILABLE)
    return Draft202012Validator


# Imported helpers resolve their repository source from this worktree, while
# non-build inputs and outputs remain in the canonical project parent.
S.SUPPORT = SUPPORT
E.SUPPORT = SUPPORT
H.SCHEMA = PROJECT_PARENT / 'CEC-v0-Specification-Pack/schemas/benchmark-result.schema.json'
FIXED_CODE_SOURCE_PINS = {
    'crates/cec-wallet/src/cli.rs': '78f09657243d9b3929ec85d9196ac468bcecdcc80589b04bb3835cb78f55b771',
    'crates/cec-wallet/src/lib.rs': 'e6505bccfe4ba0e577ba61035ad5ee1eb9c4ff6503cf83a1bbab54b8c9490c52',
    'crates/cec-api/src/lib.rs': '160503567c4499c0488405b27e6deb415bacd7bb0744495b294f5cc3600c3df8',
}
for relative, wanted in FIXED_CODE_SOURCE_PINS.items():
    S.reviewed_source(ROOT / relative, wanted)

# Exact Display strings from the pinned CliError, WalletError and cec_api::Code
# enums above. This is intentionally not an uppercase-pattern allowlist.
FIXED_WALLET_ERROR_CODES = frozenset('''
INVALID_WALLET_COMMAND INVALID_WALLET_CONFIGURATION INVALID_TRUSTED_GENESIS_OR_PROFILE
INVALID_SIGNED_CHECKPOINT_HISTORY INVALID_REMOTE_EVIDENCE LOCAL_WALLET_RESOURCE_LIMIT HISTORY_SYNC_DEADLINE_REACHED
WALLET_IO_ERROR INVALID_CEC_ADDRESS WRONG_NETWORK_OR_PROFILE INVALID_WALLET_ARTIFACT
WALLET_NOT_SYNCHRONIZED UNVERIFIED_OR_REWOUND_HISTORY INVALID_RECEIPT
RECIPIENT_OR_AMOUNT_MISMATCH NATIVE_CRYPTOGRAPHY_FAILED INVALID_NOTE_COMMITMENT_OR_OWNERSHIP
INSUFFICIENT_SPENDABLE_NOTES CHECKPOINTED_CONSOLIDATION_REQUIRED ARITHMETIC_OVERFLOW
PRIVATE_FILE_PERMISSIONS_REQUIRED WALLET_ALREADY_OPEN AGE_ENCRYPTION_ERROR
MISSING_OR_STALE_OPERATION_JOURNAL PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED
OS_ENTROPY_UNAVAILABLE UNKNOWN_OUTGOING_OPERATION MALFORMED WRONG_NETWORK WRONG_PROFILE
WRONG_EPOCH INVALID_PROOF INVALID_AUTHORIZATION INVALID_FEE DUPLICATE_NULLIFIER
UNKNOWN_ANCHOR ALREADY_CHECKPOINTED RESERVATION_CONFLICT CERTIFIED_CONFLICT BUSY
CAPACITY_EXHAUSTED STORAGE_FAILURE SAFETY_HALT INVALID_CERTIFICATE NOT_FOUND UNAVAILABLE
NOT_READY FAST_PATH_DISABLED LOCAL_AUTH_REQUIRED
'''.split())
DIAGNOSTIC_CLASSIFICATIONS = frozenset(
    ('NONE', 'VERIFIED_FIXED_CODE', 'REDACTED_UNRECOGNIZED', 'MISSING_FIXED_CODE'))
ROLES = ('scheduler', 'issuer', 'history', 'recipient')
NS = 1_000_000_000
PAYLOADS = {'benchmark-result.json', 'companion.json', 'identity.json', 'experiment-report.md',
            'trace.json', 'setup.json', 'resources.json', *(role + '.jsonl' for role in ROLES)}
SEQUENTIAL_PAYLOADS = {'benchmark-result.json', 'companion.json', 'identity.json',
                       'experiment-report.md', 'trace.json', 'resources.json'}
SEQUENTIAL_DRAIN_PAYLOADS = SEQUENTIAL_PAYLOADS | {'drain.json'}
W07_PAYLOADS = PAYLOADS | {'w07.json'}
W09_PAYLOADS = {'benchmark-result.json','companion.json','identity.json','experiment-report.md','w09.json','resources.json'}
W06_PAYLOADS = PAYLOADS | {'w06.json'}
PRIVACY_PAYLOADS = {'identity.json', 'privacy.json', 'stopped-replay.json', 'companion.json', 'experiment-report.md'}
RECOVERY_PAYLOADS = {'identity.json', 'recovery.json', 'stopped-replay.json', 'companion.json', 'experiment-report.md'}
MAX_TOTAL = 512 * 1024**2
MAX_FILE = 64 * 1024**2
OUTCOMES = L.OUTCOMES | {'CLIENT_QUEUE_FULL'}
U64_MAX = (1 << 64) - 1
W05_COUNT = 60
W05_OFFER_NS = 30_000_000_000
W05_STEADY_START_NS = 5_000_000_000
W05_STEADY_END_NS = 25_000_000_000
W05_DRAIN_END_NS = 150_000_000_000
W05_SAMPLE_SPAN_NS = 10_000_000_000
PHASES = {'history_height_hint', 'shared_cli_history_refresh', 'shared_native_replay', 'history_snapshot_handoff',
    'reservation_certificate', 'receipt', 'strict_reservation_certificate',
    'strict_receipt_certificates_and_exact_bytes', 'recipient_shared_snapshot_apply', 'receipt_anchor_preflight',
    'native_receipt_verify_and_encrypted_sync', 'exact_target_request_and_witness', 'observer_turn'}
PHASE_CODES = {'RESPONSE', 'UNAVAILABLE', 'RETURNED', 'FAILED', 'VERIFIED', 'ACKNOWLEDGED',
    'WAITING_VERIFIED_ANCHOR', 'SPENDABLE', 'NOT_SPENDABLE', 'COMPLETE', 'PENDING'}
ARTIFACTS = {'reserve_certificate', 'receipt_reserve_certificate', 'receipt_publish_certificate', 'receipt'}
STORAGE_SCOPE = ('Authenticated CEC RocksDB samples before and after the whole driver, including setup, warmup and drain; '
    'excludes replay, teardown and physical-device attribution. Periodic sweeps and per-node request brackets are sequential, not simultaneous.')
METRIC_REASONS = M.REQUEST_REASONS | {'PROCESS_UNOBSERVED', 'PROCESS_CHANGED'}
NATIVE_STORAGE_SCOPE = ('Authenticated native GoLevelDB endpoints before and after the whole driver, including setup, warmup and drain; '
    'excludes replay, teardown and physical-device attribution. Four engine requests per boundary are sequential, not simultaneous; '
    'no periodic native polling or unconditional native byte total.')
NATIVE_FAILURE_CODES = ('NATIVE_STORAGE_COLLECTION_INVALID', 'NATIVE_STORAGE_FINAL_COLLECTION_INVALID')
NATIVE_SKIP_REASONS = {'COLLECTION_BUDGET_EXHAUSTED', 'NOT_ATTEMPTED_AFTER_COLLECTION_FAILURE', 'ATTEMPTED_NATIVE_EVIDENCE_INVALID'}
NATIVE_INVALID_REASONS = {'SOCKET_CHANGED', 'PEER_IDENTITY_MISMATCH', 'PROCESS_UNOBSERVED',
    'PROCESS_CHANGED', 'INVALID_NATIVE_STORAGE_EVIDENCE'}
require(C.SCOPE == STORAGE_SCOPE and C.PROJECTION_SHA == PINS['storage'][1]
    and S.STORAGE_SAMPLER_SHA == PINS['sampler'][1] and C.REASONS == METRIC_REASONS
    and (C.MAX_SAMPLES, C.PERIOD_NS, C.SWEEP_NS, C.FINAL_GRACE_NS) == (204, 5000000000, 30000000000, 32000000000)
    and (S.DRIVER_SECONDS, S.CLEANUP_SECONDS) == (1000, 45), 'REVIEWED_STORAGE_BOUND_CONTRACT')
require(C.NATIVE_SCOPE == NATIVE_STORAGE_SCOPE and C.NATIVE_PROJECTION_SHA == PINS['native_storage'][1]
    and C.NATIVE_FAILURE_CODES == NATIVE_FAILURE_CODES and set(C.NATIVE_UNATTEMPTED_REASONS) == NATIVE_SKIP_REASONS
    and N.DEADLINE_NS == 2000000000,
    'REVIEWED_NATIVE_STORAGE_BOUND_CONTRACT')
LIMITATIONS = [
    'Excluded finite calibration: one warmup, twelve scheduled arrivals at five-second spacing, individual120s cutoffs. Not steady-state, capacity, a mode comparison or A5.',
    'PASS means complete bounded evidence collection, not that all twelve actions succeeded. Late clocks are retained and censored; no timeout unlocks an input.',
    'Actual recorded HTTP calls, logical submissions, API admission, strict RC/PC, native recipient verification, signed inclusion and exact target readiness are distinct.',
    'Control finality is the recorded independent signed inclusion, before recipient persistence/witness work. No node metric or height hint is finality.',
    'Warmup and genuine proof pregeneration are separate from measured actions. Consensus-only setup proving never becomes measured real-wallet proving.',
    'Raw nearest-rank transaction quantiles are descriptive; for twelve samples p95 and p99 are the maximum. Repeated observer turns are not independent payment samples.',
    'Recipient primitive is unavailable as a matched per-payment native-verification interval; shared-history and explicit per-target phase durations remain separate raw observations.',
    'One Rust monotonic origin covers command, role and delivery clocks. Supervisor resource clocks have another origin and are never subtracted from Rust clocks.',
    'CPU is whole dedicated service before preparation through after replay/teardown, including setup/warmup. Sampled RSS is not an exact simultaneous peak.',
    'Lifecycle task I/O has its own wait census and interval. Logical CEC frames, owned-veth bytes, task counters, device-layer cgroup IO and retained files are distinct. Physical WAN bytes, unique payload bytes, SSD writes and per-note physical writes remain null.',
    'CEC RocksDB and native GoLevelDB compaction accounting remain separate, over individually bracketed whole-driver endpoints including setup/warmup/drain and excluding replay/shutdown. Native counts and returned per-level file bytes/timers are distinct; missing/restarted/decreasing or changed-level coverage remains null. No common Rust-clock steady interval, unconditional native byte sum or physical-device attribution is inferred.',
    'The JSON tool binds existing native verification and full signed replay; it does not execute a verifier. Failed/incomplete collections unsupported by this first projector are refused and retained privately.',
    'Candidate preparation performs no secret scan. Combined export scans node/native/transport/metrics/wrapping patterns only; both disjoint13-wallet actual-derived scans remain mandatory and separate.',
]


def experiment_version(trace):
    version = trace.get('source_schema', trace.get('schema'))
    require(version in ('cec-concurrent-load-trace-v1', 'cec-concurrent-load-trace-v2',
                        'cec-concurrent-load-trace-v3', 'cec-concurrent-load-trace-v4'), 'CONCURRENT_TRACE_VERSION')
    return version


def experiment_limitations(trace, *, readiness=False):
    if experiment_version(trace) == 'cec-concurrent-load-trace-v1':
        return list(LIMITATIONS)
    values = list(LIMITATIONS)
    values[0] = 'Bounded independent arrivals with one warmup and the declared count, spacing and drain. This collection alone is not a steady-state, capacity, repeated comparison or A5 verdict.'
    values[1] = 'PASS means complete bounded evidence collection, not that every action succeeded. Late clocks are retained and censored; no timeout unlocks an input.'
    values[5] = 'Raw nearest-rank transaction quantiles are descriptive; small-sample tails may be maxima. Repeated observer turns are not independent payment samples.'
    values[-1] = 'Candidate preparation performs no secret scan. Combined export checks actual non-wallet secrets; all declared wallet-derived scan groups remain mandatory and separate.'
    values.append('After the eligible observation cutoff, the recipient waits at most120 additional seconds for issuer census handoff. An already-running genuine CLI may finish or dispatch HTTP late; those clocks are retained and censored. No new queued send, retry or recipient work is started during this wait. Whole-driver resources include this closeout; the outer driver watchdog still bounds a stuck synchronous command.')
    if experiment_version(trace) == 'cec-concurrent-load-trace-v4':
        values.append('W08 uses six independent measured recipients, three acquisition slots and a30-second valid-byte hold. Policy slot occupancy is distinct from actual local work. CEC publication intents are not calls; observed invocation clocks are not first-wire-byte timestamps. Node return observations never replace owned PID and wait4 closure. Genuine preparation is reported separately from ordinary submission.')
    if not readiness and experiment_version(trace) == 'cec-concurrent-load-trace-v3':
        values[0] = ('Predeclared W05 open-loop probe: one excluded warmup and60 measured offers at500ms spacing, '
            'with a20-second steady classification window and120-second drain. A collected or unsaturated run alone is not an A5 verdict.')
        values[5] = ('Raw nearest-rank transaction quantiles are descriptive. W05 interval rates use exact integer '
            '30-second fractions; sampled saturation does not imply continuous saturation between samples.')
        values.append('The v3 common-clock bridge conservatively admits only resource brackets wholly inside every possible mapping; ambiguous boundaries and incomplete four-node samples remain explicit and cannot establish a negative finding.')
    return values


def wallet_scan_groups(population):
    require(type(population) is int and 1 <= population <= 15, 'WALLET_SCAN_POPULATION')
    return [population + 1, population + 1]


def w05_wallet_scan_groups(roster):
    """Derive bounded scan work from the authenticated actual wallet roster."""
    require(type(roster) is list and len(roster) == W05_COUNT + 3
            and all(type(name) is str for name in roster) and len(set(roster)) == len(roster),
            'W05_WALLET_SCAN_ROSTER')
    require(set(roster) == {*(f's{i:02}' for i in range(W05_COUNT + 1)), 'r00', 'r-measured'},
            'W05_WALLET_SCAN_ROSTER')
    return [min(16, len(roster) - offset) for offset in range(0, len(roster), 16)]


def code(value):
    require(value is None or isinstance(value, str) and re.fullmatch('[A-Z][A-Z0-9_]{0,95}', value), 'FIXED_CODE_REQUIRED')
    return value


def label(value, choices):
    require(type(value) is str and value in choices, 'ENUM_LABEL')
    return value


def w08_preparation(value, *, deadline=None):
    keys(value, ('schema', 'action', 'scope', 'started_ns', 'finished_ns', 'scan', 'offsets_ns', 'tx_id_hex', 'error'))
    require(value['schema'] == 'cec-w08-native-preparation-observation-v1'
            and value['scope'] == 'genuine wallet preparation and signed scan, not a CLI send or HTTP submission',
            'W08_PREPARATION_SCOPE')
    index = integer(value['action'], 6)
    begin, finish = integer(value['started_ns']), integer(value['finished_ns'])
    require(begin <= finish, 'W08_PREPARATION_CLOCK')
    offsets = H.offsets(value['offsets_ns'], L.WALLET_STAGES)
    require(all(at is None or begin <= at <= finish for at in offsets.values()), 'W08_PREPARATION_OFFSETS')
    for first, last in H.PRIMITIVES.values():
        require(offsets[first] is None or offsets[last] is None or offsets[first] <= offsets[last],
                'W08_PREPARATION_STAGE_ORDER')
    tx = digest_value(value['tx_id_hex'], nullable=True)
    scan = command(value['scan'], deadline=deadline)
    require(scan['command'] == 'scan' and begin <= scan['offsets_ns']['command_started']
            <= scan['offsets_ns']['command_finished'] <= finish, 'W08_PREPARATION_SCAN')
    require(value['error'] is None or type(value['error']) is str and re.fullmatch('[A-Z][A-Z0-9_]{0,127}', value['error']),
            'W08_PREPARATION_ERROR')
    return {'schema': 'cec-w08-sanitized-preparation-v1', 'action': index, 'scope': value['scope'],
        'started_ns': begin, 'finished_ns': finish, 'scan': scan, 'offsets_ns': offsets,
        'tx_id_hex': tx, 'error_recorded': value['error'] is not None}


def command(value, *, w08=False, deadline=None):
    if w08 and value.get('schema') == 'cec-w08-native-preparation-observation-v1':
        return w08_preparation(value, deadline=deadline)
    H.validate_command(value)
    if deadline is not None:
        H.validate_command_deadline(value, deadline)
    timing_v2 = value['schema'] == 'cec-wallet-command-timings-v2'
    error = value['error_code']
    require(not value['succeeded'] or error is None, 'COMMAND_SUCCESS_ERROR_MISMATCH')
    if value['succeeded']:
        classification, fixed = 'NONE', None
    elif error is None:
        classification, fixed = 'MISSING_FIXED_CODE', None
    elif error in FIXED_WALLET_ERROR_CODES:
        classification, fixed = 'VERIFIED_FIXED_CODE', error
    else:
        # Preserve occurrence while ensuring arbitrary strings, paths, keys,
        # values, witnesses and raw/debug response text never propagate.
        classification, fixed = 'REDACTED_UNRECOGNIZED', None
    offsets = value['offsets_ns']
    observed = [(at, index, name) for index, name in enumerate(H.COMMAND_STAGES)
                if name != 'command_finished' and (at := offsets[name]) is not None]
    last = None
    if observed:
        at, _, name = max(observed)
        last = {'name': name, 'offset_ns': at}
    require(classification in DIAGNOSTIC_CLASSIFICATIONS, 'COMMAND_DIAGNOSTIC_CLASSIFICATION')
    projected = {key: value[key] for key in ('clock', 'command', 'succeeded', 'tx_id_hex', 'offsets_ns')} | {
        'schema': 'cec-sanitized-wallet-command-timings-v2' if timing_v2 else 'cec-sanitized-wallet-command-timings-v1',
        'error_recorded': error is not None,
        'failure_diagnostic': {
            'classification': classification,
            'error_code': fixed,
            'last_stage': last,
        },
    }
    if timing_v2:
        # validate_command owns the nested schema, bounds and monotonic-order
        # checks. Carry only that explicitly public object through the export.
        projected['history_read_retry'] = copy.deepcopy(value['history_read_retry'])
    return projected


def safe_actions(actions, *, w08=False):
    """Retain the existing sequential projection plus bounded commands."""
    if w08:
        projected = [{key: row[key] for key in ('sample', 'depends_on', 'started_ns', 'deadline_ns', 'finished_ns',
            'outcome', 'tx_id_hex', 'attempted', 'exact_retries', 'poll_count', 'in_flight_command', 'offsets_ns',
            'artifact_sha256', 'artifact_bytes', 'checkpoint')} | {'failure_recorded': row['failure_code'] is not None,
            'polls': row['polls'], 'censored_stages': [key for key, at in row['offsets_ns'].items()
                if at is not None and row['deadline_ns'] is not None and at > row['deadline_ns']]}
            for row in actions]
    else:
        projected = H.safe_actions(actions)
    require(len(projected) == len(actions), 'SAFE_ACTION_CENSUS')
    for source, target in zip(actions, projected, strict=True):
        target['commands'] = [command(item, w08=w08, deadline=source['deadline_ns'])
                              for item in sequence(source['commands'], 400 if w08 else 8)]
    return projected


def bracket(value):
    if value is not None:
        require(type(value) is list and len(value) == 3, 'QUEUE_BRACKET')
        require(integer(value[0]) <= integer(value[1]), 'QUEUE_CLOCK')
        boolean(value[2])
    return value


def http(value, *, incomplete=False):
    keys(value, ('attempt', 'started_ns', 'finished_ns', 'admitted', 'code', 'invalid_evidence'))
    integer(value['attempt'], 2)
    started = integer(value['started_ns'])
    finished = integer(value['finished_ns'], nullable=incomplete)
    require(finished is None or started <= finished, 'HTTP_CLOCK')
    admitted = boolean(value['admitted']); boolean(value['invalid_evidence'])
    require(finished is not None or not admitted, 'HTTP_COMPLETION_REQUIRED')
    require(value['code'] is None or value['code'] in H.API_CODES, 'HTTP_FIXED_CODE')
    return dict(value)


def checkpoint(value, shared=True):
    if value is None:
        return None
    fields = ['height', 'entry_index', 'verified_tip_height', 'native_block_hash_hex',
              'state_hash_hex', 'block_file_sha256', 'commit_file_sha256']
    if shared:
        fields.append('shared_history_verified_ns')
    keys(value, fields)
    require(1 <= integer(value['height'], 4096) <= integer(value['verified_tip_height'], 4096), 'CHECKPOINT_HEIGHT')
    integer(value['entry_index'], 2**32 - 1)
    if shared:
        integer(value['shared_history_verified_ns'])
    for key in fields:
        if key.endswith(('_hex', '_sha256')):
            digest_value(value[key])
    return dict(value)


def artifact(value, prepared=False):
    keys(value, ('bytes', 'sha256', 'readback_complete_ns') if prepared else ('bytes', 'sha256'))
    require(1 <= integer(value['bytes'], 16 * 1024**2), 'ARTIFACT_SIZE')
    digest_value(value['sha256'])
    if prepared:
        integer(value['readback_complete_ns'])
    return dict(value)


def phase(value):
    keys(value, ('role', 'kind', 'started_ns', 'finished_ns', 'code'))
    label(value['role'], {'history', 'recipient'}); label(value['kind'], PHASES); label(value['code'], PHASE_CODES)
    require(integer(value['started_ns']) <= integer(value['finished_ns']), 'PHASE_CLOCK')
    return dict(value)


def action(value, mode, population=12, *, version=2):
    keys(value, ('index', 'scheduled_ns', 'deadline_ns', 'offered_ns', 'enqueue_bracket', 'dequeued_ns',
        'command_in_flight', 'commands', 'tx_id_hex', 'prepared', 'http', 'direct_http_intents',
        'observation_queue_intent_ns', 'observation_enqueue_bracket', 'observation_dequeued_ns',
        'observer_turns', 'next_observer_due_ns', 'marks', 'phases', 'artifacts', 'checkpoint',
        'outcome', 'failure_code', 'finished_ns', 'outcome_observations'))
    result = {}
    for key in ('index', 'scheduled_ns', 'deadline_ns', 'offered_ns', 'dequeued_ns',
                'observation_queue_intent_ns', 'observation_dequeued_ns', 'next_observer_due_ns', 'finished_ns'):
        result[key] = integer(value[key], nullable=key not in {'index', 'scheduled_ns', 'deadline_ns'})
    result.update(command_in_flight=boolean(value['command_in_flight']), tx_id_hex=digest_value(value['tx_id_hex'], nullable=True),
        enqueue_bracket=bracket(value['enqueue_bracket']), observation_enqueue_bracket=bracket(value['observation_enqueue_bracket']),
        commands=[command(item, w08=version == 4, deadline=value['deadline_ns'])
                  for item in sequence(value['commands'], 1)],
        prepared=None if value['prepared'] is None else artifact(value['prepared'], True),
        outcome=label(value['outcome'], OUTCOMES), failure_code=code(value['failure_code']),
        checkpoint=checkpoint(value['checkpoint']), phases=[phase(item) for item in sequence(value['phases'], 2048)])
    keys(value['http'], (), ('0', '1', '2')); keys(value['direct_http_intents'], (), ('0', '1', '2'))
    result['http'] = {key: http(item, incomplete=version in (3, 4)) for key, item in value['http'].items()}
    result['direct_http_intents'] = {key: integer(item) for key, item in value['direct_http_intents'].items()}
    keys(value['marks'], (), H.OBS)
    result['marks'] = {key: integer(item) for key, item in value['marks'].items()}
    keys(value['artifacts'], (), ARTIFACTS)
    result['artifacts'] = {key: artifact(item) for key, item in value['artifacts'].items()}
    result['observer_turns'] = []
    for turn in sequence(value['observer_turns'], 120):
        keys(turn, ('poll', 'due_ns', 'started_ns', 'due_lag_ns', 'active_actions', 'shared_height'))
        row = {key: integer(item) for key, item in turn.items()}
        require(1 <= row['poll'] <= 120 and 1 <= row['active_actions'] <= population and 1 <= row['shared_height'] <= 4096
                and row['started_ns'] - row['due_ns'] == row['due_lag_ns'], 'OBSERVER_TURN')
        result['observer_turns'].append(row)
    result['outcome_observations'] = []
    for outcome in sequence(value['outcome_observations'], 8):
        keys(outcome, ('role', 'outcome', 'code', 'recorded_ns'))
        result['outcome_observations'].append({'role': label(outcome['role'], {'issuer', 'recipient'}),
            'outcome': label(outcome['outcome'], OUTCOMES), 'code': code(outcome['code']), 'recorded_ns': integer(outcome['recorded_ns'])})
    marks = result['marks']
    if mode == 'bft-control' and 'final_verified' in marks:
        require(marks['final_verified'] == marks.get('checkpoint_inclusion_verified'), 'CONTROL_FINALITY_AT_INCLUSION')
    if mode == 'cec' and 'final_verified' in marks:
        require(marks['final_verified'] == marks.get('native_recipient_verified')
                and marks.get('pc_strictly_verified', H.U64) <= marks['final_verified'], 'CEC_NATIVE_FINALITY')
    result['censored_marks'] = [key for key, at in marks.items() if at > value['deadline_ns']]
    return result


def journal_record(value, population=12, *, version=2):
    keys(value, ('role', 'sequence', 'recorded_ns', 'event'))
    role = label(value['role'], ROLES)
    event = value['event']; kind = event.get('event')
    if version == 4 and kind == 'w08':
        keys(event, ('event', 'observation'))
        observation = w08_observation(event['observation'])
        owner = ('scheduler' if observation['kind'] in {'intent', 'persisted'} and observation['operation'] == 'offer'
                 else 'recipient' if observation['kind'] == 'recipient_closeout' else 'issuer')
        require(role == owner, 'W08_JOURNAL_OWNER')
        return {'role': role, 'sequence': integer(value['sequence']), 'recorded_ns': integer(value['recorded_ns']),
                'event': {'event': 'w08', 'observation': observation}}
    fields = {
        'offered': ('index', 'scheduled_ns'), 'enqueued': ('index', 'started_ns', 'finished_ns', 'accepted'),
        'dequeued': ('index',), 'command_started': ('index',),
        'command_finished': ('index', 'timings', 'http', 'tx'), 'prepared': ('index', 'tx', 'bytes', 'sha256'),
        'http_intent': ('index', 'attempt'), 'http_not_dispatched': ('index', 'attempt'),
        'http_finished': ('index', 'observation'), 'observation_queue_intent': ('index',),
        'observation_enqueued': ('index', 'started_ns', 'finished_ns', 'accepted'), 'observation_dequeued': ('index',),
        'observer_turn': ('index', 'poll', 'due_ns', 'started_ns', 'active_actions', 'shared_height'),
        'observer_next_due': ('index', 'due_ns'), 'phase': ('index', 'kind', 'started_ns', 'finished_ns', 'code'),
        'artifact': ('index', 'kind', 'bytes', 'sha256'), 'mark': ('index', 'kind', 'at_ns'),
        'checkpoint': ('index', 'evidence'), 'history': ('height', 'state_hash', 'native_tip', 'verified_ns'),
        'outcome': ('index', 'outcome', 'code'),
        'recipient_owner_opened': ('owner', 'representative_index'),
        'recipient_snapshot_applied': ('owner', 'height', 'verified_ns'),
        'recipient_owner_closed': ('owner', 'activated_indices', 'receipts_retained'),
        'complete': (), 'failed': ('index', 'code')}
    if version == 3:
        for name in ('observation_queue_intent', 'observation_dequeued'):
            fields[name] = (*fields[name], 'tx_id_hex')
        fields['observation_enqueued'] = (*fields['observation_enqueued'], 'tx_id_hex')
    require(version == 3 or kind not in {'recipient_owner_opened', 'recipient_snapshot_applied',
        'recipient_owner_closed'}, 'ROLE_EVENT_SCHEMA')
    require(kind in fields, 'ROLE_EVENT_SCHEMA'); keys(event, ('event', *fields[kind]))
    out = {'event': kind}
    for key, item in event.items():
        if key == 'event':
            continue
        if key == 'index':
            out[key] = integer(item, population, nullable=kind in {'phase', 'failed'})
        elif key in {'owner', 'representative_index'}:
            out[key] = integer(item, population)
        elif key == 'activated_indices':
            out[key] = sorted_index_set(item, population, allow_zero=False)
        elif key == 'receipts_retained':
            out[key] = sorted_index_set(item, population, allow_zero=False)
        elif key in {'tx', 'tx_id_hex', 'sha256', 'state_hash', 'native_tip'}:
            out[key] = digest_value(item, nullable=key == 'tx' and kind == 'command_finished')
        elif key == 'code':
            out[key] = code(item)
        elif key == 'kind':
            out[key] = label(item, PHASES if kind == 'phase' else ARTIFACTS if kind == 'artifact' else H.OBS)
        elif key == 'outcome':
            out[key] = label(item, OUTCOMES)
        elif key == 'accepted':
            out[key] = boolean(item)
        elif key == 'timings':
            out[key] = command(item, w08=version == 4)
        elif key in {'http', 'observation'}:
            out[key] = None if item is None and key == 'http' else http(item, incomplete=version in (3, 4))
        elif key == 'evidence':
            out[key] = checkpoint(item)
        else:
            out[key] = integer(item)
    if kind.startswith('recipient_'):
        require(role == 'recipient', 'ROLE_EVENT_AUTHORITY')
    return {'role': role, 'sequence': integer(value['sequence']), 'recorded_ns': integer(value['recorded_ns']), 'event': out}


def v3_journal_consistency(trace, journals):
    """Join sanitized v3 journal identities and receipt evidence to projected actions."""
    require(trace.get('source_schema') == 'cec-concurrent-load-trace-v3'
            and trace.get('mode') in {'cec', 'bft-control'}, 'V3_JOURNAL_CONTEXT')
    actions = {row['index']: row for row in trace['actions']}
    require(len(actions) == len(trace['actions']) and actions, 'V3_JOURNAL_CONTEXT')
    census = recipient_census(trace['producer_recipient_census'], len(actions))
    prepared, observations, activated, receipts = {}, {}, set(), set()
    observation_kinds = {'observation_queue_intent', 'observation_enqueued', 'observation_dequeued'}
    for role in ROLES:
        for row in journals[role]:
            event = row['event']; kind = event['event']
            if kind == 'prepared':
                index = event['index']
                require(index not in prepared, 'V3_OBSERVATION_TRANSACTION_BINDING')
                prepared[index] = event['tx']
            elif kind in observation_kinds:
                index = event['index']
                observed = observations.setdefault(index, {})
                require(kind not in observed, 'V3_OBSERVATION_TRANSACTION_BINDING')
                observed[kind] = event['tx_id_hex']
            elif kind == 'recipient_owner_closed':
                owner_activated, owner_receipts = set(event['activated_indices']), set(event['receipts_retained'])
                require(not activated.intersection(owner_activated) and not receipts.intersection(owner_receipts),
                        'V3_RECEIPT_EVIDENCE_BINDING')
                activated.update(owner_activated); receipts.update(owner_receipts)
    task_received = set(census['task_received_indices'])
    require(set(observations) == task_received and activated == set(census['activated_indices']),
            'V3_OBSERVATION_TRANSACTION_BINDING')
    for index, action in actions.items():
        if action['prepared'] is None:
            require(index not in prepared, 'V3_OBSERVATION_TRANSACTION_BINDING')
        else:
            require(action['tx_id_hex'] is not None and prepared.get(index) == action['tx_id_hex'],
                    'V3_OBSERVATION_TRANSACTION_BINDING')
        if index in task_received:
            require(set(observations[index]) == observation_kinds and index in prepared
                    and set(observations[index].values()) == {action['tx_id_hex']},
                    'V3_OBSERVATION_TRANSACTION_BINDING')
    receipt_artifacts = {'receipt', 'receipt_reserve_certificate', 'receipt_publish_certificate'}
    receipt_phases = {'strict_receipt_certificates_and_exact_bytes',
                      'native_receipt_verify_and_encrypted_sync'}
    if trace['mode'] == 'cec':
        expected = {index for index in activated
            if 'native_recipient_verified' in actions[index]['marks']}
        require(receipts == expected, 'V3_RECEIPT_EVIDENCE_BINDING')
        for index in receipts:
            action = actions[index]
            verified = [phase['kind'] for phase in action['phases']
                if phase['kind'] in receipt_phases and phase['code'] == 'VERIFIED']
            require(receipt_artifacts.issubset(action['artifacts'])
                    and all(verified.count(name) == 1 for name in receipt_phases),
                    'V3_RECEIPT_EVIDENCE_BINDING')
    else:
        require(not receipts and all(receipt_artifacts.isdisjoint(action['artifacts'])
                and not any(phase['kind'] in receipt_phases for phase in action['phases'])
                for action in actions.values()), 'V3_RECEIPT_EVIDENCE_BINDING')


def sorted_index_set(value, population, *, allow_zero=False):
    rows = sequence(value, population + int(allow_zero))
    parsed = [integer(item, population) for item in rows]
    require(parsed == sorted(set(parsed)) and (allow_zero or all(parsed)), 'INDEX_SET')
    return parsed


def recipient_census(value, population):
    fields = ('assigned_indices', 'scheduler_rejected', 'issuer_terminal_without_task',
        'task_received_indices', 'task_received_late_nonactivated', 'activated_indices',
        'task_received_activated_terminal')
    keys(value, fields)
    census = {name: sorted_index_set(value[name], population, allow_zero=False) for name in fields}
    assigned = set(census['assigned_indices'])
    leaves = [set(census[name]) for name in ('scheduler_rejected', 'issuer_terminal_without_task',
        'task_received_late_nonactivated', 'task_received_activated_terminal')]
    require(assigned == set(range(1, population + 1))
            and set().union(*leaves) == assigned
            and sum(map(len, leaves)) == len(assigned), 'RECIPIENT_CENSUS_PARTITION')
    received = set(census['task_received_indices'])
    activated = set(census['activated_indices'])
    require(received == leaves[2] | leaves[3] and activated == leaves[3], 'RECIPIENT_CENSUS_TASKS')
    return census


def clock_bridge(value):
    keys(value, ('clock_name', 'boot_id', 'time_namespace_inode', 'rust_relative_marker_ns',
        'monotonic_before_ns', 'monotonic_after_ns', 'bracket_width_ns'))
    require(value['clock_name'] == 'CLOCK_MONOTONIC'
            and type(value['boot_id']) is str and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value['boot_id'])
            and type(value['time_namespace_inode']) is int and 1 <= value['time_namespace_inode'] <= U64_MAX,
            'CLOCK_BRIDGE_IDENTITY')
    result = dict(value)
    for name in ('rust_relative_marker_ns', 'monotonic_before_ns', 'monotonic_after_ns', 'bracket_width_ns'):
        result[name] = integer(value[name])
    require(result['monotonic_before_ns'] >= result['rust_relative_marker_ns']
            and result['monotonic_after_ns'] >= result['monotonic_before_ns']
            and result['bracket_width_ns'] == result['monotonic_after_ns'] - result['monotonic_before_ns'],
            'CLOCK_BRIDGE_ORDER')
    return result


def w08_setup_action(value, trace, slot):
    """Validate the new preparation prefix and the unchanged genuine CLI tail."""
    keys(value, ('sample', 'depends_on', 'started_ns', 'deadline_ns', 'finished_ns', 'outcome', 'failure_code',
        'tx_id_hex', 'attempted', 'exact_retries', 'poll_count', 'in_flight_command', 'offsets_ns', 'commands',
        'polls', 'artifact_sha256', 'artifact_bytes', 'checkpoint'))
    require(value['sample'] == 'warmup' and value['depends_on'] is None and value['outcome'] == 'PASS'
            and value['failure_code'] is None and value['attempted'] is True
            and value['in_flight_command'] is None, 'W08_COMPLETE_WARMUP')
    begin, deadline, finish = [integer(value[name]) for name in ('started_ns', 'deadline_ns', 'finished_ns')]
    require(begin <= finish <= deadline and finish <= trace['arrival_start_ns'], 'W08_WARMUP_CLOCK')
    bridge = S.w08_bridge(trace['w08_context']['clock_bridge'])
    keys(slot, ('schema', 'context_sha256', 'action', 'scheduled_mono_ns', 'deadline_mono_ns', 'admitted_mono_ns'))
    require(type(slot['action']) is int and slot['action'] == 0
            and integer(slot['scheduled_mono_ns']) <= integer(slot['admitted_mono_ns']) < integer(slot['deadline_mono_ns'])
            and slot['deadline_mono_ns'] == slot['scheduled_mono_ns'] + 120 * NS, 'W08_WARMUP_SLOT_BOUND')
    if trace['mode'] == 'cec':
        S.w08_node_record(slot, 'slot')
        require(slot['context_sha256'] == trace['w08_context']['node_context_sha256'], 'W08_WARMUP_GATE_CONTEXT')
    else:
        require(slot['schema'] == 'cec-w08-driver-warmup-slot-v1' and slot['context_sha256'] == '', 'W08_CONTROL_WARMUP_SLOT')
    slot_lower = slot['scheduled_mono_ns'] - bridge['monotonic_after_ns'] + bridge['rust_relative_marker_ns']
    require(slot_lower >= 0 and deadline == slot_lower + 120 * NS, 'W08_WARMUP_CONSERVATIVE_CUTOFF')
    digest_value(value['tx_id_hex']); integer(value['exact_retries'], 2); integer(value['poll_count'], 120)
    commands = sequence(value['commands'], 400)
    require(len(commands) >= 2, 'W08_WARMUP_PREPARATION_AND_SUBMISSION')
    prepared = w08_preparation(commands[0], deadline=deadline)
    require(prepared['action'] == 0 and not prepared['error_recorded']
            and prepared['tx_id_hex'] == value['tx_id_hex']
            and max(begin, slot_lower) <= prepared['started_ns'] <= prepared['finished_ns'] <= finish,
            'W08_WARMUP_PREPARATION')
    offsets = H.offsets(value['offsets_ns'], H.OBS)
    require(offsets['dependent_input_consumption_verified'] is None
            and all(at is None or begin <= at <= finish for at in offsets.values()), 'W08_WARMUP_OFFSETS')
    pending = offsets['pending_journal_complete']
    require(pending is None or pending == prepared['offsets_ns']['wallet_journal_sync_complete'],
            'W08_PREPARATION_DURABILITY_CLOCK')
    previous = prepared['finished_ns']
    ordinary = []
    for source in commands[1:]:
        row = command(source); ordinary.append(row)
        require(row['command'] != 'send' and previous <= row['offsets_ns']['command_started']
                <= row['offsets_ns']['command_finished'] <= finish
                and row['tx_id_hex'] in (None, value['tx_id_hex']), 'W08_WARMUP_CLI_TAIL')
        previous = row['offsets_ns']['command_finished']
    require(any(row['command'] == 'retry' and row['offsets_ns']['submit_request_started'] is not None for row in ordinary),
            'W08_WARMUP_GENUINE_SUBMISSION')
    # The common checker owns polling/artifact/native/checkpoint obligations.
    # Its tail interval starts at the authenticated conservative slot bound,
    # not the earlier setup marker. This is a validation bound, not a newly
    # observed timestamp. Original source/projection clocks remain untouched.
    view = copy.deepcopy(value)
    view['commands'] = commands[1:]
    view['offsets_ns']['pending_journal_complete'] = None
    view['started_ns'] = max(begin, slot_lower)
    L.action_check(view, 0, trace['mode'], trace['kind'])


def w08_observation(value):
    S.validate_w08_observation(value)
    result = copy.deepcopy(value)
    if value['kind'] == 'node':
        result['event']['code_recorded'] = result['event'].pop('code') is not None
    elif value['kind'] == 'policy':
        for action in result['actions']:
            action['cancel_recorded'] = action.pop('cancel_reason') is not None
            for attempt in action['attempts']:
                attempt['error_recorded'] = attempt.pop('error') is not None
    return result


def setup_projection(value, trace, *, w07=None):
    population = len(trace['actions'])
    version = experiment_version(trace)
    require(1 <= population <= (61 if version == 'cec-concurrent-load-trace-v3' else 15), 'SETUP_POPULATION')
    if version == 'cec-concurrent-load-trace-v3':
        return setup_projection_v3(value, trace, w07=w07)
    selected_w08 = version == 'cec-concurrent-load-trace-v4'
    keys(value, ('schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance', 'bounds',
                 'setup_commands', 'initial_empty_wallet_checks', 'actions', 'summary'))
    require(value['schema'] == 'cec-concurrent-load-setup-v1' and value['state'] == 'PASS'
            and value['initial_empty_wallet_checks'] == list(range(population + 1)), 'COMPLETE_SETUP_REQUIRED')
    for key in ('clock', 'run_id', 'run_manifest_sha256', 'mode'):
        require(value[key] == trace[key], 'SETUP_CONTEXT')
    require(value['bounds'] == {'warmup': 1, 'measured': population, 'setup_is_measured': False}
            and value['summary'] is None, 'SETUP_SCOPE')
    require(value['provenance'] == {key: trace['provenance'][key] for key in
        ('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features')}, 'SETUP_BUILD_IDENTITY')
    actions = sequence(value['actions'], population + 1)
    require(len(actions) == population + 1 and actions[0]['outcome'] == 'PASS', 'WARMUP_REQUIRED')
    if selected_w08:
        slots = [row.get('slot') for row in sequence(value['setup_commands'], 40) if row.get('kind') == 'w08_warmup_slot']
        require(len(slots) == 1, 'W08_WARMUP_SLOT_ONCE')
    for index, item in enumerate(actions):
        if selected_w08 and index == 0:
            w08_setup_action(item, trace, slots[0])
        else:
            L.action_check(item, index, trace['mode'], trace['kind'])
        require(index == 0 or item['outcome'] == 'NOT_STARTED', 'SETUP_MEASURED_ACTION')
    rows, prepared, warmup_events = [], [], []
    for item in sequence(value['setup_commands'], 40):
        if selected_w08 and item.get('kind') == 'w08_warmup_offer_intent':
            keys(item, ('kind', 'recorded_ns'))
            require(not warmup_events and integer(item['recorded_ns']) <= trace['arrival_start_ns'], 'W08_WARMUP_OFFER')
            warmup_events.append(dict(item))
        elif selected_w08 and item.get('kind') == 'w08_warmup_slot':
            keys(item, ('kind', 'slot'))
            require(len(warmup_events) == 1, 'W08_WARMUP_SLOT_ORDER')
            slot = item['slot']
            if trace['mode'] == 'cec':
                S.w08_node_record(slot, 'slot')
                require(slot['context_sha256'] == trace['w08_context']['node_context_sha256'], 'W08_WARMUP_GATE_CONTEXT')
            else:
                keys(slot, ('schema', 'context_sha256', 'action', 'scheduled_mono_ns', 'deadline_mono_ns', 'admitted_mono_ns'))
                require(slot['schema'] == 'cec-w08-driver-warmup-slot-v1' and slot['context_sha256'] == ''
                        and integer(slot['scheduled_mono_ns']) == integer(slot['admitted_mono_ns'])
                        and integer(slot['deadline_mono_ns']) == slot['scheduled_mono_ns'] + 120 * NS, 'W08_CONTROL_WARMUP_SLOT')
            require(type(slot['action']) is int and slot['action'] == 0, 'W08_WARMUP_SLOT_INDEX')
            warmup_events.append(copy.deepcopy(item))
        elif item.get('kind') == 'genuine_pregeneration':
            keys(item, ('kind', 'action', 'timings', 'scope'))
            require(trace['kind'] == 'consensus_only' and item['scope'] == 'native proof and durable bytes before arrivals, consensus-only preparation', 'PREGENERATION_CLASS')
            index = integer(item['action'], population)
            require(index == len(prepared) + 1, 'PREGENERATION_POPULATION')
            timing = keys(item['timings'], ('schema', 'clock', 'tx_id_hex', 'offsets_ns'))
            setup_tx = digest_value(timing['tx_id_hex'])
            require(timing['schema'] == 'cec-wallet-preparation-timings-v1'
                    and timing['clock'] == 'shared-process-monotonic-offsets', 'PREGENERATION_IDENTITY')
            measured = trace['actions'][index - 1]
            if selected_w08 and measured['tx_id_hex'] is None:
                # Pre-generation precedes slot acquisition. Expiry can leave a
                # genuine setup payment unused, with no measured preparation or
                # submission. Retain both observations without inventing an ID.
                require(measured.get('outcome') == 'NOT_DISPATCHED_BEFORE_DEADLINE'
                        and 'prepared' in measured and measured['prepared'] is None
                        and measured.get('http') == {} and measured.get('direct_http_intents') == {},
                        'PREGENERATION_UNUSED_ACTION')
            else:
                require(setup_tx == measured['tx_id_hex'], 'PREGENERATION_IDENTITY')
            offsets = H.offsets(timing['offsets_ns'], L.WALLET_STAGES)
            require(all(at is not None and at < trace['arrival_start_ns'] for at in offsets.values()), 'PREGENERATION_BEFORE_ARRIVALS')
            for first, last in H.PRIMITIVES.values():
                require(offsets[first] <= offsets[last], 'PREGENERATION_CLOCK')
            prepared.append({'index': index, 'tx_id_hex': timing['tx_id_hex'], 'offsets_ns': offsets})
        else:
            rows.append(command(item))
    require(len(prepared) == (population if trace['kind'] == 'consensus_only' else 0), 'PREGENERATION_POPULATION')
    require(not selected_w08 or len(warmup_events) == 2, 'W08_WARMUP_RENDEZVOUS')
    return {'schema': 'cec-w08-sanitized-setup-v1' if selected_w08 else 'cec-concurrent-sanitized-setup-v2',
        'clock': value['clock'], 'warmup_actions': safe_actions(actions[:1], w08=selected_w08),
        'unstarted_measured_count': population, 'initial_empty_recipient_count': population + 1, 'setup_commands': rows,
        'consensus_only_preparation': prepared, **({'w08_warmup': warmup_events} if selected_w08 else {}),
        'scope': 'Excluded from measured arrivals; no addresses, amounts or request/config paths.'}


def setup_projection_v3(value, trace, *, w07=None):
    population = len(trace['actions'])
    keys(value, ('schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance', 'bounds',
                 'setup_commands', 'recipient_empty_checks', 'actions', 'summary'))
    checks = [
        {'phase': 'before_warmup', 'representative_index': 0},
        {'phase': 'before_warmup', 'representative_index': 1},
        {'phase': 'after_warmup', 'representative_index': 1},
    ]
    if w07 is not None:
        w07_context(w07)
        require(population == 6, 'W07_ACTION_POPULATION')
        checks = ([{'phase': 'before_warmup', 'representative_index': i} for i in range(7)]
            + [{'phase': 'after_warmup', 'representative_index': i} for i in range(1, 7)])
    require(value['schema'] == 'cec-concurrent-load-setup-v2' and value['state'] == 'PASS'
            and value['recipient_empty_checks'] == checks, 'COMPLETE_SETUP_REQUIRED')
    for key in ('clock', 'run_id', 'run_manifest_sha256', 'mode'):
        require(value[key] == trace[key], 'SETUP_CONTEXT')
    require(value['bounds'] == {'warmup': 1, 'measured': population, 'setup_is_measured': False}
            and value['summary'] is None, 'SETUP_SCOPE')
    require(value['provenance'] == {key: trace['provenance'][key] for key in
        ('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features')}, 'SETUP_BUILD_IDENTITY')
    actions = sequence(value['actions'], population + 1)
    require(len(actions) == population + 1 and actions[0]['outcome'] == 'PASS', 'WARMUP_REQUIRED')
    for index, item in enumerate(actions):
        L.action_check(item, index, trace['mode'], trace['kind'])
        require(index == 0 or item['outcome'] == 'NOT_STARTED', 'SETUP_MEASURED_ACTION')
    rows, prepared = [], []
    # Each consensus-only action retains both its signed-history scan command
    # and genuine proof preparation. Keep the finite population-derived bound.
    for item in sequence(value['setup_commands'], 2 * population + 40):
        if item.get('kind') == 'genuine_pregeneration':
            keys(item, ('kind', 'action', 'timings', 'scope'))
            require(trace['kind'] == 'consensus_only'
                    and item['scope'] == 'native proof and durable bytes before arrivals, consensus-only preparation',
                    'PREGENERATION_CLASS')
            index = integer(item['action'], population)
            require(index == len(prepared) + 1, 'PREGENERATION_POPULATION')
            timing = keys(item['timings'], ('schema', 'clock', 'tx_id_hex', 'offsets_ns'))
            require(timing['schema'] == 'cec-wallet-preparation-timings-v1'
                    and timing['clock'] == 'shared-process-monotonic-offsets'
                    and digest_value(timing['tx_id_hex']) == trace['actions'][index - 1]['tx_id_hex'],
                    'PREGENERATION_IDENTITY')
            offsets = H.offsets(timing['offsets_ns'], L.WALLET_STAGES)
            require(all(at is not None and at < trace['arrival_start_ns'] for at in offsets.values()),
                    'PREGENERATION_BEFORE_ARRIVALS')
            for first, last in H.PRIMITIVES.values():
                require(offsets[first] <= offsets[last], 'PREGENERATION_CLOCK')
            prepared.append({'index': index, 'tx_id_hex': timing['tx_id_hex'], 'offsets_ns': offsets})
        else:
            rows.append(command(item))
    require(len(prepared) == (population if trace['kind'] == 'consensus_only' else 0), 'PREGENERATION_POPULATION')
    return {'schema': 'cec-concurrent-sanitized-setup-v3', 'clock': value['clock'],
        'warmup_actions': safe_actions(actions[:1]), 'unstarted_measured_count': population,
        'recipient_empty_checks': checks, 'setup_commands': rows, 'consensus_only_preparation': prepared,
        'scope': 'Excluded from measured arrivals; exact distinct-recipient empty checks retained without addresses or config paths.'}


def table(raw, allowed):
    require(type(raw) is str and len(raw) <= 65536, 'KERNEL_COUNTER_BOUND')
    result = {}
    for line in raw.splitlines():
        parts = line.split()
        require(len(parts) == 2 and parts[0] in allowed and parts[0] not in result
                and re.fullmatch('[0-9]{1,20}', parts[1]), 'KERNEL_COUNTER_FIELDS')
        result[parts[0]] = integer(int(parts[1]))
    return result


def io_declaration(value, mode):
    keys(value, ('mode', 'status', 'reason', 'parent_available', 'parent_enabled', 'io_stat_exists'))
    require(mode in {'required', 'unavailable'} and value['mode'] == mode, 'CGROUP_IO_DECLARATION')
    for key in ('parent_available', 'parent_enabled', 'io_stat_exists'):
        boolean(value[key])
    if mode == 'required':
        require(value['status'] == 'OBSERVED' and value['reason'] is None
            and value['parent_available'] and value['parent_enabled'] and value['io_stat_exists'], 'CGROUP_IO_DECLARATION')
    else:
        require(value['status'] == 'UNAVAILABLE' and value['reason'] == 'IO_CONTROLLER_NOT_DELEGATED_AND_IO_STAT_ABSENT'
            and not (value['parent_available'] and value['parent_enabled']) and not value['io_stat_exists'], 'CGROUP_IO_DECLARATION')
    return dict(value)


def service_sample(value, nullable=False, io_unavailable=False):
    keys(value, ('cpu.stat', 'memory.current', 'memory.peak', 'memory.events', 'io.stat', 'pids.current'))
    result = {'cpu': None if nullable and value['cpu.stat'] is None else table(value['cpu.stat'], {'usage_usec', 'user_usec', 'system_usec', 'nice_usec',
        'nr_periods', 'nr_throttled', 'throttled_usec', 'nr_bursts', 'burst_usec', 'core_sched.force_idle_usec'}),
        'memory_events': None if nullable and value['memory.events'] is None else table(value['memory.events'], {'low', 'high', 'max', 'oom', 'oom_kill', 'oom_group_kill', 'sock_throttled'})}
    for key in ('memory.current', 'memory.peak', 'pids.current'):
        if nullable and value[key] is None:
            result[key] = None
            continue
        require(type(value[key]) is str and re.fullmatch('[0-9]{1,20}', value[key]), 'KERNEL_COUNTER_NUMBER')
        result[key] = integer(int(value[key]))
    require(not io_unavailable or value['io.stat'] is None, 'UNAVAILABLE_IO_MUST_BE_NULL')
    if (nullable or io_unavailable) and value['io.stat'] is None:
        result['device_io'] = None
        return result
    require(type(value['io.stat']) is str and len(value['io.stat']) <= 65536, 'KERNEL_IO_BOUND')
    result['device_io'] = []
    for line in value['io.stat'].splitlines():
        items = line.split()
        require(items and re.fullmatch('[0-9]{1,10}:[0-9]{1,10}', items[0]), 'DEVICE_ID')
        row = {'device': items[0]}
        for item in items[1:]:
            pair = item.split('=')
            require(len(pair) == 2 and pair[0] in {'rbytes', 'wbytes', 'rios', 'wios', 'dbytes', 'dios'}
                    and pair[0] not in row and re.fullmatch('[0-9]{1,20}', pair[1]), 'DEVICE_IO_FIELD')
            row[pair[0]] = integer(int(pair[1]))
        result['device_io'].append(row)
    return result


def swap_projection(value):
    """Effective RAM-only kernel controls, not an inference from no allocation."""
    keys(value, ('max_bytes', 'current_bytes', 'peak_bytes', 'events'))
    keys(value['events'], ('high', 'max', 'fail'))
    result = {name: integer(value[name], nullable=name == 'peak_bytes')
              for name in ('max_bytes', 'current_bytes', 'peak_bytes')}
    require(result['max_bytes'] == result['current_bytes'] == 0
            and result['peak_bytes'] in (None, 0), 'RAM_ONLY_SWAP_CONTRACT')
    result['events'] = {name: integer(value['events'][name]) for name in ('high', 'max', 'fail')}
    return result


ACCOUNTING_REASONS = {
    'ACCOUNTING_START_IDENTITY_INCOMPLETE', 'ACCOUNTING_EXIT_OBSERVATION_INCOMPLETE',
    'ACCOUNTING_CHILD_REAP_MISSING', 'ACCOUNTING_UNKNOWN_ADOPTED_CHILD',
    'ACCOUNTING_ORPHAN_IDENTITY_INCOMPLETE', 'ACCOUNTING_UNOBSERVED_PID_REUSE',
    'ACCOUNTING_ORPHAN_EXIT_OBSERVATION_INCOMPLETE', 'ACCOUNTING_ORPHAN_REAP_INCOMPLETE',
    'ACCOUNTING_SPAWN_FAILURE_UNOBSERVED', 'ACCOUNTING_OWNED_CHILD_STILL_LIVE',
    'ACCOUNTING_FINAL_CENSUS_UNAVAILABLE', 'ACCOUNTING_CHILD_CENSUS_INCOMPLETE',
    'ACCOUNTING_FINAL_COUNTERS_UNAVAILABLE', 'ACCOUNTING_COUNTER_REGRESSION',
    'ACCOUNTING_WAIT_TOTAL_MISMATCH', 'ACCOUNTING_TERMINAL_CENSUS_INCOMPLETE',
    'ACCOUNTING_PRIMARY_ROLE_CENSUS_INCOMPLETE',
}


def lifecycle_projection(value):
    """Recompute the wait census and deltas; never sum proc parent + children."""
    keys(value, ('schema', 'complete', 'reason_codes', 'clock', 'before', 'after', 'accounted_deltas',
        'whole_execution_rusage', 'whole_execution_io', 'direct_children', 'adopted_children',
        'remaining_direct_children', 'wait4_sum', 'subreaper_enabled', 'input_output_unit_bytes',
        'capabilities', 'coverage', 'cpu_sum_rounding_allowance_usec', 'scope', 'semantics'))
    require(value['schema'] == 'cec-lifecycle-task-io-v1'
        and value['clock'] == 'supervisor-monotonic-nanoseconds'
        and value['subreaper_enabled'] is True and type(value['input_output_unit_bytes']) is int
        and value['input_output_unit_bytes'] == 512 and value['scope'] == S.LIFECYCLE_SCOPE
        and value['semantics'] == S.LIFECYCLE_SEMANTICS, 'LIFECYCLE_ACCOUNTING_SCHEMA')
    complete = boolean(value['complete'])
    reasons = [label(item, ACCOUNTING_REASONS) for item in sequence(value['reason_codes'], len(ACCOUNTING_REASONS))]
    require(reasons == sorted(set(reasons)) and complete == (not reasons), 'ACCOUNTING_COMPLETENESS_REASONS')
    def counters(row, fields):
        keys(row, fields)
        return {name: integer(row[name]) for name in fields}
    def snapshot(row):
        keys(row, ('started_ns', 'finished_ns', 'self', 'children', 'self_and_waited_children_io'))
        start, end = integer(row['started_ns']), integer(row['finished_ns'])
        require(start <= end, 'ACCOUNTING_SNAPSHOT_CLOCK')
        return {'started_ns': start, 'finished_ns': end, 'self': counters(row['self'], S.USAGE_NAMES),
            'children': counters(row['children'], S.USAGE_NAMES),
            'self_and_waited_children_io': counters(row['self_and_waited_children_io'], H.IO_NAMES)}
    before = snapshot(value['before'])
    after = None if value['after'] is None else snapshot(value['after'])
    require(after is None or before['finished_ns'] <= after['started_ns'], 'ACCOUNTING_SNAPSHOT_ORDER')
    expected_deltas = {}
    for scope in ('self', 'children', 'self_and_waited_children_io'):
        expected_deltas[scope] = None if after is None or any(after[scope][name] < before[scope][name] for name in before[scope]) else {
            name: after[scope][name] - before[scope][name] for name in before[scope]}
    keys(value['accounted_deltas'], expected_deltas)
    deltas = {scope: None if row is None else counters(row, H.IO_NAMES if scope == 'self_and_waited_children_io' else S.USAGE_NAMES)
              for scope, row in value['accounted_deltas'].items()}
    require(deltas == expected_deltas, 'ACCOUNTING_DELTA_MISMATCH')
    if after is None:
        require('ACCOUNTING_FINAL_COUNTERS_UNAVAILABLE' in reasons, 'ACCOUNTING_FINAL_COUNTER_REASON')
    elif any(row is None for row in deltas.values()):
        require('ACCOUNTING_COUNTER_REGRESSION' in reasons, 'ACCOUNTING_COUNTER_REGRESSION_REASON')
    rows, seen = {}, set()
    for group, maximum in [('direct_children', S.MAX_ACCOUNTED_CHILDREN), ('adopted_children', S.TASKS)]:
        rows[group] = []
        for index, row in enumerate(sequence(value[group], maximum)):
            fields = ('pid', 'start_ticks', 'terminal', 'exit_code', 'rusage', 'io_at_exit', 'io_at_exit_unavailable_reason',
                      'terminal_observed_ns', 'wait_finished_ns')
            keys(row, fields + (('index', 'role', 'validator_index', 'phase', 'launch_started_ns', 'launch_observed_ns')
                                if group == 'direct_children' else ('first_observed_ns',)))
            pid = integer(row['pid'], 2**31 - 1)
            ticks = integer(row['start_ticks'], nullable=True)
            require(pid > 0 and (pid, ticks) not in seen, 'ACCOUNTING_DUPLICATE_IDENTITY'); seen.add((pid, ticks))
            projected = {'pid': pid, 'start_ticks': ticks, 'terminal': label(row['terminal'], {'LIVE', 'WAIT4_REAPED', 'MISSING_WAIT'}),
                'exit_code': row['exit_code'], 'rusage': None if row['rusage'] is None else counters(row['rusage'], S.USAGE_NAMES),
                'io_at_exit': None if row['io_at_exit'] is None else counters(row['io_at_exit'], H.IO_NAMES),
                'io_at_exit_unavailable_reason': row['io_at_exit_unavailable_reason'],
                'terminal_observed_ns': integer(row['terminal_observed_ns'], nullable=True),
                'wait_finished_ns': integer(row['wait_finished_ns'], nullable=True)}
            require((projected['io_at_exit'] is not None and projected['io_at_exit_unavailable_reason'] is None) or
                (projected['io_at_exit'] is None and projected['io_at_exit_unavailable_reason'] in
                    {'NOT_OBSERVED', 'TERMINAL_PROC_IO_PERMISSION_DENIED'}), 'ACCOUNTING_TERMINAL_IO_REASON')
            if group == 'direct_children':
                require(type(row['index']) is int and row['index'] == index, 'ACCOUNTING_ROW_ORDER')
                role = label(row['role'], {'node', 'engine', 'driver', 'supervisor_child'})
                validator = integer(row['validator_index'], 3, nullable=True)
                require((role in {'node', 'engine'}) == (validator is not None), 'ACCOUNTING_ROLE_SCOPE')
                start, observed = integer(row['launch_started_ns']), integer(row['launch_observed_ns'])
                require(before['finished_ns'] <= start <= observed, 'ACCOUNTING_LAUNCH_CLOCK')
                projected.update(index=index, role=role, validator_index=validator,
                    phase=label(row['phase'], {'preflight', 'prepare', 'startup', 'driver', 'replay', 'teardown'}),
                    launch_started_ns=start, launch_observed_ns=observed)
            else:
                observed = integer(row['first_observed_ns'])
                require(before['finished_ns'] <= observed, 'ACCOUNTING_ADOPTION_CLOCK')
                projected['first_observed_ns'] = observed
            terminal, waited = projected['terminal_observed_ns'], projected['wait_finished_ns']
            require(terminal is None or observed <= terminal, 'ACCOUNTING_TERMINAL_CLOCK')
            if projected['terminal'] == 'WAIT4_REAPED':
                require(terminal is not None and waited is not None and terminal <= waited
                    and type(projected['exit_code']) is int and -128 <= projected['exit_code'] <= 255
                    and projected['rusage'] is not None, 'ACCOUNTING_WAIT4_TERMINAL')
            else:
                require(waited is None and projected['exit_code'] is None and projected['rusage'] is None, 'ACCOUNTING_UNREAPED_VALUES')
            require(after is None or max(item for item in (observed, terminal, waited) if item is not None) <= after['started_ns'],
                    'ACCOUNTING_ROW_AFTER_FINAL_SNAPSHOT')
            rows[group].append(projected)
    direct, adopted = rows['direct_children'], rows['adopted_children']
    remaining = None if value['remaining_direct_children'] is None else [integer(item, 2**31 - 1)
        for item in sequence(value['remaining_direct_children'], S.TASKS)]
    require(remaining is None or remaining == sorted(set(remaining)) and all(remaining), 'ACCOUNTING_REMAINING_CENSUS')
    if remaining is None:
        require('ACCOUNTING_FINAL_CENSUS_UNAVAILABLE' in reasons, 'ACCOUNTING_CENSUS_REASON')
    if adopted:
        require('ACCOUNTING_UNKNOWN_ADOPTED_CHILD' in reasons, 'ACCOUNTING_ORPHAN_REASON')
    if remaining:
        require('ACCOUNTING_CHILD_CENSUS_INCOMPLETE' in reasons, 'ACCOUNTING_LIVE_REASON')
    waited_rows = [row for row in direct + adopted if row['rusage'] is not None]
    summed = {name: sum(row['rusage'][name] for row in waited_rows) for name in S.USAGE_NAMES}
    require(counters(value['wait4_sum'], S.USAGE_NAMES) == summed
            and integer(value['cpu_sum_rounding_allowance_usec'], S.MAX_ACCOUNTED_CHILDREN + S.TASKS) == len(waited_rows),
            'ACCOUNTING_WAIT4_SUM')
    reconciles = deltas['children'] is not None and all(deltas['children'][key] == summed[key] for key in
        ('input_512b_units', 'output_512b_units')) and all(0 <= deltas['children'][key] - summed[key] <= len(waited_rows)
        for key in ('user_cpu_usec', 'system_cpu_usec'))
    require(reconciles or 'ACCOUNTING_WAIT_TOTAL_MISMATCH' in reasons, 'ACCOUNTING_WAIT_TOTALS_UNRECONCILED')
    coverage = {'known_child_wait4_census_complete': not adopted and remaining == [] and all(
            row['terminal'] == 'WAIT4_REAPED' and row['start_ticks'] is not None and row['rusage'] is not None for row in direct)
            and 'ACCOUNTING_SPAWN_FAILURE_UNOBSERVED' not in reasons,
        'final_parent_counters_observed': after is not None,
        'terminal_branch_proc_io_complete': all(row['io_at_exit'] is not None for row in direct + adopted)}
    keys(value['coverage'], coverage)
    require({key: boolean(item) for key, item in value['coverage'].items()} == coverage, 'ACCOUNTING_COVERAGE_MISMATCH')
    whole_usage = None if value['whole_execution_rusage'] is None else counters(value['whole_execution_rusage'], S.USAGE_NAMES)
    whole_io = None if value['whole_execution_io'] is None else counters(value['whole_execution_io'], H.IO_NAMES)
    if complete:
        require(reconciles and all(item is not None for item in deltas.values())
            and coverage['known_child_wait4_census_complete'] and coverage['final_parent_counters_observed']
            and all(row['io_at_exit_unavailable_reason'] != 'NOT_OBSERVED' for row in direct), 'ACCOUNTING_FALSE_COMPLETE')
        require(whole_usage == {key: deltas['self'][key] + deltas['children'][key] for key in S.USAGE_NAMES}
                and whole_io == deltas['self_and_waited_children_io'], 'ACCOUNTING_WHOLE_EXECUTION_TOTAL')
    else:
        require(whole_usage is None and whole_io is None, 'ACCOUNTING_INCOMPLETE_TOTAL_MUST_BE_NULL')
    cap = value['capabilities']
    keys(cap, ('kernel_release', 'kernel_config_sha256', 'task_io_header_sha256', 'python_subprocess_sha256',
               'python_executable_sha256', 'gnu_time_sha256', 'task_io_accounting_enabled'))
    require(type(cap['kernel_release']) is str and re.fullmatch('[0-9][A-Za-z0-9.+_-]{0,95}', cap['kernel_release'])
            and cap['task_io_accounting_enabled'] is True, 'ACCOUNTING_KERNEL_CAPABILITY')
    for name, wanted in [('task_io_header_sha256', S.TASK_IO_HEADER_SHA), ('python_subprocess_sha256', S.SUBPROCESS_SHA),
                         ('python_executable_sha256', S.PYTHON_EXECUTABLE_SHA), ('gnu_time_sha256', S.GNU_TIME_SHA)]:
        require(digest_value(cap[name]) == wanted, 'ACCOUNTING_CAPABILITY_PIN')
    capabilities = {'kernel_release': cap['kernel_release'], 'task_io_accounting_enabled': True,
        **{name: digest_value(cap[name]) for name in cap if name.endswith('_sha256')}}
    return {'schema': 'cec-lifecycle-task-io-v1', 'complete': complete, 'reason_codes': reasons,
        'clock': 'supervisor-monotonic-nanoseconds', 'before': before, 'after': after, 'accounted_deltas': deltas,
        'whole_execution_rusage': whole_usage, 'whole_execution_io': whole_io, **rows,
        'remaining_direct_children': remaining, 'wait4_sum': summed, 'subreaper_enabled': True,
        'input_output_unit_bytes': 512, 'capabilities': capabilities, 'coverage': coverage,
        'cpu_sum_rounding_allowance_usec': len(waited_rows), 'scope': S.LIFECYCLE_SCOPE, 'semantics': S.LIFECYCLE_SEMANTICS}


def w07_context(value, lifecycle=None):
    require(type(value) is S.W07VerifiedEvidence, 'W07_EXPORT_CONTEXT')
    if lifecycle is not None:
        require(value.lifecycle == lifecycle, 'W07_EXPORT_LIFECYCLE_CHANGED')
    return value.value


def w07_original_rows(context, lifecycle, kind):
    projection = w07_context(context, lifecycle)
    selected = [row for row in projection['generations']
                if row['generation'] == 0 and row['kind'] == kind]
    require(len(selected) == 4 and sorted(row['validator_index'] for row in selected) == list(range(4)),
            'W07_EXPORT_ORIGINAL_CENSUS')
    rows = []
    for generation in selected:
        row = lifecycle['direct_children'][generation['lifecycle_index']]
        require((row['pid'], row['start_ticks'], row['role'], row['validator_index']) ==
                (generation['pid'], generation['start_ticks'], kind, generation['validator_index']),
                'W07_EXPORT_ORIGINAL_IDENTITY')
        rows.append(row)
    return rows


def task_io_scopes(lifecycle, supervisor, *, w07=None):
    rows = lifecycle['direct_children']
    primary = [(row['role'], row['validator_index']) for row in rows if row['role'] != 'supervisor_child']
    expected = [(kind, index) for kind in ('node', 'engine') for index in range(4)] + [('driver', None)]
    if w07 is not None:
        w07_context(w07, lifecycle)
        expected += [('node', 3), ('engine', 3)]
    primary_complete = sorted(primary, key=str) == sorted(expected, key=str)
    if supervisor['status'] == 'PASS':
        require(primary_complete, 'ACCOUNTING_PRIMARY_BRANCH_CENSUS')
        driver = next(row for row in rows if row['role'] == 'driver')
        require(type(supervisor['driver_exit_code']) is int
                and supervisor['driver_exit_code'] == driver['exit_code'], 'ACCOUNTING_DRIVER_EXIT_BINDING')
        if (supervisor.get('schema') == 'cec-sequential-namespace-supervisor-v1'
                and supervisor.get('driver', {}).get('schema') == 'cec-sequential-driver-observation-v2'):
            sequential_driver_terminal(supervisor['driver'], driver['exit_code'])
        else:
            require(driver['exit_code'] == 0, 'ACCOUNTING_DRIVER_EXIT_BINDING')
        native_count = 10 if w07 is not None else 8
        held = sequence(supervisor['owned_network_children'], native_count)
        network = [row for row in rows if row['role'] in {'node', 'engine'}]
        def held_identity(row):
            keys(row, ('pid', 'start_ticks', 'kind', 'terminal', 'exit_code'))
            ticks = row['start_ticks']
            if type(ticks) is str:
                require(re.fullmatch('(0|[1-9][0-9]{0,19})', ticks), 'ACCOUNTING_HANDLE_START_ENCODING')
                ticks = int(ticks)
            require(type(row['exit_code']) is int and -128 <= row['exit_code'] <= 255
                    and row['terminal'] in {'OWNED_CHILD_REAPED', 'OWNED_CHILD_REAPED_AFTER_FAILURE'},
                    'ACCOUNTING_HANDLE_TERMINAL')
            return integer(row['pid']), integer(ticks), row['exit_code'], label(row['kind'], {'node', 'engine'})
        require(len(held) == native_count and sorted((row['pid'], row['start_ticks'], row['exit_code'], row['role']) for row in network)
                == sorted(held_identity(row) for row in held),
                'ACCOUNTING_PRIMARY_HANDLE_BINDING')
    def total(selected):
        return {name: sum(row['rusage'][name] for row in selected) for name in S.USAGE_NAMES}
    usable = lifecycle['complete'] and primary_complete
    return {'schema': ('cec-w07-task-io-scope-totals-v1' if w07 is not None else 'cec-task-io-scope-totals-v1'), 'complete': usable, 'input_output_unit_bytes': 512,
        'whole_network_rusage': total([row for row in rows if row['role'] in {'node', 'engine'}]) if usable else None,
        'driver_branch_rusage': total([row for row in rows if row['role'] == 'driver']) if usable else None,
        'per_validator': [{'validator_index': index,
            'node_rusage': total([row for row in rows if row['role'] == 'node' and row['validator_index'] == index]) if usable else None,
            'engine_rusage': total([row for row in rows if row['role'] == 'engine' and row['validator_index'] == index]) if usable else None}
            for index in range(4)],
        'scope': ('Whole network is all ten authenticated original/restarted node/engine lifetime branches, including waited helpers. This includes post-measurement restart; it is not measured-only cost.' if w07 is not None else 'Whole network is the eight disjoint node/engine lifetime branches, including waited helpers. Driver branch includes its time wrapper and waited observers. Whole execution additionally includes supervisor and setup/replay tools. These scopes overlap; never add network or driver subtotals to whole execution.'),
        'semantics': 'Raw rusage input/output units approximate 512 task-accounted bytes each. They are not physical device or SSD writes, and are not a measured-payment interval.'}


def storage_contexts(manifest, generated):
    """Project identities from hash-bound generator/manifest inputs, never telemetry."""
    require(generated['schema'] == 'cec-lab-generated-v0'
        and all(generated[name] == manifest[name] for name in ('mode', 'config_hash_hex', 'profile_id_hex')),
        'STORAGE_GENERATED_CONTEXT')
    roster, public = sequence(manifest['validators'], 4), sequence(generated['validators'], 4)
    require(len(roster) == len(public) == 4
        and [row['operator_id'] for row in roster] == [row['operator_id'] for row in public],
        'STORAGE_GENERATED_ROSTER')
    return [M.context({'run_id': manifest['run_id'], 'mode': manifest['mode'],
        'network_id_hex': generated['network_id_hex'], 'config_hash_hex': manifest['config_hash_hex'],
        'profile_id_hex': manifest['profile_id_hex'], 'transport_peer_id': peer['libp2p_peer_id'],
        'native_engine_node_id': member['engine_node_id']}) for member, peer in zip(roster, public)]


def storage_process_binding(supervisor, lifecycle, samples, manifest, inputs, kind='node', *, w07=None):
    """Join telemetry to the retained service, process history and wait census."""
    process = inputs['driver_process']
    driver = next(row for row in lifecycle['direct_children'] if row['role'] == 'driver')
    require(process['state'] == 'TERMINAL' and type(process['exit_code']) is int
            and process['exit_code'] == driver['exit_code'] == supervisor['driver_exit_code']
            and integer(process['pid']) == driver['pid'] and integer(process['start_ticks']) == driver['start_ticks']
            and process['cleanup']['live_members_after'] == [] and process['cleanup']['errors'] == [],
            'ACCOUNTING_DRIVER_PROCESS_BINDING')
    boot = M.identifier(process['boot_id'], r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
    history = sequence(inputs['process_history'], 10000)
    require(kind in ('node', 'engine'), 'STORAGE_PROCESS_ROLE')
    nodes = (w07_original_rows(w07, lifecycle, kind) if w07 is not None else
             [row for row in lifecycle['direct_children'] if row['role'] == kind])
    require(len(nodes) == 4 and sorted(row['validator_index'] for row in nodes) == list(range(4)),
            'STORAGE_' + kind.upper() + '_LIFECYCLE_CENSUS')
    owners = []
    for index, member in enumerate(manifest['validators']):
        node = next(row for row in nodes if row['validator_index'] == index)
        matching = [row for row in history if row['kind'] == kind and row['operator'] == member['operator_id']
                    and (w07 is None or (row['pid'], int(row['start_ticks'])) == (node['pid'], node['start_ticks']))]
        require(len(matching) == 1, 'STORAGE_' + kind.upper() + '_PROCESS_CENSUS')
        held = matching[0]
        owner = M.process({'pid': str(integer(held['pid'])), 'start_ticks': held['start_ticks'], 'boot_id': held['boot_id']})
        require(owner == {'pid': str(node['pid']), 'start_ticks': str(node['start_ticks']), 'boot_id': boot},
                'STORAGE_' + kind.upper() + '_PROCESS_BINDING')
        if kind == 'engine':
            argv = inputs['engine_launch_arguments'][index]
            require(type(argv) is list and 1 <= len(argv) <= 64
                    and all(type(item) is str and 0 < len(item) <= 4096 for item in argv)
                    and held.get('executable') == argv[0] and held.get('argv') == argv,
                    'NATIVE_STORAGE_ENGINE_IMAGE_ARGUMENTS')
        owners.append(owner)
    require(samples, 'STORAGE_SUPERVISOR_OBSERVATIONS_REQUIRED')
    main = supervisor['resource_contract_before']['properties']['MainPID']
    require(M.u64(main) > 0, 'STORAGE_SERVICE_MAINPID')
    first = samples[0]['supervisor_process']
    observer = M.process({'pid': main, 'start_ticks': str(first['start_ticks']), 'boot_id': boot})
    require(all(row['supervisor_process']['pid'] == int(main)
                and row['supervisor_process']['start_ticks'] == first['start_ticks'] for row in samples)
        and all(row['pid'] != int(main) for row in lifecycle['direct_children']),
        'STORAGE_SUPERVISOR_PROCESS_BINDING')
    for sample in samples:
        for row in sample['nodes']:
            if row['kind'] == kind and row['recorded_primary']:
                owner = owners[row['validator_index']]
                require(str(row['pid']) == owner['pid'] and str(row['start_ticks']) == owner['start_ticks'],
                        'STORAGE_SAMPLED_' + kind.upper() + '_BINDING')
    return owners, observer, driver


def storage_process_observation_binding(process_samples, driver, origin, lifecycle, *, w07=None):
    """Bind process-sample clocks to the driver lifetime or verified W07 closure."""
    origin = M.u64(str(origin))

    def absolute(offset):
        total = origin + M.u64(str(offset))
        require(total <= M.U64_MAX, 'STORAGE_ABSOLUTE_CLOCK_OVERFLOW')
        return total

    if w07 is None:
        for sample in process_samples:
            require(driver['launch_started_ns'] <= absolute(str(sample['elapsed_ns']))
                    <= absolute(str(sample['sample_finished_elapsed_ns'])) <= driver['wait_finished_ns'],
                    'STORAGE_PROCESS_ORIGIN_BINDING')
            require(sample['sample_finished_elapsed_ns'] <= S.DRIVER_SECONDS * 1000000000,
                    'STORAGE_DRIVER_BUDGET')
        return

    projection = w07_context(w07, lifecycle)
    events = sequence(projection['events'], 9)
    ready, closed = events[3]['event'], events[4]['event']
    start = M.u64(str(projection['measurement_start_ns']))
    cutoff = M.u64(str(projection['measurement_cutoff_ns']))
    closed_at = M.u64(str(closed['at_ns']))
    after_started = M.u64(str(lifecycle['after']['started_ns']))
    require(ready['start_ns'] == start and ready['cutoff_ns'] == cutoff
            and cutoff == start + 150000000000 and closed['cutoff_ns'] == cutoff
            and cutoff <= closed_at <= after_started, 'STORAGE_W07_WINDOW_BINDING')
    require(type(process_samples) is list and process_samples,
            'STORAGE_SUPERVISOR_OBSERVATIONS_REQUIRED')
    previous_begin = previous_finish = 0
    for index, sample in enumerate(process_samples):
        begin_offset = M.u64(str(sample['elapsed_ns']))
        finish_offset = M.u64(str(sample['sample_finished_elapsed_ns']))
        require(previous_begin <= begin_offset <= finish_offset and previous_finish <= finish_offset,
                'STORAGE_W07_PROCESS_CLOCK')
        begin, finish = absolute(begin_offset), absolute(finish_offset)
        require(driver['launch_started_ns'] <= begin and start <= begin <= finish
                and finish <= closed_at and finish <= after_started,
                'STORAGE_W07_PROCESS_ORIGIN_BINDING')
        if index == len(process_samples) - 1:
            require(finish >= cutoff, 'STORAGE_W07_FIXED_CUTOFF')
        require(finish_offset <= S.DRIVER_SECONDS * 1000000000, 'STORAGE_DRIVER_BUDGET')
        previous_begin, previous_finish = begin_offset, finish_offset


def storage_dataset(value, metric_rounds, supervisor, lifecycle, process_samples, manifest, inputs, *, w07=None,
                    resource_v8=False):
    keys(inputs, ('generated_public', 'process_history', 'driver_process', 'native_configs', 'engine_launch_arguments'))
    keys(value, ('schema', 'clock', 'scope', 'members', 'samples', 'driver_started_ns',
                 'driver_finished_ns', 'failure_codes'))
    expected_schema = 'cec-w07-storage-observations-v1' if w07 is not None else 'cec-benchmark-storage-observations-v1'
    require(value['schema'] == expected_schema and value['scope'] == STORAGE_SCOPE,
            'STORAGE_DATASET_SCHEMA')
    contexts = storage_contexts(manifest, inputs['generated_public'])
    owners, observer, driver = storage_process_binding(supervisor, lifecycle, process_samples, manifest, inputs, w07=w07)
    observed_clock = M.clock(value['clock'])
    require(observed_clock['process'] == observer, 'STORAGE_CLOCK_PROCESS_BINDING')
    origin = M.u64(observed_clock['origin_monotonic_ns'])
    def absolute(offset):
        total = origin + M.u64(offset)
        require(total <= M.U64_MAX, 'STORAGE_ABSOLUTE_CLOCK_OVERFLOW')
        return total
    require(lifecycle['before']['finished_ns'] <= origin <= driver['launch_started_ns'], 'STORAGE_ORIGIN_LIFECYCLE_BINDING')
    started, finished = value['driver_started_ns'], value['driver_finished_ns']
    if started is not None:
        require(absolute(started) <= driver['launch_started_ns'], 'STORAGE_DRIVER_START_BINDING')
        require(M.u64(started) <= S.DRIVER_SECONDS * 1000000000, 'STORAGE_DRIVER_BUDGET')
    if finished is not None:
        require(started is not None and M.u64(started) <= M.u64(finished)
                and driver['wait_finished_ns'] <= absolute(finished), 'STORAGE_DRIVER_FINISH_BINDING')
        require(M.u64(finished) <= (S.DRIVER_SECONDS + S.CLEANUP_SECONDS) * 1000000000,
                'STORAGE_DRIVER_BUDGET')
    storage_process_observation_binding(process_samples, driver, origin, lifecycle, w07=w07)
    declared = sequence(value['members'], 4)
    require(len(declared) == 4, 'STORAGE_MEMBER_CENSUS')
    safe_members = []
    for index, (member, ctx, owner, roster) in enumerate(zip(declared, contexts, owners, manifest['validators'])):
        keys(member, ('validator_index', 'validator_id', 'expected_context', 'expected_process'))
        require(M.u64(member['validator_index']) == index and member['validator_id'] == roster['operator_id'],
                'STORAGE_DECLARED_MEMBER_BINDING')
        require(M.context(member['expected_context']) == ctx, 'STORAGE_DECLARED_CONTEXT_BINDING')
        require(M.process(member['expected_process']) == owner, 'STORAGE_DECLARED_PROCESS_BINDING')
        safe_members.append({'validator_index': str(index), 'validator_id': member['validator_id'],
                             'expected_context': ctx, 'expected_process': owner})
    failures = [label(item, {'STORAGE_COLLECTION_INVALID', 'STORAGE_FINAL_COLLECTION_INVALID'})
                for item in sequence(value['failure_codes'], 2)]
    require(len(failures) == len(set(failures)), 'STORAGE_DUPLICATE_FAILURE_CODE')
    samples = sequence(value['samples'], 204)
    rounds = sequence(metric_rounds, 204)
    require(len(samples) == len(rounds), 'STORAGE_METRIC_ROUND_CENSUS')
    phases = [sample['phase'] for sample in samples]
    if supervisor['status'] == 'PASS':
        require(not failures and started is not None and finished is not None
                and len(samples) >= 2 and phases == ['before_driver'] + ['periodic'] * (len(samples)-2) + ['after_driver'],
                'STORAGE_COMPLETE_DRIVER_CENSUS')
    require(phases.count('before_driver') <= 1 and phases.count('after_driver') <= 1, 'STORAGE_DUPLICATE_ENDPOINT_PHASE')
    replay = [row['launch_started_ns'] for row in lifecycle['direct_children'] if row['phase'] == 'replay']
    if supervisor['status'] == 'PASS':
        require(replay, 'STORAGE_REPLAY_BOUND_REQUIRED')
    safe, previous = [], 0
    endpoints_by_phase = {}
    for sweep, metric_round in zip(samples, rounds):
        keys(sweep, ('phase', 'started_ns', 'finished_ns', 'endpoints'))
        phase_name = label(sweep['phase'], {'before_driver', 'periodic', 'after_driver'})
        begin, end = M.u64(sweep['started_ns']), M.u64(sweep['finished_ns'])
        require(previous <= begin <= end and end-begin <= 30000000000, 'STORAGE_SWEEP_CLOCK_OR_BOUND')
        if phase_name == 'periodic':
            require(begin >= previous + 5000000000, 'STORAGE_PERIODIC_CADENCE')
        previous = end
        absolute_begin, absolute_end = absolute(sweep['started_ns']), absolute(sweep['finished_ns'])
        require(lifecycle['before']['finished_ns'] <= absolute_begin
                and lifecycle['after'] is not None and absolute_end <= lifecycle['after']['started_ns'],
                'STORAGE_SWEEP_LIFECYCLE_BOUND')
        if phase_name == 'before_driver':
            require(started is not None and end <= M.u64(started)
                    and absolute_end <= driver['launch_started_ns'], 'STORAGE_BEFORE_DRIVER_BINDING')
        elif phase_name == 'after_driver':
            require(finished is not None and begin >= M.u64(finished)
                    and absolute_begin >= driver['wait_finished_ns']
                    and end-M.u64(finished) <= 32000000000
                    and (not replay or absolute_end <= min(replay)), 'STORAGE_AFTER_DRIVER_BINDING')
        else:
            require(started is not None and finished is not None
                    and M.u64(started) <= begin <= end <= M.u64(finished)
                    and end <= S.DRIVER_SECONDS * 1000000000, 'STORAGE_PERIODIC_DRIVER_BINDING')
        keys(metric_round, ('elapsed_ns', 'nodes', 'sample_finished_elapsed_ns',
                           *(('sequence', 'scheduled_elapsed_ns') if resource_v8 and phase_name == 'periodic' else ())),
             ('sequence', 'scheduled_elapsed_ns') if w07 is not None else ())
        require(integer(metric_round['elapsed_ns']) == begin
                and integer(metric_round['sample_finished_elapsed_ns']) == end, 'STORAGE_METRIC_ROUND_CLOCK')
        raw_endpoints, raw_rows = sequence(sweep['endpoints'], 4), sequence(metric_round['nodes'], 4)
        require(len(raw_endpoints) == len(raw_rows) == 4, 'STORAGE_ENDPOINT_CENSUS')
        projected_endpoints, request_end = [], begin
        for index, (endpoint, row) in enumerate(zip(raw_endpoints, raw_rows)):
            keys(row, ('operator_id', 'health', 'metrics', 'health_unavailable_reason', 'metrics_unavailable_reason'),
                 ('terminal_generation',) if w07 is not None else ())
            require(row['operator_id'] == manifest['validators'][index]['operator_id'], 'STORAGE_METRIC_MEMBER_ORDER')
            if w07 is not None and 'terminal_generation' in endpoint:
                keys(endpoint, ('endpoint', 'unavailable_reason', 'terminal_generation'))
                require(index == 3 and phase_name != 'before_driver' and endpoint['endpoint'] is None
                        and endpoint['unavailable_reason'] == 'INTENTIONALLY_TERMINAL_WAIT4_REAPED'
                        and row['health'] is row['metrics'] is None
                        and row['health_unavailable_reason'] == row['metrics_unavailable_reason'] == endpoint['unavailable_reason']
                        and row['terminal_generation'] == endpoint['terminal_generation'], 'W07_STORAGE_TERMINAL_JOIN')
                terminal = S.validate_w07_terminal(endpoint['terminal_generation'], w07, 'node', absolute_begin)
                projected_endpoints.append({'endpoint': None, 'unavailable_reason': endpoint['unavailable_reason'],
                                            'terminal_generation': terminal})
                continue
            require('terminal_generation' not in row, 'W07_STORAGE_TERMINAL_JOIN')
            for name in ('health', 'metrics'):
                reason = row[name + '_unavailable_reason']
                require((row[name] is not None and reason is None)
                        or (row[name] is None and type(reason) is str and reason in METRIC_REASONS),
                        'METRIC_AVAILABILITY_REASON')
            projected = M.project_endpoint(endpoint, contexts[index], owners[index], observed_clock)
            request_begin = M.u64(projected['request_started_ns'])
            request_finish = M.u64(projected['request_finished_ns'])
            require(request_end <= request_begin <= request_finish <= end, 'STORAGE_REQUEST_SWEEP_BINDING')
            request_end = request_finish
            node = next(node for node in lifecycle['direct_children']
                        if node['role'] == 'node' and node['validator_index'] == index
                        and (w07 is None or (str(node['pid']), str(node['start_ticks'])) == (owners[index]['pid'], owners[index]['start_ticks'])))
            if projected['status'] == 'OBSERVED':
                require(node['launch_observed_ns'] <= absolute(projected['request_started_ns'])
                        and absolute(projected['request_finished_ns']) <= node['terminal_observed_ns'],
                        'STORAGE_REQUEST_NODE_LIFETIME')
            if row['metrics'] is not None:
                require(projected['status'] == 'OBSERVED' and row['metrics']['storage'] == projected['storage'],
                        'STORAGE_RESPONSE_DATASET_MISMATCH')
            else:
                require(projected['status'] == 'UNAVAILABLE'
                        and row['metrics_unavailable_reason'] in {
                            projected['request_unavailable_reason'], projected['unavailable_reason']},
                        'STORAGE_RESPONSE_UNAVAILABLE_MISMATCH')
            # Reconstruct the exact allowed raw endpoint rather than copying
            # arbitrary fields or accepting an unverified derived delta.
            projected_endpoints.append({'schema': 'cec-storage-endpoint-v1', 'clock': projected['clock'],
                **{key: projected[key] for key in ('request_started_ns', 'request_finished_ns',
                                                  'process_before', 'process_after', 'storage')},
                'unavailable_reason': projected['request_unavailable_reason']})
        safe.append({'phase': phase_name, 'started_ns': str(begin), 'finished_ns': str(end), 'endpoints': projected_endpoints})
        if phase_name != 'periodic':
            endpoints_by_phase[phase_name] = projected_endpoints
    before = endpoints_by_phase.get('before_driver', [None] * 4)
    after = endpoints_by_phase.get('after_driver', [None] * 4)
    aggregate = M.aggregate_four([{**member, 'before': before[index],
        'after': None if w07 is not None and after[index] is not None and 'terminal_generation' in after[index] else after[index]}
                                 for index, member in enumerate(safe_members)], observed_clock)
    return {'schema': expected_schema, 'clock': observed_clock, 'scope': STORAGE_SCOPE,
        'members': safe_members, 'samples': safe, 'driver_started_ns': started, 'driver_finished_ns': finished,
        'failure_codes': failures}, {'schema': 'cec-concurrent-compaction-activity-v1',
        'source': 'storage_observations', 'scope': M.NETWORK_SCOPE, 'aggregate': aggregate}


def native_compaction(members, endpoints):
    """Keep all16 DB-role intervals; sum only checked like-for-like counts."""
    rows = [{'validator_index': member['validator_index'], 'validator_id': member['validator_id'],
        'native_config_sha256': member['native_config_sha256'], 'interval': N.interval(
            endpoints.get('before_driver', [None] * 4)[index], endpoints.get('after_driver', [None] * 4)[index],
            member['expected_context'], member['expected_process'], member['index_enabled'])}
        for index, member in enumerate(members)]
    roles = []
    for index, role in enumerate(N.ROLES):
        counts = {}
        for name in N.COUNTS:
            observed, missing = [], []
            for row in rows:
                metric = row['interval']['databases'][index]['compaction_counts'][name]
                if metric['value'] is None:
                    missing.append({'validator_index': row['validator_index'], 'unavailable_reason': metric['unavailable_reason']})
                else:
                    observed.append((row['validator_index'], N.number(metric['value'], N.U32)))
            subtotal = sum(value for _, value in observed)
            require(subtotal <= N.U64, 'NATIVE_STORAGE_COUNT_SUM_OVERFLOW')
            value = {'value': str(subtotal), 'unavailable_reason': None} if observed else N.missing('NO_OBSERVED_CONTRIBUTORS')
            counts[name] = {'whole_network_total': dict(value) if len(observed) == 4 else N.missing('INCOMPLETE_MEMBER_COVERAGE'),
                'observed_subtotal': value, 'observed_member_count': str(len(observed)),
                'missing_members': missing, 'unit': 'compaction_count', 'source_counter_type': 'uint32',
                'total_encoding': 'checked_u64_decimal'}
        roles.append({'role': role, 'compaction_counts': counts})
    return {'schema': 'cec-native-goleveldb-compaction-activity-v1', 'source': 'native_storage_observations',
        'scope': N.INTERVAL_SCOPE, 'required_member_count': '4', 'members': rows, 'database_role_totals': roles,
        'count_aggregation_scope': 'Sum of available named-count differences for the same DB role across individually bracketed engine intervals. Complete totals require all four members.',
        'unconditional_compaction_byte_total': None,
        'byte_total_unavailable_reason': 'NO_UNCONDITIONAL_NATIVE_BYTE_TOTAL'}


def native_storage_dataset(value, cec, supervisor, lifecycle, process_samples, manifest, inputs, *, w07=None):
    keys(value, ('schema', 'clock', 'scope', 'members', 'samples', 'driver_started_ns', 'driver_finished_ns', 'failure_codes'))
    expected_schema = 'cec-w07-native-storage-observations-v1' if w07 is not None else 'cec-benchmark-native-storage-observations-v1'
    require(value['schema'] == expected_schema
            and value['scope'] == NATIVE_STORAGE_SCOPE, 'NATIVE_STORAGE_DATASET_SCHEMA')
    observed_clock = M.clock(value['clock'])
    require(observed_clock == cec['clock'] and all(value[name] == cec[name]
            for name in ('driver_started_ns', 'driver_finished_ns')), 'NATIVE_STORAGE_COMMON_CLOCK_OR_MARKERS')
    declared, configurations = sequence(value['members'], 4), sequence(inputs['native_configs'], 4)
    require(len(declared) == len(configurations) == len(sequence(inputs['engine_launch_arguments'], 4)) == 4,
            'NATIVE_STORAGE_MEMBER_CENSUS')
    owners, observer, driver = storage_process_binding(supervisor, lifecycle, process_samples, manifest, inputs, 'engine', w07=w07)
    require(observed_clock['process'] == observer, 'NATIVE_STORAGE_OBSERVER_BINDING')
    origin = M.u64(observed_clock['origin_monotonic_ns'])
    def absolute(offset):
        total = origin + M.u64(offset)
        require(total <= N.U64, 'NATIVE_STORAGE_ABSOLUTE_CLOCK_OVERFLOW')
        return total
    genesis = digest_value(manifest['engine_genesis_sha256'])
    require(digest_value(manifest['immutable_files_sha256']['engine-genesis.json']) == genesis,
            'NATIVE_STORAGE_GENESIS_BINDING')
    safe_members, native_ids, identities = [], set(), set()
    for index, (member, config, owner, roster) in enumerate(zip(declared, configurations, owners, manifest['validators'])):
        keys(member, ('validator_index', 'validator_id', 'expected_context', 'expected_process', 'index_enabled', 'native_config_sha256'))
        keys(config, ('digest', 'db_backend', 'db_dir', 'indexer'))
        require(config['db_backend'] == 'goleveldb' and config['db_dir'] == 'data'
                and config['indexer'] in ('kv', 'null'), 'NATIVE_STORAGE_REFERENCE_CONFIGURATION')
        wanted_hash = digest_value(manifest['immutable_files_sha256'][f"validators/{roster['operator_id']}/comet-home/config/config.toml"])
        require(digest_value(config['digest']) == digest_value(member['native_config_sha256']) == wanted_hash,
                'NATIVE_STORAGE_CONFIG_HASH_BINDING')
        ctx = N.context({'run_id': manifest['run_id'], 'cec_config_hash': manifest['config_hash_hex'],
            'genesis_sha256': genesis, 'node_id': roster['engine_node_id']})
        require(M.u64(member['validator_index']) == index and member['validator_id'] == roster['operator_id'] == f'v{index:03}',
                'NATIVE_STORAGE_DECLARED_MEMBER_BINDING')
        require(N.context(member['expected_context']) == ctx, 'NATIVE_STORAGE_DECLARED_CONTEXT_BINDING')
        require(N.process(member['expected_process']) == owner, 'NATIVE_STORAGE_DECLARED_PROCESS_BINDING')
        require(type(member['index_enabled']) is bool and member['index_enabled'] == (config['indexer'] == 'kv'),
                'NATIVE_STORAGE_INDEXER_BINDING')
        identity = tuple(owner[name] for name in ('pid', 'start_ticks', 'boot_id'))
        require(ctx['node_id'] not in native_ids and identity not in identities, 'NATIVE_STORAGE_DUPLICATE_IDENTITY')
        native_ids.add(ctx['node_id']); identities.add(identity)
        safe_members.append({'validator_index': str(index), 'validator_id': member['validator_id'],
            'expected_context': ctx, 'expected_process': owner, 'index_enabled': member['index_enabled'],
            'native_config_sha256': wanted_hash})
    failures = [label(item, set(NATIVE_FAILURE_CODES)) for item in sequence(value['failure_codes'], 2)]
    require(len(failures) == len(set(failures)), 'NATIVE_STORAGE_DUPLICATE_FAILURE_CODE')
    sweeps = sequence(value['samples'], 2)
    phases = [sweep['phase'] for sweep in sweeps]
    require(phases == ['before_driver', 'after_driver'][:len(sweeps)], 'NATIVE_STORAGE_PHASE_CENSUS')
    if supervisor['status'] == 'PASS':
        require(not failures and len(sweeps) == 2, 'NATIVE_STORAGE_COMPLETE_COLLECTION')
    cec_by_phase = {row['phase']: row for row in cec['samples'] if row['phase'] != 'periodic'}
    replay = [row['launch_started_ns'] for row in lifecycle['direct_children'] if row['phase'] == 'replay']
    safe, endpoints, request_ids = [], {}, set()
    for sweep in sweeps:
        keys(sweep, ('phase', 'started_ns', 'finished_ns', 'endpoints'))
        phase_name = sweep['phase']
        require(phase_name in cec_by_phase, 'NATIVE_STORAGE_CEC_BOUNDARY_REQUIRED')
        paired = cec_by_phase[phase_name]
        begin, end = M.u64(sweep['started_ns']), M.u64(sweep['finished_ns'])
        common_start = M.u64(paired['started_ns'])
        common_deadline = common_start + C.SWEEP_NS
        require(common_deadline <= N.U64 and M.u64(paired['finished_ns']) <= begin <= end <= common_deadline,
                'NATIVE_STORAGE_COMMON_SWEEP_BOUND')
        require(lifecycle['before']['finished_ns'] <= absolute(str(begin))
                and lifecycle['after'] is not None and absolute(str(end)) <= lifecycle['after']['started_ns'],
                'NATIVE_STORAGE_LIFECYCLE_BOUND')
        if phase_name == 'before_driver':
            require(value['driver_started_ns'] is not None and end <= M.u64(value['driver_started_ns'])
                    and absolute(str(end)) <= driver['launch_started_ns'], 'NATIVE_STORAGE_BEFORE_DRIVER_BINDING')
            periodic = [row for row in cec['samples'] if row['phase'] == 'periodic']
            require(not periodic or M.u64(periodic[0]['started_ns']) >= end + C.PERIOD_NS,
                    'NATIVE_STORAGE_COMBINED_PERIODIC_CADENCE')
        else:
            finished = value['driver_finished_ns']
            require(finished is not None and begin >= M.u64(finished)
                    and absolute(str(begin)) >= driver['wait_finished_ns']
                    and end <= M.u64(finished) + C.FINAL_GRACE_NS
                    and (not replay or absolute(str(end)) <= min(replay)), 'NATIVE_STORAGE_AFTER_DRIVER_BINDING')
            common_deadline = min(common_deadline, M.u64(finished) + C.FINAL_GRACE_NS)
        raw = sequence(sweep['endpoints'], 4)
        require(len(raw) == 4, 'NATIVE_STORAGE_ENDPOINT_CENSUS')
        wrappers, projected, previous, skipped = [], [], absolute(str(begin)), False
        for index, (wrapper, member) in enumerate(zip(raw, safe_members)):
            if w07 is not None and 'terminal_generation' in wrapper:
                keys(wrapper, ('endpoint', 'unavailable_reason', 'terminal_generation'))
                require(index == 3 and phase_name == 'after_driver' and wrapper['endpoint'] is None
                        and wrapper['unavailable_reason'] == 'INTENTIONALLY_TERMINAL_WAIT4_REAPED',
                        'W07_NATIVE_STORAGE_TERMINAL_JOIN')
                terminal = S.validate_w07_terminal(wrapper['terminal_generation'], w07, 'engine', absolute(str(begin)))
                projected.append(None)
                wrappers.append({'endpoint': None, 'unavailable_reason': wrapper['unavailable_reason'],
                                 'terminal_generation': terminal})
                continue
            keys(wrapper, ('endpoint', 'unavailable_reason'))
            endpoint, why = wrapper['endpoint'], wrapper['unavailable_reason']
            if endpoint is None:
                require(type(why) is str and why in NATIVE_SKIP_REASONS, 'NATIVE_STORAGE_SKIP_REASON')
                if why != 'COLLECTION_BUDGET_EXHAUSTED':
                    require(failures and supervisor['status'] != 'PASS', 'NATIVE_STORAGE_SKIPPED_FAILURE_WITHOUT_FAILURE')
                else:
                    require(end + N.DEADLINE_NS > common_deadline, 'NATIVE_STORAGE_FALSE_BUDGET_SKIP')
                skipped = True
                projected.append(None); wrappers.append({'endpoint': None, 'unavailable_reason': why})
                continue
            require(why is None and not skipped, 'NATIVE_STORAGE_ENDPOINT_AFTER_SKIP')
            item = N.project_endpoint(endpoint, member['expected_context'], member['expected_process'], member['index_enabled'])
            require(item['observer_process'] == observer, 'NATIVE_STORAGE_REQUEST_OBSERVER_BINDING')
            require(item['request_id'] not in request_ids, 'NATIVE_STORAGE_DUPLICATE_REQUEST_ID')
            request_ids.add(item['request_id'])
            request_start, request_end = N.number(item['request_started_ns']), N.number(item['request_finished_ns'])
            require(previous <= request_start <= request_end <= absolute(str(end))
                    and N.number(item['request_deadline_ns']) <= absolute(str(common_deadline)),
                    'NATIVE_STORAGE_REQUEST_SWEEP_BOUND')
            previous = request_end
            engine = next(row for row in lifecycle['direct_children'] if row['role'] == 'engine' and row['validator_index'] == index
                          and (w07 is None or (str(row['pid']), str(row['start_ticks'])) == (owners[index]['pid'], owners[index]['start_ticks'])))
            require(engine['launch_observed_ns'] <= request_start and request_end <= engine['terminal_observed_ns'],
                    'NATIVE_STORAGE_REQUEST_ENGINE_LIFETIME')
            invalid = item['unavailable_reason'] in NATIVE_INVALID_REASONS or (
                item['response'] is not None and item['response']['outcome'] == 'REFUSED') or any(
                    item[name] is not None and item[name] != member['expected_process']
                    for name in ('process_before', 'process_after', 'peer_process'))
            require(not invalid or failures and supervisor['status'] != 'PASS', 'NATIVE_STORAGE_INVALID_EVIDENCE')
            projected.append(item); wrappers.append({'endpoint': item, 'unavailable_reason': None})
        safe.append({'phase': phase_name, 'started_ns': str(begin), 'finished_ns': str(end), 'endpoints': wrappers})
        endpoints[phase_name] = projected
    return {'schema': expected_schema, 'clock': observed_clock, 'scope': NATIVE_STORAGE_SCOPE,
        'members': safe_members, 'samples': safe, 'driver_started_ns': value['driver_started_ns'],
        'driver_finished_ns': value['driver_finished_ns'], 'failure_codes': failures}, native_compaction(safe_members, endpoints)


def diagnostic_history(metric_rounds, enabled):
    """Index distinct observations; keep source snapshots and explicit gaps.

    One range per contributing snapshot points into node_metric_samples,
    avoiding both event copies and per-event reference expansion. Sequence
    spaces are local to a member and DB-open epoch.
    """
    result = {'schema': 'cec-node-diagnostic-history-v2',
        'status': 'OBSERVATIONS_RECORDED' if enabled else 'NOT_RECORDED',
        'reason': None if enabled else 'HISTORICAL_SCHEMA_NODE_DIAGNOSTICS_NOT_RECORDED',
        'scope': 'Bounded same-node local sequence observations only; gaps, unobserved tails, cancelled work and losses remain unknown. Method success is not payment finality.',
        'streams': [], 'unavailable_samples': [], 'complete_recording_established': False}
    if not enabled:
        return result
    streams = {}
    for sample_index, sample in enumerate(metric_rounds):
        for row in sample['nodes']:
            member = row['validator_index']
            if row['metrics'] is None:
                result['unavailable_samples'].append({'sample_index': sample_index,
                    'validator_index': member, 'reason': row['metrics_unavailable_reason']})
                continue
            snapshot = row['metrics']['diagnostics']
            identity = (member, snapshot['db_open_epoch_hex'])
            if not snapshot['available']:
                result['unavailable_samples'].append({'sample_index': sample_index,
                    'validator_index': member, 'reason': 'LOCK_POISONED'})
                continue
            if identity not in streams:
                stream = {'validator_index': member, 'context': snapshot['context'],
                    'db_open_epoch_hex': identity[1], 'sample_count': 0,
                    'last_sequence': '0', 'observed_unique_event_count': 0,
                    'event_ranges': [], 'unobserved_sequence_ranges': [],
                    'lock_losses_max': '0', 'sequence_exhausted_observed': False}
                streams[identity] = (stream, {}, 0)
                result['streams'].append(stream)
            stream, seen, last_elapsed = streams[identity]
            previous, last = M.u64(stream['last_sequence']), M.u64(snapshot['last_sequence'])
            require(last >= previous and M.u64(snapshot['lock_losses']) >= M.u64(stream['lock_losses_max'])
                and (not stream['sequence_exhausted_observed'] or snapshot['sequence_exhausted']),
                'DIAGNOSTIC_SNAPSHOT_REGRESSION')
            events = snapshot['events']
            first = M.u64(events[0]['sequence']) if events else 1
            if first > previous + 1:
                stream['unobserved_sequence_ranges'].append({'first': str(previous + 1),
                    'last': str(first - 1), 'first_observed_sample_index': sample_index})
            first_new_event, new_count = None, 0
            for event_index, event in enumerate(events):
                seq, elapsed = M.u64(event['sequence']), M.u64(event['elapsed_ns'])
                if seq in seen:
                    require(event == seen[seq], 'DIAGNOSTIC_REPEATED_EVENT_CHANGED')
                    continue
                require(seq > previous and elapsed >= last_elapsed, 'DIAGNOSTIC_HISTORY_ORDER')
                last_elapsed = elapsed
                seen[seq] = event
                if first_new_event is None:
                    first_new_event = event_index
                new_count += 1
            if new_count:
                stream['event_ranges'].append({'sample_index': sample_index,
                    'first_event_index': first_new_event, 'event_count': new_count})
            stream.update(sample_count=stream['sample_count'] + 1, last_sequence=str(last),
                observed_unique_event_count=len(seen), lock_losses_max=snapshot['lock_losses'],
                sequence_exhausted_observed=stream['sequence_exhausted_observed'] or snapshot['sequence_exhausted'])
            streams[identity] = (stream, seen, last_elapsed)
    require(sum(item['observed_unique_event_count'] for item in result['streams'])
        <= C.MAX_SAMPLES * 4 * C.DIAGNOSTIC_CAPACITY, 'DIAGNOSTIC_HISTORY_BOUND')
    require(sum(len(item['event_ranges']) for item in result['streams']) <= C.MAX_SAMPLES * 4,
        'DIAGNOSTIC_REFERENCE_BOUND')
    return result


def resource_encoding(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def resource_projection(value, supervisor, manifest, *, storage_inputs, w07=None):
    version = value.get('schema')
    if w07 is not None:
        w07_context(w07, value['lifecycle_task_io'])
        require(version == 'cec-w07-resource-observations-v1', 'W07_RESOURCE_SCHEMA')
    common_clock_enabled = version == 'cec-concurrent-resource-observations-v8' or w07 is not None
    diagnostics_enabled = version in ('cec-concurrent-resource-observations-v7',
                                      'cec-concurrent-resource-observations-v8') or w07 is not None
    required = ('schema', 'run_id', 'scope', 'cgroup_io_mode', 'process_observations', 'node_metric_observations',
                'clock_ticks_per_second', 'storage_before', 'limitations', 'lifecycle_task_io', 'storage_observations',
                'native_storage_observations')
    if version in ('cec-concurrent-resource-observations-v6', 'cec-concurrent-resource-observations-v7',
                   'cec-concurrent-resource-observations-v8') or w07 is not None:
        extra = ('boot_id', 'time_namespace_inode', 'monotonic_origin_ns') if common_clock_enabled else ()
        keys(value, (*required, 'network_accounting', *extra))
        network_accounting = A.sanitize(value['network_accounting'],
            expected_operators=[row['operator_id'] for row in manifest['validators']])
        require(network_accounting['binding']['run_id'] == manifest['run_id']
                and network_accounting['binding']['mode'] == manifest['mode']
                and network_accounting['binding']['manifest_sha256'] == supervisor['manifest_sha256']
                and network_accounting['binding']['config_sha256'] == manifest['config_hash_hex']
                and network_accounting['binding']['profile_id_hex'] == manifest['profile_id_hex']
                and network_accounting['binding']['engine_genesis_sha256'] == manifest['engine_genesis_sha256'],
                'NETWORK_ACCOUNTING_EXPORT_CONTEXT')
        require(network_accounting['binding']['generated_public_sha256']
                    == digest_value(manifest['immutable_files_sha256']['generated-public.json'])
                and network_accounting['binding']['freeze_sha256'] == A.digest(supervisor['freezes']),
                'NETWORK_ACCOUNTING_EXPORT_ARTIFACT_BINDING')
    else:
        keys(value, required)
        require(version == 'cec-concurrent-resource-observations-v5', 'RESOURCE_CONTEXT')
        network_accounting = {'schema': 'cec-concurrent-network-accounting-unavailable-v1',
            'status': 'INCOMPLETE', 'failure_codes': ['HISTORICAL_SCHEMA_NETWORK_ACCOUNTING_NOT_RECORDED'],
            'whole_participant_veth': None, 'whole_validator_veth': None, 'client_veth': None,
            'interface_interval': None, 'physical_ethernet_or_wan_bytes': None,
            'unique_payload_bytes': None, 'traffic_delivery_complete': None}
    require(value['run_id'] == manifest['run_id']
        and value['cgroup_io_mode'] == supervisor['cgroup_io_mode'], 'RESOURCE_CONTEXT')
    lifecycle = lifecycle_projection(value['lifecycle_task_io'])
    require(value['lifecycle_task_io'] == supervisor['lifecycle_task_io'], 'ACCOUNTING_RESULT_RESOURCE_MISMATCH')
    require(supervisor['status'] != 'PASS' or lifecycle['complete'], 'SUCCESS_REQUIRES_COMPLETE_TASK_ACCOUNTING')
    scopes = task_io_scopes(lifecycle, supervisor, w07=w07)
    io_mode = value['cgroup_io_mode']
    io_before = io_declaration(supervisor['resource_contract_before']['cgroup_io'], io_mode)
    require(supervisor['resource_contract_before']['properties'].get('MemorySwapMax') == '0', 'RAM_ONLY_SERVICE_PROPERTY')
    swap_before = swap_projection(supervisor['resource_contract_before']['swap'])
    members = [item['operator_id'] for item in manifest['validators']]
    samples = []
    def proc(item, node=False):
        keys(item, ('pid', 'start_ticks', 'cpu_ticks', 'rss_bytes', 'lifetime_hwm_bytes', 'io', 'threads', 'state'),
            ('operator_id', 'kind', 'recorded_primary') if node else ())
        row = {key: integer(item[key], nullable=key in {'rss_bytes', 'lifetime_hwm_bytes'}) for key in
               ('pid', 'start_ticks', 'cpu_ticks', 'rss_bytes', 'lifetime_hwm_bytes', 'threads')}
        label(item['state'], set('RSDZTWtXxKWPIN'))
        row['state'] = item['state']
        if item['io'] is None:
            row['io'] = None
        else:
            keys(item['io'], H.IO_NAMES)
            row['io'] = {key: integer(item['io'][key]) for key in H.IO_NAMES}
        if node:
            require(item['operator_id'] in members, 'PROCESS_ROSTER')
            row.update(validator_index=members.index(item['operator_id']), kind=label(item['kind'], {'node', 'engine'}),
                recorded_primary=boolean(item['recorded_primary']))
        return row
    previous = 0
    for sample in sequence(value['process_observations'], 1008):
        keys(sample, ('elapsed_ns', 'nodes', 'driver_processes', 'supervisor_process', 'affinity_observations', 'cgroup_io',
                     'service_sample', 'sample_finished_elapsed_ns', 'swap',
                     *(('terminal_generations',) if w07 is not None else ())))
        begin, end = integer(sample['elapsed_ns']), integer(sample['sample_finished_elapsed_ns'])
        require(previous <= begin <= end, 'RESOURCE_SAMPLE_CLOCK'); previous = begin
        row = {'elapsed_ns': begin, 'sample_finished_elapsed_ns': end,
            'nodes': [proc(item, True) for item in sequence(sample['nodes'], 256)],
            'driver_processes': [proc(item) for item in sequence(sample['driver_processes'], 256)],
            'supervisor_process': proc(sample['supervisor_process']),
            'cgroup_io': io_declaration(sample['cgroup_io'], io_mode),
            'service_sample': service_sample(sample['service_sample'], io_unavailable=io_mode == 'unavailable'),
            'swap': swap_projection(sample['swap']),
            'affinity_observations': []}
        for item in sequence(sample['affinity_observations'], 256):
            keys(item, ('pid', 'start_ticks', 'threads'))
            threads = []
            for thread in sequence(item['threads'], 256):
                keys(thread, ('tid', 'allowed'))
                cpus = [integer(cpu, 31) for cpu in sequence(thread['allowed'], 12)]
                require(cpus and len(set(cpus)) == len(cpus), 'AFFINITY_CPUS')
                threads.append({'tid': integer(thread['tid']), 'allowed': cpus})
            row['affinity_observations'].append({'pid': integer(item['pid']), 'start_ticks': integer(item['start_ticks']), 'threads': threads})
        if w07 is not None:
            terminals = sequence(sample['terminal_generations'], 2)
            require(len(terminals) in (0, 2), 'W07_PROCESS_TERMINAL_CENSUS')
            absolute = checked_add(integer(value['monotonic_origin_ns']), begin)
            row['terminal_generations'] = [S.validate_w07_terminal(item, w07, item['kind'], absolute)
                                           for item in terminals]
            require(not terminals or {item['kind'] for item in terminals} == {'node', 'engine'},
                    'W07_PROCESS_TERMINAL_CENSUS')
        samples.append(row)
    storage_observations, compaction = storage_dataset(value['storage_observations'], value['node_metric_observations'],
        supervisor, lifecycle, samples, manifest, storage_inputs, w07=w07,
        resource_v8=version == 'cec-concurrent-resource-observations-v8')
    if network_accounting['interface_interval'] is not None:
        # The network uses absolute CLOCK_MONOTONIC readings; the validated
        # storage stream retains this supervisor's origin and driver markers.
        # Join them instead of accepting an internally consistent shifted
        # interval. No time-namespace identity is inferred from a boot UUID.
        origin = M.u64(storage_observations['clock']['origin_monotonic_ns'])
        expected_boundaries = {}
        for name in ('driver_started_ns', 'driver_finished_ns'):
            require(storage_observations[name] is not None, 'NETWORK_ACCOUNTING_DRIVER_CLOCK_BINDING')
            absolute = origin + M.u64(storage_observations[name])
            require(absolute <= M.U64_MAX, 'NETWORK_ACCOUNTING_DRIVER_CLOCK_BINDING')
            expected_boundaries[name] = absolute
        network_clock = network_accounting['interface_interval']['clock']
        require(network_accounting['collection_boundaries_ns'] == expected_boundaries
                and (network_clock is None or network_clock['boot_id']
                     == storage_observations['clock']['process']['boot_id']),
                'NETWORK_ACCOUNTING_DRIVER_CLOCK_BINDING')
    native_observations, native_activity = native_storage_dataset(value['native_storage_observations'], storage_observations,
        supervisor, lifecycle, samples, manifest, storage_inputs, w07=w07)
    expected_contexts = storage_contexts(manifest, storage_inputs['generated_public'])
    metrics, periodic_sequence, previous_periodic_finish = [], 0, None
    for sample in sequence(value['node_metric_observations'], 1008):
        periodic = common_clock_enabled and 'sequence' in sample
        keys(sample, ('elapsed_ns', 'nodes', 'sample_finished_elapsed_ns',
                      *(('sequence', 'scheduled_elapsed_ns') if periodic else ())))
        begin, finish = integer(sample['elapsed_ns']), integer(sample['sample_finished_elapsed_ns'])
        require(begin <= finish, 'METRIC_SAMPLE_CLOCK')
        if common_clock_enabled:
            require(('sequence' in sample) == ('scheduled_elapsed_ns' in sample), 'METRIC_PERIODIC_FIELDS')
            if periodic:
                periodic_sequence += 1
                scheduled = integer(sample['scheduled_elapsed_ns'])
                require(integer(sample['sequence']) == periodic_sequence and scheduled <= begin
                        and (previous_periodic_finish is None
                             or previous_periodic_finish <= U64_MAX - C.PERIOD_NS
                             and scheduled == previous_periodic_finish + C.PERIOD_NS),
                        'METRIC_PERIODIC_CADENCE')
                previous_periodic_finish = finish
        rows, seen = [], set()
        for item in sequence(sample['nodes'], 4):
            keys(item, ('operator_id', 'health', 'metrics', 'health_unavailable_reason', 'metrics_unavailable_reason'),
                 ('terminal_generation',) if w07 is not None else ())
            require(item['operator_id'] in members and item['operator_id'] not in seen, 'METRIC_ROSTER')
            seen.add(item['operator_id'])
            row = {'validator_index': members.index(item['operator_id']), 'health': None, 'metrics': None,
                'health_unavailable_reason': item['health_unavailable_reason'],
                'metrics_unavailable_reason': item['metrics_unavailable_reason']}
            if w07 is not None and 'terminal_generation' in item:
                require(item['operator_id'] == 'v003' and item['health'] is item['metrics'] is None
                        and item['health_unavailable_reason'] == item['metrics_unavailable_reason']
                        == 'INTENTIONALLY_TERMINAL_WAIT4_REAPED', 'W07_METRIC_TERMINAL_JOIN')
                row['terminal_generation'] = S.validate_w07_terminal(item['terminal_generation'], w07, 'node',
                    checked_add(integer(value['monotonic_origin_ns']), begin))
            if item['health'] is not None:
                health = item['health']
                keys(health, ('height', 'reserve_count', 'reserve_budget', 'durable_sequence', 'backlog',
                    'verification_active', 'verification_queued', 'ready', 'signing_halted', 'config_hash_hex', 'profile_id_hex'))
                require(health['config_hash_hex'] == manifest['config_hash_hex'] and health['profile_id_hex'] == manifest['profile_id_hex'], 'METRIC_CONTEXT')
                row['health'] = {key: integer(health[key]) for key in ('height', 'reserve_count', 'reserve_budget',
                    'durable_sequence', 'backlog', 'verification_active', 'verification_queued')}
                row['health'].update({key: boolean(health[key]) for key in ('ready', 'signing_halted')})
            if item['metrics'] is not None:
                metric = item['metrics']
                keys(metric, ('submitted', 'rejected', 'collector_completed', 'collector_unresolved', 'transport', 'storage',
                    *(('diagnostics',) if diagnostics_enabled else ())))
                keys(metric['transport'], ('logical_frame_bytes_sent', 'logical_frame_bytes_received', 'rejected'))
                row['metrics'] = {key: integer(metric[key]) for key in ('submitted', 'rejected', 'collector_completed', 'collector_unresolved')}
                row['metrics']['logical_frame_attempts'] = {key: integer(metric['transport'][key]) for key in
                    ('logical_frame_bytes_sent', 'logical_frame_bytes_received', 'rejected')}
                row['metrics']['storage'] = M.project_storage(metric['storage'], expected_contexts[row['validator_index']])
                if diagnostics_enabled:
                    row['metrics']['diagnostics'] = C.project_diagnostics(metric['diagnostics'], row['metrics']['storage'], M)
            rows.append(row)
        require(len(rows) == 4, 'METRIC_POPULATION')
        metric_row = {'elapsed_ns': sample['elapsed_ns'],
            'sample_finished_elapsed_ns': sample['sample_finished_elapsed_ns'], 'nodes': rows}
        if periodic:
            metric_row.update(sequence=sample['sequence'], scheduled_elapsed_ns=sample['scheduled_elapsed_ns'])
        metrics.append(metric_row)
    before = service_sample(supervisor['resource_contract_before']['sample'], io_unavailable=io_mode == 'unavailable')
    after = supervisor.get('dedicated_cgroup_after')
    after = None if after is None else service_sample({key: after[key] for key in
        ('cpu.stat', 'memory.current', 'memory.peak', 'memory.events', 'io.stat', 'pids.current')},
        nullable=True, io_unavailable=io_mode == 'unavailable')
    cpu = None
    if after is not None and after['cpu'] is not None and 'usage_usec' in before['cpu'] and 'usage_usec' in after['cpu']:
        require(after['cpu']['usage_usec'] >= before['cpu']['usage_usec'], 'CGROUP_CPU_REGRESSION')
        cpu = (after['cpu']['usage_usec'] - before['cpu']['usage_usec']) / 1e6
    endpoints = {}
    for sample in samples:
        process_rows = [('network', row) for row in sample['nodes']] + [('driver', row) for row in sample['driver_processes']] + [('supervisor', sample['supervisor_process'])]
        for group, row in process_rows:
            key = (row['pid'], row['start_ticks'])
            scope = {'group': group, 'kind': row.get('kind'), 'validator_index': row.get('validator_index')}
            observation = {'sample_started_ns': sample['elapsed_ns'], 'sample_finished_ns': sample['sample_finished_elapsed_ns'], 'counters': row['io']}
            if key not in endpoints:
                endpoints[key] = {'pid': row['pid'], 'start_ticks': row['start_ticks'], **scope,
                    'sample_count': 1, 'first': observation, 'last': observation, 'delta': None}
                if row['io'] is None:
                    endpoints[key]['unavailable_reason'] = 'OS_PROCESS_IO_PERMISSION_DENIED'
            else:
                endpoint = endpoints[key]
                require(all(endpoint[name] == item for name, item in scope.items()), 'PROCESS_SCOPE_CHANGED')
                if row['io'] is not None and endpoint['last']['counters'] is not None:
                    require(all(row['io'][name] >= endpoint['last']['counters'][name] for name in H.IO_NAMES), 'PROCESS_IO_REGRESSION')
                endpoint['last'] = observation; endpoint['sample_count'] += 1
                if row['io'] is None:
                    endpoint['unavailable_reason'] = 'OS_PROCESS_IO_PERMISSION_DENIED'
                endpoint['delta'] = (None if 'unavailable_reason' in endpoint else
                    {name: row['io'][name] - endpoint['first']['counters'][name] for name in H.IO_NAMES})
    diagnostic = diagnostic_history(metrics, diagnostics_enabled)
    if common_clock_enabled:
        diagnostic['complete_recording_established'] = (len(diagnostic['streams']) == 4
            and not diagnostic['unavailable_samples']
            and all(not stream['unobserved_sequence_ranges'] and stream['lock_losses_max'] == '0'
                    and not stream['sequence_exhausted_observed'] for stream in diagnostic['streams']))
    result = {'schema': ('cec-w07-sanitized-resources-v1' if w07 is not None else 'cec-concurrent-sanitized-resources-v8' if common_clock_enabled
                         else 'cec-concurrent-sanitized-resources-v7'),
        'node_diagnostic_history': diagnostic,
        'clock_ticks_per_second': integer(value['clock_ticks_per_second'], 1000000),
        'lifecycle_task_io': lifecycle,
        'task_io_scopes': scopes,
        'ram_only': {'property_memory_swap_max': '0', 'before': swap_before, 'after_stop': None,
            'after_stop_unavailable_reason': 'NOT_RECORDED_AFTER_STOP',
            'scope': 'Effective zero-swap service control before launch and at every retained process sample. Denied swap events are counts, not used bytes. No post-stop swap gauge is inferred.'},
        'cgroup_io': io_before, 'process_io_endpoint_deltas': list(endpoints.values()),
        'process_io_scope': 'Per observed PID/start identity between actual sampled endpoint brackets only; one sample has null delta. Missing startup/exit intervals and unobserved short-lived children prevent complete device or whole-network write attribution. No sum is represented as total network writes.',
        'process_samples': samples, 'node_metric_samples': metrics, 'whole_service_before': before, 'whole_service_after': after,
        'storage_observations': storage_observations,
        'native_storage_observations': native_observations,
        'network_accounting': network_accounting,
        'whole_service_cpu_seconds_delta': cpu, 'storage_before': H.storage(value['storage_before'], members),
        'storage_after_stop': H.storage(supervisor.get('storage_after_stop'), members),
        'scope': 'Separate supervisor origin; complete driver including setup/warmup. Whole-service and lifecycle task counters also include startup/replay/teardown. Lifecycle excludes initialization and final telemetry/export writes. File blocks, kernel task writes and device IO are not per-note physical writes.',
        'exact_simultaneous_peak_rss_bytes': None, 'physical_wire_bytes': None, 'compaction_activity': {
            'schema': 'cec-concurrent-compaction-activity-v2', 'cec_rocksdb': compaction, 'native_goleveldb': native_activity}}
    if common_clock_enabled:
        require(type(value['boot_id']) is str and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value['boot_id'])
                and type(value['time_namespace_inode']) is int and 1 <= value['time_namespace_inode'] <= U64_MAX,
                'RESOURCE_CLOCK_IDENTITY')
        result.update(clock_name='CLOCK_MONOTONIC', boot_id=value['boot_id'],
            time_namespace_inode=value['time_namespace_inode'],
            monotonic_origin_ns=integer(value['monotonic_origin_ns']))
        result['periodic_node_metric_sample_count'] = periodic_sequence
    return result


def checked_add(left, right, code_name='CLOCK_ARITHMETIC'):
    left, right = integer(left), integer(right)
    require(left <= U64_MAX - right, code_name)
    return left + right


def common_clock(trace, resources):
    bridge = clock_bridge(trace['clock_bridge'])
    require(resources.get('clock_name') == bridge['clock_name']
            and resources.get('boot_id') == bridge['boot_id']
            and resources.get('time_namespace_inode') == bridge['time_namespace_inode'],
            'COMMON_CLOCK_IDENTITY')
    origin = integer(resources.get('monotonic_origin_ns'))
    require(origin <= bridge['monotonic_before_ns'], 'COMMON_CLOCK_ORIGIN')
    low = bridge['monotonic_before_ns'] - bridge['rust_relative_marker_ns']
    high = bridge['monotonic_after_ns'] - bridge['rust_relative_marker_ns']
    return {'schema': 'cec-w05-common-clock-map-v1', 'clock_name': bridge['clock_name'],
        'boot_id': bridge['boot_id'], 'time_namespace_inode': bridge['time_namespace_inode'],
        'resource_origin_ns': origin, 'rust_origin_monotonic_ns': {'minimum': low, 'maximum': high},
        'bridge_bracket_width_ns': bridge['bracket_width_ns']}


def mapped_interval(clock, start, end):
    start, end = integer(start), integer(end)
    require(start <= end, 'COMMON_CLOCK_INTERVAL')
    low = clock['rust_origin_monotonic_ns']['minimum']
    high = clock['rust_origin_monotonic_ns']['maximum']
    return {'definite_start_ns': checked_add(high, start),
        'possible_start_ns': checked_add(low, start),
        'definite_end_ns': checked_add(low, end),
        'possible_end_ns': checked_add(high, end)}


def absolute_sample(clock, sample):
    begin = checked_add(clock['resource_origin_ns'], integer(sample['elapsed_ns']))
    finish = checked_add(clock['resource_origin_ns'], integer(sample['sample_finished_elapsed_ns']))
    require(begin <= finish, 'COMMON_CLOCK_SAMPLE')
    return begin, finish


def bracket_membership(clock, sample, start, end):
    begin, finish = absolute_sample(clock, sample)
    mapped = mapped_interval(clock, start, end)
    if begin >= mapped['definite_start_ns'] and finish <= mapped['definite_end_ns']:
        return 'INSIDE', begin, finish
    if finish < mapped['possible_start_ns'] or begin > mapped['possible_end_ns']:
        return 'OUTSIDE', begin, finish
    return 'AMBIGUOUS', begin, finish


def point_membership(clock, point, start, end):
    absolute = checked_add(clock['resource_origin_ns'], integer(point))
    mapped = mapped_interval(clock, start, end)
    if absolute >= mapped['definite_start_ns'] and absolute < mapped['definite_end_ns']:
        return 'INSIDE'
    if absolute < mapped['possible_start_ns'] or absolute >= mapped['possible_end_ns']:
        return 'OUTSIDE'
    return 'AMBIGUOUS'


def population_row(rows, getter, start, end):
    counts = {'missing_boundary': 0, 'before_interval': 0, 'at_or_after_interval': 0}
    selected = 0
    for row in rows:
        value = getter(row)
        if value is None:
            counts['missing_boundary'] += 1
        elif value < start:
            counts['before_interval'] += 1
        elif value >= end:
            counts['at_or_after_interval'] += 1
        else:
            selected += 1
    require(selected + sum(counts.values()) == len(rows), 'INTERVAL_POPULATION_PARTITION')
    return {'count': selected, 'rate': {'numerator': selected, 'denominator_ns': W05_OFFER_NS},
        'excluded': counts}


def interval_populations(trace):
    rows, start = trace['actions'], trace['arrival_start_ns']
    end, drain_end = checked_add(start, W05_OFFER_NS), checked_add(start, W05_DRAIN_END_NS)
    boundaries = {
        'scheduled': lambda row: row['scheduled_ns'],
        'offered': lambda row: row['offered_ns'],
        'initial_attempted': lambda row: row['http'].get('0', {}).get('started_ns'),
        'initial_admitted': lambda row: (row['http'].get('0', {}).get('finished_ns')
            if row['http'].get('0', {}).get('admitted') is True else None),
        'checkpointed': lambda row: row['marks'].get('checkpoint_inclusion_verified'),
        'spendable': lambda row: row['marks'].get('target_notes_spendable'),
    }
    populations = {name: population_row(rows, getter, start, end) for name, getter in boundaries.items()}
    admitted_excluded = {'initial_attempt_missing': 0, 'not_admitted': 0,
        'finish_missing': 0, 'before_interval': 0, 'at_or_after_interval': 0}
    admitted_count = 0
    for row in rows:
        item = row['http'].get('0')
        if item is None:
            admitted_excluded['initial_attempt_missing'] += 1
        elif not item['admitted']:
            admitted_excluded['not_admitted'] += 1
        elif item['finished_ns'] is None:
            admitted_excluded['finish_missing'] += 1
        elif item['finished_ns'] < start:
            admitted_excluded['before_interval'] += 1
        elif item['finished_ns'] >= end:
            admitted_excluded['at_or_after_interval'] += 1
        else:
            admitted_count += 1
    require(admitted_count + sum(admitted_excluded.values()) == len(rows), 'INTERVAL_POPULATION_PARTITION')
    populations['initial_admitted'] = {'count': admitted_count,
        'rate': {'numerator': admitted_count, 'denominator_ns': W05_OFFER_NS},
        'excluded': admitted_excluded}
    attempted = [row['http']['0'] for row in rows
        if '0' in row['http'] and start <= row['http']['0']['started_ns'] < end]
    response = dict.fromkeys(('admitted_in_interval', 'rejected_in_interval', 'completed_after_interval', 'censored'), 0)
    for item in attempted:
        finished = item['finished_ns']
        if finished is None:
            response['censored'] += 1
        elif finished >= end:
            response['completed_after_interval'] += 1
        elif item['admitted']:
            response['admitted_in_interval'] += 1
        else:
            response['rejected_in_interval'] += 1
    require(sum(response.values()) == len(attempted)
            and populations['initial_admitted']['count'] == response['admitted_in_interval'],
            'INITIAL_RESPONSE_PARTITION')
    retry = {}
    for attempt in ('1', '2'):
        values = [row['http'][attempt] for row in rows if attempt in row['http']]
        retry[attempt] = {
            'attempt_count': len(values),
            'started_in_offered_interval': sum(start <= item['started_ns'] < end for item in values),
            'started_in_drain_interval': sum(end <= item['started_ns'] <= drain_end for item in values),
            'finished_in_offered_interval': sum(item['finished_ns'] is not None
                and start <= item['finished_ns'] < end for item in values),
            'finished_in_drain_interval': sum(item['finished_ns'] is not None
                and end <= item['finished_ns'] <= drain_end for item in values),
            'censored': sum(item['finished_ns'] is None for item in values),
            'offered_denominator': None,
        }
    return {'schema': 'cec-w05-interval-populations-v1',
        'offered_interval': {'start_ns': start, 'end_ns': end, 'end_exclusive': True},
        'steady_interval': {'start_ns': checked_add(start, W05_STEADY_START_NS),
            'end_ns': checked_add(start, W05_STEADY_END_NS), 'end_exclusive': True},
        'drain_interval': {'start_ns': end, 'end_ns': drain_end, 'end_inclusive': True},
        'populations': populations,
        'initial_attempt_response_cohort': {'denominator': len(attempted), **response},
        'retry_attempts': retry,
        'eventual_action_cohort': {'count': len(rows),
            'outcomes': {name: sum(row['outcome'] == name for row in rows) for name in sorted(OUTCOMES)},
            'prepared': sum(row['prepared'] is not None for row in rows),
            'unprepared': sum(row['prepared'] is None for row in rows),
            'transaction_id_present': sum(row['tx_id_hex'] is not None for row in rows)},
        'scope': 'Warmup excluded. Exact integer fractions use the predeclared30-second offered denominator; excluded boundaries are never zero-filled.'}


def diagnostic_events(resources):
    seen, events = set(), []
    for sample in resources['node_metric_samples']:
        for node in sample['nodes']:
            metric = node['metrics']
            if metric is None or 'diagnostics' not in metric or not metric['diagnostics'].get('available'):
                continue
            snapshot = metric['diagnostics']
            for event in snapshot['events']:
                identity = (node['validator_index'], snapshot['db_open_epoch_hex'], event['sequence'])
                if identity not in seen:
                    seen.add(identity)
                    events.append((node['validator_index'], event))
    return events


def pressure_classification(trace, resources):
    origins = {'STORAGE_READ_PERMIT', 'VERIFICATION_PERMIT', 'PAYMENT_QUEUE'}
    initial, retries = {}, set()
    for row in trace['actions']:
        for attempt, item in row['http'].items():
            if item['code'] == 'BUSY' and item['admitted'] is False and row['tx_id_hex'] is not None:
                if attempt == '0':
                    initial[row['tx_id_hex']] = row['index']
                else:
                    retries.add(row['tx_id_hex'])
    matches, retry_matches = [], 0
    for validator, event in diagnostic_events(resources):
        attributed = (event['stage'] == 'ADMISSION' and event['outcome'] == 'ERROR'
            and event['code'] == 'BUSY' and event['origin'] in origins)
        if attributed and event['tx_id_hex'] in initial:
            matches.append({'action_index': initial[event['tx_id_hex']], 'validator_index': validator,
                'diagnostic_sequence': event['sequence'], 'origin': event['origin']})
        if attributed and event['tx_id_hex'] in retries:
            retry_matches += 1
    complete = resources['node_diagnostic_history']['complete_recording_established']
    status = ('ADMISSION_PRESSURE_OBSERVED' if matches else
              'ADMISSION_PRESSURE_NOT_OBSERVED' if complete else 'INDETERMINATE')
    attributed_actions = {item['action_index'] for item in matches}
    return {'schema': 'cec-w05-admission-pressure-v1', 'status': status,
        'initial_busy_count': len(initial), 'attributed_initial_busy_count': len(attributed_actions),
        'attributed_initial_busy_event_count': len(matches),
        'attributed_initial_busy': matches, 'retry_busy_count': len(retries),
        'attributed_retry_busy_event_count': retry_matches,
        'diagnostic_coverage_complete': complete,
        'scope': 'Only initial-attempt BUSY joined by transaction ID to a fixed-origin node ADMISSION/ERROR establishes instantaneous pressure. Retry pressure is separate.'}


def complete_health(sample):
    return len(sample['nodes']) == 4 and sorted(node['validator_index'] for node in sample['nodes']) == list(range(4)) \
        and all(node['health'] is not None for node in sample['nodes'])


def saturation_classification(trace, resources, manifest):
    start = trace['arrival_start_ns']
    steady_start, steady_end = checked_add(start, W05_STEADY_START_NS), checked_add(start, W05_STEADY_END_NS)
    clock = common_clock(trace, resources)
    bins = [(checked_add(start, offset), checked_add(start, offset + 5_000_000_000))
            for offset in range(W05_STEADY_START_NS, W05_STEADY_END_NS, 5_000_000_000)]
    bin_counts = [sum(begin <= row['http'].get('0', {}).get('started_ns', U64_MAX) < end
        for row in trace['actions']) for begin, end in bins]
    periodic, ambiguous, outside = [], 0, 0
    for sample in resources['node_metric_samples']:
        if 'sequence' not in sample:
            continue
        scheduled = point_membership(clock, sample['scheduled_elapsed_ns'], steady_start, steady_end)
        whole, begin, finish = bracket_membership(clock, sample, steady_start, steady_end)
        if scheduled == 'AMBIGUOUS' or whole == 'AMBIGUOUS':
            ambiguous += 1
        elif scheduled == 'INSIDE' and whole == 'INSIDE':
            periodic.append((sample, begin, finish))
        elif scheduled == 'INSIDE':
            ambiguous += 1
        else:
            outside += 1
    settings = manifest['resources']
    verification_workers = integer(settings['verification_workers'])
    max_pending = integer(settings['max_pending'])
    collector_workers = integer(settings['collector_workers'])
    evidence = None
    for validator in range(4):
        rows = []
        for sample, begin, finish in periodic:
            node = next((item for item in sample['nodes'] if item['validator_index'] == validator), None)
            saturated = node is not None and node['health'] is not None and (
                node['health']['verification_active'] == verification_workers
                and node['health']['verification_queued'] == max_pending
                or node['health']['backlog'] == max_pending + collector_workers)
            rows.append((sample['sequence'], begin, finish, saturated))
        for first, second, third in zip(rows, rows[1:], rows[2:]):
            if (second[0] == first[0] + 1 and third[0] == second[0] + 1
                    and first[3] and second[3] and third[3]
                    and third[1] >= checked_add(first[2], W05_SAMPLE_SPAN_NS)):
                evidence = {'validator_index': validator,
                    'periodic_sequences': [first[0], second[0], third[0]],
                    'first_sample_finished_monotonic_ns': first[2],
                    'third_sample_started_monotonic_ns': third[1]}
                break
        if evidence is not None:
            break
    census = trace['producer_recipient_census']
    durable = (len(trace['actions']) == W05_COUNT
        and census['assigned_indices'] == list(range(1, W05_COUNT + 1))
        and all(row['offered_ns'] is not None and row['enqueue_bracket'] is not None for row in trace['actions']))
    bins_complete = all(bin_counts)
    complete_negative = (durable and bins_complete and len(periodic) >= 3 and ambiguous == 0
        and all(complete_health(sample) for sample, _, _ in periodic))
    status = ('SUSTAINED_SATURATION_OBSERVED' if durable and bins_complete and evidence is not None else
              'SATURATION_NOT_OBSERVED' if complete_negative else 'INDETERMINATE')
    return {'schema': 'cec-w05-sampled-saturation-v1', 'status': status,
        'predeclared_threshold': {'consecutive_complete_samples': 3, 'minimum_span_ns': W05_SAMPLE_SPAN_NS},
        'durable_offer_dispositions_complete': durable, 'steady_bin_initial_attempt_counts': bin_counts,
        'steady_periodic_complete_sample_count': sum(complete_health(sample) for sample, _, _ in periodic),
        'steady_periodic_incomplete_sample_count': sum(not complete_health(sample) for sample, _, _ in periodic),
        'boundary_ambiguous_sample_count': ambiguous, 'outside_steady_sample_count': outside,
        'sustained_evidence': evidence, 'common_clock': clock,
        'scope': 'Three samples establish only the predeclared sampled criterion, not continuous saturation between brackets.'}


def drain_classification(trace, resources):
    start, end = checked_add(trace['arrival_start_ns'], W05_OFFER_NS), checked_add(trace['arrival_start_ns'], W05_DRAIN_END_NS)
    events = []
    for row in trace['actions']:
        if row['offered_ns'] is not None:
            events.append((row['offered_ns'], 1))
        bracket_value = row['enqueue_bracket']
        if bracket_value is not None and not bracket_value[2]:
            events.append((bracket_value[1], -1))
        elif row['dequeued_ns'] is not None:
            events.append((row['dequeued_ns'], -1))
    outstanding, dispatch_at = 0, None
    for at in sorted({value for value, _ in events}):
        outstanding += sum(change for value, change in events if value == at)
        require(outstanding >= 0, 'CLIENT_DISPATCH_CENSUS')
        if at >= start and outstanding == 0:
            dispatch_at = at
        elif at >= start and outstanding != 0:
            dispatch_at = None
    if dispatch_at is None and outstanding == 0 and events:
        dispatch_at = start
    dispatch_at = dispatch_at if dispatch_at is not None and dispatch_at <= end else None
    clock, quiet = common_clock(trace, resources), None
    complete = []
    for sample in resources['node_metric_samples']:
        if 'sequence' not in sample:
            continue
        member, begin, finish = bracket_membership(clock, sample, start, end)
        zero = complete_health(sample) and all(
            node['health'][name] == 0 for node in sample['nodes']
            for name in ('backlog', 'verification_active', 'verification_queued', 'reserve_count'))
        complete.append((sample['sequence'], member, begin, finish, zero))
    for first, second in zip(complete, complete[1:]):
        if (first[0] + 1 == second[0] and first[1] == second[1] == 'INSIDE'
                and first[4] and second[4]):
            low_origin, high_origin = (clock['rust_origin_monotonic_ns'][name] for name in ('minimum', 'maximum'))
            require(second[3] >= high_origin, 'COMMON_CLOCK_REVERSE')
            relative_min, relative_max = second[3] - high_origin, second[3] - low_origin
            require(start <= relative_min <= relative_max <= end, 'COMMON_CLOCK_REVERSE')
            quiet = {'second_periodic_sequence': second[0],
                'resource_sample_finished_monotonic_ns': second[3],
                'rust_relative_ns_bounds': {'minimum': relative_min, 'maximum': relative_max},
                'drain_duration_ns_bounds': {'minimum': relative_min - start,
                    'maximum': relative_max - start}}
            break
    submitted = [row for row in trace['actions'] if row['http']]
    checkpoints = [row['marks'].get('checkpoint_inclusion_verified') for row in submitted]
    checkpoint_at = max(checkpoints, default=start) if all(value is not None for value in checkpoints) else None
    if checkpoint_at is not None:
        checkpoint_at = max(start, checkpoint_at)
        checkpoint_at = checkpoint_at if checkpoint_at <= end else None
    spendable = [row['marks'].get('target_notes_spendable') for row in submitted]
    spendable_at = max(spendable, default=start) if all(value is not None for value in spendable) else None
    if spendable_at is not None:
        spendable_at = max(start, spendable_at)
        spendable_at = spendable_at if spendable_at <= end else None
    endpoint = lambda at: {'reached_ns': at, 'duration_ns': None if at is None else at - start,
        'censored': at is None}
    return {'schema': 'cec-w05-drain-endpoints-v1', 'interval': {'start_ns': start, 'end_ns': end},
        'client_dispatch_zero': endpoint(dispatch_at),
        'node_quiet_two_complete_samples': {'evidence': quiet, 'censored': quiet is None},
        'known_logical_submissions_checkpointed': endpoint(checkpoint_at),
        'known_logical_submissions_spendable': endpoint(spendable_at),
        'known_logical_submission_count': len(submitted),
        'scope': 'Three independent endpoints; null means unreached within the predeclared drain and is retained as censored.'}


def w07_limitations():
    values = list(LIMITATIONS)
    values[0] = 'Selected W07 validator-outage experiment: six independent measured payments, one excluded genuine warmup, 30-second arrivals and 120-second drain; no A5 or repeated-comparison verdict.'
    values[1] = 'PASS means complete authenticated evidence collection. Pending, censored and late outcomes remain distinct from successful payments.'
    values[5] = 'Nearest-rank transaction quantiles are descriptive; small-sample tails may be maxima. Observer turns are not independent payments.'
    values[7] = 'Existing ClockBridge brackets map the fixed arm-selected absolute interval. Release lag is retained; clock uncertainty narrows eligible edges instead of extending cutoff.'
    values[10] = 'Original v003 terminal endpoints remain null with exact stop/wait4 evidence. Surviving observed endpoints retain ordinary authentication. Missing coverage forbids a four-node compaction total; restart generations remain outside measured evidence.'
    values[-1] = 'Candidate preparation performs no secret scan. Existing same-run non-wallet and all declared wallet-derived scans remain separate requirements.'
    values.append('Whole-service and all-ten-generation lifecycle costs include post-measurement restart, replay and cleanup. Measured-only resource cost and sustained saturation are unmeasured and remain null.')
    values.append('The bounded issuer-census grace does not extend the fixed 150-second measured cutoff. Already-running genuine work may finish late and remains censored.')
    return values


def aggregate(trace, setup, resources, manifest, *, w07=None, readiness=False):
    if w07 is not None:
        w07_context(w07, resources['lifecycle_task_io'])
        require(experiment_version(trace) == 'cec-concurrent-load-trace-v3'
                and trace.get('w07_release') is not None, 'W07_SUMMARY_CONTEXT')
    if readiness:
        require(w07 is None and experiment_version(trace) == 'cec-concurrent-load-trace-v3'
                and trace['kind'] == 'consensus_only' and len(trace['actions']) == 2
                and trace['arrival_window_end_ns'] == checked_add(trace['arrival_start_ns'], NS)
                and trace['global_drain_deadline_ns'] == checked_add(trace['arrival_start_ns'], 121 * NS),
                'W05_READINESS_INTERVAL_CONTRACT')
    if not readiness and w07 is None and experiment_version(trace) == 'cec-concurrent-load-trace-v3':
        return aggregate_v3(trace, setup, resources, manifest)
    rows = trace['actions']; start = trace['arrival_start_ns']; end = min(trace['finished_ns'], trace['global_drain_deadline_ns'])
    limitations = w07_limitations() if w07 is not None else experiment_limitations(trace, readiness=readiness)
    require(end > start, 'MEASUREMENT_INTERVAL')
    def timely(row, mark):
        return mark in row['marks'] and row['marks'][mark] <= row['deadline_ns']
    submitted = [row for row in rows if row['http']]
    metrics = {name: [] for name in [*H.PRIMITIVES, *H.SUBMIT_FINISH, 'final_to_checkpoint', 'final_to_target_spendable']}
    due = []
    phase_metrics = {name: [] for name in PHASES}
    for row in rows:
        clock = row['commands'][0]['offsets_ns'] if row['commands'] else {}
        first = min((item['started_ns'] for item in row['http'].values()), default=None)
        pairs = {name: (clock.get(a), clock.get(b)) for name, (a, b) in H.PRIMITIVES.items()}
        pairs.update({name: (first, row['marks'].get(last)) for name, last in H.SUBMIT_FINISH.items()})
        pairs.update({name: (row['marks'].get('final_verified'), row['marks'].get(last)) for name, last in
            [('final_to_checkpoint', 'checkpoint_inclusion_verified'), ('final_to_target_spendable', 'target_notes_spendable')]})
        for name, (a, b) in pairs.items():
            # A checkpoint can already have been observed before a later CEC
            # receipt. Its lag is unavailable, not a clamped fabricated zero.
            if a is not None and b is not None and a <= b <= row['deadline_ns']:
                metrics[name].append(b - a)
        due += [turn['due_lag_ns'] for turn in row['observer_turns']]
        for item in row['phases']:
            if item['finished_ns'] <= row['deadline_ns']:
                phase_metrics[item['kind']].append(item['finished_ns'] - item['started_ns'])
    shared_phase_metrics = {name: [] for name in PHASES}
    for item in trace['role_phases']:
        if start <= item['started_ns'] <= item['finished_ns'] <= end:
            shared_phase_metrics[item['kind']].append(item['finished_ns'] - item['started_ns'])
    quantiles = {name: H.quantiles(values) for name, values in metrics.items()}
    count = lambda mark: sum(timely(row, mark) for row in rows)
    pending = sum(not timely(row, 'checkpoint_inclusion_verified') for row in submitted)
    final_inclusions = [row['marks']['checkpoint_inclusion_verified'] for row in submitted if timely(row, 'checkpoint_inclusion_verified')]
    counts = {'attempted': len(submitted), 'admitted': count('admission_reported'), 'reserved': count('rc_strictly_verified'),
        'final': count('final_verified'), 'receiver_verified': count('native_recipient_verified'),
        'checkpointed': count('checkpoint_inclusion_verified'), 'respendable': count('target_notes_spendable'),
        'rejected': sum(row['outcome'] == 'LOCAL_REJECTED' for row in rows),
        'stalled': sum(row['outcome'] == 'POLL_LIMIT' for row in rows), 'timed_out': sum(row['outcome'] == 'TIMED_OUT' for row in rows)}
    latencies = {'proof': 'native_proof', 'reservation': 'submit_to_rc', 'publication': 'submit_to_pc', 'checkpoint_lag': 'final_to_checkpoint'}
    result = {'schema_version': 'cec-benchmark-result-v0', 'status': 'PASS', 'run_id': manifest['run_id'], 'mode': manifest['mode'],
        'config_hash_hex': manifest['config_hash_hex'], 'code_commit': manifest.get('code_commit'), 'measurement_seconds': (end-start)/1e9,
        'counts': counts, 'latencies': {name: H.schema_latency(quantiles[source]) for name, source in latencies.items()},
        'resources': {'cpu_seconds': (None if w07 is not None else resources['whole_service_cpu_seconds_delta']), 'peak_rss_bytes': None,
            'wire_bytes': None, 'logical_retained_bytes': None, 'physical_storage_bytes': None},
        'limitations': limitations, 'evidence_paths': sorted((W07_PAYLOADS if w07 is not None else PAYLOADS) - {'benchmark-result.json'})}
    for name in ['receiver_verification', 'dependent_respend']:
        result['latencies'][name] = H.schema_latency(H.quantiles([]))
    observations = []
    for row in rows:
        if w07 is None or row['offered_ns'] is not None:
            observations.append((row['offered_ns'], 1))
        if w07 is not None and row['enqueue_bracket'] is not None and row['enqueue_bracket'][2] is False:
            observations.append((row['enqueue_bracket'][1], -1))
        elif row['dequeued_ns'] is not None:
            observations.append((row['dequeued_ns'], -1))
    backlog, series = 0, []
    for at in sorted({at for at, _ in observations}):
        backlog += sum(change for stamp, change in observations if stamp == at)
        require(backlog >= 0, 'CLIENT_BACKLOG_ORDER')
        series.append({'at_ns': at, 'offered_not_dequeued': backlog})
    companion = {'schema': ('cec-w07-experiment-summary-v1' if w07 is not None else 'cec-concurrent-calibration-summary-v1' if experiment_version(trace) == 'cec-concurrent-load-trace-v1'
                            else 'cec-concurrent-experiment-summary-v2'), 'status': 'PASS', 'kind': trace['kind'],
        **{key: manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'planned': len(rows), 'warmup': 1,
        'counts': counts, 'all_targets_completed': all(row['outcome'] == 'PASS' for row in rows),
        'submission_event_census_complete': True, 'outcomes': {name: sum(row['outcome'] == name for row in rows) for name in sorted(OUTCOMES)},
        'intervals': {'arrival_start_ns': start, 'scheduled_window_end_ns': trace['arrival_window_end_ns'],
            'scheduled_seconds': (trace['arrival_window_end_ns'] - start) / 1e9,
            'eligible_observation_end_ns': end, 'eligible_observation_seconds': (end-start)/1e9,
            'actual_first_http_ns': min((h['started_ns'] for row in rows for h in row['http'].values()), default=None),
            'actual_last_http_ns': max((h['started_ns'] for row in rows for h in row['http'].values()), default=None)},
        'arrivals': {'offered': len(rows), 'offered_within_scheduled_window': sum(row['offered_ns'] < trace['arrival_window_end_ns'] for row in rows
                if w07 is None or row['offered_ns'] is not None),
            'accepted_enqueues': sum(row['enqueue_bracket'][2] for row in rows if w07 is None or row['enqueue_bracket'] is not None), 'issuer_dequeued': sum(row['dequeued_ns'] is not None for row in rows),
            'logical_http_submissions': len(submitted), 'http_attempts': sum(len(row['http']) for row in rows),
            'exact_retries': sum(int(attempt) > 0 for row in rows for attempt in row['http']),
            'http_started_after_action_cutoff': sum(h['started_ns'] > row['deadline_ns'] for row in rows for h in row['http'].values()),
            'http_finished_after_action_cutoff': sum(h['finished_ns'] > row['deadline_ns'] for row in rows for h in row['http'].values()
                if h['finished_ns'] is not None),
            'actual_never_submitted': len(rows)-len(submitted), 'prepared_never_submitted': sum(row['prepared'] is not None and not row['http'] for row in rows)},
        'drain': {'selected_population': 'known logical submissions without timely verified inclusion; not all network work',
            'unresolved': pending, 'censored': pending != 0, 'empty_submitted_population': not submitted,
            'observed_ns': None if pending else max(0, max(final_inclusions, default=trace['arrival_window_end_ns']) - trace['arrival_window_end_ns'])},
        'finite_completion_rates_per_second': {key: counts[key]/((end-start)/1e9) for key in ('final', 'checkpointed', 'respendable')},
        'client_backlog_observations': series, 'latencies': quantiles,
        'observer_due_lag': H.quantiles(due), 'observer_phase_invocations': {name: H.quantiles(values) for name, values in phase_metrics.items()},
        'shared_phase_invocations': {name: H.quantiles(values) for name, values in shared_phase_metrics.items()},
        'warmup_scope': 'setup.json contains separate actual warmup clocks; excluded from every measured quantile/count above',
        'consensus_only_preparation_count': len(setup['consensus_only_preparation']),
        'storage_compaction_resource': 'resources.json#/compaction_activity',
        'sustained_throughput': None, 'limitations': limitations}
    if readiness or w07 is not None or experiment_version(trace) in ('cec-concurrent-load-trace-v2', 'cec-concurrent-load-trace-v4'):
        companion['census_closeout'] = {
            'issuer_wait_deadline_ns': trace['global_drain_deadline_ns'] + 120000000000,
            'actual_driver_finish_ns': trace['finished_ns'],
            'observed_after_eligible_end_ns': max(0, trace['finished_ns'] - trace['global_drain_deadline_ns']),
            'scope': 'Issuer handoff wait only; no extension to eligible action clocks. Whole-driver resources include closeout.'}
    if w07 is not None:
        companion['w07_release'] = trace['w07_release']
        companion['producer_recipient_census'] = trace['producer_recipient_census']
        companion['sampled_saturation'] = None
        companion['measured_resource_cost'] = None
        companion['client_backlog_scope'] = 'Offers without terminal queue rejection or issuer dequeue; includes retained late observations.'
    if experiment_version(trace) == 'cec-concurrent-load-trace-v4':
        companion['schema'] = 'cec-w08-experiment-summary-v1'
        companion['w08_context'] = trace['w08_context']
        companion['producer_recipient_census'] = trace['producer_recipient_census']
        companion['w08_process_closeout'] = trace['w08_process_closeout']
        companion['sampled_saturation'] = None
    if readiness:
        companion.update(schema='cec-w05-readiness-summary-v1', performance_population=False,
            workload_schema='cec-w05-readiness-workload-v1',
            workload_sha256=digest_value(manifest.get('workload_sha256')),
            producer_recipient_census=trace['producer_recipient_census'],
            finite_completion_rates_per_second=None, admission_throughput=None, sampled_saturation=None,
            warmup_scope='One genuine warmup and two genuine preparations; all readiness actions are excluded from the performance population.')
        companion['limitations'].append('Independent readiness pilot only; excluded from W05 performance and capacity populations.')
    return result, companion


def aggregate_v3(trace, setup, resources, manifest):
    rows, start = trace['actions'], trace['arrival_start_ns']
    end = min(trace['finished_ns'], trace['global_drain_deadline_ns'])
    require(len(rows) == W05_COUNT and trace['arrival_window_end_ns'] == checked_add(start, W05_OFFER_NS)
            and trace['global_drain_deadline_ns'] == checked_add(start, W05_DRAIN_END_NS)
            and end > start, 'W05_INTERVAL_CONTRACT')
    limitations = experiment_limitations(trace)
    def timely(row, mark):
        return mark in row['marks'] and row['marks'][mark] <= row['deadline_ns']
    submitted = [row for row in rows if row['http']]
    metrics = {name: [] for name in [*H.PRIMITIVES, *H.SUBMIT_FINISH,
        'final_to_checkpoint', 'final_to_target_spendable']}
    due, phase_metrics = [], {name: [] for name in PHASES}
    for row in rows:
        clocks = row['commands'][0]['offsets_ns'] if row['commands'] else {}
        first = min((item['started_ns'] for item in row['http'].values()), default=None)
        pairs = {name: (clocks.get(a), clocks.get(b)) for name, (a, b) in H.PRIMITIVES.items()}
        pairs.update({name: (first, row['marks'].get(last)) for name, last in H.SUBMIT_FINISH.items()})
        pairs.update({name: (row['marks'].get('final_verified'), row['marks'].get(last)) for name, last in
            [('final_to_checkpoint', 'checkpoint_inclusion_verified'),
             ('final_to_target_spendable', 'target_notes_spendable')]})
        for name, (begin, finish) in pairs.items():
            if begin is not None and finish is not None and begin <= finish <= row['deadline_ns']:
                metrics[name].append(finish - begin)
        due += [turn['due_lag_ns'] for turn in row['observer_turns']]
        for item in row['phases']:
            if item['finished_ns'] <= row['deadline_ns']:
                phase_metrics[item['kind']].append(item['finished_ns'] - item['started_ns'])
    shared_phase_metrics = {name: [] for name in PHASES}
    for item in trace['role_phases']:
        if start <= item['started_ns'] <= item['finished_ns'] <= end:
            shared_phase_metrics[item['kind']].append(item['finished_ns'] - item['started_ns'])
    quantiles = {name: H.quantiles(values) for name, values in metrics.items()}
    count = lambda mark: sum(timely(row, mark) for row in rows)
    counts = {'attempted': len(submitted), 'admitted': count('admission_reported'),
        'reserved': count('rc_strictly_verified'), 'final': count('final_verified'),
        'receiver_verified': count('native_recipient_verified'),
        'checkpointed': count('checkpoint_inclusion_verified'),
        'respendable': count('target_notes_spendable'),
        'rejected': sum(row['outcome'] == 'LOCAL_REJECTED' for row in rows),
        'stalled': sum(row['outcome'] == 'POLL_LIMIT' for row in rows),
        'timed_out': sum(row['outcome'] == 'TIMED_OUT' for row in rows)}
    latencies = {'proof': 'native_proof', 'reservation': 'submit_to_rc',
        'publication': 'submit_to_pc', 'checkpoint_lag': 'final_to_checkpoint'}
    result = {'schema_version': 'cec-benchmark-result-v0', 'status': 'PASS',
        'run_id': manifest['run_id'], 'mode': manifest['mode'],
        'config_hash_hex': manifest['config_hash_hex'], 'code_commit': manifest.get('code_commit'),
        'measurement_seconds': (end - start) / 1e9, 'counts': counts,
        'latencies': {name: H.schema_latency(quantiles[source]) for name, source in latencies.items()},
        'resources': {'cpu_seconds': resources['whole_service_cpu_seconds_delta'], 'peak_rss_bytes': None,
            'wire_bytes': None, 'logical_retained_bytes': None, 'physical_storage_bytes': None},
        'limitations': limitations, 'evidence_paths': sorted(PAYLOADS - {'benchmark-result.json'})}
    for name in ('receiver_verification', 'dependent_respend'):
        result['latencies'][name] = H.schema_latency(H.quantiles([]))
    observations = []
    for row in rows:
        if row['offered_ns'] is not None:
            observations.append((row['offered_ns'], 1))
        bracket_value = row['enqueue_bracket']
        if bracket_value is not None and not bracket_value[2]:
            observations.append((bracket_value[1], -1))
        elif row['dequeued_ns'] is not None:
            observations.append((row['dequeued_ns'], -1))
    backlog, series = 0, []
    for at in sorted({stamp for stamp, _ in observations}):
        backlog += sum(change for stamp, change in observations if stamp == at)
        require(backlog >= 0, 'CLIENT_BACKLOG_ORDER')
        series.append({'at_ns': at, 'offered_not_terminal_at_dispatch': backlog})
    populations = interval_populations(trace)
    pressure = pressure_classification(trace, resources)
    saturation = saturation_classification(trace, resources, manifest)
    drain = drain_classification(trace, resources)
    workload_sha256 = digest_value(manifest.get('workload_sha256'))
    companion = {'schema': 'cec-concurrent-experiment-summary-v3', 'status': 'PASS',
        'kind': trace['kind'], **{key: manifest[key] for key in
            ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'workload_sha256': workload_sha256,
        'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'planned': len(rows), 'warmup': 1,
        'counts': counts, 'all_targets_completed': all(row['outcome'] == 'PASS' for row in rows),
        'submission_event_census_complete': True,
        'producer_recipient_census': trace['producer_recipient_census'],
        'outcomes': {name: sum(row['outcome'] == name for row in rows) for name in sorted(OUTCOMES)},
        'intervals': {'arrival_start_ns': start, 'scheduled_window_end_ns': trace['arrival_window_end_ns'],
            'scheduled_seconds': W05_OFFER_NS / 1e9, 'eligible_observation_end_ns': end,
            'eligible_observation_seconds': (end - start) / 1e9,
            'actual_first_http_ns': min((item['started_ns'] for row in rows for item in row['http'].values()), default=None),
            'actual_last_http_ns': max((item['started_ns'] for row in rows for item in row['http'].values()), default=None)},
        'arrivals': {'offered': sum(row['offered_ns'] is not None for row in rows),
            'offered_within_scheduled_window': sum(row['offered_ns'] is not None
                and row['offered_ns'] < trace['arrival_window_end_ns'] for row in rows),
            'accepted_enqueues': sum(row['enqueue_bracket'] is not None and row['enqueue_bracket'][2] for row in rows),
            'issuer_dequeued': sum(row['dequeued_ns'] is not None for row in rows),
            'logical_http_submissions': len(submitted), 'http_attempts': sum(len(row['http']) for row in rows),
            'exact_retries': sum(int(attempt) > 0 for row in rows for attempt in row['http']),
            'http_started_after_action_cutoff': sum(item['started_ns'] > row['deadline_ns']
                for row in rows for item in row['http'].values()),
            'http_finished_after_action_cutoff': sum(item['finished_ns'] is not None
                and item['finished_ns'] > row['deadline_ns'] for row in rows for item in row['http'].values()),
            'http_incomplete': sum(item['finished_ns'] is None for row in rows for item in row['http'].values()),
            'actual_never_submitted': len(rows) - len(submitted),
            'prepared_never_submitted': sum(row['prepared'] is not None and not row['http'] for row in rows)},
        'interval_populations': populations, 'admission_pressure': pressure,
        'sampled_saturation': saturation, 'drain': drain,
        'admission_throughput': populations['populations']['initial_admitted']['rate'],
        'sustained_throughput': (populations['populations']['initial_admitted']['rate']
            if saturation['status'] == 'SUSTAINED_SATURATION_OBSERVED' else None),
        'client_backlog_observations': series, 'latencies': quantiles,
        'observer_due_lag': H.quantiles(due),
        'observer_phase_invocations': {name: H.quantiles(values) for name, values in phase_metrics.items()},
        'shared_phase_invocations': {name: H.quantiles(values) for name, values in shared_phase_metrics.items()},
        'warmup_scope': 'setup.json contains the separate actual warmup; excluded from every W05 interval population',
        'consensus_only_preparation_count': len(setup['consensus_only_preparation']),
        'storage_compaction_resource': 'resources.json#/compaction_activity',
        'census_closeout': {'issuer_wait_deadline_ns': checked_add(trace['global_drain_deadline_ns'], 120_000_000_000),
            'actual_driver_finish_ns': trace['finished_ns'],
            'observed_after_eligible_end_ns': max(0, trace['finished_ns'] - trace['global_drain_deadline_ns']),
            'scope': 'Issuer handoff wait only; no extension to eligible action clocks.'},
        'limitations': limitations}
    return result, companion


def report(result, companion):
    calibration = companion['schema'] == 'cec-concurrent-calibration-summary-v1'
    w05 = companion['schema'] == 'cec-concurrent-experiment-summary-v3'
    w07 = companion['schema'] == 'cec-w07-experiment-summary-v1'
    readiness = companion['schema'] == 'cec-w05-readiness-summary-v1'
    count = companion['planned']
    question = ('Excluded calibration of concurrent native observations during twelve finite five-second arrivals; no superiority or capacity target.'
        if calibration else 'Measure the predeclared W05 fixed-load admission probe with exact populations, sampled saturation and three drain endpoints.'
        if w05 else 'Execute the declared bounded independent arrivals with complete submission, rejection and drain accounting. A collected run alone does not establish capacity or a repeated mode comparison.')
    if w07:
        question = 'Measure the selected W07 allowed validator outage with authenticated original/restart generations and a fixed arm-selected cutoff.'
    if readiness:
        question = 'Exercise genuine proof preparation, distinct durable payments, stopped replay and exact collection with one warmup and two readiness actions. Excluded from the W05 performance population.'
    execution = ('One warmup precedes the Rust arrival origin. Each action has its own120s deadline.' if calibration else
        'One genuine warmup precedes ' + str(count) + ' measured arrivals over ' + str(companion['intervals']['scheduled_seconds'])
        + ' scheduled seconds. Each cutoff is the earlier of its scheduled arrival plus120 seconds and the declared drain stop.')
    if not calibration:
        execution += (' After cutoff, a bounded120-second issuer handoff wait retains late results from an already-running CLI. '
            'Those results remain censored; queued sends, retries and recipient checks do not begin after their cutoff. '
            'Whole-driver resource observations include this closeout.')
    if w07:
        execution += (' The driver remained held after genuine warmup/pregeneration until authenticated supervisor release. '
            'The arm-selected absolute cutoff is retained in w07.json; release lag is ' + str(companion['w07_release']['release_lag_ns'])
            + ' nanoseconds. Clock-bracket uncertainty narrows eligible edges. Restart is excluded from measured evidence.')
    privacy = ('both13-wallet scans' if calibration else 'the exact four W05 wallet-derived scan groups' if w05
               else 'all wallet-derived scan groups')
    interpretation = ('Finite calibration only.' if calibration else
        'Predeclared W05 fixed-load probe; sampled saturation and instantaneous attributed pressure remain distinct.'
        if w05 else 'Bounded independent-arrival experiment.')
    if w07:
        interpretation = ('Selected W07 collection only. Original v003 terminal endpoints remain null with exact wait4 evidence. '
            'All-ten-generation lifecycle totals include restart; measured-only cost and sustained saturation remain null.')
    if readiness:
        interpretation = 'Fresh independent readiness pilot; no performance or capacity sample.'
    return ('# CEC-v0 experiment report\n\nStatus: PASS (evidence collection only)\n\n'
        '## Identity and reproducibility\n\nRun `' + result['run_id'] + '`, mode `' + result['mode'] + '`, class `' + companion['kind'] + '`. '
        'Exact input/build/profile/source hashes are in identity.json. Workload values and paths remain private.\n\n'
        '## Question and hypothesis\n\n' + question + '\n\n'
        '## Execution\n\n' + execution + ' Raw four-role events, command offsets, delivery waits, censoring and separate supervisor resource clocks are retained.\n\n'
        '## Outcomes\n\nOriginal-schema counters and quantiles are in benchmark-result.json; raw populations, denominator definitions, pending/drain counts and observer lag are in companion.json and trace.json. '
        'resources.json records the complete exact-PID wait census, whole-execution kernel task I/O and disjoint node/engine branch rusage units. Unavailable zombie proc details are null with a fixed reason; these are not physical device writes. '
        'It also preserves authenticated CEC RocksDB sweeps and native GoLevelDB baseline/final endpoints, with separate recomputed compaction branches. Native engine/config/image/DB-open and returned-level coverage stay explicit; named counts are totaled only with all four members. These are individually bracketed whole-driver setup/warmup/drain observations excluding replay/shutdown; unavailable counters are never zero-filled and no unconditional native byte total is inferred. '
        'PASS does not imply every target completed. Small-sample p95/p99 are descriptive maxima.\n\n'
        '## Correctness and privacy checks\n\nThe frozen real driver performed monetary/certificate/target checks. Identity binds the exact successful four-node signed replay and stopped closeout. '
        'This projection performs no native verification. Private candidate: actual non-wallet and ' + privacy + ' remain separate requirements.\n\n'
        '## Interpretation\n\n' + interpretation + ' No steady-state throughput, formal comparison, physical network cost, per-note disk-write or A5 conclusion. '
        'Shared observation phases are not a matched recipient-verification primitive. All explicit limitations remain in the result and companion.\n\n'
        '## Artifacts\n\nThe exact' + str(12 if w07 else 11) + ' payload files are hashed in files-sha256.json. Sanitized journals retain every recorded role event; source-pinned fixed CLI codes and the last observed pre-terminal command stage are retained, while arbitrary diagnostic text is represented only by occurrence and a redaction classification. '
        'No wallet key, request, address, amount, memo, plaintext note or private witness is selected. Originals and earlier candidates remain unchanged.\n').encode('ascii')


def storage_input(path, maximum):
    """One capped opened-file read supplies both the JSON and its exact digest."""
    require(0 < integer(maximum, S.MAX_RESOURCE_JSON), 'STORAGE_INPUT_BOUND')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                    and info.st_mode & 0o077 == 0, 'STORAGE_INPUT_PRIVATE_REGULAR_FILE')
            require(info.st_size <= maximum, 'STORAGE_INPUT_BOUND')
            raw = stream.read(maximum + 1)
        require(len(raw) <= maximum, 'STORAGE_INPUT_BOUND')
    except OSError:
        raise Failure('STORAGE_INPUT_READ') from None
    return H.parse(raw), sha(raw)


def w07_wallet_scan_groups(roster, population):
    require(type(population) is int and population == 6 and type(roster) is list
            and len(roster) == 2 * (population + 1) and all(type(name) is str for name in roster)
            and len(set(roster)) == len(roster)
            and set(roster) == {f'{role}{i:02}' for role in ('s', 'r') for i in range(population + 1)},
            'W07_WALLET_SCAN_ROSTER')
    return [min(16, len(roster) - offset) for offset in range(0, len(roster), 16)]


def w07_event_projection(event):
    common = ('sequence', 'event', 'at_ns', 'run_id', 'mode')
    extras = {
        'STOP_INTENT': ('warmup', 'converged_heads', 'victim_operator', 'affected_processes'),
        'PROCESS_STOPPED': ('label', 'exit_code'),
        'MEASUREMENT_READY': ('start_ns', 'cutoff_ns', 'survivor_heads'),
        'MEASURED_EVIDENCE_CLOSED': ('cutoff_ns', 'census', 'terminal_resources'),
        'RESTART_INTENT': ('excluded_from_measurement',),
        'PROCESS_RESTARTED': ('label', 'excluded_from_measurement'),
        'RESTART_READY': ('converged_heads', 'excluded_from_measurement'),
    }
    name = label(event['event'], set(extras))
    keys(event, (*common, *extras[name]))
    public = {key: event[key] for key in common}
    integer(public['sequence'], 8); integer(public['at_ns'])
    for key in extras[name]:
        value = event[key]
        if key in ('warmup', 'census', 'terminal_resources'):
            keys(value, ('path', 'sha256'))
            public[key] = {'sha256': digest_value(value['sha256'])}
        elif key in ('converged_heads', 'survivor_heads'):
            expected = [f'v{index:03}' for index in range(3 if key == 'survivor_heads' else 4)]
            keys(value, expected)
            public[key] = {}
            for member in expected:
                keys(value[member], ('height', 'app_hash'))
                height = integer(value[member]['height'], 4096)
                require(height > 0, 'W07_EXPORTED_HEAD')
                public[key][member] = {'height': height, 'app_hash': digest_value(value[member]['app_hash'])}
            require(key != 'converged_heads' or len({(v['height'], v['app_hash']) for v in public[key].values()}) == 1,
                    'W07_EXPORTED_HEAD_CONVERGENCE')
        elif key in ('start_ns', 'cutoff_ns'):
            public[key] = integer(value)
        elif key == 'excluded_from_measurement':
            require(value is True, 'W07_EXPORTED_RESTART_MEASURED'); public[key] = True
        elif key == 'label':
            public[key] = label(value, {'v003-node', 'v003-engine'})
        elif key == 'exit_code':
            require(type(value) is int and value == 0, 'W07_EXPORTED_STOP_EXIT'); public[key] = value
        elif key == 'victim_operator':
            public[key] = label(value, {'v003'})
        else:
            require(value == ['engine', 'node'], 'W07_EXPORTED_VICTIM_SCOPE'); public[key] = list(value)
    return public


def w07_evidence_projection(directory, supervisor, trace, freezes, context, checked, hashes, input_paths):
    value = w07_context(context, supervisor['lifecycle_task_io'])
    join = checked['v3']['w07']
    def read(name, path, maximum=65536):
        data, digest = storage_input(path, maximum)
        hashes[name] = digest
        input_paths[name] = (path, maximum)
        return data, digest
    ready, ready_hash = read('w07_ready', directory / 'driver/warmup-terminal.json')
    release, release_hash = read('w07_release', directory / 'driver/w07-release.json')
    dispatch, dispatch_hash = read('w07_dispatch', directory / 'w07-dispatch.json')
    require(dispatch_hash == join['dispatch_sha256'], 'W07_EXPORT_DISPATCH_READBACK')
    require(ready_hash == join['ready_sha256'] and release_hash == join['release_sha256']
            and release == join['release'] == trace['w07_release'], 'W07_EXPORT_RELEASE_READBACK')
    require(ready['run_id'] == value['run_id'] and ready['mode'] == value['mode']
            and ready['run_manifest_sha256'] == supervisor['manifest_sha256']
            and ready['concurrent_plan_sha256'] == supervisor['plans']['wrapper_sha256']
            and ready['driver']['executable_sha256'] == freezes['driver_sha256'], 'W07_EXPORT_READY_BINDING')
    events = []
    references = {}
    closure = None
    for index, wrapped in enumerate(value['events']):
        event, digest = read('w07_event/' + str(index), directory / f'w07-fault-event-{index:02d}.json')
        require(event == wrapped['event'] and digest == wrapped['sha256'], 'W07_EXPORT_EVENT_READBACK')
        events.append({'event': w07_event_projection(event), 'sha256': digest})
        for name in ('warmup', 'census', 'terminal_resources'):
            if name in event:
                reference = event[name]
                path = S.canonical(directory / reference['path'], directory, True)
                artifact, observed = read('w07_reference/' + name, path, S.MAX_RESOURCE_JSON)
                require(observed == reference['sha256'], 'W07_EXPORT_REFERENCE_READBACK')
                references[name] = {'sha256': observed}
                if name == 'census':
                    require(artifact == S.validate_w07_closure(directory, checked, context),
                            'W07_EXPORT_CLOSURE_READBACK')
                    closure = {key: artifact[key] for key in ('schema', 'run_id', 'mode',
                        'measurement_cutoff_ns', 'trace_sha256', 'summary_sha256', 'resources_sha256')}
                    closure['validation_sha256'] = sha(encode(artifact['validation']))
                elif name == 'terminal_resources':
                    require(observed == checked['v3']['resources_sha256'], 'W07_EXPORT_CLOSURE_READBACK')
    require(closure is not None, 'W07_EXPORT_CLOSURE_READBACK')
    # Semantic admission/closure validation is supplied by the same shared
    # validator as the live coordinator; the following joins never authorize a
    # release solely from a field or artifact hash.
    return {'schema': 'cec-w07-offline-evidence-v1', 'run_id': value['run_id'], 'mode': value['mode'],
        'kind': trace['kind'], 'run_manifest_sha256': supervisor['manifest_sha256'],
        'workload_sha256': digest_value(supervisor['workload_sha256']),
        'plan_sha256': supervisor['plans']['wrapper_sha256'],
        'generation_projection_sha256': hashes['w07_generations'],
        'measurement_start_ns': value['measurement_start_ns'], 'measurement_cutoff_ns': value['measurement_cutoff_ns'],
        'generations': copy.deepcopy(value['generations']), 'events': events, 'references': references,
        'ready': ready, 'release': release, 'dispatch': dispatch, 'measured_closure': closure,
        'measured_resource_cost': None, 'native_qualification': None,
        'scope': 'Same shared source-pinned validator as live collection; original/restart generations and fixed absolute cutoff retained. Offline validation executes no native verifier.'}


def w08_runtime_projection(run, supervisor, trace, generated, history, hashes, input_paths):
    projection = supervisor.get('w08_runtime_contexts')
    keys(projection, ('schema', 'run_id', 'manifest_sha256', 'mode', 'kind', 'gate_context_sha256', 'contexts'))
    require(projection['schema'] == 'cec-w08-runtime-context-projection-v1'
            and projection['run_id'] == trace['run_id'] == run.manifest['run_id']
            and projection['manifest_sha256'] == trace['run_manifest_sha256'] == run.manifest_hash
            and projection['mode'] == trace['mode'] == run.manifest['mode']
            and projection['kind'] == trace['kind'] == supervisor['kind']
            and projection['gate_context_sha256'] == trace['w08_context']['node_context_sha256'], 'W08_RUNTIME_PROJECTION')
    roles = [f'v{i:03}' for i in range(4)]
    keys(projection['contexts'], roles)
    require([row['operator_id'] for row in run.manifest['validators']] == roles
            and [row['operator_id'] for row in generated['validators']] == roles
            and len(history) == 8 and supervisor['stopped']['status'] == 'STOPPED'
            and supervisor['stopped']['process_records'] == 8, 'W08_STOPPED_FOUR_ROLES')
    public = []
    for index, (operator, member) in enumerate(zip(run.manifest['validators'], generated['validators'], strict=True)):
        role = operator['operator_id']; row = projection['contexts'][role]
        keys(row, ('path', 'sha256', 'node_image_sha256', 'argv'))
        require(row['path'] == f'w08-runtime/{role}/context.json'
                and row['node_image_sha256'] == run.manifest['binaries']['node']['sha256']
                == supervisor['freezes']['binary_sha256']['node'], 'W08_SAME_QUALIFIED_NODE_IMAGE')
        path = S.canonical(run.path / row['path'], run.path, True)
        context, pin = storage_input(path, 16384)
        require(pin == digest_value(row['sha256']), 'W08_RUNTIME_CONTEXT_CHANGED')
        name = 'w08/runtime/' + role; hashes[name] = pin; input_paths[name] = (path, 16384)
        config = run.path / operator['node_config']
        common = {'run_directory': str(run.path), 'run_id': run.manifest['run_id'], 'manifest_sha256': run.manifest_hash,
            'node_config': str(config), 'node_config_sha256': run.manifest['immutable_files_sha256'][operator['node_config']],
            'node_image_sha256': row['node_image_sha256'], 'network_id_hex': run.manifest['network_id_hex'],
            'config_hash_hex': run.manifest['config_hash_hex'], 'profile_id_hex': run.manifest['profile_id_hex'],
            'engine_genesis_sha256_hex': run.manifest['engine_genesis_sha256'], 'transport_peer_id': member['libp2p_peer_id'],
            'kind': trace['kind'], 'mode': trace['mode'], 'operator_id': role, 'signer_index': index}
        gate_pin = projection['gate_context_sha256'] if trace['mode'] == 'cec' and index == 0 else None
        require(context == {'schema': 'cec-w08-test-runtime-context-v1', **common, 'gate_context_sha256': gate_pin}
                and type(context['signer_index']) is int and S.sha(config) == common['node_config_sha256'],
                'W08_RUNTIME_CONTEXT_BINDING')
        argv = [run.binary('node'), '--ignored', '--exact', S.W08_NODE_ENTRY, '--nocapture', '--test-threads=1']
        require(row['argv'] == argv, 'W08_FIXED_NODE_COMMAND')
        nodes = [r for r in history if r['operator'] == role and r['kind'] == 'node']
        engines = [r for r in history if r['operator'] == role and r['kind'] == 'engine']
        require(len(nodes) == len(engines) == 1 and nodes[0]['argv'] == argv
                and nodes[0]['executable'] == argv[0]
                and all(r.get('terminal') == 'EXIT_OBSERVED' and type(r.get('exit_code')) is int
                        for r in [*nodes, *engines]), 'W08_RETAINED_PROCESS_CLOSEOUT')
        if gate_pin is not None:
            gate_path = run.path / 'w08-node-gate/v000/context.json'
            gate, actual_pin = storage_input(gate_path, 16384)
            require(actual_pin == gate_pin and gate == {'schema': 'cec-w08-node-gate-context-v1', **common},
                    'W08_GATE_RUNTIME_JOIN')
            hashes['w08/gate'] = actual_pin; input_paths['w08/gate'] = (gate_path, 16384)
            ready = trace['w08_context']['node_ready']
            require(ready['pid'] == nodes[0]['pid'] and ready['process_start_ticks'] == int(nodes[0]['start_ticks']),
                    'W08_ACTUAL_GATE_NODE_PROCESS')
        public.append({'operator_id': role, 'context_sha256': pin, 'node_image_sha256': row['node_image_sha256'],
                       'gate_installed': gate_pin is not None, 'pid': nodes[0]['pid'],
                       'start_ticks': int(nodes[0]['start_ticks']), 'exit_code': nodes[0]['exit_code']})
    closed = S.w08_gate_closeout(run.path, projection['gate_context_sha256'])
    require(closed == supervisor.get('w08_node_closeout'), 'W08_STOPPED_GATE_CHANGED')
    event_rows = []
    for index, row in enumerate(closed['events']):
        path = run.path / row['path']; event, pin = storage_input(path, 65536)
        require(pin == row['sha256'], 'W08_STOPPED_EVENT_CHANGED')
        name = f'w08/event/{index:04}'; hashes[name] = pin; input_paths[name] = (path, 65536)
        event_rows.append(w08_observation({'kind': 'node', 'sha256': pin, 'event': event}))
    observed = [row for row in trace['w08_observations'] if row['kind'] == 'node']
    require(event_rows[:len(observed)] == [w08_observation(row) for row in observed], 'W08_FINAL_EVENT_PREFIX')
    returned = None
    if closed['node_return'] is not None:
        row = closed['node_return']; value = row['observation']; path = run.path / row['path']
        hashes['w08/node-return'] = row['sha256']; input_paths['w08/node-return'] = (path, 65536)
        returned = {'sha256': row['sha256'], 'closed_mono_ns': value['closed_mono_ns'],
            'runtime_error_recorded': value['runtime_code'] is not None, 'primary_error_recorded': value['primary_error'] is not None,
            'cleanup_scope': value['cleanup_scope']}
    return {'schema': 'cec-w08-stopped-runtime-projection-v1', 'roles': public, 'node_return': returned,
        'node_events_after_stop': event_rows, 'driver_observed_event_count': len(observed),
        'process_closure_authority': 'OWNED_PID_WAIT4_CENSUS', 'node_return_is_shutdown_proof': False}


def w08_qualification_projection(descriptor_sha256, freezes):
    """Project the same contract digest already validated against these freezes."""
    return {'descriptor_sha256': digest_value(descriptor_sha256),
        'node_image_sha256': digest_value(freezes['binary_sha256']['node']),
        'contract_sha256': S.w08_node_contract_sha256(freezes['source_sha256']),
        'test_entry': S.W08_NODE_ENTRY, 'same_image_all_four_roles_both_modes_required': True}


def frozen_contract(relative, freezes):
    path = ROOT / relative
    wanted = freezes.get('source_sha256', {}).get(relative)
    require(type(wanted) is str, 'FROZEN_COLLECTOR_CONTRACT_REQUIRED')
    raw = S.reviewed_source(path, wanted)
    spec = importlib.util.spec_from_file_location('cec_frozen_' + path.stem, path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    return value


def contract_call(function, *args, **kwargs):
    try:
        return function(*args, **kwargs)
    except Exception as error:
        if type(error) is not function.__globals__.get('Failure') and not isinstance(error, (ValueError, RuntimeError)):
            raise
        code = str(error)
        raise Failure(code if re.fullmatch(r'[A-Z0-9_]{1,96}', code) else 'FROZEN_COLLECTOR_CONTRACT_REFUSED') from None


OWNER_MEASURED_PLAN_SCHEMA = 'cec-namespace-owner-measured-preparation-plan-v1'
OWNER_BINDING_SCHEMAS = frozenset(('cec-owner-direct-measurement-operational-binding-v1',
    'cec-owner-direct-measurement-operational-binding-v2'))
OWNER_TYPED_SCHEMAS = {'W06': 'cec-a5-w06-owner-measured-authority-v1',
    'W09': 'cec-a5-w09-owner-measured-authority-v1'}


def owner_collector_context(run, directory, supervisor, freezes, inputs):
    """Join current operational authority without relabeling historical qualification."""
    benchmark_path = run.path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json'
    benchmark, benchmark_hash = inputs.read(benchmark_path)
    reference = keys(benchmark.get('measured_preparation_plan'), ('path', 'sha256'))
    preparation_path = S.canonical(Path(reference['path']), SUPPORT / 'evidence')
    plan, plan_hash = inputs.read(preparation_path)
    require(plan_hash == digest_value(reference['sha256'])
            and plan.get('schema') == OWNER_MEASURED_PLAN_SCHEMA, 'OWNER_COLLECTOR_PREPARATION_PIN')
    preparer = frozen_contract('scripts/cec-namespace-benchmark-prepare.py', freezes)
    try:
        preparer.plan_shape(plan)
        expected_schema = ('cec-ironwood-sequential-namespace-benchmark-v1' if plan['execution'] == 'sequential' else
            'cec-ironwood-w06-successor-namespace-benchmark-v1' if plan['case'] == 'W06' else
            'cec-ironwood-w09-successor-namespace-benchmark-v1' if plan['case'] == 'W09' else
            'cec-ironwood-w07-namespace-benchmark-v1' if plan['case'] == 'W07' else
            'cec-ironwood-w08-namespace-benchmark-v1' if plan['case'] == 'W08' else
            'cec-ironwood-namespace-benchmark-v1')
        require(benchmark.get('schema') == expected_schema
                and directory.parent == run.path / 'evidence', 'OWNER_COLLECTOR_BENCHMARK_SCHEMA')
        sources = freezes['source_sha256']
        require(plan['source_commit'] == benchmark.get('source_commit') == run.manifest['code_commit']
                and plan['run'] == str(run.path) and plan['run_id'] == benchmark.get('run_id') == run.manifest['run_id']
                and plan['manifest_sha256'] == benchmark.get('manifest_sha256') == run.manifest_hash
                and plan['kind'] == benchmark.get('kind') == supervisor['kind']
                and plan['mode'] == run.manifest['mode'] and plan['case'] == benchmark.get('workload_id')
                and plan['name'] == benchmark.get('name')
                and directory.name == plan['execution'] + '-' + plan['name']
                and plan['self_sha256'] == sources['scripts/cec-namespace-benchmark-prepare.py']
                and plan['controller_sha256'] == sources['scripts/ironwood-concurrent-namespace.py']
                and benchmark.get('purpose') == 'A5_MEASURED_POPULATION'
                and benchmark.get('performance_population') is True
                and run.manifest.get('dirty_tree') == [], 'OWNER_COLLECTOR_RUN_CONTEXT')
        refs, values = plan['references'], {}
        for label, ref in refs.items():
            source = S.canonical(Path(ref['path']), SUPPORT / 'evidence')
            document, pin = inputs.read(source, private=False, json_content=label != 'freeze_producer')
            require(pin == digest_value(ref['sha256']), 'OWNER_COLLECTOR_REFERENCE_CHANGED')
            values[label] = document
        binding_ref = refs['freeze_adoption']
        binding = preparer.owner_measurement_binding(binding_ref, sources, plan['source_commit'])
        require(binding.get('schema') in OWNER_BINDING_SCHEMAS
                and binding.get('state') == 'REVIEWED_OPERATIONAL_MEASUREMENT_ONLY'
                and binding.get('source_sha256') == sources and binding.get('source_commit') == plan['source_commit']
                and binding.get('requirements_promoted') == []
                and supervisor.get('owner_measurement_binding_reference') == binding_ref
                and supervisor.get('measurement_authority_scope') == 'OWNER_DIRECT_MEASUREMENT_ONLY'
                and supervisor.get('current_operational_tests') == binding['current_operational_tests']
                and supervisor.get('requirements_promoted') == [], 'OWNER_COLLECTOR_AUTHORITY_JOIN')
        route_ref = {key: binding['historical_route'][key] for key in ('path', 'sha256')}
        require(refs['freeze_route'] == route_ref
                and values['freeze_route']['source_sha256'] == binding['historical_source_sha256'],
                'OWNER_COLLECTOR_HISTORICAL_ROUTE')
        build, driver, network = (values[label] for label in ('build_freeze', 'driver_freeze', 'network_freeze'))
        require(build['source_commit'] == driver['git_head'] == plan['source_commit']
                and build['source_files'] == driver['source_sha256'] == network['source_sha256'] == sources
                and refs['driver_freeze']['sha256'] == freezes['driver_freeze_sha256']
                and refs['network_freeze']['sha256'] == freezes['network_freeze_sha256'],
                'OWNER_COLLECTOR_CURRENT_FREEZES')
        # The publication validator consumes documents. Their original bytes and
        # hashes above remain bound to placement by ExportInputs.
        publication_refs = {label: preparer.encoded(value) if label != 'freeze_producer' else value
                            for label, value in values.items()}
        preparer.validation_publication(plan, build, driver, network, publication_refs)
    except preparer.Refused as error:
        code = str(error)
        raise Failure(code if re.fullmatch(r'[A-Z][A-Z0-9_]{1,79}', code)
                      else 'OWNER_COLLECTOR_PREPARATION_REFUSED') from None
    campaign_ref = binding['parent_campaign']
    campaign_path = S.canonical(Path(campaign_ref['path']), SUPPORT / 'evidence')
    campaign, campaign_hash = inputs.read(campaign_path, private=False)
    require(campaign_hash == campaign_ref['sha256'], 'OWNER_COLLECTOR_CAMPAIGN_PIN')
    selected = [slot for slot in campaign['slots'] if slot['name'] == plan['name']]
    require(len(selected) == 1 and all(selected[0][key] == plan[field] for key, field in
            (('case', 'case'), ('run_directory', 'run'), ('mode', 'mode'), ('kind', 'kind'), ('execution', 'execution')))
            and selected[0]['performance_replacement_retries'] == 0, 'OWNER_COLLECTOR_FIXED_SLOT')
    for case in ('W06', 'W09'):
        if plan['case'] == case:
            label = case.lower() + '_authority'
            require(benchmark.get(label) == supervisor.get(label) == refs[label],
                    'OWNER_COLLECTOR_TYPED_REFERENCE')
    return preparer, plan, binding, values, benchmark, benchmark_hash, preparation_path, plan_hash


def owner_typed_collector_authority(case, authority, run, directory, supervisor, freezes, inputs, *, kind, purpose):
    context = owner_collector_context(run, directory, supervisor, freezes, inputs)
    _, plan, binding, values, _, _, _, _ = context
    label = kind.lower() + '_authority'
    require(kind in OWNER_TYPED_SCHEMAS and plan['case'] == kind
            and authority.get('schema') == OWNER_TYPED_SCHEMAS[kind]
            and authority == values[label]
            and authority.get('operational_measurement_binding') == plan['references']['freeze_adoption']
            and purpose == ('measured' if kind == 'W06' else 'A5_MEASURED_POPULATION'),
            'OWNER_COLLECTOR_TYPED_AUTHORITY')
    selected = {'input': {'build_freeze': plan['references']['build_freeze']}}
    if kind == 'W06':
        return contract_call(case.validate_owner_measured_authority, authority, selected, freezes, S, run,
                             binding_reference=plan['references']['freeze_adoption'])
    return contract_call(case.owner_measured_authority, authority, selected, freezes, S,
                         binding_reference=plan['references']['freeze_adoption'])


def attach_owner_measured_context(run, directory, supervisor, freezes, identity, inputs):
    context = owner_collector_context(run, directory, supervisor, freezes, inputs)
    _, plan, binding, values, benchmark, benchmark_hash, preparation_path, plan_hash = context
    case = plan['case']
    workload_path = S.canonical(Path(benchmark['workload']), ROOT / '.local', True)
    workload, workload_hash = inputs.read(workload_path)
    require(workload == values['workload']
            and workload_hash == benchmark['workload_sha256'] == supervisor['workload_sha256']
                == plan['references']['workload']['sha256'] == identity['workload_sha256']
            and identity['run_id'] == plan['run_id'] and identity['mode'] == plan['mode']
            and identity['kind'] == plan['kind'], 'OWNER_COLLECTOR_WORKLOAD_JOIN')
    planner = frozen_contract('scripts/cec-a5-campaign-plan.py', freezes)
    expected_workload, initializers, _ = planner.definitions()[case]
    initializer = values['initializer_plan']
    require(workload == expected_workload and initializer == initializers[run.manifest['mode']],
            'OWNER_COLLECTOR_FIXED_INPUTS')
    immutable = run.manifest['immutable_files_sha256']
    manifest, manifest_hash = inputs.read(run.path / 'manifest.json')
    request, request_hash = inputs.read(run.path / 'generation-request.json')
    generated, generated_hash = inputs.read(run.path / 'generated-public.json')
    names = [wallet['name'] for wallet in initializer['wallets']]
    require(manifest == run.manifest and manifest_hash == run.manifest_hash
            and request_hash == immutable['generation-request.json'] and request.get('plan') == initializer
            and generated_hash == immutable['generated-public.json'] and generated.get('wallet_names') == names
            and {name for name in immutable if name.startswith('wallet-configs/')} ==
                {f'wallet-configs/{name}.json' for name in names}, 'OWNER_COLLECTOR_IMMUTABLE_INITIALIZER')
    for name in names:
        relative = f'wallet-configs/{name}.json'
        config, pin = inputs.read(run.path / relative)
        require(pin == immutable[relative] and config.get('wallet_dir') == str(run.path / 'wallets' / name)
                and config.get('keyring_dir') == str(run.path / 'keyrings' / name),
                'OWNER_COLLECTOR_WALLET_CONFIG')
    prefix = case.lower() if case in ('W06', 'W09') else 'measured'
    proposed = {**identity, 'purpose': 'A5_MEASURED_POPULATION', 'performance_population': True,
        'source_commit': run.manifest['code_commit'], 'source_sha256': freezes['source_sha256'],
        'workload_id': case, 'workload_schema': workload['schema'],
        'measurement_authority_scope': 'OWNER_DIRECT_MEASUREMENT_ONLY',
        'current_operational_tests': binding['current_operational_tests'], 'requirements_promoted': [],
        'input_sha256': {**identity['input_sha256'], prefix + '_benchmark': benchmark_hash,
            prefix + '_workload': workload_hash, 'measured_preparation_plan': plan_hash,
            'owner_measurement_binding': plan['references']['freeze_adoption']['sha256'],
            'historical_qualification': binding['historical_qualification']['sha256'],
            'generated_public': generated_hash}}
    qualifier = frozen_contract('scripts/qualification/native-validation/export.py', freezes)
    try:
        qualifier.measured_identity_contract(proposed)
        groups = qualifier.public_wallet_groups(proposed, names,
            types.SimpleNamespace(w07_wallet_scan_groups=w07_wallet_scan_groups))
    except qualifier.Refused as error:
        code = str(error)
        raise Failure(code if re.fullmatch(r'[A-Z][A-Z0-9_]{1,79}', code)
                      else 'OWNER_COLLECTOR_IDENTITY_REFUSED') from None
    require([len(wallets) for _, wallets in groups] == identity['required_wallet_scan_groups'], 'MEASURED_GROUP_CENSUS')
    identity.update({key: value for key, value in proposed.items() if key != 'input_sha256'})
    identity['input_sha256'].update(proposed['input_sha256'])
    inputs.check()
    return preparation_path.parent / 'core-export'


def attach_measured_context(run, directory, supervisor, freezes, identity, inputs):
    """Authenticate the selected future plan before declaring a measured population."""
    path = run.path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json'
    if not path.exists():
        return None
    benchmark, benchmark_hash = inputs.read(path)
    fields = {'purpose', 'performance_population', 'source_commit', 'measured_preparation_plan'}
    if not fields.intersection(benchmark):
        return None
    require(fields <= set(benchmark) and benchmark['purpose'] == 'A5_MEASURED_POPULATION'
            and benchmark['performance_population'] is True
            and benchmark['source_commit'] == run.manifest['code_commit']
            and run.manifest.get('dirty_tree') == [], 'MEASURED_BENCHMARK_POPULATION')
    reference = keys(benchmark['measured_preparation_plan'], ('path', 'sha256'))
    preparation_path = S.canonical(Path(reference['path']), SUPPORT / 'evidence')
    plan, plan_hash = inputs.read(preparation_path)
    require(plan_hash == digest_value(reference['sha256']), 'MEASURED_PREPARATION_PIN')
    if plan.get('schema') == OWNER_MEASURED_PLAN_SCHEMA:
        return attach_owner_measured_context(run, directory, supervisor, freezes, identity, inputs)
    refs = plan.get('references', {})
    route_ref = keys(refs.get('freeze_route'), ('path', 'sha256'))
    route_path = S.canonical(Path(route_ref['path']), SUPPORT / 'evidence')
    route, route_hash = inputs.read(route_path, private=False)
    require(route_hash == route_ref['sha256'] and route['source_sha256'] == freezes['source_sha256']
            and route['source_commit'] == run.manifest['code_commit'], 'MEASURED_FULL_SOURCE_JOIN')
    workload_path = S.canonical(Path(benchmark['workload']), ROOT / '.local', True)
    workload, workload_hash = inputs.read(workload_path)
    case = benchmark.get('workload_id')
    require(case in ('W01', 'W02', 'W03-W04', 'W05', 'W06', 'W07', 'W08', 'W09')
            and workload_hash == benchmark['workload_sha256'] == supervisor['workload_sha256'], 'MEASURED_WORKLOAD_PIN')
    prefix = case.lower() if case in ('W06', 'W09') else 'measured'
    proposed = {**identity, 'purpose': 'A5_MEASURED_POPULATION', 'performance_population': True,
        'source_commit': run.manifest['code_commit'], 'source_sha256': freezes['source_sha256'],
        'workload_id': case, 'workload_schema': workload['schema'],
        'input_sha256': {**identity['input_sha256'], prefix + '_benchmark': benchmark_hash,
            prefix + '_workload': workload_hash, 'measured_preparation_plan': plan_hash,
            'generated_public': run.manifest['immutable_files_sha256']['generated-public.json']}}
    qualifier = frozen_contract('scripts/qualification/native-validation/export.py', freezes)
    qualifier.SUPPORT_EVIDENCE = SUPPORT / 'evidence'
    try:
        groups = qualifier.measured_scan_inputs(run.path, directory, supervisor, proposed,
            run.manifest_hash, route,
            (Path(refs['driver_freeze']['path']), freezes['driver_freeze_sha256']),
            (Path(refs['network_freeze']['path']), freezes['network_freeze_sha256']),
            types.SimpleNamespace(w07_wallet_scan_groups=w07_wallet_scan_groups), preparation_path.parent / 'core-export')
    except qualifier.Refused as error:
        raise Failure(str(error)) from error
    require([len(names) for _, names in groups] == identity['required_wallet_scan_groups'], 'MEASURED_GROUP_CENSUS')
    # Bind all files consumed by the side-effect-free qualifier to placement readback.
    tracked = [('manifest.json', run.manifest_hash),
               *[(name, run.manifest['immutable_files_sha256'][name]) for name in
                 ('generation-request.json', 'generated-public.json')],
               *[(name, digest) for name, digest in run.manifest['immutable_files_sha256'].items()
                 if name.startswith('wallet-configs/')]]
    for name, expected in tracked:
        require(inputs.read(run.path / name)[1] == expected, 'MEASURED_IMMUTABLE_INPUT_CHANGED')
    for label in ('workload', 'initializer_plan', 'freeze_adoption', 'driver_freeze', 'network_freeze'):
        ref = keys(refs[label], ('path', 'sha256'))
        source = S.canonical(Path(ref['path']), SUPPORT / 'evidence')
        require(inputs.read(source, private=False)[1] == ref['sha256'], 'MEASURED_PUBLIC_INPUT_CHANGED')
        if label == 'freeze_adoption':
            adoption = S.read_json(source)
            review_ref = keys(adoption['independent_artifact_review'], ('path', 'sha256'))
            review_path = S.canonical(Path(review_ref['path']), SUPPORT / 'evidence')
            require(inputs.read(review_path, private=False)[1] == review_ref['sha256'], 'MEASURED_REVIEW_CHANGED')
    identity.update({name: proposed[name] for name in ('purpose', 'performance_population',
        'source_commit', 'source_sha256', 'workload_id', 'workload_schema')})
    identity['input_sha256'].update(proposed['input_sha256'])
    inputs.check()
    return preparation_path.parent / 'core-export'


def w06_readback(run, directory, supervisor, freezes, hashes, inputs):
    case = frozen_contract('crates/cec-lab/tests/a5_malformed_native.py', freezes)
    native, hashes['w06_result'] = inputs.read(directory / 'w06-result.json')
    population_scope = supervisor.get('w06_purpose')
    require(population_scope in (case.SCOPE, case.MEASURED_SCOPE), 'W06_TYPED_PURPOSE')
    purpose = 'measured' if population_scope == case.MEASURED_SCOPE else 'readiness'
    require(native.get('purpose') == population_scope, 'W06_TYPED_PURPOSE_JOIN')
    contract_call(case.validate_result, native, purpose=purpose)
    require(native == supervisor['driver'] and native['run_id'] == run.manifest['run_id']
            and native['manifest_sha256'] == run.manifest_hash and native['mode'] == run.manifest['mode']
            and native['kind'] == supervisor['kind']
            and native['replay'] == {'status': supervisor['verified_replay']['verified']['status'],
                'height': supervisor['verified_replay']['height']}, 'W06_TYPED_RESULT_JOIN')
    ref = keys(supervisor.get('w06_authority'), ('path', 'sha256'))
    authority_path = S.canonical(Path(ref['path']), SUPPORT / 'evidence')
    authority, hashes['w06_authority'] = inputs.read(authority_path, private=False)
    require(hashes['w06_authority'] == ref['sha256'] and authority['source_sha256'] == freezes['source_sha256']
            and authority['source_commit'] == run.manifest['code_commit'], 'W06_AUTHORITY_SOURCE_JOIN')
    if authority.get('schema') == OWNER_TYPED_SCHEMAS['W06']:
        owner_typed_collector_authority(case, authority, run, directory, supervisor, freezes, inputs,
                                        kind='W06', purpose=purpose)
    else:
        contract_call(case.validate_authority, authority, {'input': {'build_freeze': authority['build_freeze']}}, freezes, S, run, purpose=purpose)
    helper_plan, hashes['w06_helper_plan'] = inputs.read(directory / 'private/w06/pressure-plan.json')
    helper, hashes['w06_helper_report'] = inputs.read(directory / 'private/w06/pressure-result.json')
    proof, hashes['w06_proof_report'] = inputs.read(directory / 'private/w06/malformed-proof.json')
    payment, hashes['w06_malformed_payment'] = inputs.read(directory / 'private/w06/malformed-payment.bin', json_content=False)
    generated, generated_hash = inputs.read(run.path / 'generated-public.json')
    require(generated_hash == run.manifest['immutable_files_sha256']['generated-public.json'], 'W06_GENERATED_CONTEXT')
    require(native['malformed']['helper_report_sha256'] == hashes['w06_helper_report']
            and native['source']['helper_plan_sha256'] == hashes['w06_helper_plan']
            and native['source']['proof_report_sha256'] == hashes['w06_proof_report']
            and proof['payment_sha256'] == hashes['w06_malformed_payment']
            and native['source']['honest_plan_sha256'] == supervisor['plans']['wrapper_sha256']
            == S.sha(directory / 'private/concurrent-plan.json')
            and native['source']['authority_sha256'] == sha(case.encoded(authority))
            and native['honest']['driver_trace_sha256'] == S.sha(directory / 'driver/trace.json'), 'W06_NATIVE_PRIVATE_PINS')
    require(helper_plan.get('schema') == (case.MEASURED_PLAN if purpose == 'measured' else case.PLAN)
            and helper_plan.get('run_id') == run.manifest['run_id']
            and proof == {'schema': 'cec-a4-malformed-proof-v1', 'status': 'PASS', 'classification': 'INVALID_PROOF',
                'payment_bytes': len(payment), 'payment_sha256': hashes['w06_malformed_payment'],
                **{name: generated[name] for name in ('network_id_hex', 'config_hash_hex', 'profile_id_hex')},
                'accepted_root_hex': generated['genesis_root_hex'], 'fee_atomic': 1, 'private_material_persisted': False}
            and helper_plan.get('invalid_proof') == {'path': str(directory / 'private/w06/malformed-payment.bin'),
                'sha256': hashes['w06_malformed_payment'], 'accepted_root_hex': generated['genesis_root_hex'],
                'fee_atomic': 1, 'attempts': 160 if purpose == 'measured' else 16, 'max_inflight': 4}, 'W06_PRIVATE_INPUT_TYPES')
    contract_call(case.validate_helper_report, helper, mode=run.manifest['mode'], purpose=purpose,
        plan_sha256=hashes['w06_helper_plan'], run_id=run.manifest['run_id'])
    raw_trace, hashes['w06_honest_trace'] = inputs.read(directory / 'driver/trace.json')
    ready, hashes['w06_ready'] = inputs.read(directory / 'driver/warmup-terminal.json')
    release, hashes['w06_release'] = inputs.read(directory / 'driver/w06-release.json')
    process, _ = inputs.read(directory / 'process.json')
    setup_raw, setup_hash = inputs.read(directory / 'driver/setup/trace.json')
    require(ready.get('schema') == 'cec-w06-driver-ready-v1' and ready.get('state') == 'HELD'
            and ready.get('run_id') == run.manifest['run_id'] and ready.get('run_manifest_sha256') == run.manifest_hash
            and ready.get('concurrent_plan_sha256') == supervisor['plans']['wrapper_sha256']
            and ready.get('kind') == supervisor['kind'] and ready.get('mode') == run.manifest['mode']
            and ready.get('warmup_outcome') == 'PASS' and ready.get('measured_admissions') == 0
            and ready.get('prepared_count') == (len(raw_trace['actions']) if supervisor['kind'] == 'consensus_only' else 0)
            and ready.get('setup_trace_sha256') == setup_hash
            and release == raw_trace['w06_release'] and release['ready_sha256'] == hashes['w06_ready']
            and ready.get('clock_bridge') == raw_trace['clock_bridge']
            and ready.get('driver', {}).get('pid') == process['pid']
            and ready['driver'].get('start_ticks') == process['start_ticks']
            and ready['driver'].get('executable_sha256') == freezes['driver_sha256'], 'W06_READY_RETAINED_DRIVER_JOIN')
    completed = sum(row['outcome'] == 'PASS' for row in raw_trace['actions'])
    not_dispatched = sum(not row['http'] for row in raw_trace['actions'])
    unresolved = len(raw_trace['actions']) - completed - not_dispatched
    require(unresolved >= 0 and native['honest']['driver_trace_sha256'] == hashes['w06_honest_trace']
            and ((native['honest'].get('completed_actions'), native['honest'].get('submitted_unresolved_actions'),
                 native['honest'].get('not_dispatched_actions')) == (completed, unresolved, not_dispatched)
                if purpose == 'measured' else completed == 2 and unresolved == not_dispatched == 0),
            'W06_HONEST_ACTUAL_CENSUS')
    contract_call(case.validate_honest_driver_result, supervisor['honest_driver'],
        measured_actions=len(raw_trace['actions']), completed_actions=completed,
        setup_sha256=setup_hash,
        ready_sha256=raw_trace['w06_release']['ready_sha256'], trace_sha256=hashes['w06_honest_trace'])
    timing = native['timing']
    last_offer = timing['pressure_marker_lower_ns'] + max(row['sender_offer_elapsed_ns'] for row in helper['outcomes'])
    bracket_owner = types.SimpleNamespace(measured=purpose == 'measured', honest_count=len(raw_trace['actions']),
        marker_observed_ns=timing['pressure_marker_observed_ns'])
    brackets = contract_call(case.W06DriverExecution._submit_brackets, bracket_owner, raw_trace, last_offer)
    require(timing['pressure_last_offer_lower_ns'] == last_offer
            and timing['honest_submit_started_brackets'] == brackets, 'W06_PRESSURE_ACTUAL_TRACE_JOIN')
    benchmark, hashes['w06_benchmark'] = inputs.read(run.path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json')
    require(benchmark.get('schema') == 'cec-ironwood-w06-successor-namespace-benchmark-v1'
            and benchmark.get('workload_id') == 'W06' and benchmark.get('run_id') == run.manifest['run_id']
            and benchmark.get('manifest_sha256') == run.manifest_hash
            and benchmark.get('name') == directory.name.removeprefix('concurrent-')
            and benchmark.get('kind') == supervisor['kind']
            and benchmark.get('w06_authority') == supervisor['w06_authority']
            and benchmark.get('workload_sha256') == supervisor['workload_sha256'], 'W06_RETAINED_BENCHMARK_JOIN')
    workload, hashes['w06_workload'] = inputs.read(S.canonical(Path(benchmark['workload']), ROOT / '.local', True))
    contract_call(case.workload, workload, allow_measured=purpose == 'measured')
    require(hashes['w06_workload'] == supervisor['workload_sha256'], 'W06_RETAINED_WORKLOAD_JOIN')
    inputs.check()
    return native


def w06_aggregate(trace, setup, resources, manifest, native):
    rows = trace['actions']
    end = min(trace['finished_ns'], trace['global_drain_deadline_ns'])
    start = trace['arrival_start_ns']
    require(end > start and trace['arrival_window_end_ns'] > start, 'W06_ACTUAL_INTERVAL')
    count = lambda mark: sum(row['marks'].get(mark, row['deadline_ns'] + 1) <= row['deadline_ns'] for row in rows)
    counts = {'attempted': sum(bool(row['http']) for row in rows), 'admitted': count('admission_reported'),
        'reserved': count('rc_strictly_verified'), 'final': count('final_verified'),
        'receiver_verified': count('native_recipient_verified'), 'checkpointed': count('checkpoint_inclusion_verified'),
        'respendable': count('target_notes_spendable'), 'rejected': sum(row['outcome'] == 'LOCAL_REJECTED' for row in rows),
        'stalled': sum(row['outcome'] == 'POLL_LIMIT' for row in rows), 'timed_out': sum(row['outcome'] == 'TIMED_OUT' for row in rows)}
    limitations = experiment_limitations(trace, readiness=True) + [
        'W06 honest and malformed populations are separate. Periodic and storage samples stop at honest-driver terminal; a later helper tail is unsampled. Lifecycle, whole-service kernel counters and network accounting retain their separate recorded scopes. No capacity or saturation inference.',
        'Latency aggregates remain null; actual per-action timing values and censored nulls are retained in the trace and journals.']
    result = {'schema_version': 'cec-benchmark-result-v0', 'status': 'PASS',
        'run_id': manifest['run_id'], 'mode': manifest['mode'], 'config_hash_hex': manifest['config_hash_hex'],
        'code_commit': manifest.get('code_commit'), 'measurement_seconds': (end - start) / NS, 'counts': counts,
        'latencies': {name: H.schema_latency(H.quantiles([])) for name in ('proof', 'reservation', 'publication',
            'receiver_verification', 'checkpoint_lag', 'dependent_respend')},
        'resources': {'cpu_seconds': resources['whole_service_cpu_seconds_delta'], 'peak_rss_bytes': None,
            'wire_bytes': None, 'logical_retained_bytes': None, 'physical_storage_bytes': None},
        'limitations': limitations, 'evidence_paths': sorted(W06_PAYLOADS - {'benchmark-result.json'})}
    companion = {'schema': 'cec-a5-w06-measured-summary-v1' if native['purpose'] == 'A5_MEASURED_POPULATION' else 'cec-a5-w06-readiness-summary-v1',
        'status': 'PASS', 'purpose': native['purpose'], 'performance_population': native['purpose'] == 'A5_MEASURED_POPULATION',
        'run_id': manifest['run_id'], 'mode': manifest['mode'], 'kind': trace['kind'], 'planned': len(rows), 'warmup': 1,
        'counts': counts, 'honest_census': copy.deepcopy(native['honest']),
        'offered': sum(row['offered_ns'] is not None for row in rows),
        'prepared': sum(row['prepared'] is not None for row in rows),
        'submitted': counts['attempted'], 'prepared_never_submitted': sum(row['prepared'] is not None and not row['http'] for row in rows),
        'submitted_unresolved': sum(bool(row['http']) and row['outcome'] != 'PASS' for row in rows),
        'not_dispatched': sum(not row['http'] for row in rows),
        'unknown': sum(row['outcome'] == 'INTERRUPTED_UNKNOWN' for row in rows),
        'outcomes': {name: sum(row['outcome'] == name for row in rows) for name in sorted(OUTCOMES)},
        'malformed': copy.deepcopy(native['malformed']), 'intervals': {key: trace[key] for key in
            ('arrival_start_ns', 'arrival_window_end_ns', 'global_drain_deadline_ns', 'finished_ns')},
        'eligible_observation_end_ns': end, 'scheduled_seconds': (trace['arrival_window_end_ns'] - start) / NS,
        'finite_completion_rates_per_second': None, 'sustained_throughput': None,
        'consensus_only_preparation_count': len(setup['consensus_only_preparation']),
        'scope': 'Honest clocks/outcomes are retained in trace/journals; malformed transport has its own count and timing population. Readiness is excluded. No capacity claim.'}
    return result, companion


def w06_report(result, companion):
    return ('# CEC W06 mixed-load collection\n\nStatus: PASS (evidence collection only).\n\n'
        + 'Purpose: ' + companion['purpose'] + '. Honest actions: ' + str(companion['planned'])
        + '; warmup: 1. Actual scheduled window: ' + str(companion['scheduled_seconds']) + ' seconds.\n\n'
        + 'Honest and malformed populations remain separate. trace.json and role journals retain actual outcomes and nullable clocks; '
        + 'w06.json retains typed pressure, source and stopped signed-replay bindings. Periodic and storage samples stop at honest-driver terminal; a later helper tail is unsampled. resources.json retains the separate lifecycle, whole-service kernel and network accounting scopes. '
        + 'No population is merged into a completion rate. No capacity, superiority or A4/A5 acceptance claim. '
        + 'Actual wallet-derived privacy scans remain mandatory for every declared group.\n').encode('ascii')


def candidate_bundle(run, directory, supervisor, freezes, hashes):
    trace_path = directory / 'driver/trace.json'
    trace = S.read_json(trace_path, private=True)
    wrapper = S.read_json(directory / 'private/concurrent-plan.json', private=True)
    w07 = None
    w06 = None
    w06_inputs = ExportInputs()
    w07_paths = {}
    barrier_schema = wrapper.get('w07_barrier', {}).get('schema')
    require('w07_barrier' not in wrapper or barrier_schema in ('cec-w07-driver-barrier-v1', 'cec-w06-driver-barrier-v1'),
            'EXPORT_DRIVER_BARRIER_SCHEMA')
    if barrier_schema == 'cec-w06-driver-barrier-v1':
        w06 = w06_readback(run, directory, supervisor, freezes, hashes, w06_inputs)
    if barrier_schema == 'cec-w07-driver-barrier-v1':
        projection_path = directory / 'w07-generations.json'
        generations, hashes['w07_generations'] = storage_input(projection_path, S.MAX_PUBLIC_JSON)
        w07_paths['w07_generations'] = (projection_path, S.MAX_PUBLIC_JSON)
        lifecycle = lifecycle_projection(supervisor['lifecycle_task_io'])
        w07 = S.validate_w07_generations(generations, run_id=run.manifest['run_id'], mode=run.manifest['mode'],
            lifecycle=lifecycle, retained=supervisor['owned_network_children'], event_directory=directory)
    checked = S.validate_trace(directory, run.manifest['run_id'], run.manifest_hash, run.manifest['mode'],
        supervisor['kind'], supervisor['plans']['wrapper_sha256'], freezes['expected_trace_provenance'],
        **({'w07': w07} if w07 is not None else {}))
    require(checked == supervisor['honest_driver' if w06 is not None else 'driver'], 'SUPERVISOR_DRIVER_READBACK_CHANGED')
    version = experiment_version(trace)
    v3 = version == 'cec-concurrent-load-trace-v3'
    selected_w08 = version == 'cec-concurrent-load-trace-v4'
    safe_trace = {key: trace[key] for key in ('schema', 'state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'kind', 'plan_sha256',
        'provenance', 'arrival_start_ns', 'arrival_window_end_ns', 'global_drain_deadline_ns', 'finished_ns',
        'role_sequences', 'completed_roles', 'journal_event_count', 'journal_deliveries')}
    keys(trace['role_recorded_ns'], ROLES)
    safe_trace['role_recorded_ns'] = {role: integer(trace['role_recorded_ns'][role]) for role in ROLES}
    safe_trace['schema'] = 'cec-concurrent-sanitized-trace-v3' if v3 else 'cec-concurrent-sanitized-trace-v2'
    safe_trace['source_schema'] = trace['schema']
    population = len(trace['actions'])
    readiness = v3 and w07 is None and w06 is None and population == 2
    if v3:
        if w06 is not None:
            measured_w06 = w06['purpose'] == 'A5_MEASURED_POPULATION'
            require(population == wrapper['measured_actions'] == (60 if measured_w06 else 2)
                    and wrapper['arrival_interval_ms'] == (2000 if measured_w06 else 5000)
                    and wrapper['offered_interval_ms'] == (120000 if measured_w06 else 10000)
                    and wrapper['drain_seconds'] == 120, 'W06_HONEST_SCHEDULE')
            safe_trace['schema'] = 'cec-w06-sanitized-trace-v1'
            safe_trace['w06_release'] = copy.deepcopy(trace['w06_release'])
        elif w07 is None:
            require(population == W05_COUNT or readiness, 'W05_ACTION_POPULATION')
            if readiness:
                require(trace['kind'] == wrapper['kind'] == 'consensus_only'
                        and wrapper['measured_actions'] == 2 and wrapper['arrival_interval_ms'] == 500
                        and wrapper['offered_interval_ms'] == 1000 and wrapper['drain_seconds'] == 120,
                        'W05_READINESS_WORKLOAD_CONTRACT')
        else:
            require(population == wrapper['measured_actions'] == 6, 'W07_ACTION_POPULATION')
            safe_trace['w07_release'] = trace['w07_release']
            safe_trace['schema'] = 'cec-w07-sanitized-trace-v1'
        safe_trace['bounds'] = trace['bounds']
        safe_trace['clock_bridge'] = clock_bridge(trace['clock_bridge'])
        safe_trace['producer_recipient_census'] = recipient_census(trace['producer_recipient_census'], population)
    if selected_w08:
        require(population == 6 and 'w08' in checked, 'W08_CHECKED_COLLECTION')
        hashes['w08_node_build'] = digest_value(supervisor['w08_node_build']['sha256'])
        safe_trace['schema'] = 'cec-w08-sanitized-trace-v1'
        safe_trace['bounds'] = trace['bounds']
        safe_trace['clock_bridge'] = clock_bridge(trace['clock_bridge'])
        safe_trace['producer_recipient_census'] = copy.deepcopy(trace['producer_recipient_census'])
        safe_trace['w08_context'] = copy.deepcopy(trace['w08_context'])
        safe_trace['w08_observations'] = [w08_observation(row) for row in sequence(trace['w08_observations'], 65536)]
    safe_trace['actions'] = [action(row, trace['mode'], population, version=4 if selected_w08 else 3 if v3 else 2)
        for row in trace['actions']]
    safe_trace['role_phases'] = [phase(item) for item in sequence(trace['role_phases'], 2048)]
    safe_trace['history'] = []
    for item in sequence(trace['history'], 240):
        keys(item, ('height', 'state_hash_hex', 'native_tip_hex', 'verified_ns'))
        safe_trace['history'].append({'height': integer(item['height'], 4096), 'verified_ns': integer(item['verified_ns']),
            'state_hash_hex': digest_value(item['state_hash_hex']), 'native_tip_hex': digest_value(item['native_tip_hex'])})
    safe_trace['scope'] = 'Sanitized complete collection. Original bounds/input JSON retained privately and bound by digest; raw outcomes/clocks are not rewritten.'
    setup_path = directory / 'driver/setup/trace.json'
    resource_path = directory / 'resources.json'
    setup = setup_projection(S.read_json(setup_path, private=True), trace, w07=w07)
    inputs, input_paths = {}, dict(w07_paths)
    for name, path in [('generated_public', run.path / 'generated-public.json'),
                       ('process_history', run.path / 'processes.json'), ('driver_process', directory / 'process.json')]:
        maximum = C.MAX_GENERATED if name == 'generated_public' else S.MAX_PUBLIC_JSON
        inputs[name], hashes[name] = storage_input(path, maximum)
        input_paths[name] = (path, maximum)
    require(hashes['generated_public'] == digest_value(run.manifest['immutable_files_sha256']['generated-public.json']),
            'STORAGE_GENERATED_FILE_CHANGED')
    roster = inputs['generated_public'].get('wallet_names')
    if v3:
        if w06 is not None:
            expected = ['r00', 'r-measured'] + [f's{i:02}' for i in range(population + 1)]
            require(roster == expected, 'W06_WALLET_SCAN_ROSTER')
            groups = [5] if population == 2 else [16, 16, 16, 15]
        elif readiness:
            require(type(roster) is list and len(roster) == 5 and all(type(name) is str for name in roster)
                    and len(set(roster)) == 5
                    and set(roster) == {'s00', 's01', 's02', 'r00', 'r-measured'}, 'W05_READINESS_WALLET_SCAN_ROSTER')
            groups = [5]
        else:
            groups = (w05_wallet_scan_groups(roster) if w07 is None else w07_wallet_scan_groups(roster, population))
    else:
        require(type(roster) is list and len(roster) == 2 * (population + 1)
                and all(type(name) is str for name in roster) and len(set(roster)) == len(roster),
                'COMPLETE_WALLET_SCAN_ROSTER')
        groups = wallet_scan_groups(population)
        if selected_w08:
            require(set(roster) == {*(f's{i:02}' for i in range(7)), *(f'r{i:02}' for i in range(7))}
                    and groups == [7, 7], 'W08_ALL_WALLET_SCAN_GROUPS')
    history = inputs['process_history']
    keys(history, ('run_id', 'manifest_sha256', 'processes'))
    require(history['run_id'] == run.manifest['run_id'] and history['manifest_sha256'] == run.manifest_hash,
            'STORAGE_PROCESS_HISTORY_CONTEXT')
    inputs['process_history'] = history['processes']
    if selected_w08:
        safe_trace['w08_process_closeout'] = w08_runtime_projection(run, supervisor, trace,
            inputs['generated_public'], history['processes'], hashes, input_paths)
    if w07 is not None:
        expected = {(e['pid'], e['start_ticks'], e['kind'], e['validator_index']) for e in w07.value['generations']}
        actual = {(r['pid'], int(r['start_ticks']), r['kind'], int(r['operator'][1:])) for r in history['processes']}
        require(len(history['processes']) == 10 and actual == expected
                and all(r.get('terminal') == 'EXIT_OBSERVED' and type(r.get('exit_code')) is int
                        for r in history['processes']), 'W07_EXPORT_PROCESS_HISTORY')
        for generation in w07.value['generations']:
            row = next(r for r in history['processes'] if (r['pid'], int(r['start_ticks']))
                       == (generation['pid'], generation['start_ticks']))
            require(row['exit_code'] == w07.lifecycle['direct_children'][generation['lifecycle_index']]['exit_code'],
                    'W07_EXPORT_PROCESS_HISTORY')
    inputs['native_configs'], inputs['engine_launch_arguments'] = [], []
    for member in sequence(run.manifest['validators'], 4):
        name = member['operator_id']
        config = C.native_config(run.manifest, run.path, name)
        inputs['native_configs'].append(config)
        hashes['native_config/' + name] = digest_value(config['digest'])
        argv = run.launch_arguments(member, 'engine')
        require(argv[0] == run.binary('engine_guard'), 'NATIVE_STORAGE_FROZEN_ENGINE_IMAGE')
        inputs['engine_launch_arguments'].append(argv)
    raw_resources = S.read_json(resource_path, S.MAX_RESOURCE_JSON, True)
    require(not (v3 or selected_w08) or raw_resources.get('schema') == ('cec-w07-resource-observations-v1' if w07 is not None
                                                   else 'cec-concurrent-resource-observations-v8'),
            'W05_RESOURCE_VERSION')
    resources = resource_projection(raw_resources, supervisor, run.manifest,
        storage_inputs=inputs, w07=w07)
    outage = (w07_evidence_projection(directory, supervisor, trace, freezes, w07, checked, hashes, input_paths)
              if w07 is not None else None)
    result, companion = (w06_aggregate(safe_trace, setup, resources, run.manifest, w06) if w06 is not None else aggregate(safe_trace, setup, resources,
        {**run.manifest, 'workload_sha256': supervisor['workload_sha256']} if v3 else run.manifest,
        w07=w07, readiness=readiness))
    H.validate_original(result)
    template = PROJECT_PARENT / 'CEC-v0-Specification-Pack/templates/experiment-report.md'
    require(S.sha(template) == TEMPLATE_SHA, 'ORIGINAL_TEMPLATE_CHANGED')
    hashes.update(driver_trace=S.sha(trace_path), driver_summary=S.sha(directory / 'driver/summary.json'),
                  setup_trace=S.sha(setup_path), resources=S.sha(resource_path))
    require(all(storage_input(path, maximum)[1] == hashes[name] for name, (path, maximum) in input_paths.items()),
            'STORAGE_INPUT_READBACK_CHANGED')
    require(all(C.native_config(run.manifest, run.path, member['operator_id']) == inputs['native_configs'][index]
                for index, member in enumerate(run.manifest['validators'])), 'NATIVE_STORAGE_CONFIG_READBACK_CHANGED')
    bundle = {'benchmark-result.json': encode(result), 'companion.json': encode(companion), 'trace.json': encode(safe_trace),
        'setup.json': encode(setup), 'resources.json': resource_encoding(resources),
        'experiment-report.md': w06_report(result, companion) if w06 is not None else report(result, companion)}
    if w06 is not None:
        bundle['w06.json'] = encode(w06)
    if w07 is not None:
        bundle['w07.json'] = encode(outage)
    journal_rows = {}
    for role in ROLES:
        path = directory / ('driver/' + role + '.jsonl')
        hashes['journal/' + role] = S.sha(path)
        rows = [journal_record(H.parse(raw), population, version=4 if selected_w08 else 3 if v3 else 2)
            for raw in path.read_bytes().splitlines()]
        require(len(rows) == checked['journal_records'][role], 'SANITIZED_JOURNAL_CENSUS')
        journal_rows[role] = rows
        bundle[role + '.jsonl'] = b''.join(json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n' for row in rows)
    if v3:
        v3_journal_consistency(safe_trace, journal_rows)
    identity = {'schema': (('cec-a5-w06-measured-identity-v1' if w06['purpose'] == 'A5_MEASURED_POPULATION' else 'cec-a5-w06-readiness-identity-v1') if w06 is not None else 'cec-w08-experiment-identity-v1' if selected_w08 else 'cec-w07-experiment-identity-v1' if w07 is not None else 'cec-concurrent-calibration-identity-v1' if version == 'cec-concurrent-load-trace-v1'
                          else 'cec-w05-readiness-identity-v1' if readiness
                          else 'cec-concurrent-experiment-identity-v3' if v3
                          else 'cec-concurrent-experiment-identity-v2'), 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
        **{key: run.manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'kind': trace['kind'], 'input_sha256': hashes, 'exporter_sha256': S.sha(Path(__file__)),
        'helper_sha256': {name: digest for name, (_, digest) in PINS.items()},
        'profile': freezes['profile'], 'driver_binary_sha256': freezes['driver_sha256'],
        'cgroup_io': resources['cgroup_io'],
        'expected_trace_provenance': freezes['expected_trace_provenance'], 'validated_resource_settings': run.manifest['resources'],
        'workload_sha256': supervisor['workload_sha256'], 'original_schema_sha256': H.SCHEMA_SHA,
        'original_template_sha256': TEMPLATE_SHA, 'source_tree_dirty': bool(run.manifest.get('dirty_tree')),
        'required_wallet_scan_groups': groups}
    if v3:
        identity['wallet_scan_grouping'] = ('Exact unique selected W07 wallet roster in generated-public order, consecutive groups of at most16.'
            if w07 is not None else 'Exact unique public W05 wallet roster in generated-public order, '
            'consecutive groups of at most16; fixed roster count63.')
    if readiness:
        identity.update(performance_population=False, workload_schema='cec-w05-readiness-workload-v1',
            wallet_scan_grouping='All three independent senders and both selected recipients; exact complete five-wallet readiness roster.')
    if selected_w08:
        identity['w08_node_qualification'] = w08_qualification_projection(hashes['w08_node_build'], freezes)
        identity['wallet_scan_grouping'] = 'All seven independent senders and all seven independent recipients; both disjoint groups remain mandatory.'
    attach_measured_context(run, directory, supervisor, freezes, identity, w06_inputs)
    if w06 is not None:
        measured_w06 = w06['purpose'] == 'A5_MEASURED_POPULATION'
        require(identity.get('performance_population') is True if measured_w06 else 'measured_preparation_plan' not in hashes,
                'W06_MEASURED_PREPARATION_REQUIRED')
        identity.update(purpose=w06['purpose'], performance_population=measured_w06, workload_id='W06',
            workload_schema='cec-a5-w06-measured-workload-v1' if measured_w06 else 'cec-a5-w06-readiness-workload-v2',
            source_commit=run.manifest['code_commit'], source_sha256=freezes['source_sha256'],
            wallet_scan_grouping='Exact recipient-first W06 roster, every funded sender and both recipients; groups of at most16.')
    w06_inputs.check()
    bundle['identity.json'] = encode(identity)
    require(set(bundle) == (W06_PAYLOADS if w06 is not None else W07_PAYLOADS if w07 is not None else PAYLOADS) and all(len(raw) <= MAX_FILE for raw in bundle.values())
            and sum(map(len, bundle.values())) <= MAX_TOTAL, 'CANDIDATE_OUTPUT_BOUND')
    return bundle


def sequential_aggregate(trace, resources, manifest, *, drain=None):
    """Use actual E2E milestones without inventing arrival or drain clocks."""
    populations = {sample: H.population(trace['actions'], sample) for sample in ('warmup', 'measured')}
    measured = populations['measured']
    counter_map = {'attempted': 'attempted', 'admitted': 'admission_reported', 'reserved': 'reserved',
        'final': 'final', 'receiver_verified': 'receiver_verified', 'checkpointed': 'checkpointed',
        'respendable': 'spendable', 'rejected': 'locally_rejected', 'stalled': 'stalled', 'timed_out': 'timed_out'}
    latency_map = {'proof': 'native_proof', 'reservation': 'submit_to_rc', 'publication': 'submit_to_pc',
        'receiver_verification': 'receiver_native_verification', 'checkpoint_lag': 'final_to_checkpoint',
        'dependent_respend': 'dependent_final_to_final'}
    limitations = list(H.LIMITATIONS)
    limitations[1] = 'Warmup and measured actions are separate. Nearest-rank quantiles are descriptive; small-sample p95/p99 can equal the maximum.'
    limitations += [
        'The shared namespace resource schema records the whole owned service and driver, including setup/warmup/replay/teardown at their declared boundaries. Its historical concurrent name does not imply independent arrivals.',
        'Network evidence is logical frames and actual namespace veth counters with separate bridge diagnostics; physical WAN bytes, unique payload and delivery/loss are not inferred.',
        'Public trace validation checks the ordered initial-empty evidence and first dependent use. Native private wallet-directory deduplication, monetary checks and exact prior-note consumption remain driver responsibilities.',
        'Actual non-wallet export scanning and every declared wallet-derived scan group remain separate mandatory evidence. This candidate is not an A4/A5 verdict.',
    ]
    result = {'schema_version': 'cec-benchmark-result-v0', 'status': 'PASS',
        **{key: manifest[key] for key in ('run_id', 'mode', 'config_hash_hex')},
        'code_commit': manifest.get('code_commit'),
        'measurement_seconds': measured['observation_interval_ns'] / 1e9 if measured['observation_interval_ns'] is not None else None,
        'counts': {target: measured['counts'][source] for target, source in counter_map.items()},
        'latencies': {target: H.schema_latency(measured['latencies'][source]) for target, source in latency_map.items()},
        'resources': {'cpu_seconds': resources['whole_service_cpu_seconds_delta'], 'peak_rss_bytes': None,
            'wire_bytes': None, 'logical_retained_bytes': None, 'physical_storage_bytes': None},
        'limitations': limitations, 'evidence_paths': sorted(SEQUENTIAL_PAYLOADS - {'benchmark-result.json'})}
    safe = {key: trace[key] for key in ('state', 'clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance', 'bounds')}
    safe.update(schema='cec-sequential-sanitized-trace-v2', source_schema=trace['schema'],
        actions=safe_actions(trace['actions']), initial_empty_wallet_checks=trace['initial_empty_wallet_checks'],
        setup_commands=[command(item) for item in trace['setup_commands']],
        scope='Allowlisted native E2E trace after strict validation; source-pinned fixed command codes and the last observed pre-terminal stage are retained, while private request/config paths and arbitrary diagnostic text are excluded.')
    companion = {'schema': 'cec-sequential-namespace-summary-v1', 'status': 'PASS', 'kind': 'real_wallet',
        **{key: manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'quantile_method': 'nearest_rank',
        'populations': populations, 'schema_latency_mapping': latency_map,
        'open_loop_arrivals': None, 'backlog_growth': None, 'separate_drain_duration_ns': None,
        'sustained_throughput': None, 'all_targets_completed': all(a['outcome'] == 'PASS' for a in trace['actions']),
        'resource_scope': resources['scope'], 'resources': 'resources.json', 'limitations': limitations}
    if drain is not None:
        state = 'PASS' if trace['state'] == 'PASS' and drain['collection_state'] == 'COLLECTION_COMPLETE' else 'FAIL'
        result['status'] = state
        result['evidence_paths'] = sorted(SEQUENTIAL_DRAIN_PAYLOADS - {'benchmark-result.json'})
        companion.update(schema='cec-sequential-namespace-summary-v2', status=state,
            original_trace_state=trace['state'],
            drain={key: value for key, value in drain.items() if key != 'public_drain'},
            separate_drain_duration_ns=drain['public_drain']['finished_ns'] - drain['public_drain']['started_ns']
                if drain['public_drain']['finished_ns'] is not None else None)
        limitations += [
            'The separate drain observes originally dispatched targets only. Warmup and measured populations are separate; empty submitted populations have no drain-time estimate. This is not network-wide drain.',
            'Late receipt/inclusion/spendability observations cannot change original action outcomes or launch a dependent send. COLLECTION_COMPLETE describes bounded collection, not complete resolution.',
            'Drain dispatch has a declared cutoff; synchronous work may finish late, with actual overrun retained. Whole-child resources include actions plus this phase; separate phase CPU, memory and network costs are unavailable.',
        ]
    return result, companion, safe


def sequential_wallet_groups(roster, run, plan):
    require(type(roster) is list and 1 <= len(roster) <= 32
        and all(type(name) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name) for name in roster)
        and len(set(roster)) == len(roster), 'SEQUENTIAL_COMPLETE_WALLET_ROSTER')
    configs = {'wallet-configs/' + name + '.json' for name in roster}
    require(configs == {name for name in run.manifest['immutable_files_sha256'] if name.startswith('wallet-configs/')},
            'SEQUENTIAL_WALLET_CONFIG_CENSUS')
    absolute = {str(run.path / name) for name in configs}
    require(all(action[role + '_config'] in absolute for action in plan['actions'] for role in ('sender', 'recipient')),
            'SEQUENTIAL_WALLET_PLAN_COVERAGE')
    return [min(16, len(roster) - start) for start in range(0, len(roster), 16)]


def sequential_supervisor_projection(supervisor, manifest):
    stopped = supervisor['stopped']
    require(stopped['status'] == 'STOPPED' and stopped['history_preserved'] is True
            and stopped['already_stopped'] is False, 'SEQUENTIAL_STOPPED_HISTORY_REQUIRED')
    replay, verified = supervisor['verified_replay'], supervisor['verified_replay']['verified']
    return {'schema': 'cec-sequential-namespace-supervisor-observation-v1',
        'run_id': manifest['run_id'], 'mode': manifest['mode'], 'status': supervisor['status'],
        'driver_exit_code': supervisor['driver_exit_code'],
        'stopped': {'status': 'STOPPED', 'history_preserved': True, 'already_stopped': False,
                    'process_records': integer(stopped['process_records'], 10000)},
        'verified_replay': {'status': 'PASS', 'validators': integer(replay['validators'], 4),
            'height': integer(replay['height'], 4096),
            **{key: digest_value(verified[key]) for key in ('state_hash_hex', 'root_hex', 'native_tip_hex')},
            **{key: integer(verified[key]) for key in ('tree_size', 'spent_count', 'verified_blocks')}}}


def sequential_driver_terminal(observation, exit_code):
    """Retain valid v2 failures without permitting a falsely successful child."""
    require(type(exit_code) is int, 'SEQUENTIAL_DRIVER_EXIT')
    if observation.get('schema') == 'cec-sequential-driver-observation-v2':
        drain = observation.get('drain')
        require(type(drain) is dict and drain.get('terminal') is True
                and drain.get('collection_state') in {'COLLECTION_COMPLETE', 'INCOMPLETE'},
                'SEQUENTIAL_DRAIN_NOT_TERMINAL')
        require(observation.get('state') in {'PASS', 'INCOMPLETE'}
            and type(observation.get('expected_driver_exit_code')) is int
            and exit_code == observation['expected_driver_exit_code']
                == (0 if observation['state'] == 'PASS' else 1), 'SEQUENTIAL_DRAIN_DRIVER_EXIT')
    else:
        require(observation.get('schema') == 'cec-sequential-driver-observation-v1'
                and observation.get('state') == 'PASS' and exit_code == 0,
                'SEQUENTIAL_DRIVER_READBACK_CHANGED')


def sequential_candidate_bundle(run, directory, supervisor, freezes, hashes):
    trace_path, resource_path = directory / 'driver/trace.json', directory / 'resources.json'
    trace, trace_digest = storage_input(trace_path, S.MAX_PUBLIC_JSON)
    checked = V.validate_trace(directory, run, supervisor['plans'], freezes, S, H, drain_validator=D)
    sequential_driver_terminal(checked, supervisor['driver_exit_code'])
    drain = checked.get('drain') if checked['schema'] == 'cec-sequential-driver-observation-v2' else None
    require(checked == supervisor['driver']
            and checked['trace_sha256'] == trace_digest, 'SEQUENTIAL_DRIVER_READBACK_CHANGED')
    require(all(type(supervisor.get(key)) is int and supervisor[key] == checked[key]
                for key in ('planned_actions', 'warmup_actions', 'measured_actions')), 'SEQUENTIAL_SUPERVISOR_COUNTS')
    replay = supervisor['verified_replay']
    require(replay['status'] == 'PASS' and integer(replay['validators'], 4) == 4 and integer(replay['height'], 4096) >= 1
        and replay['verified']['status'] == 'VERIFIED_SIGNED_FULL_REPLAY'
        and replay['verified']['height'] == replay['height']
        and all(a['checkpoint']['verified_tip_height'] <= replay['height'] for a in trace['actions']
                if a['checkpoint'] is not None),
        'SEQUENTIAL_FINAL_REPLAY_HEIGHT')
    if drain is not None:
        require(drain['terminal'] is True and all(
            check['checkpoint']['verified_tip_height'] <= replay['height']
            for action in drain['public_drain']['actions'] for check in action['checks']
            if check.get('checkpoint') is not None), 'SEQUENTIAL_DRAIN_FINAL_REPLAY_HEIGHT')
    inputs, input_paths = {}, {}
    for name, path in [('generated_public', run.path / 'generated-public.json'),
                       ('process_history', run.path / 'processes.json'), ('driver_process', directory / 'process.json')]:
        maximum = C.MAX_GENERATED if name == 'generated_public' else S.MAX_PUBLIC_JSON
        inputs[name], hashes[name] = storage_input(path, maximum)
        input_paths[name] = (path, maximum)
    require(hashes['generated_public'] == digest_value(run.manifest['immutable_files_sha256']['generated-public.json']),
            'STORAGE_GENERATED_FILE_CHANGED')
    plan = S.read_json(directory / 'private/driver-plan.json', 65536, True)
    groups = sequential_wallet_groups(inputs['generated_public'].get('wallet_names'), run, plan)
    history = inputs['process_history']
    keys(history, ('run_id', 'manifest_sha256', 'processes'))
    require(history['run_id'] == run.manifest['run_id'] and history['manifest_sha256'] == run.manifest_hash,
            'STORAGE_PROCESS_HISTORY_CONTEXT')
    inputs['process_history'] = history['processes']
    inputs['native_configs'], inputs['engine_launch_arguments'] = [], []
    for member in sequence(run.manifest['validators'], 4):
        name = member['operator_id']
        config = C.native_config(run.manifest, run.path, name)
        inputs['native_configs'].append(config)
        hashes['native_config/' + name] = digest_value(config['digest'])
        argv = run.launch_arguments(member, 'engine')
        require(argv[0] == run.binary('engine_guard'), 'NATIVE_STORAGE_FROZEN_ENGINE_IMAGE')
        inputs['engine_launch_arguments'].append(argv)
    raw_resources, resource_digest = storage_input(resource_path, S.MAX_RESOURCE_JSON)
    require(raw_resources.get('schema') in ('cec-concurrent-resource-observations-v6', 'cec-concurrent-resource-observations-v7'),
        'SEQUENTIAL_NETWORK_ACCOUNTING_REQUIRED')
    resources = resource_projection(raw_resources, supervisor, run.manifest, storage_inputs=inputs)
    result, companion, safe = sequential_aggregate(trace, resources, run.manifest, drain=drain)
    H.validate_original(result)
    template = PROJECT_PARENT / 'CEC-v0-Specification-Pack/templates/experiment-report.md'
    require(S.sha(template) == TEMPLATE_SHA, 'ORIGINAL_TEMPLATE_CHANGED')
    hashes.update(driver_trace=trace_digest, resources=resource_digest)
    if drain is not None:
        hashes['driver_drain'] = digest_value(checked['drain_sha256'])
        hashes['driver_plan'] = digest_value(checked['plan_sha256'])
    require(all(storage_input(path, maximum)[1] == hashes[name] for name, (path, maximum) in input_paths.items()),
            'STORAGE_INPUT_READBACK_CHANGED')
    require(all(C.native_config(run.manifest, run.path, member['operator_id']) == inputs['native_configs'][index]
                for index, member in enumerate(run.manifest['validators'])), 'NATIVE_STORAGE_CONFIG_READBACK_CHANGED')
    # Revalidate the held projection's exact trace/plan bytes before staging.
    require(V.validate_trace(directory, run, supervisor['plans'], freezes, S, H, drain_validator=D) == checked
            and S.sha(trace_path) == trace_digest and S.sha(resource_path) == resource_digest,
            'SEQUENTIAL_TRACE_READBACK_CHANGED')
    identity = {'schema': 'cec-sequential-namespace-identity-v2' if drain is not None else 'cec-sequential-namespace-identity-v1',
        'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
        **{key: run.manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'kind': 'real_wallet', 'input_sha256': hashes, 'exporter_sha256': S.sha(Path(__file__)),
        'helper_sha256': {name: digest for name, (_, digest) in PINS.items()}, 'profile': freezes['profile'],
        'driver_binary_sha256': freezes['driver_sha256'], 'expected_trace_provenance': freezes['expected_trace_provenance'],
        'cgroup_io': resources['cgroup_io'], 'validated_resource_settings': run.manifest['resources'],
        'workload_sha256': supervisor['workload_sha256'], 'original_schema_sha256': H.SCHEMA_SHA,
        'original_template_sha256': TEMPLATE_SHA, 'source_tree_dirty': bool(run.manifest.get('dirty_tree')),
        'required_wallet_scan_groups': groups,
        'wallet_scan_grouping': 'Complete generated wallet roster in original order, consecutive groups of at most16.'}
    measured_inputs = ExportInputs()
    attach_measured_context(run, directory, supervisor, freezes, identity, measured_inputs)
    measured_inputs.check()
    companion['supervisor'] = sequential_supervisor_projection(supervisor, run.manifest)
    text = H.report(result, companion, identity)
    if drain is not None:
        old = b'Open-loop arrival rate, steady saturation and drain are unmeasured.'
        require(text.count(old) == 1, 'SEQUENTIAL_REPORT_DRAIN_SCOPE')
        text = text.replace(old, b'Open-loop arrival rate and steady saturation are unmeasured. '
            b'The separate bounded drain is recorded in drain.json with immutable original outcomes.')
    text += ('\n## Namespace resources\n\nresources.json retains the same guarded lifecycle, native storage and veth projections as the namespace arrival harness. '
             'CPU covers the whole service, not only measured actions. Warmup and measurement are separated in driver populations. '
             + ('The separate drain.json retains late observations and independent submitted populations; whole-child resources include this phase. No drain-only cost is inferred. '
                if drain is not None else 'This closed loop does not measure a separate drain. ')
             + 'No open-loop queue growth, aggregate physical WAN/disk or A5 claim is made.\n').encode('ascii')
    bundle = {'benchmark-result.json': encode(result), 'companion.json': encode(companion), 'trace.json': encode(safe),
        'resources.json': resource_encoding(resources), 'identity.json': encode(identity), 'experiment-report.md': text}
    if drain is not None:
        bundle['drain.json'] = encode(drain['public_drain'])
    require(set(bundle) == export_payloads('sequential', drain=drain is not None)
            and all(len(raw) <= MAX_FILE for raw in bundle.values())
            and sum(map(len, bundle.values())) <= MAX_TOTAL, 'CANDIDATE_OUTPUT_BOUND')
    return bundle


def w09_public_population(trace, oracle, manifest, plan_hash):
    """Join the exact finite group census; no RPC response establishes finality."""
    require(manifest['mode'] in ('cec','bft-control'),'W09_MODE')
    require(trace.get('schema') == 'cec-a5-w09-driver-trace-v1' and trace.get('state') == 'PASS'
            and trace.get('purpose') in ('READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION','A5_MEASURED_POPULATION')
            and trace.get('run_id') == oracle.get('run_id') == manifest['run_id']
            and trace.get('manifest_sha256') == oracle.get('manifest_sha256')
            and trace.get('plan_sha256') == plan_hash and trace.get('mode') == manifest['mode'],
            'W09_COLLECTION_TRACE_CONTEXT')
    require(oracle.get('schema') == 'cec-a5-w09-replay-oracle-v1' and oracle.get('state') == 'PASS'
            and oracle.get('mode') == manifest['mode'] and len(sequence(oracle.get('validators'), 4)) == 4,
            'W09_COLLECTION_SIGNED_ORACLE')
    keys(oracle, ('schema','state','run_id','manifest_sha256','mode','validators','safety','scope'))
    require(oracle['safety']=='AT_MOST_ONE_COMMITTED_BRANCH_PER_GROUP', 'W09_ORACLE_SAFETY_LABEL')
    require([v.get('operator_id') for v in oracle['validators']]==['v000','v001','v002','v003'], 'W09_EXACT_REPLAY_ROSTER')
    for validator in oracle['validators']:
        keys(validator, ('operator_id','height','state_hash_hex','history_files','history_bytes','groups'))
        integer(validator['height'],512);digest_value(validator['state_hash_hex'])
        integer(validator['history_files'],1024);integer(validator['history_bytes'],64*1024**2)
        for group in sequence(validator['groups'],2):
            keys(group,('group','included_branches','branches'))
            require(group['group'] in ('g01','g02'),'W09_ORACLE_GROUP')
            integer(group['included_branches'],1)
            require([b.get('branch') for b in group['branches']]==['a','b'],'W09_EXACT_ORACLE_BRANCHES')
            for branch in group['branches']:
                keys(branch,('branch','tx_id_hex','independently_committed','height','selected_reservation_retained','wallet_value'))
                digest_value(branch['tx_id_hex']);boolean(branch['independently_committed']);integer(branch['height'],512,nullable=True)
                require(branch['selected_reservation_retained'] in (None,True),'W09_RESERVATION_VALUE')
                value=branch['wallet_value']
                if validator['operator_id']=='v000':
                    keys(value,('recipient_declared_value_matches','sender_value_consistent_with_signed_state','recipient_spendable_again','pending_journal_retained_before_scan','signed_history_scan','unresolved_input_still_locked','verified_conflict','retained_noncheckpointed_operation','pending_restore_oracle'))
                    require(all(value[name] is True for name in ('recipient_declared_value_matches','sender_value_consistent_with_signed_state','pending_journal_retained_before_scan','signed_history_scan'))
                            and value['recipient_spendable_again'] is branch['independently_committed']
                            and type(value['unresolved_input_still_locked']) is type(value['verified_conflict']) is type(value['retained_noncheckpointed_operation']) is bool
                            and value['retained_noncheckpointed_operation'] is (not branch['independently_committed']), 'W09_SCANNED_VALUES')
                    pending=value['pending_restore_oracle']
                    pending_flags=('post_remote_journal_restored','same_owner_wrapping_identity','restored_reopened',
                        'restored_exact_retry','restored_pending_intent','restored_full_original_input_locks',
                        'restored_signed_history_scan','restored_zero_spendable_full_pending',
                        'reselection_refused_insufficient','original_and_restored_journals_unchanged')
                    cec=manifest['mode']=='cec'
                    keys(pending,('schema','state','tx_id_hex')+(pending_flags if cec else ()))
                    require(pending['schema']=='cec-a5-w09-pending-restore-oracle-v1'
                            and pending['tx_id_hex']==branch['tx_id_hex']
                            and pending['state']==('PASS' if cec else 'NOT_APPLICABLE')
                            and (not cec or all(pending[name] is True for name in pending_flags))
                            and value['unresolved_input_still_locked'] is cec
                            and value['verified_conflict'] is (not cec and not branch['independently_committed']),
                            'W09_PENDING_RESTORE_ORACLE')
                else:require(value is None,'W09_WALLET_SCAN_SCOPE')
    # Helper scope text is not an arbitrary diagnostic channel.
    oracle=dict(oracle);oracle['scope']='after-stop signed replay, durable selected CEC reservations and independently scanned owned values'
    actions = sequence(trace.get('actions'), 4)
    require([(a.get('index'), a.get('group'), a.get('branch')) for a in actions] ==
            [(1,'g01','a'),(2,'g01','b'),(3,'g02','a'),(4,'g02','b')], 'W09_COLLECTION_EXACT_ACTIONS')
    groups = oracle['validators'][0]['groups']
    require([g.get('group') for g in groups] == ['g01','g02'], 'W09_COLLECTION_EXACT_GROUPS')
    actual = {b['tx_id_hex']: b for g in groups for b in g['branches']}
    require(len(actual) == 4 and set(actual) == {a['tx_id_hex'] for a in actions}, 'W09_COLLECTION_TX_JOIN')
    expected_included = 0 if manifest['mode'] == 'cec' else 1
    for validator in oracle['validators']:
        require(validator['groups'] == groups if validator['operator_id'] == 'v000' else
                [(g['group'],g['included_branches'],[(b['branch'],b['tx_id_hex'],b['independently_committed'],b['height']) for b in g['branches']]) for g in validator['groups']] ==
                [(g['group'],g['included_branches'],[(b['branch'],b['tx_id_hex'],b['independently_committed'],b['height']) for b in g['branches']]) for g in groups],
                'W09_FOUR_SIGNED_OUTCOME_CONVERGENCE')
        require(all(g['included_branches'] == expected_included for g in validator['groups']), 'W09_SAFE_STALL_OR_CONTROL_LIVENESS')
    measured_begin=integer(trace.get('measured_start_ns'));offered_end=integer(trace.get('offered_end_ns'))
    cutoff=integer(trace.get('cutoff_ns'));finished=integer(trace.get('finished_ns'))
    require(offered_end-measured_begin==60*NS and cutoff-offered_end==120*NS and finished>=cutoff, 'W09_COMPLETE_OBSERVATION_CLOCK')
    safe=[]
    for a in actions:
        b=actual[a['tx_id_hex']]
        require(a['prepared'] is True and a['independently_committed'] is b['independently_committed']
                and a['verified_height'] == b['height'] and a['wallet_value'] == b['wallet_value'], 'W09_FINAL_VALUE_JOIN')
        begin,deadline=integer(a['scheduled_ns']),integer(a['deadline_ns'])
        require(deadline-begin==120*NS and integer(a['first_submission_ns'])>=begin, 'W09_ACTION_CLOCK_BOUND')
        require(begin==measured_begin+(0 if a['group']=='g01' else 30*NS)
                and a['first_submission_ns']<=finished,'W09_SCHEDULED_GROUP_CLOCK')
        live={key:integer(a.get(key),nullable=True) for key in ('checkpoint_verified_ns','recipient_verification_started_ns','recipient_verification_complete_ns','recipient_respend_ready_ns')}
        if b['independently_committed']:
            stamps=[a['first_submission_ns']]+list(live.values())+[finished]
            require(all(value is not None for value in stamps) and stamps==sorted(stamps),'W09_LIVE_VERIFIED_CLOCK_ORDER')
        else:require(all(value is None for value in live.values()),'W09_CENSORED_UNVERIFIED_CLOCK')
        timing=a['preparation_timings']; keys(timing, ('schema','clock','tx_id_hex','offsets_ns'))
        require(timing['schema']=='cec-wallet-preparation-timings-v1' and timing['tx_id_hex']==a['tx_id_hex'], 'W09_GENUINE_PREPARATION_CLOCK')
        offsets={key:integer(value,nullable=True) for key,value in timing['offsets_ns'].items()}
        require(set(offsets)==set('wallet_prepare_started wallet_inputs_and_witnesses_ready wallet_native_build_returned wallet_local_verification_started wallet_local_verification_complete wallet_journal_sync_started wallet_journal_sync_complete wallet_pending_inputs_installed wallet_prepare_complete native_build_started native_unsigned_started native_unsigned_complete native_proof_started native_proof_complete native_authorization_started native_authorization_complete native_build_complete'.split()), 'W09_PREPARATION_STAGE')
        safe.append({key:a[key] for key in ('index','group','branch','scheduled_ns','deadline_ns','tx_id_hex',
            'outcome','verified_outcome','first_submission_ns','checkpoint_api_observed_ns','checkpoint_api_height','independently_committed','verified_height')}
            | {'wallet_value':{key:value for key,value in a['wallet_value'].items() if key!='pending_restore_oracle'},
               'preparation_offsets_ns':offsets,
               **live,
               'timing_censor_reason': ('CEC_NO_QUORUM' if manifest['mode']=='cec' else
                   'BFT_CONFLICT_LOSER' if not b['independently_committed'] else
                   'AFTER_OBSERVATION_CUTOFF' if live['recipient_respend_ready_ns'] is not None and live['recipient_respend_ready_ns']>cutoff else
                   'AFTER_ACTION_DEADLINE' if live['recipient_respend_ready_ns'] is not None and live['recipient_respend_ready_ns']>deadline else None)})
    counts=trace['census']
    keys(counts, ('offered','prepared','submitted','still_pending','checkpoint_candidates','stalled','timed_out','rejected','reserved','receipt_final','checkpoint_final','spendable_again','unknown','conflicted','retained_noncommitted','scope'))
    for key,value in counts.items():
        if key!='scope':integer(value,4,nullable=True)
    counts={key:value for key,value in counts.items() if key!='scope'}
    require(counts.get('offered')==counts.get('prepared')==counts.get('submitted')==4
            and counts.get('checkpoint_final')==counts.get('spendable_again')==2*expected_included
            and counts.get('still_pending')==(4 if manifest['mode']=='cec' else 0)
            and counts.get('conflicted')==2*expected_included
            and counts.get('retained_noncommitted')==4-2*expected_included, 'W09_ORTHOGONAL_CENSUS')
    skews=sequence(trace['group_release_skew_ns'],2)
    require([row.get('group') for row in skews]==['g01','g02'],'W09_RELEASE_CENSUS')
    for row in skews:
        keys(row,('group','scheduled_ns','actual_skew_ns'));integer(row['scheduled_ns']);integer(row['actual_skew_ns'])
    # The detailed witness stays in the authenticated original private trace
    # and oracle. Validate it above before projecting BOTH public locations to
    # the unchanged exact eight-field wallet-value contract.
    oracle=copy.deepcopy(oracle)
    for validator in oracle['validators']:
        for group in validator['groups']:
            for branch in group['branches']:
                if branch['wallet_value'] is not None:
                    del branch['wallet_value']['pending_restore_oracle']
    measured=trace['purpose']=='A5_MEASURED_POPULATION'
    return {'schema':'cec-a5-w09-measured-observations-v1' if measured else 'cec-a5-w09-public-observations-v1','status':'PASS',
        'purpose':trace['purpose'],'run_id':manifest['run_id'],'mode':manifest['mode'],
        'kind':trace['kind'],'planned_actions':5,'warmup_actions':1,'measured_actions':4,
        'group_release_skew_ns':trace['group_release_skew_ns'],'actions':safe,
        'orthogonal_counts':dict(counts),'signed_stopped_oracle':oracle,
        'clocks':{'driver':'host CLOCK_MONOTONIC; independently observed scheduled/release/API clocks',
            'proof':'helper process monotonic offsets; duration only, no cross-origin subtraction'},
        'scope':('two predeclared conflicting groups; live signed/value/witness observations and strict stopped replay; censored losers/stalls retained' if measured else
            'two genuine conflicting groups; strict signed replay after actual stop, durable selected CEC reservations and scanned wallet values; no performance population')}


def w09_candidate_bundle(run, directory, supervisor, freezes, hashes, inputs):
    measured=supervisor['driver'].get('purpose')=='A5_MEASURED_POPULATION'
    output=run.path/('evidence/a5-w09-measured' if measured else 'evidence/a5-w09-readiness')
    benchmark,hashes['w09_benchmark']=inputs.read(run.path/'evidence/ironwood-concurrent-namespace-01/benchmark-input.json')
    require(benchmark.get('schema')=='cec-ironwood-w09-successor-namespace-benchmark-v1'
            and benchmark.get('workload_id')=='W09' and benchmark.get('run_id')==run.manifest['run_id']
            and benchmark.get('manifest_sha256')==run.manifest_hash and benchmark.get('name')==directory.name.removeprefix('concurrent-')
            and benchmark.get('kind')==supervisor['kind']
            and benchmark.get('w09_authority')==supervisor['w09_authority']
            and benchmark.get('workload_sha256')==supervisor['workload_sha256'], 'W09_RETAINED_BENCHMARK_JOIN')
    workload_path=Path(benchmark['workload'])
    require(workload_path.is_absolute() and workload_path.is_relative_to(ROOT/'.local'), 'W09_WORKLOAD_PATH_SCOPE')
    workload,hashes['w09_workload']=inputs.read(workload_path)
    expected_workload_schema='cec-a5-w09-measured-workload-v1' if measured else 'cec-a5-w09-readiness-workload-v1'
    require(hashes['w09_workload']==benchmark['workload_sha256']
            and workload.get('schema')==expected_workload_schema
            and workload.get('purpose')==('A5_MEASURED_POPULATION' if measured else 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'),
            'W09_RETAINED_WORKLOAD_PURPOSE')
    trace,hashes['w09_trace']=inputs.read(output/'trace.json')
    oracle,hashes['w09_signed_stopped_oracle']=inputs.read(output/'signed-stopped-oracle.json')
    require(hashes['w09_trace']==supervisor['driver']['trace_sha256']
            and hashes['w09_signed_stopped_oracle']==supervisor['driver']['signed_stopped_oracle_sha256']
            ==trace['signed_stopped_oracle_sha256'], 'W09_RECORDED_ORACLE_PIN')
    require(trace['manifest_sha256']==run.manifest_hash, 'W09_MANIFEST_JOIN')
    public=w09_public_population(trace,oracle,run.manifest,supervisor['plans']['wrapper_sha256'])
    schema_path=ROOT/('crates/cec-lab/tests/fixtures/a5-w09-measured.schema.json' if measured else
                     'crates/cec-lab/tests/fixtures/a5-w09-readiness.schema.json')
    require((public['purpose']=='A5_MEASURED_POPULATION') is measured,'W09_PURPOSE_COLLECTION_JOIN')
    require(freezes['source_sha256'].get(str(schema_path.relative_to(ROOT)))==S.sha(schema_path),'W09_FROZEN_SCHEMA_REQUIRED')
    validator=require_schema_validator()(S.read_json(schema_path))
    require(not list(validator.iter_errors(public)), 'W09_STRICT_READINESS_SCHEMA')
    storage_inputs={}
    for name,path in [('generated_public',run.path/'generated-public.json'),
                      ('process_history',run.path/'processes.json'),('driver_process',directory/'process.json')]:
        storage_inputs[name],hashes[name]=inputs.read(path)
    require(hashes['generated_public']==run.manifest['immutable_files_sha256']['generated-public.json'], 'W09_GENERATED_PIN')
    storage_inputs['process_history']=storage_inputs['process_history']['processes']
    storage_inputs['native_configs']=[];storage_inputs['engine_launch_arguments']=[]
    for member in run.manifest['validators']:
        config=C.native_config(run.manifest,run.path,member['operator_id'])
        storage_inputs['native_configs'].append(config)
        hashes['native_config/'+member['operator_id']]=digest_value(config['digest'])
        storage_inputs['engine_launch_arguments'].append(run.launch_arguments(member,'engine'))
    raw,hashes['resources']=inputs.read(directory/'resources.json')
    require(raw.get('schema')=='cec-concurrent-resource-observations-v8','W09_REQUIRED_RESOURCE_SCHEMA')
    resources=resource_projection(raw,supervisor,run.manifest,storage_inputs=storage_inputs)
    require(resources['network_accounting']['status']=='COMPLETE'
            and resources['lifecycle_task_io']['complete'] is True
            and resources['whole_service_after']['memory.peak'] is not None
            and resources['whole_service_cpu_seconds_delta'] is not None, 'W09_MANDATORY_RESOURCES')
    census=public['orthogonal_counts'];completed=census['checkpoint_final']
    limitations=[('Predeclared measured conflict population: one warmup/two groups/four offered. Per-run tail ranks on at most2 BFT completions are the observed maximum, with no stable-tail or pooled-pending inference.' if measured else
        'Readiness only: one warmup and two genuine conflicting groups. Excluded from all measured performance repetitions.'),
        'Counts are orthogonal. Pending, stalled, timed out and unknown do not sum to offered; failed attempts are retained.',
        'CEC two/two reserve sets cannot form a quorum. Neither timeout nor replay unlocks the original pending journals.',
        'BFT finality and recipient/change values require independent signed inclusion; API candidates alone are provisional.',
        'Whole-service resources include setup/warmup/drain/replay/teardown. Owned-veth TX/RX, kernel task writes, retained files and compaction are separately scoped in resources.json.',
        'Physical WAN/SSD bytes and exact simultaneous RSS are unmeasured. Scoped cgroup memory.peak is recorded separately.',
        'Live checkpoint/recipient/re-spend clocks require independent signed replay, exact committed bytes, native owned value/witness validation, identical time namespace and parent brackets. After-stop scan times never become latency samples. Genuine proof offsets retain their own process duration clock.',
        'Actual export secret scan and all8-wallet derived scan group remain separate mandatory joins; candidate PASS is not A4/A5 acceptance.']
    proof=[]
    if trace['kind']=='real_wallet':
        for action in public['actions']:
            offsets=action['preparation_offsets_ns'];start=offsets.get('native_proof_started');end=offsets.get('native_proof_complete')
            require(start is not None and end is not None and end>=start,'W09_PROOF_DURATION_REQUIRED');proof.append((end-start)/1e6)
    timing_samples={name:[] for name in ('proof','reservation','publication','receiver_verification','checkpoint_lag','dependent_respend')}
    timing_samples['proof']=proof
    for action in public['actions']:
        if action['independently_committed'] and action['timing_censor_reason'] is None:
            fields=['first_submission_ns','checkpoint_verified_ns','recipient_verification_started_ns','recipient_verification_complete_ns','recipient_respend_ready_ns']
            stamps=[action.get(key) for key in fields]
            require(all(type(value)is int for value in stamps) and stamps==sorted(stamps), 'W09_LIVE_LATENCY_REQUIRED')
            timing_samples['checkpoint_lag'].append((stamps[1]-stamps[0])/1e6)
            timing_samples['receiver_verification'].append((stamps[3]-stamps[2])/1e6)
            timing_samples['dependent_respend'].append((stamps[4]-stamps[0])/1e6)
    counts={'attempted':4,'admitted':None,'reserved':4 if run.manifest['mode']=='cec' else None,
        'final':0 if run.manifest['mode']=='cec' else completed,'receiver_verified':completed,'checkpointed':completed,
        'respendable':completed,'rejected':census['rejected'],'stalled':census['stalled'],'timed_out':census['timed_out']}
    result={'schema_version':'cec-benchmark-result-v0','status':'PASS','run_id':run.manifest['run_id'],
        'mode':run.manifest['mode'],'config_hash_hex':run.manifest['config_hash_hex'],'code_commit':run.manifest.get('code_commit'),
        'measurement_seconds':(trace['cutoff_ns']-trace['measured_start_ns'])/NS,'counts':counts,
        'latencies':{name:H.schema_latency(H.quantiles(timing_samples[name])) for name in
            ('proof','reservation','publication','receiver_verification','checkpoint_lag','dependent_respend')},
        'resources':{'cpu_seconds':resources['whole_service_cpu_seconds_delta'],'peak_rss_bytes':None,
            'wire_bytes':resources['network_accounting']['whole_participant_veth']['tx_bytes'],
            'logical_retained_bytes':None,'physical_storage_bytes':None},'limitations':limitations,
        'evidence_paths':sorted(W09_PAYLOADS-{'benchmark-result.json'})}
    H.validate_original(result)
    roster=storage_inputs['generated_public']['wallet_names']
    require(roster==['s00','r00','g01','g01a','g01b','g02','g02a','g02b'],'W09_FULL_WALLET_SCAN_ROSTER')
    identity={'schema':'cec-a5-w09-measured-identity-v1' if measured else 'cec-a5-w09-readiness-identity-v1','privacy_export_status':'NOT_SCANNED_PRIVATE_STAGING',
        'purpose':public['purpose'],'run_id':run.manifest['run_id'],'mode':run.manifest['mode'],
        'source_commit':run.manifest['code_commit'],'config_hash_hex':run.manifest['config_hash_hex'],
        'profile_id_hex':run.manifest['profile_id_hex'],'engine_genesis_sha256':run.manifest['engine_genesis_sha256'],
        'source_tree_dirty':bool(run.manifest.get('dirty_tree')),'exporter_sha256':S.sha(Path(__file__)),
        'performance_population':measured,'workload_schema':expected_workload_schema,
        'workload_sha256':hashes['w09_workload'],
        'kind':trace['kind'],'input_sha256':dict(hashes),'source_sha256':freezes['source_sha256'],
        'required_wallet_scan_groups':[8],'wallet_scan_grouping':'all8 original wallets; malicious fork retains the exact original wrapping/spending identity'}
    measured_base = attach_measured_context(run, directory, supervisor, freezes, identity, inputs)
    require((measured_base is not None) is measured, 'W09_MEASURED_PREPARATION_REQUIRED')
    companion={'schema':'cec-a5-w09-measured-summary-v1' if measured else 'cec-a5-w09-readiness-summary-v1','status':'PASS','purpose':public['purpose'],
        'kind':trace['kind'],'run_id':run.manifest['run_id'],'orthogonal_counts':census,
        'resource_scope':resources['scope'],'original_schema_sha256':H.SCHEMA_SHA,'limitations':limitations}
    text=(('# W09 measured conflict collection\n\nPredeclared performance population; incomplete conflict outcomes remain censored and all4offered stay denominator. This report is not A5 acceptance.\n\n' if measured else
        '# W09 readiness collection\n\nPASS means complete bounded safe conflict evidence. This population is excluded from performance results and is not A5 acceptance.\n\n')+
        '\n'.join('- '+item for item in limitations)+'\n').encode('ascii')
    bundle={'benchmark-result.json':encode(result),'companion.json':encode(companion),'identity.json':encode(identity),
        'w09.json':encode(public),'resources.json':resource_encoding(resources),'experiment-report.md':text}
    inputs.check();return bundle


def export_payloads(execution, *, drain=False, w07=False):
    require(execution in ('concurrent', 'sequential', 'w06', 'w09', 'recovery', 'privacy-memo'), 'EXPORT_EXECUTION_KIND')
    if execution == 'w06':
        require(not drain and not w07, 'W06_EXACT_EXPORT_KIND')
        return W06_PAYLOADS
    if execution == 'privacy-memo':
        require(not drain and not w07, 'PRIVACY_EXACT_EXPORT_KIND')
        return PRIVACY_PAYLOADS
    if execution == 'recovery':
        require(not drain and not w07, 'RECOVERY_EXACT_EXPORT_KIND')
        return RECOVERY_PAYLOADS
    if execution == 'w09':
        require(not drain and not w07, 'W09_EXACT_EXPORT_KIND')
        return W09_PAYLOADS
    require(type(drain) is bool and (not drain or execution == 'sequential'), 'EXPORT_DRAIN_KIND')
    require(type(w07) is bool and (not w07 or execution == 'concurrent' and not drain), 'EXPORT_W07_KIND')
    if w07:
        return W07_PAYLOADS
    if drain:
        return SEQUENTIAL_DRAIN_PAYLOADS
    return SEQUENTIAL_PAYLOADS if execution == 'sequential' else PAYLOADS


def write_candidate(path, bundle, *, execution='concurrent'):
    require(execution != 'recovery', 'RECOVERY_PREPARED_CANDIDATE_REQUIRED')
    require(set(bundle) == export_payloads(execution, drain='drain.json' in bundle, w07='w07.json' in bundle), 'CANDIDATE_ALLOWLIST')
    path.mkdir(mode=0o700)
    for name, raw in bundle.items():
        H.write_new(path / name, raw)
    H.write_new(path / 'files-sha256.json', encode({'schema': 'cec-private-' + execution + '-files-v1',
        'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'files_sha256': {name: sha(raw) for name, raw in bundle.items()}}))
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class ExportInputs:
    """Bind decisions to capped opened bytes, then detect drift at placement.

    This is a stopped-run evidence check, not a lock against arbitrary writers.
    Every readback precedes a successful return; post-placement failure uses
    combine's existing private rollback path.
    """
    def __init__(self):
        self.inputs = {}

    @staticmethod
    def snapshot(path, private, *, json_content=True):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb') as stream:
                before = os.fstat(stream.fileno())
                require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                        and (not private or before.st_mode & 0o077 == 0), 'EXPORT_INPUT_FILE')
                require(0 < before.st_size <= S.MAX_PUBLIC_JSON, 'EXPORT_INPUT_BOUND')
                raw = stream.read(S.MAX_PUBLIC_JSON + 1)
                require(len(raw) == before.st_size, 'EXPORT_INPUT_CHANGED')
                fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
                expected = tuple(getattr(before, key) for key in fields)
                require(all(tuple(getattr(info, key) for key in fields) == expected for info in
                            (os.fstat(stream.fileno()), path.stat(follow_symlinks=False))), 'EXPORT_INPUT_CHANGED')
        except OSError:
            raise Failure('EXPORT_INPUT_READ') from None
        return (H.parse(raw) if json_content else raw), sha(raw)

    def read(self, path, *, private=True, json_content=True):
        value, digest = self.snapshot(path, private, json_content=json_content)
        require(path not in self.inputs or self.inputs[path] == (private, digest, json_content), 'EXPORT_INPUT_CHANGED')
        self.inputs[path] = (private, digest, json_content)
        return value, digest

    def check(self):
        for path, (private, digest, json_content) in self.inputs.items():
            require(self.snapshot(path, private, json_content=json_content)[1] == digest, 'EXPORT_INPUT_CHANGED')


def privacy_builder(freezes):
    relative = 'scripts/cec-a4-privacy-inputs.py'
    require(relative in freezes['source_sha256'], 'PRIVACY_FROZEN_BUILDER_REQUIRED')
    code = S.reviewed_source(ROOT / relative, freezes['source_sha256'][relative])
    spec = importlib.util.spec_from_file_location('cec_frozen_privacy_builder', ROOT / relative)
    case = importlib.util.module_from_spec(spec)
    exec(compile(code, str(ROOT / relative), 'exec'), case.__dict__)
    def frozen_module(relative, name):
        require(relative in freezes['source_sha256'], 'PRIVACY_FROZEN_CHECKER_REQUIRED')
        raw = S.reviewed_source(ROOT / relative, freezes['source_sha256'][relative])
        selected = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, ROOT / relative))
        exec(compile(raw, str(ROOT / relative), 'exec'), selected.__dict__)
        return selected
    case.load = frozen_module
    return case


def privacy_candidate_readback(run,directory,candidate,supervisor,freezes,inputs,authority,authority_hash):
    require(directory==run.path/'evidence/concurrent-a4-privacy-memo-01'
        and candidate==directory/'candidate-summary-a4-privacy-memo', 'PRIVACY_FIXED_CANDIDATE_SCOPE')
    case=privacy_builder(freezes)
    require(authority.get('schema')=='cec-a4-privacy-memo-authority-v1'
        and authority.get('state')=='REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN'
        and authority.get('source_commit')==run.manifest['code_commit']
        and authority.get('source_sha256')==freezes['source_sha256']
        and authority['driver_freeze']['sha256']==freezes['driver_freeze_sha256']
        and authority['network_freeze']['sha256']==freezes['network_freeze_sha256']
        and run.manifest.get('dirty_tree')==[], 'PRIVACY_QUALIFIED_SOURCE_BINDING')
    native,native_hash=inputs.read(directory/'privacy-native.json')
    require(native==supervisor.get('a4_privacy'),'PRIVACY_NATIVE_RESULT_CHANGED')
    generated,generated_hash=inputs.read(run.path/'generated-public.json')
    require(generated.get('wallet_names')==case.WALLETS and generated_hash==run.manifest['immutable_files_sha256']['generated-public.json'], 'PRIVACY_COMPLETE_WALLET_ROSTER')
    workload,workload_hash=inputs.read(run.path/'evidence/privacy-memo-inputs/workload.json')
    require(workload==case.workload() and workload_hash==supervisor['workload_sha256'],'PRIVACY_PLACEHOLDER_WORKLOAD_PIN')
    hashes={'supervisor_result':inputs.read(directory/'result.json')[1], 'closeout':inputs.read(directory/'closeout.json')[1],
        'run_manifest':run.manifest_hash,'driver_freeze':freezes['driver_freeze_sha256'],'network_freeze':freezes['network_freeze_sha256'],
        'privacy_native_result':native_hash,'workload':workload_hash,'privacy_authority':digest_value(authority_hash)}
    expected=case.bundle_values(run,supervisor,native,authority,hashes)
    require({v.name for v in candidate.iterdir()}==PRIVACY_PAYLOADS|{'files-sha256.json'},'PRIVACY_CANDIDATE_ALLOWLIST')
    bundle={}
    for name in PRIVACY_PAYLOADS:
        raw,_=inputs.read(E.helper.source_file(candidate,name),json_content=False)
        if name in expected:require(H.parse(raw)==expected[name],'PRIVACY_CANDIDATE_TYPED_BINDING')
        bundle[name]=raw
    inputs.check();return bundle

def recovery_builder(freezes):
    relative = 'scripts/cec-a4-recovery-inputs.py'
    require(relative in freezes['source_sha256'], 'RECOVERY_FROZEN_BUILDER_REQUIRED')
    code = S.reviewed_source(ROOT / relative, freezes['source_sha256'][relative])
    spec = importlib.util.spec_from_file_location('cec_frozen_recovery_builder', ROOT / relative)
    case = importlib.util.module_from_spec(spec)
    exec(compile(code, str(ROOT / relative), 'exec'), case.__dict__)
    def frozen_module(relative, name):
        require(relative in freezes['source_sha256'], 'RECOVERY_FROZEN_CHECKER_REQUIRED')
        raw = S.reviewed_source(ROOT / relative, freezes['source_sha256'][relative])
        selected = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, ROOT / relative))
        exec(compile(raw, str(ROOT / relative), 'exec'), selected.__dict__)
        return selected
    case.load = frozen_module
    return case


def recovery_candidate_readback(run, directory, candidate, supervisor, freezes, inputs, authority, authority_hash):
    """Read the already prepared recovery candidate against actual stopped state."""
    require(directory == run.path / 'evidence' / directory.name
            and re.fullmatch(r'concurrent-a4-recovery-0[1-4]', directory.name)
            and candidate == directory / 'candidate-summary-a4-recovery', 'RECOVERY_FIXED_CANDIDATE_SCOPE')
    case = recovery_builder(freezes)
    require(authority.get('schema') == 'cec-a4-successor-recovery-authority-v1'
            and authority.get('state') == 'REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN'
            and authority.get('source_commit') == run.manifest['code_commit']
            and authority.get('source_sha256') == freezes['source_sha256']
            and authority['driver_freeze']['sha256'] == freezes['driver_freeze_sha256']
            and authority['network_freeze']['sha256'] == freezes['network_freeze_sha256'], 'RECOVERY_QUALIFIED_SOURCE_BINDING')
    require(type(run.manifest.get('dirty_tree')) is list and run.manifest['dirty_tree'] == []
            and run.manifest['mode'] == 'cec' and supervisor.get('cleanup_failure_codes') == []
            and supervisor.get('stopped', {}).get('process_records') == 8, 'RECOVERY_CLEAN_STOPPED_SOURCE')
    native, native_hash = inputs.read(directory / 'a4-recovery/result.json')
    require(native == supervisor.get('a4_recovery'), 'RECOVERY_NATIVE_RESULT_CHANGED')
    replay = supervisor['verified_replay']
    try:
        public = case.projection(native, replay)
    except (ValueError, KeyError, TypeError):
        raise Failure('RECOVERY_TYPED_NATIVE_PROJECTION') from None
    public['run_id'] = run.manifest['run_id']
    generated, generated_hash = inputs.read(run.path / 'generated-public.json')
    require(generated.get('wallet_names') == case.WALLETS
            and generated_hash == run.manifest['immutable_files_sha256']['generated-public.json'], 'RECOVERY_COMPLETE_WALLET_ROSTER')
    workload, workload_hash = inputs.read(run.path / 'evidence/a4-recovery-inputs/workload.json')
    require(workload == case.workload() and workload_hash == supervisor['workload_sha256'], 'RECOVERY_ACTUAL_PLACEHOLDER_WORKLOAD')
    hashes = {'supervisor_result': inputs.read(directory / 'result.json')[1],
        'closeout': inputs.read(directory / 'closeout.json')[1], 'run_manifest': run.manifest_hash,
        'driver_freeze': freezes['driver_freeze_sha256'], 'network_freeze': freezes['network_freeze_sha256'],
        'recovery_native_result': native_hash, 'workload': workload_hash, 'recovery_authority': digest_value(authority_hash)}
    identity = {'schema': 'cec-a4-recovery-identity-v1', 'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
        **{key: run.manifest[key] for key in ('run_id', 'mode', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256')},
        'kind': 'real_wallet', 'source_tree_dirty': False, 'source_commit': authority['source_commit'],
        'source_sha256': freezes['source_sha256'], 'input_sha256': hashes,
        'exporter_sha256': freezes['source_sha256']['scripts/cec-a4-recovery-inputs.py'],
        'workload_sha256': workload_hash, 'profile': freezes['profile'], 'performance_population': False,
        'required_wallet_scan_groups': [4, 1],
        'wallet_scan_grouping': 'all4 original wallets, then independently restored wallet and keyring'}
    stopped = {key: replay[key] for key in ('status', 'validators', 'height')}
    stopped.update(schema='cec-a4-recovery-stopped-replay-v1', run_id=run.manifest['run_id'],
        mode='cec', verified_signed_full_replay=True)
    expected = {'identity.json': identity, 'recovery.json': public, 'stopped-replay.json': stopped,
        'companion.json': {'schema': 'cec-a4-recovery-companion-v1', 'status': 'PASS_PRIVACY_SCANS_PENDING',
            'run_id': run.manifest['run_id'], 'required_wallet_scan_groups': [4, 1], 'performance_population': False}}
    require({path.name for path in candidate.iterdir()} == RECOVERY_PAYLOADS | {'files-sha256.json'}, 'RECOVERY_CANDIDATE_ALLOWLIST')
    bundle = {}
    for name in RECOVERY_PAYLOADS:
        raw, _ = inputs.read(E.helper.source_file(candidate, name), json_content=False)
        if name in expected:
            require(H.parse(raw) == expected[name], 'RECOVERY_CANDIDATE_TYPED_BINDING')
        bundle[name] = raw
    inputs.check()
    return bundle


def collection_inputs(run, directory, execution):
    inputs = ExportInputs()
    supervisor, result_hash = inputs.read(directory / 'result.json')
    closeout, closeout_hash = inputs.read(directory / 'closeout.json')
    stopped_context(supervisor, closeout, run.manifest, run.manifest_hash, result_hash,
        execution='concurrent' if execution in ('w06', 'w09') else execution)
    if execution == 'w06':
        require(supervisor.get('driver', {}).get('schema') in ('cec-a5-w06-readiness-result-v1', 'cec-a5-w06-measured-result-v1')
                and supervisor['driver'].get('state') == 'PASS'
                and supervisor.get('honest_driver', {}).get('state') == 'PASS'
                and supervisor.get('cleanup_failure_codes') == [], 'W06_TYPED_STOPPED_CONTEXT')
    if execution=='w09':
        require(supervisor.get('driver',{}).get('schema')=='cec-a5-w09-driver-checked-v1'
                and supervisor['driver']['state']=='PASS' and supervisor.get('cleanup_failure_codes')==[], 'W09_TYPED_STOPPED_CONTEXT')
    if execution == 'recovery':
        native, native_hash = inputs.read(directory/'a4-recovery/result.json')
        require(native == supervisor.get('a4_recovery')
                and closeout.get('recovery_native_result_sha256') == native_hash, 'RECOVERY_CLOSEOUT_NATIVE_DIGEST')
        require(supervisor.get('kind') == 'real_wallet' and run.manifest['mode'] == 'cec'
                and supervisor.get('cleanup_failure_codes') == []
                and supervisor.get('stopped', {}).get('status') == 'STOPPED'
                and supervisor['stopped'].get('history_preserved') is True
                and supervisor['stopped'].get('process_records') == 8
                and supervisor.get('a4_recovery', {}).get('schema') == 'cec-a4-successor-recovery-native-result-v1'
                and supervisor['a4_recovery'].get('status') == 'PASS', 'RECOVERY_TYPED_STOPPED_CONTEXT')
    if execution=='privacy-memo':
        native,native_hash=inputs.read(directory/'privacy-native.json')
        require(native==supervisor.get('a4_privacy') and closeout.get('privacy_native_result_sha256')==native_hash
            and native.get('schema')=='cec-a4-privacy-memo-native-result-v1'
            and native.get('status')=='NATIVE_CAPTURE_PASS_SUPPLEMENTAL_SCAN_NOT_RUN'
            and supervisor.get('cleanup_failure_codes')==[] and supervisor.get('stopped',{}).get('process_records')==8,
            'PRIVACY_TYPED_STOPPED_CONTEXT')
    return inputs, supervisor, {'supervisor_result': result_hash, 'closeout': closeout_hash}


def combine(lab, run, directory, candidate, bundle, base, *, execution='concurrent', context_inputs=None,
            recovery_authority=None, privacy_authority=None):
    identity = H.parse(bundle['identity.json'])
    payloads = export_payloads(execution, drain=identity.get('schema') == 'cec-sequential-namespace-identity-v2',
                               w07=identity.get('schema') == 'cec-w07-experiment-identity-v1')
    require(set(bundle) == payloads, 'CANDIDATE_ALLOWLIST')
    require(identity['schema'] in ({'cec-sequential-namespace-identity-v1', 'cec-sequential-namespace-identity-v2'} if execution == 'sequential' else
            ({'cec-a5-w06-readiness-identity-v1', 'cec-a5-w06-measured-identity-v1'} if execution == 'w06' else
            ({('cec-a4-recovery-identity-v1' if execution=='recovery' else 'cec-a4-privacy-memo-identity-v1')} if execution in ('recovery','privacy-memo') else
            ({'cec-a5-w09-readiness-identity-v1','cec-a5-w09-measured-identity-v1'} if execution == 'w09' else
            {'cec-concurrent-calibration-identity-v1', 'cec-concurrent-experiment-identity-v2',
             'cec-concurrent-experiment-identity-v3', 'cec-w05-readiness-identity-v1', 'cec-w07-experiment-identity-v1',
             'cec-w08-experiment-identity-v1'})))), 'EXPORT_IDENTITY_KIND')
    if context_inputs is not None:
        context_inputs.check()
    inputs, supervisor, collection_hashes = collection_inputs(run, directory, execution)
    if execution == 'w06':
        checked_bundle = candidate_bundle(run, directory, supervisor, supervisor['freezes'],
            {**identity['input_sha256'], **collection_hashes})
        require(all(bundle[name] == checked_bundle[name] for name in payloads if name != 'experiment-report.md'),
                'W06_CANDIDATE_READBACK_CHANGED')
    if execution == 'recovery':
        require(type(recovery_authority) is tuple and len(recovery_authority) == 2, 'RECOVERY_REVIEWED_AUTHORITY_REQUIRED')
        authority, authority_hash = recovery_authority
        require(recovery_candidate_readback(run, directory, candidate, supervisor, supervisor['freezes'],
            inputs, authority, authority_hash) == bundle, 'RECOVERY_CANDIDATE_READBACK_CHANGED')
    if execution=='privacy-memo':
        require(type(privacy_authority)is tuple and len(privacy_authority)==2,'PRIVACY_REVIEWED_AUTHORITY_REQUIRED')
        require(privacy_candidate_readback(run,directory,candidate,supervisor,supervisor['freezes'],inputs,*privacy_authority)==bundle,'PRIVACY_CANDIDATE_READBACK_CHANGED')
    require(all(identity['input_sha256'].get(name) == digest for name, digest in collection_hashes.items()),
            'EXPORT_COLLECTION_BINDING')
    def unchanged():
        inputs.check()
        if context_inputs is not None:
            context_inputs.check()
    helper = E.helper
    authenticated_identity = copy.deepcopy(identity)
    measured_base = attach_measured_context(run, directory, supervisor, supervisor.get('freezes', {}), authenticated_identity, inputs)
    require(authenticated_identity == identity, 'MEASURED_IDENTITY_READBACK_CHANGED')
    base = S.canonical(base, SUPPORT / 'evidence' if measured_base is not None else SUPPORT / 'evidence/lab')
    if base.name == 'report.json' and base.is_file():
        base = base.parent
    core, core_hash = inputs.read(helper.source_file(base, 'report.json'), private=False)
    require(core['status'] == core['private_key_scan'] == 'PASS' and core['run_id'] == run.manifest['run_id']
        and core['output'] == str(base)
        and (base == measured_base if measured_base is not None else base.parent == SUPPORT / 'evidence/lab' / run.manifest['run_id']),
        'BASE_CONTEXT')
    table_path = helper.source_file(candidate, 'files-sha256.json')
    require({path.name for path in candidate.iterdir()} == payloads | {'files-sha256.json'}, 'CANDIDATE_DIRECTORY_ALLOWLIST')
    table, table_hash = inputs.read(table_path)
    keys(table, ('schema', 'privacy_export_status', 'files_sha256'))
    table_schema = 'cec-private-a4-privacy-memo-files-v1' if execution=='privacy-memo' else 'cec-private-a4-recovery-files-v1' if execution == 'recovery' else 'cec-private-' + execution + '-files-v1'
    require(table['schema'] == table_schema and table['privacy_export_status'] == 'NOT_SCANNED_PRIVATE_STAGING'
        and set(table['files_sha256']) == payloads, 'CANDIDATE_ALLOWLIST')
    for name in payloads:
        source = helper.source_file(candidate, name)
        require(S.sha(source) == table['files_sha256'][name] == sha(bundle[name]), 'CANDIDATE_PROJECTION_CHANGED')
    require(type(core['files_sha256']) is dict and 1 <= len(core['files_sha256']) <= 4096
        and not any(name.startswith('benchmarks/') for name in core['files_sha256']), 'CORE_ALLOWLIST')
    replay_scope = E.validate_replay_bundle(base, core['files_sha256'], supervisor, run.manifest)
    prefix = 'benchmarks/' + directory.name + '/'
    files = {name: (helper.source_file(base, name), value) for name, value in core['files_sha256'].items()}
    files.update({prefix + name: (helper.source_file(candidate, name), expected) for name, expected in table['files_sha256'].items()})
    files[prefix + 'files-sha256.json'] = (table_path, table_hash)
    require(len(files) <= 4096 and sum(path.stat().st_size for path, _ in files.values()) <= MAX_TOTAL, 'COMBINED_BOUND')
    unchanged()
    stage = run.path / 'evidence' / (execution + '-export-staging-' + uuid.uuid4().hex)
    lab.new_directory(stage)
    destination, reserved = None, False
    try:
        patterns = helper.actual_patterns(lab, run)
        hashes, total = {}, 0
        for name, (source, expected) in sorted(files.items()):
            require(S.sha(source) == digest_value(expected), 'SOURCE_HASH_CHANGED')
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(source, target)
            require(S.sha(target) == expected, 'COPY_HASH_CHANGED')
            total += helper.scan(target, patterns)
            require(total <= MAX_TOTAL, 'COMBINED_SCAN_BOUND')
            hashes[name] = expected
        destination = SUPPORT / 'evidence/lab' / run.manifest['run_id'] / (
            time.strftime('%Y%m%dT%H%M%S', time.gmtime()) + '-' + execution + '-' + uuid.uuid4().hex[:8])
        result = {'status': 'PASS', 'run_id': run.manifest['run_id'], 'private_key_scan': 'PASS', 'files_sha256': hashes,
            'scope': ('Scanned core plus typed genuine memo payment capture; separate supplemental scan required; no native gate acceptance.' if execution=='privacy-memo' else 'Scanned core plus typed sender disappearance and restored-wallet recovery; no benchmark or A4/A5 verdict.' if execution == 'recovery' else
                      'Scanned core plus typed W06 mixed pressure and separate honest payments; no A4/A5 verdict.' if execution == 'w06' else
                      'Scanned core plus bounded sequential E2E experiment; no A4/A5 verdict.' if execution == 'sequential' else
                      'Scanned core plus excluded concurrent calibration; no A4/A5 verdict.'
                      if H.parse(bundle['identity.json'])['schema'] == 'cec-concurrent-calibration-identity-v1' else
                      'Scanned core plus bounded independent arrival experiment; no A4/A5 verdict.'), 'replay_binding': replay_scope,
            'source_core_report_sha256': core_hash, 'source_candidate_manifest_sha256': table_hash,
            'scanner_sha256': S.sha(Path(__file__)), 'bytes_scanned': total, 'matcher_count': len(patterns),
            'scan_scope': 'files_sha256 payload bytes counted; report separately scanned before placement',
            'wallet_derived_scan': 'NOT_RUN_FOR_THIS_EXPORT',
            'required_wallet_scan_groups': H.parse(bundle['identity.json'])['required_wallet_scan_groups'], 'output': str(destination)}
        report_raw = encode(result)
        lab.write_new(stage / 'report.json', report_raw)
        require(helper.scan(stage / 'report.json', patterns) + total <= MAX_TOTAL, 'COMBINED_SCAN_BOUND')
        require(not any(run.check_process(record) for record in run.processes()), 'RUN_RESTARTED_DURING_EXPORT')
        unchanged()
        destination.parent.mkdir(parents=True, exist_ok=True)
        lab.new_directory(destination)
        reserved = True
        os.rename(stage, destination)
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        for name, expected in hashes.items():
            require(S.sha(destination / name) == expected, 'EXPORTED_HASH_CHANGED')
        require(S.sha(destination / 'report.json') == sha(report_raw)
            and helper.read_json(destination / 'report.json') == result, 'EXPORTED_REPORT_CHANGED')
        unchanged()
        require(not any(run.check_process(record) for record in run.processes()), 'RUN_RESTARTED_DURING_EXPORT')
        return result
    except BaseException:
        if reserved and destination.exists() and not stage.exists():
            os.rename(destination, stage)
        elif reserved and destination.exists() and stage.exists():
            destination.rmdir()  # Only our positively reserved, still-empty directory.
        if stage.exists():
            if (stage / 'report.json').exists():
                failed = helper.read_json(stage / 'report.json'); failed['status'] = 'FAIL'
                lab.atomic_json(stage / 'report.json', failed)
            lab.atomic_json(stage / 'EXPORT-FAILED.json', {'status': 'FAIL', 'retained_privately': True})
        raise


def stopped_context(supervisor, closeout, manifest, manifest_hash, result_hash, *, execution='concurrent'):
    export_payloads(execution)
    schema = 'cec-sequential-namespace-supervisor-v1' if execution == 'sequential' else 'cec-concurrent-supervisor-v1'
    driver_v2 = execution == 'sequential' and supervisor.get('driver', {}).get('schema') == 'cec-sequential-driver-observation-v2'
    if driver_v2:
        sequential_driver_terminal(supervisor['driver'], supervisor['driver_exit_code'])
    require(supervisor['schema'] == schema and supervisor['status'] == 'PASS'
        and type(supervisor['driver_exit_code']) is int and (driver_v2 or supervisor['driver_exit_code'] == 0)
        and supervisor['run_id'] == manifest['run_id'] and supervisor['manifest_sha256'] == manifest_hash
        and supervisor['mode'] == manifest['mode'] and supervisor['cgroup_io_mode'] in {'required', 'unavailable'}
        and supervisor.get('lifecycle_task_io', {}).get('complete') is True,
        'COMPLETE_COLLECTION_REQUIRED')
    recovery = execution == 'recovery'
    privacy = execution == 'privacy-memo'
    closeout_execution = 'concurrent' if recovery or privacy else execution
    require(closeout['schema'] == 'cec-' + closeout_execution + '-closeout-v1' and closeout['status'] == 'PASS'
        and closeout['supervisor_result_status'] == 'PASS' and closeout['run_id'] == manifest['run_id']
        and closeout['cgroup_io_mode'] == supervisor['cgroup_io_mode']
        and closeout.get('lifecycle_accounting_complete') is True
        and closeout.get('resource_accounting_disposition') ==
            ('RECOVERY_LIFECYCLE_ONLY_NO_RESOURCE_MEASUREMENT' if recovery else 'PRIVACY_LIFECYCLE_ONLY_NO_RESOURCE_MEASUREMENT' if privacy else 'MATCHING_LIFECYCLE_ACCOUNTING')
        and closeout['result_sha256'] == result_hash, 'STOPPED_CLOSEOUT_REQUIRED')
    if recovery:
        require(supervisor.get('kind') == 'real_wallet' and supervisor.get('mode') == 'cec'
                and supervisor.get('performance_population') is False and supervisor.get('measured_actions') == 0
                and supervisor.get('a4_recovery',{}).get('status') == 'PASS'
                and supervisor.get('cleanup_failure_codes') == [], 'RECOVERY_CLOSEOUT_EXACT_SCOPE')
    if privacy:
        require(supervisor.get('kind')=='real_wallet' and supervisor.get('mode')=='cec'
            and supervisor.get('performance_population') is False and supervisor.get('measured_actions')==0
            and supervisor.get('scenario_actions')==1
            and supervisor.get('a4_privacy',{}).get('status')=='NATIVE_CAPTURE_PASS_SUPPLEMENTAL_SCAN_NOT_RUN'
            and supervisor.get('cleanup_failure_codes')==[], 'PRIVACY_CLOSEOUT_EXACT_SCOPE')
    if execution == 'sequential':
        require(supervisor.get('cleanup_failure_codes') == [] and supervisor.get('kind') == 'real_wallet'
            and not any(name in supervisor for name in ('failure_code', 'cleanup_error', 'evidence_error', 'termination_signal')),
            'SEQUENTIAL_FAILED_SUPERVISOR_PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'combine'])
    for name in ('run-dir', 'driver-freeze', 'network-freeze'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('name', 'candidate-name'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--base-report', type=Path)
    parser.add_argument('--execution', choices=['concurrent', 'sequential', 'w06', 'w09', 'recovery', 'privacy-memo'], default='concurrent')
    parser.add_argument('--recovery-authority', type=Path)
    parser.add_argument('--privacy-authority', type=Path)
    args = parser.parse_args()
    require_schema_validator()
    os.umask(0o077)
    for name in (args.name, args.candidate_name):
        require(re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', name), 'BOUNDED_NAME')
    selected_recovery = args.execution == 'recovery'
    selected_privacy = args.execution == 'privacy-memo'
    require((selected_privacy and args.action=='combine' and args.privacy_authority is not None
        and args.name=='a4-privacy-memo-01' and args.candidate_name=='a4-privacy-memo')
        or (not selected_privacy and args.privacy_authority is None),'PRIVACY_COMBINE_ONLY')
    require((selected_recovery and args.action == 'combine' and args.recovery_authority is not None
             and re.fullmatch(r'a4-recovery-0[1-4]', args.name) and args.candidate_name == 'a4-recovery')
            or (not selected_recovery and args.recovery_authority is None), 'RECOVERY_COMBINE_ONLY')
    lab, run = S.load_reviewed_run(S.load_lifecycle(), args.run_dir)
    sequential = args.execution == 'sequential'
    selected_w09 = args.execution == 'w09'
    selected_w06 = args.execution == 'w06'
    directory = S.canonical(run.path / 'evidence' / (('concurrent' if selected_w06 or selected_w09 or selected_recovery or selected_privacy else args.execution) + '-' + args.name), run.path)
    recovery_authority = None
    privacy_authority = None
    with run.lock(False):
        require(not any(run.check_process(record) for record in run.processes()), 'RUN_NOT_STOPPED')
        inputs, supervisor, collection_hashes = collection_inputs(run, directory, args.execution)
        before = supervisor['resource_contract_before']
        S.stopped_unit(S.systemd_properties(before['unit'], ['Id', 'LoadState', 'ActiveState', 'MainPID', 'InvocationID']), before)
        for field in ('driver_sha256', 'driver_freeze_sha256', 'network_freeze_sha256'):
            setattr(args, field, supervisor['freezes'][field])
        if sequential:
            driver = S.read_json(S.canonical(args.driver_freeze, SUPPORT / 'evidence'))
            V.validate_driver_build(driver, S)
        else:
            driver, _, _ = S.resolve_driver_freeze(args.driver_freeze, args.driver_freeze_sha256)
        args.driver = Path(driver['binaries']['driver']['path'])
        if sequential:
            _, freezes = V.load_freezes(args, run, S)
        elif selected_privacy:
            workload_path=run.path/'evidence/privacy-memo-inputs/workload.json'
            workload,workload_hash=inputs.read(workload_path)
            require(workload_hash==supervisor['workload_sha256'],'PRIVACY_WORKLOAD_FREEZE_SELECTION')
            schedule=S.validate_workload(workload);_,freezes=S.load_freezes(args,run,schedule['schema'])
            case=privacy_builder(freezes);authority_path=S.canonical(args.privacy_authority,SUPPORT/'evidence')
            authority,authority_hash=inputs.read(authority_path,private=False)
            require(case.qualified(authority_path,S)==authority and authority['source_sha256']==freezes['source_sha256'],'PRIVACY_AUTHORITY_CHANGED')
            privacy_authority=(authority,authority_hash)
        elif selected_recovery:
            workload_path = run.path / 'evidence/a4-recovery-inputs/workload.json'
            workload, workload_hash = inputs.read(workload_path)
            require(workload_hash == supervisor['workload_sha256'], 'RECOVERY_WORKLOAD_FREEZE_SELECTION')
            schedule = S.validate_workload(workload)
            _, freezes = S.load_freezes(args, run, schedule['schema'])
            case = recovery_builder(freezes)
            authority_path = S.canonical(args.recovery_authority, SUPPORT / 'evidence')
            authority, authority_hash = inputs.read(authority_path, private=False)
            require(case.qualified(authority_path, S) == authority
                    and authority['source_sha256'] == freezes['source_sha256'], 'RECOVERY_REVIEWED_AUTHORITY_CHANGED')
            recovery_authority = (authority, authority_hash)
        elif selected_w09:
            wrapper = S.read_json(directory/'private/w09-plan.json',private=True)
            require(wrapper.get('schema')=='cec-a5-w09-driver-plan-v1'
                    and S.sha(directory/'private/w09-plan.json')==supervisor['plans']['wrapper_sha256'], 'W09_PRIVATE_PLAN_PIN')
            _,freezes=S.load_freezes(args,run,'cec-concurrent-load-plan-v1')
            authority_ref=supervisor['w09_authority']
            authority_path=S.canonical(Path(authority_ref['path']),SUPPORT/'evidence')
            authority,authority_pin=inputs.read(authority_path,private=False)
            require(authority_pin==authority_ref['sha256'] and authority['source_sha256']==freezes['source_sha256'], 'W09_FROZEN_AUTHORITY')
            controller=ROOT/'crates/cec-lab/tests/a5_conflict_native.py'
            code=S.reviewed_source(controller,freezes['source_sha256']['crates/cec-lab/tests/a5_conflict_native.py'])
            spec=importlib.util.spec_from_file_location('cec_w09_frozen_collector_contract',controller)
            case=importlib.util.module_from_spec(spec)
            exec(compile(code,str(controller),'exec'),case.__dict__)
            if authority.get('schema') == OWNER_TYPED_SCHEMAS['W09']:
                owner_typed_collector_authority(case, authority, run, directory, supervisor, freezes, inputs,
                                                kind='W09', purpose=wrapper['purpose'])
            else:
                case.authority(authority,{'input':{'build_freeze':authority['build_freeze']}},freezes,S,wrapper['purpose'])
            require(authority['source_commit']==run.manifest['code_commit'],'W09_RUN_SOURCE_COMMIT_JOIN')
        else:
            wrapper = S.read_json(directory / 'private/concurrent-plan.json', private=True)
            require((wrapper.get('w07_barrier', {}).get('schema') == 'cec-w06-driver-barrier-v1') is selected_w06,
                    'W06_EXPLICIT_EXPORT_EXECUTION')
            S.validate_concurrent_plan(wrapper)
            require(S.sha(directory / 'private/concurrent-plan.json') == supervisor['plans']['wrapper_sha256'], 'PRIVATE_PLAN_CHANGED')
            _, freezes = S.load_freezes(args, run, wrapper['schema'],
                **({'concurrent_plan': wrapper} if 'w07_barrier' in wrapper else {}))
            if wrapper['schema'] == 'cec-concurrent-load-plan-v4':
                ref = keys(supervisor.get('w08_node_build'), ('path', 'sha256'))
                node_path = S.canonical(Path(ref['path']), SUPPORT / 'evidence')
                node_build, node_pin = inputs.read(node_path, private=False)
                require(node_pin == digest_value(ref['sha256']), 'W08_NODE_BUILD_CHANGED')
                network = S.read_json(S.canonical(args.network_freeze, SUPPORT / 'evidence'))
                S.validate_w08_node_build(node_build, driver, network)
        require(freezes == supervisor['freezes'] and supervisor['supervisor_sha256'] == PINS['supervisor'][1]
            and supervisor['validated_resource_settings'] == run.manifest['resources'], 'FROZEN_SUPERVISOR_CONTEXT')
        for field in ('driver_freeze', 'network_freeze'):
            path = S.canonical(getattr(args, field), SUPPORT / 'evidence')
            require(inputs.read(path, private=False)[1] == freezes[field + '_sha256'], 'FROZEN_EXPORT_INPUT_CHANGED')
        replay = supervisor['verified_replay']
        require(replay['status'] == 'PASS' and replay['validators'] == 4 and 1 <= integer(replay['height'], 4096)
            and replay['verified']['status'] == 'VERIFIED_SIGNED_FULL_REPLAY', 'COMPLETE_REPLAY_REQUIRED')
        plan_names = ([] if selected_recovery or selected_privacy else
                     [('w09-plan.json','wrapper_sha256'),('warmup-plan.json','reference_sha256')] if selected_w09 else
                     [('driver-plan.json', 'reference_sha256'), ('driver-plan.json', 'wrapper_sha256')] if sequential else
                      [('reference-plan.json', 'reference_sha256'), ('concurrent-plan.json', 'wrapper_sha256')])
        for filename, field in plan_names:
            plan = S.canonical(directory / 'private' / filename, run.path, True)
            require(inputs.read(plan)[1] == digest_value(supervisor['plans'][field]), 'PRIVATE_PLAN_CHANGED')
        hashes = {'run_manifest': run.manifest_hash, **collection_hashes, 'driver_freeze': args.driver_freeze_sha256,
            'network_freeze': args.network_freeze_sha256}
        if not selected_recovery and not selected_privacy:
            hashes.update(private_reference_plan=supervisor['plans']['reference_sha256'],
                private_wrapper_plan=supervisor['plans']['wrapper_sha256'])
        candidate = directory / ('candidate-summary-' + args.candidate_name)
        bundle = (privacy_candidate_readback(run,directory,candidate,supervisor,freezes,inputs,*privacy_authority) if selected_privacy else
                  recovery_candidate_readback(run, directory, candidate, supervisor, freezes, inputs,
                        *recovery_authority) if selected_recovery else
                  w09_candidate_bundle(run,directory,supervisor,freezes,hashes,inputs) if selected_w09 else
                  (sequential_candidate_bundle if sequential else candidate_bundle)(run, directory, supervisor, freezes, hashes))
        inputs.check()
        if args.action == 'prepare':
            require(args.base_report is None, 'PREPARE_HAS_NO_PUBLIC_EXPORT')
            write_candidate(candidate, bundle, execution=args.execution)
            inputs.check()
            output = {'status': 'PRIVATE_CANDIDATE_WRITTEN', 'run_id': run.manifest['run_id'], 'files': len(bundle) + 1,
                      'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING'}
        else:
            require(args.base_report is not None, 'BASE_REPORT_REQUIRED')
            S.canonical(candidate, run.path)
            result = combine(lab, run, directory, candidate, bundle, args.base_report, execution=args.execution,
                             context_inputs=inputs, recovery_authority=recovery_authority,privacy_authority=privacy_authority)
            output = {key: result[key] for key in ('status', 'run_id', 'output', 'private_key_scan', 'wallet_derived_scan')}
    print(json.dumps(output, sort_keys=True))
    return 0


def cli_main() -> int:
    try:
        return main()
    except Failure as error:
        if error.args == (SCHEMA_VALIDATOR_UNAVAILABLE,):
            print(SCHEMA_VALIDATOR_UNAVAILABLE, file=sys.stderr)
        else:
            print(PRIVATE_FAILURE, file=sys.stderr)
        return 1
    except Exception:
        print(PRIVATE_FAILURE, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(cli_main())
