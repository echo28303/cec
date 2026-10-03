#!/usr/bin/env python3
"""Finite n9 native P1 experiments; raw runtime state stays in ignored storage.

The maintained lab creates each network. An auxiliary immutable bundle supplies
this supervisor and the genuine production-writer corpus preparer. No Cargo,
fixture signing, engine patch, timer change, or native-attempt retry occurs here.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import ctypes
import datetime
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import tomllib
import urllib.parse
import urllib.request

STORE = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store')
SUPPORT = Path('/media/echo/WD4TB1/privacy_coin/cec-support')
HEX = re.compile(r'[0-9a-f]{64}')
MIN_FREE = 16 * 1024**3
MAX_MEASURED = 1000
JSON_MAX_BYTES = 64 * 1024**2
MAX_PHASE_SECONDS = 7200
RESOURCES = dict(checkpoint_interval_ms=15000, proof_workers=2, initializer_proof_threads=2,
    verification_workers=2, node_proof_threads=1, collector_workers=1,
    max_pending=256, max_per_peer=32, request_timeout_ms=10000, engine_workers=1,
    native_block_max_bytes=32*1024**2, aggregate_worker_budget=128)
LIMITS = dict(max_transaction_bytes=10000, max_frame_bytes=65536,
    max_checkpoint_bytes=16*1024**2, max_checkpoint_transactions=1024)
METRIC_ROOTS = {'submitted', 'rejected', 'collector_completed', 'collector_unresolved',
    'reserve', 'publish', 'collector', 'verify', 'storage', 'network', 'admission',
    'verification', 'admission_verification', 'certificates', 'verification_service', 'p1', 'abci', 'writer', 'tree', 'ledger',
    'state_application', 'checkpoint', 'publication_relay_observations'}
HEALTH_FIELDS = ('height', 'reserve_count', 'reserve_budget', 'durable_sequence',
    'backlog', 'verification_active', 'verification_queued', 'ready', 'signing_halted')
TERMINATED = None
MEASUREMENT_SCOPE = 'checkpoint-only native receipt submission; production durable signing preparation excluded'
CACHE_CONDITION = 'partially prewarmed by unchanged production publication relay plus one checkpointed warmup; cache counters determine observed reuse'
LIMITATIONS = ['exact native lock/queue/recheck intervals unavailable without engine modification',
    'sampled RSS may count shared pages; maxima are not summed', 'CPU counters are disjoint own-process counters',
    'same-host topology; finite modest load does not establish maximum TPS',
    'prebuilt durable PUBLISH votes trigger unchanged publication relay before/during native offering',
    'publication relay observations are rolling retained counts; do not sum snapshots or equate them with lifetime counts',
    'rate counts only known initially uncheckpointed IDs committed above the native start head; initial unknowns remain censored']
WINDOW_SEMANTICS = 'interval begins before initial-status census; numerator excludes initially checkpointed/unknown IDs and checkpoints at or below the observed native start head'
RATE_POPULATION = 'known initially uncheckpointed IDs only; unavailable initial observations remain censored outside this numerator'
NATIVE_POPULATION = 'all native transactions above the observed start head; may include excluded/background IDs and is separate from the receipt-rate numerator'
RECHECK_PROBE_SCOPE = 'externally dispatched production ABCI sockets; outside measurement/resource intervals; no new receipt preparation or receipt signatures; unchanged consensus may sign empty blocks'
RECHECK_COUNTERS = ('check_tx_new', 'check_tx_recheck', 'abci_state_rechecks',
    'requests', 'parses', 'state_rechecks', 'proof_checks', 'authorization_checks', 'hits', 'misses', 'joins')
RECHECK_GAUGES = ('cache_items', 'cache_bytes')


class Refused(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def read(path, maximum=JSON_MAX_BYTES):
    need(Path(path).stat().st_size <= maximum, 'JSON_BOUND')
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, 'DUPLICATE_JSON_FIELD')
            result[key] = value
        return result
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs)


def write(path, value, replace=False):
    path = Path(path)
    temporary = path.with_name(path.name+'.next')
    with temporary.open('xb') as stream:
        os.chmod(temporary, 0o600)
        stream.write(encode(value)); stream.flush(); os.fsync(stream.fileno())
    if replace:
        os.replace(temporary, path)
    else:
        try:
            os.link(temporary, path)
        finally:
            temporary.unlink()
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_directory(path, create=False):
    path = Path(path)
    if create:
        path.mkdir(mode=0o700)
    m = path.lstat()
    need(path.is_absolute() and path.resolve() == path and stat.S_ISDIR(m.st_mode)
         and m.st_uid == os.getuid() and not m.st_mode & 0o077, 'PRIVATE_DIRECTORY')
    return path


def inside(root, path):
    root, path = Path(root), Path(path)
    need(path.is_absolute() and path != root and path.is_relative_to(root)
         and '..' not in path.parts and path.resolve() == path, 'PATH_BOUNDARY')
    return path


def module(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    loaded = importlib.util.module_from_spec(spec)
    loader.exec_module(loaded)
    return loaded


def lab_module(repository):
    os.environ['CEC_LAB_REPOSITORY'] = str(repository)
    return module(repository/'scripts/cec-lab', 'cec_p1_lab')


def make_plan(measured):
    need(type(measured) is int and 1 <= measured <= MAX_MEASURED, 'CORPUS_COUNT_BOUND')
    wallets = [dict(name='alice', allocations_atomic=['100', '100']),
               dict(name='bob', allocations_atomic=['100', '100']),
               dict(name='recipient', allocations_atomic=[])]
    for index in range(measured+1):
        wallets += [dict(name=f'p1-s{index:02}', allocations_atomic=['101']),
                    dict(name=f'p1-r{index:02}', allocations_atomic=[])]
    return dict(schema='cec-lab-plan-v0', mode='cec', validator_count=9,
                wallets=wallets, fixed_fee_atomic='1', consensus_limits=dict(LIMITS),
                local=dict(RESOURCES))


def validate_plan(plan):
    need(plan['validator_count'] == 9 and plan['mode'] == 'cec', 'N9_CEC_REQUIRED')
    need(plan['local'] == RESOURCES and plan['consensus_limits'] == LIMITS, 'MATCHED_SETTINGS_REQUIRED')
    need((plan['local']['max_pending']*6+1)*(plan['consensus_limits']['max_frame_bytes']+4)
         <= 512*1024**2, 'NETWORK_FRAME_BUDGET')
    workers = 9*(plan['local']['node_proof_threads']+plan['local']['engine_workers']
        + plan['local']['verification_workers']+plan['local']['collector_workers'])
    workers += plan['local']['proof_workers']
    budget = plan['local']['aggregate_worker_budget']
    need(type(budget) is int and 1 <= budget <= 256 and workers <= budget,
         'LAB_AGGREGATE_WORKER_BUDGET')


def preparation_timeout(measured):
    """Finite wall allowance for setup/proving, separate from measurement."""
    need(type(measured) is int and 1 <= measured <= MAX_MEASURED, 'CORPUS_COUNT_BOUND')
    return min(MAX_PHASE_SECONDS, max(900, 600+30*(measured+1)))


def numeric(value, depth=0):
    """Drop all opaque strings, arbitrary labels, addresses and event identities."""
    if depth > 8:
        return None
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return value if 0 <= value < 2**128 else None
    if type(value) is float:
        return value if math.isfinite(value) else None
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,24}', value):
        return int(value)
    if isinstance(value, dict):
        return {key: numeric(item, depth+1) for key, item in value.items()
                if re.fullmatch(r'[a-z][a-z0-9_]{0,47}', key)
                and key not in ('events', 'diagnostics', 'bench_events', 'context')}
    return None


def safe_metrics(value):
    result = {key: numeric(value[key]) for key in sorted(METRIC_ROOTS & value.keys())}
    if 'diagnostics' in value:
        diagnostics = value['diagnostics']
        rows = [row for row in diagnostics.get('events', []) if row.get('stage') == 'PUBLICATION_RELAY']
        result['publication_relay_observations'] = dict(available=diagnostics.get('available') is True,
            retained_events=len(rows), success=sum(row.get('outcome') == 'SUCCESS' for row in rows),
            errors=sum(row.get('outcome') == 'ERROR' for row in rows),
            diagnostics_evicted=numeric(diagnostics.get('evicted')), last_sequence=numeric(diagnostics.get('last_sequence')))
    return result


def selected_numbers(value, fields):
    return {key:numeric(value[key]) for key in fields if key in value}


def safe_host(value):
    return dict(cpu_affinity_count=numeric(value.get('cpu_affinity_count')),
        free_disk_bytes=numeric(value.get('free_disk_bytes')),
        memory_bytes=selected_numbers(value.get('memory_bytes', {}), ('MemAvailable', 'MemTotal', 'SwapTotal', 'SwapFree')))


def safe_process(value):
    if value is None:
        return None
    result = selected_numbers(value, ('pid', 'start_ticks', 'user_ticks', 'system_ticks', 'threads', 'rss_bytes'))
    result['io'] = selected_numbers(value.get('io', {}),
        ('rchar', 'wchar', 'syscr', 'syscw', 'read_bytes', 'write_bytes', 'cancelled_write_bytes'))
    return result


def safe_generation(value):
    need(isinstance(value, dict) and set(value) == {'pid', 'start_ticks'}
         and all(type(value[k]) is int and value[k] > 0 for k in value), 'PROCESS_GENERATION_REQUIRED')
    return dict(value)


def safe_missing_reason(value):
    need(value in (None, 'PROCESS_UNAVAILABLE', 'GENERATION_CHANGED', 'METRICS_UNAVAILABLE',
         'MEMPOOL_UNAVAILABLE', 'HEIGHT_NOT_COVERED'), 'METRIC_MISSING_REASON')
    return value


def safe_sample(value):
    result = dict(elapsed_ns=numeric(value['elapsed_ns']), driver=safe_process(value.get('driver')), host=safe_host(value['host']))
    need(isinstance(value.get('boot_id_sha256'), str) and HEX.fullmatch(value['boot_id_sha256']), 'BOOT_IDENTITY_REQUIRED')
    result['boot_id_sha256'] = value['boot_id_sha256']
    result['processes'] = []
    for row in value['processes']:
        need(row['role'] in ('node', 'engine') and type(row['operator_index']) is int
             and 0 <= row['operator_index'] < 9, 'SAMPLE_ROLE_BOUND')
        result['processes'].append(dict(role=row['role'], operator_index=row['operator_index'],
            generation=safe_generation(row['generation']), missing_reason=safe_missing_reason(row.get('missing_reason')),
            available=row['available'] is True, counters=safe_process(row) if row['available'] else None))
    if 'nodes' in value:
        need(len(value['nodes']) == 9, 'METRIC_ROSTER_BOUND')
        result['nodes'] = [dict(available=row['available'] is True,
            generation=safe_generation(row['generation']), missing_reason=safe_missing_reason(row.get('missing_reason')),
            metrics=safe_metrics(row.get('metrics', {})) if row['available'] else None,
            health=selected_numbers(row.get('health', {}), HEALTH_FIELDS) if row['available'] else None)
            for row in value['nodes']]
        for original, sanitized in zip(value['nodes'], result['nodes']):
            if 'native_mempool' in original:
                sanitized['native_mempool'] = selected_numbers(original['native_mempool'],
                    ('available', 'n_txs', 'total', 'total_bytes'))
                sanitized['native_mempool']['missing_reason'] = safe_missing_reason(original['native_mempool'].get('missing_reason'))
        result.update(selected_numbers(value, ('metrics_started_ns', 'metrics_finished_ns')))
    if 'endpoint' in value:
        need(value['endpoint'] in ('STARTUP', 'PRE_OFFER', 'FINAL'), 'METRIC_ENDPOINT_KIND')
        result['endpoint'] = value['endpoint']
    result.update(selected_numbers(value, ('covers_checkpoint_height', 'complete')))
    return result


def safe_measurement(value):
    result = selected_numbers(value, ('planned', 'attempted', 'admitted', 'checkpointed', 'unresolved',
        'started_ns', 'finished_ns', 'interval_ns', 'rate_checkpointed_per_second', 'spacing_ms',
        'drain_seconds', 'native_driver_workers', 'resource_sampler_errors', 'native_transactions', 'native_encoded_bytes',
        'eligible', 'preexisting_checkpointed', 'initial_unknown', 'outside_window_checkpointed', 'initial_native_height',
        'initial_native_height_observed_ns', 'census_started_ns', 'census_finished_ns',
        'unoffered', 'rejected', 'admission_unknown', 'submissions_unavailable', 'checkpoint_observation_unknown',
        'resource_sampling_started_ns', 'resource_sampling_finished_ns', 'resource_sample_clock_origin_ns',
        'native_collection_started_ns', 'native_collection_finished_ns', 'native_final_height',
        'native_collection_available', 'evidence_secondary_errors', 'native_final_height_observed_ns',
        'resource_sampling_shutdown_complete', 'resource_sampling_shutdown_attempt_finished_ns',
        'final_metrics_available', 'final_metrics_started_ns', 'final_metrics_finished_ns', 'last_counted_checkpoint_height'))
    if 'status' in value:
        need(value['status'] in ('COMPLETE', 'FAIL'), 'MEASUREMENT_STATUS')
        result['status'] = value['status']
    result.update(cache_condition=CACHE_CONDITION, scope=MEASUREMENT_SCOPE,
                  window_semantics=WINDOW_SEMANTICS, rate_population=RATE_POPULATION,
                  native_population=NATIVE_POPULATION,
                  resource_population='sampling lifetime includes submission settlement; separate from receipt-rate interval',
                  exact_engine_lock_queue_intervals=None, proof_of_saturation=False)
    return result


def safe_attempt(value):
    need(value['sample'] in ('warmup', 'measured') and HEX.fullmatch(value['tx_id_hex']), 'ATTEMPT_IDENTITY')
    result = dict(sample=value['sample'], tx_id_hex=value['tx_id_hex'])
    result.update(selected_numbers(value, ('native_bytes', 'offered_ns', 'dispatch_ns', 'completed_ns', 'admitted',
        'code', 'scheduled_ns', 'checkpoint_height', 'checkpoint_observed_ns', 'initial_checkpoint_height',
        'initial_query_started_ns', 'initial_query_finished_ns', 'offered')))
    if 'outcome' in value:
        need(value['outcome'] in ('CHECKPOINTED', 'UNRESOLVED', 'PREEXISTING_CHECKPOINTED',
            'INITIAL_STATE_UNKNOWN', 'CHECKPOINT_AT_OR_BEFORE_START_HEAD', 'CHECKPOINT_OBSERVATION_UNKNOWN'), 'ATTEMPT_OUTCOME')
        result['outcome'] = value['outcome']
    if 'initial_classification' in value:
        need(value['initial_classification'] in ('KNOWN_UNCHECKPOINTED', 'PREEXISTING_CHECKPOINTED', 'UNAVAILABLE'), 'INITIAL_CLASSIFICATION')
        result['initial_classification'] = value['initial_classification']
        need(value.get('initial_api_status') in (None, 'CHECKPOINTED', 'PENDING_UNKNOWN', 'FINAL_NOT_YET_SPENDABLE', 'UNKNOWN'), 'INITIAL_API_STATUS')
        result['initial_api_status'] = value.get('initial_api_status')
    if 'submission_state' in value:
        need(value['submission_state'] in ('NOT_OFFERED', 'SCHEDULED', 'RESULT_AVAILABLE', 'RESULT_UNAVAILABLE'), 'SUBMISSION_STATE')
        result['submission_state'] = value['submission_state']
    if 'failure_code' in value:
        need(value['failure_code'] == 'NATIVE_SUBMISSION_UNAVAILABLE', 'ATTEMPT_FAILURE_CLASS')
        result['failure_code'] = value['failure_code']
    return result


def safe_block(value):
    need(HEX.fullmatch(value['hash_hex']), 'BLOCK_IDENTITY')
    header_ns(value['header_time'])
    result = dict(hash_hex=value['hash_hex'], header_time=value['header_time'])
    result.update(selected_numbers(value, ('height', 'transactions', 'encoded_transaction_bytes',
        'initial_anchor', 'header_interval_ns')))
    return result


def safe_result(value):
    need(value['schema'] == 'cec-p1-native-result-v1' and value['status'] in ('PASS', 'FAIL')
         and value['arm'] in ('reference', 'candidate') and value['kind'] in ('smoke', 'measured'), 'RESULT_SCHEMA')
    result = {key:value[key] for key in ('schema', 'status', 'arm', 'kind')}
    for key in ('artifact_build', 'auxiliary_build', 'supervisor_sha256'):
        need(HEX.fullmatch(value[key]), 'RESULT_BUILD_IDENTITY'); result[key] = value[key]
    source = value.get('source_head')
    need(source is None or re.fullmatch(r'[0-9a-f]{40}', source), 'RESULT_SOURCE_IDENTITY')
    result.update(source_head=source, host_preflight=safe_host(value['host_preflight']),
        resources=dict(RESOURCES), limits=dict(LIMITS), metric_limitations=list(LIMITATIONS), cleanup='STOPPED')
    need(value['resources'] == RESOURCES and value['limits'] == LIMITS, 'RESULT_MATCHED_SETTINGS')
    result.update(selected_numbers(value, ('validators', 'quorum', 'configured_interval_ms', 'measured_count',
        'preparation_elapsed_ns', 'preparation_exit_code', 'vertical_exit_code', 'pre_restart_height', 'verified_height', 'owned_survivors',
        'metrics_enabled')))
    if 'restart_replay' in value:
        need(value['restart_replay'] == 'PASS', 'RESULT_RESTART_CLASS'); result['restart_replay'] = 'PASS'
    if 'measurement' in value:
        result['measurement'] = safe_measurement(value['measurement'])
    if 'failure_code' in value:
        # Fixed first-party failure classes, never unrestricted exception text.
        need(re.fullmatch(r'[A-Z][A-Z_]{0,63}|[A-Za-z]{1,40}Error|TimeoutExpired', value['failure_code']), 'RESULT_FAILURE_CLASS')
        result['failure_code'] = value['failure_code']
    result.update(selected_numbers(value, ('prepared_measured_count','fault_entry_count')))
    if 'fault_phases' in value:
        need(len(value['fault_phases']) <= 2, 'FAULT_SUMMARY_COUNT')
        result['fault_phases'] = [safe_fault_phase(row) for row in value['fault_phases']]
    if 'abci_socket_probe' in value:
        result['abci_socket_probe'] = safe_abci_probe(value['abci_socket_probe'])
    if 'post_measurement_recheck_probe' in value:
        result['post_measurement_recheck_probe'] = safe_recheck_probe(value['post_measurement_recheck_probe'])
    if 'post_measurement_verification' in value:
        row = value['post_measurement_verification']
        need(row['status'] in ('PASS', 'FAIL'), 'VERIFICATION_WAIT_STATUS')
        result['post_measurement_verification'] = dict(status=row['status'],
            scope='readiness waiting plus complete strict signed replay; outside measurement/resource sampling',
            **selected_numbers(row, ('status_polls', 'readiness_races', 'phase_started_ns',
                'phase_finished_ns', 'phase_elapsed_ns', 'timeout_ns')))
    return result


def proc_sample(pid):
    try:
        raw = Path(f'/proc/{pid}/stat').read_text()
        fields = raw[raw.rfind(')')+2:].split()
        if fields[0] == 'Z':
            return None
        counters = {}
        for line in Path(f'/proc/{pid}/io').read_text().splitlines():
            key, value = line.split(':', 1)
            if key in {'rchar', 'wchar', 'syscr', 'syscw', 'read_bytes', 'write_bytes', 'cancelled_write_bytes'}:
                counters[key] = int(value)
        return dict(pid=pid, start_ticks=int(fields[19]), user_ticks=int(fields[11]),
                    system_ticks=int(fields[12]), threads=int(fields[17]),
                    rss_bytes=max(0, int(fields[21]))*os.sysconf('SC_PAGE_SIZE'), io=counters)
    except (OSError, ValueError, IndexError):
        return None


def host():
    memory = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, value = line.split(':', 1)
        if key in ('MemAvailable', 'MemTotal', 'SwapTotal', 'SwapFree'):
            memory[key] = int(value.split()[0])*1024
    return dict(cpu_affinity_count=len(os.sched_getaffinity(0)), memory_bytes=memory,
                free_disk_bytes=shutil.disk_usage(STORE.parent).free)


def preflight(repository, build, auxiliary):
    repository = Path(repository)
    need(repository.is_absolute() and repository.resolve() == repository, 'REPOSITORY_CANONICAL')
    need(HEX.fullmatch(build) and HEX.fullmatch(auxiliary), 'EXACT_BUILD_IDS_REQUIRED')
    need((repository/'.local/schema-venv/bin/python').is_file(), 'SCHEMA_INTERPRETER_MISSING')
    artifacts = module(repository/'scripts/cec_artifacts.py', 'cec_p1_artifacts')
    store = artifacts.Store(STORE)
    _, selected = store.select(build)
    _, extra = store.select(auxiliary)
    need(set(extra['roles']) == {'p1_corpus', 'p1_harness', 'p1_fault_node'}, 'AUXILIARY_ROLES')
    need(extra['roles']['p1_harness']['sha256'] == sha(Path(__file__)), 'SUPERVISOR_SOURCE_PIN')
    need(set(selected['roles']) == {'engine', 'helper', 'engine_guard', 'node', 'wallet',
         'generator', 'driver', 'scenario', 'artifact_helper'}, 'LAB_ROLES')
    need(selected['roles']['driver']['sha256'] == sha(repository/'scripts/cec-lab'), 'LAB_DRIVER_PIN')
    need(selected['roles']['artifact_helper']['sha256'] == sha(repository/'scripts/cec_artifacts.py'), 'ARTIFACT_HELPER_PIN')
    observations = host()
    need(observations['free_disk_bytes'] >= MIN_FREE, 'DISK_HEADROOM')
    need(observations['memory_bytes']['MemAvailable'] >= 24*1024**3, 'MEMORY_HEADROOM')
    names = subprocess.check_output(['ps', '-eo', 'comm='], text=True).splitlines()
    need(not any(name.strip() in {'cargo', 'rustc', 'cec-node', 'cometbft', 'cec-engine-guard', 'cec-wallet', 'p1_native'}
                 for name in names), 'COMPETING_HEAVY_WORK')
    return store, selected, extra, observations


def namespace_setup(repository):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        flags = struct.unpack('16sH14s', fcntl.ioctl(sock, 0x8913, struct.pack('16sH14s', b'lo', 0, b'')))[1]
        fcntl.ioctl(sock, 0x8914, struct.pack('16sH14s', b'lo', flags|1, b''))
    adapter = module(repository/'scripts/cec-net-exec.py', 'cec_p1_net_exec')
    adapter.drop_namespace_capabilities(ctypes.CDLL(None, use_errno=True))


def check_native_settings(run):
    need(len(run.manifest['validators']) == 9 and run.manifest['resources'] == RESOURCES, 'RUN_SETTINGS')
    for row in run.manifest['validators']:
        config = tomllib.loads((run.path/row['engine_home']/'config/config.toml').read_text())
        need(config['consensus']['timeout_commit'] == '15000ms'
             and config['consensus']['create_empty_blocks_interval'] == '15000ms', 'NATIVE_TIMER_CHANGED')
        need(config['mempool']['recheck'] is True and config['mempool'].get('type', 'flood') == 'flood', 'NATIVE_MEMPOOL_CHANGED')
        need(config['p2p']['pex'] is False and config['p2p']['seeds'] == '', 'NATIVE_ISOLATION')
    need(run.manifest.get('guarded_engine') is not None and 'native_peer_proxies' not in run.manifest, 'GUARDED_N9_REQUIRED')


def rpc(address, method, parameters=None, timeout=2):
    host_name, port = address.rsplit(':', 1)
    need(host_name == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535, 'LOOPBACK_RPC_REQUIRED')
    need(method in {'status', 'block', 'broadcast_tx_sync', 'num_unconfirmed_txs'}, 'RPC_METHOD_BOUND')
    url = 'http://'+address+'/'+method
    if parameters:
        url += '?'+urllib.parse.urlencode(parameters)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_):
            raise Refused('NATIVE_RPC_REDIRECT_REFUSED')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(url, timeout=timeout) as response:
        raw = response.read(JSON_MAX_BYTES+1)
    need(len(raw) <= JSON_MAX_BYTES, 'RPC_RESPONSE_BOUND')
    result = json.loads(raw)
    need('error' not in result and isinstance(result.get('result'), dict), 'NATIVE_RPC_ERROR')
    return result['result']


def load_corpus(run, directory, measured):
    need(type(measured) is int and 1 <= measured <= MAX_MEASURED, 'CORPUS_COUNT_BOUND')
    corpus = read(directory/'corpus.json')
    need(corpus['schema'] == 'cec-p1-receipt-corpus-v1' and corpus['status'] == 'PASS'
         and corpus['run_id'] == run.manifest['run_id'] and corpus['manifest_sha256'] == run.manifest_hash
         and corpus['genesis_sha256'] == sha(run.path/'engine-genesis.json')
         and corpus['validators'] == 9 and corpus['quorum'] == 7
         and corpus['measured_count'] == measured, 'CORPUS_IDENTITY')
    need(len(corpus['entries']) == measured+1, 'CORPUS_COUNT')
    seen = set()
    for index, row in enumerate(corpus['entries']):
        need(row['file'] == f'entry-{index:02}.bin' and row['sample'] == ('warmup' if index == 0 else 'measured'), 'CORPUS_ORDER')
        need(HEX.fullmatch(row['tx_id_hex']) and row['tx_id_hex'] not in seen, 'CORPUS_DISTINCT_IDS')
        seen.add(row['tx_id_hex'])
        path = inside(directory, directory/row['file'])
        need(0 < path.stat().st_size == row['native_bytes'] <= LIMITS['max_checkpoint_bytes']
             and sha(path) == row['sha256'], 'CORPUS_ENTRY_PIN')
    return corpus


def submit(run, row, directory, offered_ns):
    started = time.monotonic_ns()
    result = dict(sample=row['sample'], tx_id_hex=row['tx_id_hex'], native_bytes=row['native_bytes'],
                  offered_ns=offered_ns, dispatch_ns=started, completed_ns=None, admitted=None, code=None)
    try:
        native = rpc(run.manifest['validators'][0]['engine_rpc'], 'broadcast_tx_sync',
                     {'tx': '0x'+(directory/row['file']).read_bytes().hex()}, timeout=10)
        need(type(native.get('code')) is int, 'NATIVE_SUBMIT_SHAPE')
        result['code'] = native['code']
        result['admitted'] = native['code'] == 0
    except (OSError, ValueError, KeyError):
        result['failure_code'] = 'NATIVE_SUBMISSION_UNAVAILABLE'
    result['completed_ns'] = time.monotonic_ns()
    return result


def checkpointed(lab, run, ids, deadline_ns=None):
    result = {}
    for tx in ids:
        remaining = 1 if deadline_ns is None else (deadline_ns-time.monotonic_ns())/1e9
        if remaining <= 0:
            break
        try:
            value = lab.request(run.manifest['validators'][0]['api_address'],
                {'operation':'get_payment_status', 'tx_id_hex':tx}, timeout=min(1, remaining))
            if value.get('tx_id_hex') == tx and value.get('status') == 'CHECKPOINTED' and type(value.get('checkpoint_height')) is int and (
                    deadline_ns is None or time.monotonic_ns() <= deadline_ns):
                result[tx] = value['checkpoint_height']
        except (OSError, ValueError, lab.LabError):
            continue
    return result


def initial_census(lab, run, ids, deadline_ns, observations=None):
    """Preserve unavailable observations; API UNKNOWN is an explicit known absence."""
    observations = {} if observations is None else observations
    for tx in ids:
        started = time.monotonic_ns()
        row = dict(initial_classification='UNAVAILABLE', initial_api_status=None,
            initial_checkpoint_height=None, initial_query_started_ns=started, initial_query_finished_ns=None)
        remaining = (deadline_ns-started)/1e9
        if remaining > 0:
            try:
                value = lab.request(run.manifest['validators'][0]['api_address'],
                    {'operation':'get_payment_status', 'tx_id_hex':tx}, timeout=min(1, remaining))
                status = value.get('status'); height = value.get('checkpoint_height')
                need(value.get('tx_id_hex') == tx and status in
                    ('CHECKPOINTED', 'PENDING_UNKNOWN', 'FINAL_NOT_YET_SPENDABLE', 'UNKNOWN'), 'INITIAL_STATUS_SHAPE')
                if status == 'CHECKPOINTED':
                    need(type(height) is int and height >= 1, 'INITIAL_CHECKPOINT_HEIGHT')
                    row.update(initial_classification='PREEXISTING_CHECKPOINTED', initial_checkpoint_height=height)
                else:
                    need(height is None, 'INITIAL_UNCHECKPOINTED_HEIGHT')
                    row['initial_classification'] = 'KNOWN_UNCHECKPOINTED'
                row['initial_api_status'] = status
            except (OSError, ValueError, lab.LabError):
                pass
        row['initial_query_finished_ns'] = time.monotonic_ns()
        if row['initial_query_finished_ns'] > deadline_ns:
            row.update(initial_classification='UNAVAILABLE', initial_api_status=None, initial_checkpoint_height=None)
        observations[tx] = row
    return observations


def window_outcome(initial, height, native_start_height):
    classification = initial['initial_classification']
    if classification == 'UNAVAILABLE':
        return 'INITIAL_STATE_UNKNOWN'
    if classification == 'PREEXISTING_CHECKPOINTED':
        return 'PREEXISTING_CHECKPOINTED'
    need(classification == 'KNOWN_UNCHECKPOINTED', 'INITIAL_CLASSIFICATION')
    if height is None:
        return 'UNRESOLVED'
    return 'CHECKPOINTED' if height > native_start_height else 'CHECKPOINT_AT_OR_BEFORE_START_HEAD'


class Sampler:
    def __init__(self, lab, run, path):
        self.lab, self.run, self.path = lab, run, path
        self.stop_event = threading.Event(); self.errors = 0
        self.started_ns = time.monotonic_ns()
        self.boot_id_sha256 = sha('/proc/sys/kernel/random/boot_id')
        self.records = [r for r in run.processes() if run.check_process(r)]
        need(len(self.records) == 18, 'N9_OWNED_PROCESS_COUNT')
        self.identities = {r['pid']:proc_sample(r['pid']) for r in self.records}
        need(all(self.identities.values()), 'PROCESS_COUNTER_PREREQUISITE')
        self.thread = threading.Thread(target=self.sample, name='p1-sampler', daemon=True)

    def capture(self, metrics=True, endpoint=None, covers_height=None):
        """Bind every counter endpoint to the original process generation."""
        rows = []
        for record in self.records:
            value = proc_sample(record['pid'])
            expected = self.identities[record['pid']]
            reason = ('PROCESS_UNAVAILABLE' if value is None else
                'GENERATION_CHANGED' if value['start_ticks'] != expected['start_ticks'] else None)
            if reason:
                self.errors += 1
            rows.append(dict(role=record['kind'], operator_index=self.run.manifest['validators'].index(
                next(r for r in self.run.manifest['validators'] if r['operator_id'] == record['operator'])),
                generation={k:expected[k] for k in ('pid', 'start_ticks')}, available=reason is None,
                missing_reason=reason, **(value if reason is None else {})))
        observed = dict(elapsed_ns=time.monotonic_ns()-self.started_ns, processes=rows,
            driver=proc_sample(os.getpid()), host=host(), boot_id_sha256=self.boot_id_sha256)
        if endpoint:
            observed['endpoint'] = endpoint
        if metrics:
            observed['metrics_started_ns'] = time.monotonic_ns()-self.started_ns
            nodes = []
            for index, node in enumerate(self.run.manifest['validators']):
                process = next(row for row in rows if row['role'] == 'node' and row['operator_index'] == index)
                item = dict(available=False, generation=process['generation'], metrics=None, health=None,
                    missing_reason=process['missing_reason'] or 'METRICS_UNAVAILABLE')
                if process['available']:
                    try:
                        token = (self.run.path/'validators'/node['operator_id']/'metrics-token').read_text()
                        value = self.lab.request(node['api_address'], {'operation':'get_metrics'}, token=token, timeout=2)
                        health_value = self.lab.request(node['api_address'], {'operation':'get_health'}, timeout=2)
                        need(isinstance(value, dict) and isinstance(health_value, dict), 'METRICS_RESPONSE')
                        after = proc_sample(process['generation']['pid'])
                        if after is None or after['start_ticks'] != process['generation']['start_ticks']:
                            item['missing_reason'] = 'GENERATION_CHANGED'
                        elif covers_height is not None and (type(health_value.get('height')) is not int
                                or health_value['height'] < covers_height):
                            item['missing_reason'] = 'HEIGHT_NOT_COVERED'
                        else:
                            item.update(available=True, metrics=safe_metrics(value),
                                health={k:health_value.get(k) for k in HEALTH_FIELDS}, missing_reason=None)
                    except (OSError, ValueError, self.lab.LabError):
                        pass
                try:
                    native = rpc(node['engine_rpc'], 'num_unconfirmed_txs', timeout=1)
                    item['native_mempool'] = dict(available=True, missing_reason=None,
                        **{k:int(native[k]) for k in ('n_txs','total','total_bytes')})
                except (OSError, ValueError, KeyError):
                    item['native_mempool'] = dict(available=False, n_txs=None, total=None,
                        total_bytes=None, missing_reason='MEMPOOL_UNAVAILABLE')
                nodes.append(item)
            observed['nodes'] = nodes
            observed['metrics_finished_ns'] = time.monotonic_ns()-self.started_ns
            observed['complete'] = all(row['available'] for row in rows) and all(
                row['available'] and row['native_mempool']['available'] for row in nodes)
        if covers_height is not None:
            observed['covers_checkpoint_height'] = covers_height
        return observed

    def sample(self):
        try:
            self.sample_inner()
        except Exception:
            # Fixed error accounting; never print exceptions from private paths.
            self.errors += 1

    def sample_inner(self):
        with self.path.open('xb') as stream:
            os.chmod(self.path, 0o600)
            index = 0
            while not self.stop_event.is_set():
                observed = self.capture(metrics=index % 5 == 0)
                stream.write(encode(observed)); stream.flush()
                index += 1
                self.stop_event.wait(1)
            os.fsync(stream.fileno())

    def __enter__(self):
        self.thread.start(); return self

    def __exit__(self, *_):
        self.stop_event.set(); self.thread.join(timeout=60)
        need(not self.thread.is_alive(), 'SAMPLER_SHUTDOWN_TIMEOUT')


def abci_socket_probe(run, result):
    """Smoke-only production Echo/Flush framing; no app-state callbacks."""
    address = run.manifest['validators'][0]['abci_address']
    host_name, port = address.rsplit(':', 1)
    need(host_name == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535, 'ABCI_PROBE_LOOPBACK')
    # Literal frames checked against pinned v0_38 Request/Response protobufs.
    requests = [(b'\x09\x0a\x07\x0a\x05first', b'\x0a\x0a\x08\x0a\x06second', b'\x02\x12\x00', b'\x09\x0a\x07\x0a\x05after'),
                (b'\x09\x0a\x07\x0a\x05other', b'\x09\x0a\x07\x0a\x05third', b'\x02\x12\x00', b'\x09\x0a\x07\x0a\x05final')]
    responses = [(b'\x09\x12\x07\x0a\x05first', b'\x0a\x12\x08\x0a\x06second', b'\x02\x1a\x00', b'\x09\x12\x07\x0a\x05after'),
                 (b'\x09\x12\x07\x0a\x05other', b'\x09\x12\x07\x0a\x05third', b'\x02\x1a\x00', b'\x09\x12\x07\x0a\x05final')]
    result.update(status='FAIL', planned_connections=2, opened_connections=0, closed_connections=0,
        planned_frames=8, verified_frames=0, echo_frames=0, flush_frames=0)
    sockets = []; deadline = time.monotonic_ns()+5_000_000_000
    def remaining():
        value = (deadline-time.monotonic_ns())/1e9
        need(value > 0, 'ABCI_PROBE_DEADLINE')
        return value
    try:
        for _ in requests:
            stream = socket.create_connection((host_name, int(port)), timeout=remaining())
            sockets.append(stream); result['opened_connections'] += 1
        for stream, frames in zip(sockets, requests):
            stream.settimeout(remaining()); stream.sendall(b''.join(frames))
        for stream, frames in zip(sockets, responses):
            for index, expected in enumerate(frames):
                actual = b''
                while len(actual) < len(expected):
                    stream.settimeout(remaining())
                    part = stream.recv(len(expected)-len(actual))
                    need(bool(part), 'ABCI_PROBE_EOF')
                    actual += part
                need(actual == expected, 'ABCI_PROBE_FIFO_RESPONSE')
                result['verified_frames'] += 1
                result['flush_frames' if index == 2 else 'echo_frames'] += 1
        result['status'] = 'PASS'
    finally:
        for stream in sockets:
            stream.close(); result['closed_connections'] += 1


def safe_abci_probe(value):
    need(value['status'] in ('PASS', 'FAIL'), 'ABCI_PROBE_STATUS')
    return dict(status=value['status'], **selected_numbers(value,
        ('planned_connections', 'opened_connections', 'closed_connections', 'planned_frames',
         'verified_frames', 'echo_frames', 'flush_frames')))



def protobuf_varint(value):
    need(type(value) is int and 0 <= value < 2**64, 'RECHECK_PROTOBUF_INTEGER')
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128); value >>= 7
    result.append(value)
    return bytes(result)


def protobuf_uint(data, offset=0):
    start = offset; value = 0
    for shift in range(0, 70, 7):
        need(offset < len(data), 'RECHECK_PROTOBUF_TRUNCATED')
        item = data[offset]; offset += 1
        value |= (item & 127) << shift
        if not item & 128:
            need(value < 2**64 and data[start:offset] == protobuf_varint(value), 'RECHECK_PROTOBUF_VARINT')
            return value, offset
    raise Refused('RECHECK_PROTOBUF_VARINT')


def protobuf_fields(data):
    result = []; offset = 0
    while offset < len(data):
        tag, offset = protobuf_uint(data, offset); field, wire = tag >> 3, tag & 7
        need(field > 0 and wire in (0, 2), 'RECHECK_PROTOBUF_TAG')
        value, offset = protobuf_uint(data, offset)
        if wire == 2:
            need(value <= LIMITS['max_frame_bytes'] and offset+value <= len(data), 'RECHECK_PROTOBUF_LENGTH')
            value, offset = data[offset:offset+value], offset+value
        result.append((field, wire, value))
    return result


def recheck_request(receipt, recheck):
    # Pinned tendermint-proto v0_38: Request.CheckTx tag8; tx tag1;
    # type tag2 with New=0 omitted canonically and Recheck=1 explicit.
    need(type(receipt) is bytes and 0 < len(receipt) <= LIMITS['max_checkpoint_bytes']
         and type(recheck) is bool, 'RECHECK_RECEIPT_BOUND')
    body = b'\x0a'+protobuf_varint(len(receipt))+receipt+(b'\x10\x01' if recheck else b'')
    envelope = b'\x42'+protobuf_varint(len(body))+body
    need(len(envelope) <= LIMITS['max_frame_bytes'], 'RECHECK_REQUEST_FRAME_BOUND')
    return protobuf_varint(len(envelope))+envelope


def recheck_response(data, flush=False):
    # Response.CheckTx tag9 / code tag1 uint32; Response.Flush tag3 empty.
    fields = protobuf_fields(data)
    need(len(fields) == 1 and fields[0][:2] == (3 if flush else 9, 2), 'RECHECK_RESPONSE_TYPE')
    body = fields[0][2]
    if flush:
        need(body == b'', 'RECHECK_FLUSH_RESPONSE')
        return None
    fields = protobuf_fields(body)
    need(all(field in range(1, 9) and wire == (0 if field in (1, 5, 6) else 2)
        for field, wire, _ in fields), 'RECHECK_RESPONSE_FIELDS')
    # Events (tag7) may repeat; all scalar fields are singular. No response
    # text, data or event contents are retained in evidence or exceptions.
    singular = [field for field, _, _ in fields if field != 7]
    need(len(singular) == len(set(singular)), 'RECHECK_RESPONSE_DUPLICATE')
    codes = [value for field, _, value in fields if field == 1]
    code = codes[0] if codes else 0
    need(code <= 2**32-1, 'RECHECK_RESPONSE_CODE_BOUND')
    return code


def recheck_socket_exchange(run, receipt, recheck, result):
    address = run.manifest['validators'][0]['abci_address']
    host_name, port = address.rsplit(':', 1)
    need(host_name == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535, 'RECHECK_SOCKET_LOOPBACK')
    deadline = time.monotonic_ns()+5_000_000_000; stream = None
    def remaining():
        value = (deadline-time.monotonic_ns())/1e9
        need(value > 0, 'RECHECK_SOCKET_DEADLINE')
        return value
    def exact(size):
        data = bytearray()
        while len(data) < size:
            stream.settimeout(remaining()); part = stream.recv(size-len(data))
            need(bool(part), 'RECHECK_SOCKET_EOF'); data.extend(part)
        return bytes(data)
    def frame():
        prefix = b''
        for _ in range(5):
            prefix += exact(1)
            if not prefix[-1] & 128:
                size, _ = protobuf_uint(prefix)
                need(0 < size <= LIMITS['max_frame_bytes'], 'RECHECK_RESPONSE_FRAME_BOUND')
                return exact(size)
        raise Refused('RECHECK_RESPONSE_FRAME_BOUND')
    result.update(code=None, checktx_verified=False, flush_verified=False,
        opened_connections=0, closed_connections=0)
    try:
        request = recheck_request(receipt, recheck)
        stream = socket.create_connection((host_name, int(port)), timeout=remaining())
        result['opened_connections'] = 1
        stream.settimeout(remaining()); stream.sendall(request+b'\x02\x12\x00')
        result['code'] = recheck_response(frame()); result['checktx_verified'] = True
        recheck_response(frame(), flush=True); result['flush_verified'] = True
        need(result['code'] == 1, 'RECHECK_INCLUDED_RECEIPT_ACCEPTED')
    finally:
        if stream is not None:
            stream.close(); result['closed_connections'] = 1


def recheck_metrics(lab, run, result):
    result.update({key:None for key in RECHECK_COUNTERS+RECHECK_GAUGES})
    node = run.manifest['validators'][0]
    token = (run.path/'validators'/node['operator_id']/'metrics-token').read_text()
    metrics = lab.request(node['api_address'], {'operation':'get_metrics'}, token=token, timeout=2)
    need(isinstance(metrics, dict), 'RECHECK_METRICS_UNAVAILABLE')
    abci = metrics.get('abci', {})
    # Reference ABCI uses genesis.crypto, separately exposed as admission_verification.
    # Candidate ABCI, admission and writer share the exposed verification instance.
    source = 'admission_verification' if 'admission_verification' in metrics else 'verification'
    verification = metrics.get(source)
    result['verifier_source'] = source
    need(isinstance(abci, dict) and isinstance(verification, dict), 'RECHECK_METRICS_UNAVAILABLE')
    calls = abci.get('calls', {})
    need(isinstance(calls, dict) and all(isinstance(calls.get(key, {}), dict)
        for key in ('check_tx_new','check_tx_recheck')), 'RECHECK_METRICS_UNAVAILABLE')
    values = {key:calls.get(key, {}).get('count') for key in ('check_tx_new', 'check_tx_recheck')}
    values['abci_state_rechecks'] = abci.get('state_rechecks')
    values.update({key:verification.get(key) for key in RECHECK_COUNTERS[3:]+RECHECK_GAUGES})
    result.update({key:value if type(value) is int and 0 <= value < 2**128 else None
        for key, value in values.items()})
    # The original reference verifier has no positive cache or cache gauges.
    # Preserve unavailable gauges as null; required execution counters must exist.
    need(all(result[key] is not None for key in RECHECK_COUNTERS), 'RECHECK_METRICS_UNAVAILABLE')


def recheck_head(lab, run, verified):
    need(verified.get('status') == 'PASS' and type(verified.get('height')) is int
         and 1 <= verified['height'] <= 4096 and verified.get('validators') == 9, 'RECHECK_STRICT_REPLAY_REQUIRED')
    state = verified.get('verified', {})
    need(all(isinstance(state.get(key), str) and HEX.fullmatch(state[key])
        for key in ('state_hash_hex', 'root_hex')) and type(state.get('tree_size')) is int
        and type(state.get('spent_count')) is int
        and all(isinstance(state.get(key), str) and re.fullmatch(r'[0-9]{1,39}', state[key])
            for key in ('issued_atomic','burned_atomic')), 'RECHECK_REPLAY_STATE_SHAPE')
    status = run.status()
    need(len(status.get('nodes', [])) == 9, 'RECHECK_HEALTH_ROSTER')
    deadline = time.monotonic_ns()+30_000_000_000
    for operator, node in zip(run.manifest['validators'], status['nodes']):
        health = node.get('health')
        need(node.get('processes') == {'node':True, 'engine':True} and isinstance(health, dict)
             and type(health.get('height')) is int
             and verified['height'] <= health['height'] <= verified['height']+32
             and health.get('signing_halted') is False, 'RECHECK_COMMITTED_STATE_OR_HALT')
        if health['height'] == verified['height']:
            need(health.get('state_hash_hex') == state['state_hash_hex'], 'RECHECK_APPLICATION_STATE_CHANGED')
        # Height/history/app-hash legitimately advance for an empty checkpoint.
        # Check every extension against the strictly replayed baseline. A later
        # strict replay authenticates these observed blocks and economic counts.
        for height in range(verified['height']+1, health['height']+1):
            remaining = (deadline-time.monotonic_ns())/1e9
            need(remaining > 0, 'RECHECK_HEAD_DEADLINE')
            row = lab.request(operator['api_address'], {'operation':'get_checkpoint','height':height}, timeout=min(2,remaining))
            need(isinstance(row, dict) and isinstance(row.get('replay'), dict), 'RECHECK_EMPTY_BLOCK_SHAPE')
            need(row.get('height') == height and row.get('replay', {}).get('root_hex') == state['root_hex']
                 and row['replay'].get('tree_size') == state['tree_size'], 'RECHECK_APPLICATION_STATE_CHANGED')
            value = row.get('block_json_b64')
            need(isinstance(value, str) and len(value) <= JSON_MAX_BYTES, 'RECHECK_EMPTY_BLOCK_BOUND')
            data = base64.b64decode(value, validate=True)
            need(len(data) <= JSON_MAX_BYTES, 'RECHECK_EMPTY_BLOCK_BOUND')
            block = json.loads(data)
            need(isinstance(block, dict) and block.get('error') is None
                 and isinstance(block.get('result'), dict)
                 and isinstance(block['result'].get('block'), dict), 'RECHECK_EMPTY_BLOCK_SHAPE')
            header = block['result']['block'].get('header')
            body = block['result']['block'].get('data')
            need(isinstance(header, dict), 'RECHECK_EMPTY_BLOCK_SHAPE')
            need(isinstance(body, dict) and 'txs' in body, 'RECHECK_EMPTY_BLOCK_SHAPE')
            txs = body['txs']
            need(header.get('height') == str(height) and txs in (None, []), 'RECHECK_NONEMPTY_EXTENSION')
    return {key:state[key] for key in ('root_hex','tree_size','spent_count','issued_atomic','burned_atomic')}


def recheck_prefix(lab, run, height, verified):
    # Compare exactly the files consumed by this successful strict replay,
    # rather than a later fresh API snapshot with different proof witnesses.
    need(verified.get('status') == 'PASS' and verified.get('validators') == 9
         and type(height) is int and type(verified.get('height')) is int
         and 1 <= height <= verified['height'] <= 4096, 'RECHECK_STRICT_REPLAY_REQUIRED')
    relative = verified.get('evidence')
    need(isinstance(relative, str) and 0 < len(relative) <= 4096, 'RECHECK_REPLAY_EVIDENCE')
    evidence = inside(run.path/'evidence', run.path/relative)
    private_directory(evidence)
    need(read(evidence/'result.json') == verified, 'RECHECK_REPLAY_RESULT_BINDING')
    commands = verified.get('commands')
    need(isinstance(commands, list) and len(commands) == 9, 'RECHECK_REPLAY_COMMANDS')
    deadline = time.monotonic_ns()+30_000_000_000; fingerprints = []
    for node, command in zip(run.manifest['validators'], commands):
        directory = inside(evidence, evidence/node['operator_id'])
        private_directory(directory)
        log = inside(evidence, evidence/(node['operator_id']+'-observer.log'))
        need(command.get('exit_code') == 0 and sha(log) == command.get('log_sha256'), 'RECHECK_REPLAY_LOG_BINDING')
        digest = hashlib.sha256(); total = 0
        for current in range(1, height+1):
            need(time.monotonic_ns() < deadline, 'RECHECK_PREFIX_DEADLINE')
            files = {}
            for role, bound in (('block',JSON_MAX_BYTES), ('commit',4*1024**2)):
                path = inside(directory, directory/(role+'-'+str(current)+'.json'))
                need(path.stat().st_size <= bound, 'RECHECK_PREFIX_BYTES')
                data = path.read_bytes(); total += len(data)
                need(len(data) <= bound and total <= 512*1024**2, 'RECHECK_PREFIX_BYTES')
                files[role] = data
            block_raw, commit_raw = json.loads(files['block']), json.loads(files['commit'])
            need(isinstance(block_raw, dict) and isinstance(commit_raw, dict)
                 and isinstance(block_raw.get('result'), dict)
                 and isinstance(commit_raw.get('result'), dict), 'RECHECK_PREFIX_PROOF_SHAPE')
            block, signed = block_raw['result'], commit_raw['result'].get('signed_header')
            need(isinstance(signed, dict) and isinstance(signed.get('commit'), dict)
                 and isinstance(block.get('block'), dict)
                 and isinstance(block.get('block_id'), dict), 'RECHECK_PREFIX_PROOF_SHAPE')
            commit = signed['commit']; block_id = commit.get('block_id')
            header = block['block'].get('header')
            need(isinstance(block_id, dict) and isinstance(header, dict), 'RECHECK_PREFIX_PROOF_SHAPE')
            block_hash = block['block_id'].get('hash')
            need(header.get('height') == str(current) and commit.get('height') == str(current)
                 and isinstance(block_hash, str) and HEX.fullmatch(block_hash.lower())
                 and isinstance(block_id.get('hash'), str)
                 and block_id['hash'].lower() == block_hash.lower(), 'RECHECK_PREFIX_COMMIT_BINDING')
            # Raw signatures and /commit canonical flags can differ between
            # individually authenticated replay snapshots of the same block.
            public = dict(height=current, block_sha256=hashlib.sha256(files['block']).hexdigest(),
                commit_binding=dict(height=current, round=commit.get('round'), block_id=block_id))
            digest.update(encode(public))
        fingerprints.append(digest.digest())
    need(len(fingerprints) == 9, 'RECHECK_PREFIX_ROSTER')
    return fingerprints


def pending_recheck_probe():
    return dict(schema='cec-p1-post-measurement-recheck-v1', status='PENDING',
        phase_started_ns=None, phase_finished_ns=None, phase_elapsed_ns=None,
        restart_ready=None, restart_replay=None, signed_prefix_unchanged=None,
        economic_state_unchanged=None, prefix_height=None, post_restart_height=None,
        warm=dict(status='PENDING', requests=[]), post_restart=dict(status='PENDING', requests=[]))


def recheck_phase(lab, run, entries, verified, result):
    result['status'] = 'FAIL'
    for index, (receipt, recheck) in enumerate(((entries[0],False),(entries[1],True),
                                               (entries[0],False),(entries[1],True))):
        row = dict(receipt_index=index%2, recheck=recheck, repeat=index >= 2,
            before={key:None for key in RECHECK_COUNTERS+RECHECK_GAUGES},
            after={key:None for key in RECHECK_COUNTERS+RECHECK_GAUGES},
            delta={key:None for key in RECHECK_COUNTERS}, state_unchanged=None,
            code=None, checktx_verified=False, flush_verified=False,
            opened_connections=0, closed_connections=0)
        result['requests'].append(row)
        recheck_head(lab, run, verified)
        recheck_metrics(lab, run, row['before'])
        recheck_socket_exchange(run, receipt, recheck, row)
        recheck_metrics(lab, run, row['after'])
        row['delta'] = {key:row['after'][key]-row['before'][key] for key in RECHECK_COUNTERS}
        need(all(value >= 0 for value in row['delta'].values()), 'RECHECK_COUNTER_REWIND')
        callback = 'check_tx_recheck' if recheck else 'check_tx_new'
        need(row['delta'][callback] >= 1 and row['delta']['abci_state_rechecks'] >= 1, 'RECHECK_CALLBACK_UNOBSERVED')
        recheck_head(lab, run, verified); row['state_unchanged'] = True
    result['status'] = 'PASS'


def post_measurement_recheck_probe(lab, run, corpus, directory, verified, result):
    started = time.monotonic_ns(); result.update(status='FAIL', phase_started_ns=started)
    try:
        recheck_head(lab, run, verified)
        rows = corpus['entries'][:2]
        need(len(rows) == 2 and rows[0]['tx_id_hex'] != rows[1]['tx_id_hex'], 'RECHECK_DISTINCT_RECEIPTS')
        ids = [row['tx_id_hex'] for row in rows]
        observed = checkpointed(lab, run, ids, time.monotonic_ns()+5_000_000_000)
        need(all(tx in observed and 1 <= observed[tx] <= verified['height'] for tx in ids), 'RECHECK_CHECKPOINTED_RECEIPTS_REQUIRED')
        entries = []
        for row in rows:
            path = inside(directory, directory/row['file'])
            need(path.stat().st_size == row['native_bytes'] <= LIMITS['max_checkpoint_bytes']
                 and sha(path) == row['sha256'], 'RECHECK_CORPUS_PIN')
            entries.append(path.read_bytes())
        result['prefix_height'] = verified['height']
        result['economic_before'] = selected_numbers(verified['verified'], ('tree_size','spent_count','issued_atomic','burned_atomic'))
        prefix = recheck_prefix(lab, run, verified['height'], verified)
        recheck_phase(lab, run, entries, verified, result['warm'])
        stopped = run.stop(); need(stopped.get('status') == 'STOPPED', 'RECHECK_STOP_FAILED')
        restarted = run.start(); result['restart_ready'] = restarted.get('ready') is True
        need(result['restart_ready'], 'RECHECK_RESTART_FAILED')
        # Complete original keys, WAL, databases and signing history are reused.
        # Production startup replay may prewarm caches; never force a cold miss.
        wait = {}; result['restart_verification'] = wait
        after = verify_after_measurement(lab, run, wait)
        result['restart_replay'] = True; result['post_restart_height'] = after['height']
        result['economic_after_restart'] = selected_numbers(after['verified'], ('tree_size','spent_count','issued_atomic','burned_atomic'))
        need(after['height'] >= verified['height'], 'RECHECK_RESTART_REWIND')
        result['economic_state_unchanged'] = recheck_head(lab, run, after) == recheck_head(lab, run, verified)
        need(result['economic_state_unchanged'], 'RECHECK_APPLICATION_STATE_CHANGED')
        result['signed_prefix_unchanged'] = recheck_prefix(lab, run, verified['height'], after) == prefix
        need(result['signed_prefix_unchanged'], 'RECHECK_SIGNED_PREFIX_CHANGED')
        recheck_phase(lab, run, entries, after, result['post_restart'])
        final_wait = {}; result['final_verification'] = final_wait
        final = verify_after_measurement(lab, run, final_wait)
        result['final_verified_height'] = final['height']
        result['economic_after_final'] = selected_numbers(final['verified'], ('tree_size','spent_count','issued_atomic','burned_atomic'))
        need(final['height'] >= after['height'] and recheck_head(lab, run, final) == recheck_head(lab, run, verified),
            'RECHECK_FINAL_ECONOMIC_STATE_CHANGED')
        need(recheck_prefix(lab, run, verified['height'], final) == prefix, 'RECHECK_SIGNED_PREFIX_CHANGED')
        result['status'] = 'PASS'
    finally:
        finished = time.monotonic_ns()
        result.update(phase_finished_ns=finished, phase_elapsed_ns=finished-started)


def retain_recheck_probe(lab, run, corpus, directory, evidence, verified, result):
    try:
        post_measurement_recheck_probe(lab, run, corpus, directory, verified, result)
    finally:
        prior = sys.exc_info()
        try:
            write(evidence/'post-measurement-recheck-probe.json', result, replace=True)
        except BaseException:
            if prior[0] is None:
                raise


def safe_recheck_probe(value):
    need(value.get('schema') == 'cec-p1-post-measurement-recheck-v1'
         and value.get('status') in ('PENDING', 'PASS', 'FAIL'), 'RECHECK_PROBE_SCHEMA')
    result = dict(schema=value['schema'], status=value['status'], scope=RECHECK_PROBE_SCOPE,
        operator_index=0, socket_timeout_ns=5_000_000_000, prefix_timeout_ns=30_000_000_000,
        max_frame_bytes=LIMITS['max_frame_bytes'], new_receipts=0, new_receipt_signatures_prepared=0,
        engine_originated=False, startup_cache_condition='observed; production signed replay may prewarm caches',
        counter_scope='slot0 observed verifier instance plus process-global ABCI before/after deltas; verifier_source identifies reference genesis/admission_verification or candidate shared verification; missing source in legacy observations leaves callback attribution unavailable; concurrent production callbacks may contribute',
        state_scope='exact original block and commit-binding prefix per validator from the files consumed by each successful strict replay; economic content unchanged; bounded empty height/history/app-hash advancement permitted')
    result.update(selected_numbers(value, ('phase_started_ns','phase_finished_ns','phase_elapsed_ns',
        'restart_ready','restart_replay','signed_prefix_unchanged','economic_state_unchanged',
        'prefix_height','post_restart_height','final_verified_height')))
    for phase in ('economic_before','economic_after_restart','economic_after_final'):
        if phase in value:
            result[phase] = {key:numeric(value[phase].get(key)) for key in ('tree_size','spent_count','issued_atomic','burned_atomic')}
    for phase in ('warm','post_restart'):
        raw = value[phase]
        need(raw['status'] in ('PENDING','PASS','FAIL') and len(raw['requests']) <= 4, 'RECHECK_PHASE_SCHEMA')
        result[phase] = dict(status=raw['status'], requests=[])
        for row in raw['requests']:
            need(type(row['receipt_index']) is int and row['receipt_index'] in (0,1)
                 and type(row['recheck']) is bool and type(row['repeat']) is bool, 'RECHECK_REQUEST_SCHEMA')
            safe = selected_numbers(row, ('receipt_index','recheck','repeat','state_unchanged','code',
                'checktx_verified','flush_verified','opened_connections','closed_connections'))
            source = row.get('before', {}).get('verifier_source')
            after_source = row.get('after', {}).get('verifier_source')
            need(source in (None, 'verification', 'admission_verification')
                 and after_source in (None, 'verification', 'admission_verification')
                 and (source is None or after_source is None or source == after_source), 'RECHECK_VERIFIER_SOURCE')
            safe['verifier_source'] = source if source == after_source else None
            for key in ('before','after','delta'):
                safe[key] = {field:numeric(row.get(key, {}).get(field)) for field in
                    (RECHECK_COUNTERS if key == 'delta' else RECHECK_COUNTERS+RECHECK_GAUGES)}
            result[phase]['requests'].append(safe)
    for phase in ('restart_verification','final_verification'):
        if phase in value:
            raw = value[phase]
            need(raw['status'] in ('PASS','FAIL'), 'RECHECK_REPLAY_STATUS')
            result[phase] = dict(status=raw['status'], **selected_numbers(raw,
                ('status_polls','readiness_races','phase_started_ns','phase_finished_ns','phase_elapsed_ns','timeout_ns')))
    return result


@contextlib.contextmanager
def fault_launch(lab, run, image, phase, entry_sha256, directory, children, image_sha256):
    """Use maintained launch/check/record paths, replacing only cfg(test) slot0."""
    original_launch = run.launch_arguments; original_popen = lab.subprocess.Popen
    pending = {}; target = run.manifest['validators'][0]
    def launch(operator, kind):
        argv = original_launch(operator, kind)  # All maintained signing/profile checks.
        if kind == 'node' and operator['operator_id'] == target['operator_id']:
            need(sha(image) == image_sha256, 'FAULT_IMAGE_CHANGED')
            pending['config'] = str(run.path/operator['node_config'])
            return [str(image), '--ignored', '--exact', 'p1_native_fault_tests::native_fault_node_entry',
                    '--nocapture', '--test-threads=1']
        return argv
    def popen(argv, **kwargs):
        if argv[0] == str(image):
            need(len(children) == 0 and 'config' in pending, 'FAULT_SLOT0_LAUNCH_COUNT')
            kwargs['env'] = {**kwargs['env'], 'CEC_P1_NATIVE_FAULT_CONFIG':pending.pop('config'),
                'CEC_P1_NATIVE_FAULT_PHASE':phase, 'CEC_P1_NATIVE_FAULT_ENTRY_SHA256':entry_sha256,
                'CEC_P1_NATIVE_FAULT_EVENTS':str(directory/'event.jsonl')}
            process = original_popen(argv, **kwargs); children.append(process)
            return process
        return original_popen(argv, **kwargs)
    run.launch_arguments = launch; lab.subprocess.Popen = popen
    try:
        yield
    finally:
        run.launch_arguments = original_launch; lab.subprocess.Popen = original_popen


def fault_event(path, phase):
    need(path.stat().st_size <= 8192 and not path.is_symlink(), 'FAULT_EVENT_FILE')
    lines = path.read_bytes().splitlines(); need(len(lines) == 1, 'FAULT_EVENT_COUNT')
    value = json.loads(lines[0])
    expected = {'phase','height','state_hash','entry_count','committed_height','committed_state_hash','crash','exit_code'}
    if phase == 'commit':
        expected |= {'staged_height','staged_state_hash'}
    need(set(value) == expected and value['phase'] == ('AFTER_DURABLE_STAGE' if phase == 'stage' else
        'AFTER_DURABLE_COMMIT_BEFORE_REPLY') and value['crash'] is True and value['exit_code'] == (86 if phase == 'stage' else 87),
        'FAULT_EVENT_SHAPE')
    need(type(value['height']) is int and value['height'] >= 2 and type(value['committed_height']) is int
        and value['committed_height'] == value['height']-1 and type(value['entry_count']) is int
        and 1 <= value['entry_count'] <= LIMITS['max_checkpoint_transactions'], 'FAULT_EVENT_HEIGHT')
    need(all(type(value[key]) is str and HEX.fullmatch(value[key]) for key in ('state_hash','committed_state_hash')), 'FAULT_EVENT_HASH')
    if phase == 'commit':
        need(value['staged_height'] == value['height'] and value['staged_state_hash'] == value['state_hash'], 'FAULT_COMMIT_STAGE')
    return value


def native_entry_occurrences(run, row, final_height):
    need(type(final_height) is int and 1 <= final_height <= 64, 'FAULT_REPLAY_HEIGHT_BOUND')
    count = 0
    for height in range(1, final_height+1):
        block = rpc(run.manifest['validators'][0]['engine_rpc'], 'block', {'height':str(height)})['block']
        for encoded in block['data'].get('txs') or []:
            entry = base64.b64decode(encoded, validate=True)
            count += hashlib.sha256(entry).hexdigest() == row['sha256']
    return count


def settle_fault_child(child):
    # This trusted Popen handle can outlive a failure before the maintained lab
    # persists its process record. Settle it independently of Run.stop.
    if child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
    else:
        child.wait(timeout=5)


def fault_phase(lab, run, image, row, directory, evidence, phase, result):
    result.update(status='FAIL', phase=phase, operator_index=0, expected_exit_code=86 if phase == 'stage' else 87,
        observed_exit_code=None, fault_events=0, native_occurrences=None, checkpoint_height=None)
    run.stop()
    phase_directory = evidence/('fault-'+phase); private_directory(phase_directory, create=True)
    children = []; event = None
    try:
        with fault_launch(lab, run, image, phase, row['sha256'], phase_directory, children, result['image_sha256']):
            ready = run.start(); need(ready['ready'] and len(children) == 1, 'FAULT_NETWORK_READY')
            need(sha(image) == result['image_sha256'], 'FAULT_IMAGE_CHANGED')
            before = initial_census(lab, run, [row['tx_id_hex']], time.monotonic_ns()+2_000_000_000)
            need(before[row['tx_id_hex']]['initial_classification'] == 'KNOWN_UNCHECKPOINTED', 'FAULT_ENTRY_INITIAL_STATE')
            submitted = submit(run, row, directory, time.monotonic_ns())
            need(submitted['admitted'] is True, 'FAULT_ENTRY_ADMISSION')
            deadline = time.monotonic_ns()+120_000_000_000
            while children[0].poll() is None:
                need(time.monotonic_ns() < deadline, 'FAULT_EXIT_DEADLINE'); time.sleep(.1)
            code = children[0].wait(timeout=5); result['observed_exit_code'] = code
            need(code == result['expected_exit_code'], 'FAULT_EXIT_CODE')
            event = fault_event(phase_directory/'event.jsonl', phase); result['fault_events'] = 1
    finally:
        prior = sys.exc_info(); cleanup_error = None
        try:
            run.stop()
        except BaseException:
            cleanup_error = sys.exc_info()
        finally:
            for child in children:
                try:
                    settle_fault_child(child)
                except BaseException:
                    if cleanup_error is None:
                        cleanup_error = sys.exc_info()
            try:
                result['tracked_fault_survivors'] = sum(child.poll() is None for child in children)
            except BaseException:
                result['tracked_fault_survivors'] = None
                if cleanup_error is None:
                    cleanup_error = sys.exc_info()
        if cleanup_error is not None:
            result['cleanup_failed'] = True
            if prior[0] is None:
                raise cleanup_error[1].with_traceback(cleanup_error[2])
    ready = run.start(); need(ready['ready'], 'FAULT_RECOVERY_READY')
    deadline = time.monotonic_ns()+120_000_000_000
    observed = {}
    while not observed:
        observed = checkpointed(lab, run, [row['tx_id_hex']], deadline)
        need(observed or time.monotonic_ns() < deadline, 'FAULT_RECOVERY_CHECKPOINT_DEADLINE')
        if not observed:
            time.sleep(.5)
    height = observed[row['tx_id_hex']]; result['checkpoint_height'] = height
    need(height == event['height'], 'FAULT_RECOVERY_HEIGHT')
    address = run.manifest['validators'][0]['api_address']
    for checkpoint_height, expected_hash in [(height-1, event['committed_state_hash']), (height, event['state_hash'])]:
        checkpoint = lab.request(address, {'operation':'get_checkpoint', 'height':checkpoint_height}, timeout=2)
        need(checkpoint['height'] == checkpoint_height and checkpoint['replay']['state_hash_hex'] == expected_hash,
            'FAULT_RECOVERY_STATE_HASH')
    verified = run.verify(); result['verified_height'] = verified['height']
    count = native_entry_occurrences(run, row, verified['height']); result['native_occurrences'] = count
    need(count == 1, 'FAULT_RECOVERY_DUPLICATE_ENTRY')
    result.update(status='PASS', retained_state_replay=True, cfg_test_slot0=True)


def safe_fault_phase(value):
    need(value['status'] in ('PASS', 'FAIL') and value['phase'] in ('stage','commit'), 'FAULT_SUMMARY_STATUS')
    result = dict(status=value['status'], phase=value['phase'], cfg_test_slot0=True)
    result.update(selected_numbers(value, ('operator_index','expected_exit_code','observed_exit_code','fault_events',
        'native_occurrences','checkpoint_height','verified_height','retained_state_replay','cleanup_failed','tracked_fault_survivors')))
    need(HEX.fullmatch(value['image_sha256']), 'FAULT_SUMMARY_IMAGE')
    result['image_sha256'] = value['image_sha256']
    return result


def block_summary(native):
    block = native['block']; header = block['header']
    rows = block['data'].get('txs') or []
    sizes = [len(base64.b64decode(row, validate=True)) for row in rows]
    need(HEX.fullmatch(native['block_id']['hash'].lower()), 'NATIVE_BLOCK_HASH')
    return dict(height=int(header['height']), hash_hex=native['block_id']['hash'].lower(),
                header_time=header['time'], transactions=len(rows), encoded_transaction_bytes=sum(sizes))


def header_ns(value):
    match = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z', value)
    need(match is not None, 'NATIVE_HEADER_TIME')
    stamp = datetime.datetime.fromisoformat(match[1]).replace(tzinfo=datetime.timezone.utc)
    seconds = int(stamp.timestamp())
    return seconds*1_000_000_000+int((match[2] or '').ljust(9, '0'))


def native_blocks(run, initial_height, head_observation=None):
    address = run.manifest['validators'][0]['engine_rpc']
    final = int(rpc(address, 'status')['sync_info']['latest_block_height'])
    if head_observation is not None:
        head_observation.update(native_final_height=final, native_final_height_observed_ns=time.monotonic_ns())
    need(initial_height <= final <= initial_height+32, 'MEASUREMENT_HEIGHT_BOUND')
    rows = [block_summary(rpc(address, 'block', {'height':str(height)}))
            for height in range(initial_height, final+1)]
    previous = None
    for index, row in enumerate(rows):
        at = header_ns(row['header_time'])
        row['initial_anchor'] = index == 0
        row['header_interval_ns'] = None if previous is None else at-previous
        need(row['header_interval_ns'] is None or row['header_interval_ns'] >= 0, 'NATIVE_HEADER_REWIND')
        previous = at
    return rows, final


def durable_sizes(run):
    rows = []
    for index, node in enumerate(run.manifest['validators']):
        row = dict(operator_index=index)
        for field, path in [('cec_database_bytes', run.path/'validators'/node['operator_id']/'cec-data'),
                            ('native_data_bytes', run.path/node['engine_home']/'data')]:
            total = 0
            try:
                for directory, children, files in os.walk(path, followlinks=False):
                    need(not any((Path(directory)/name).is_symlink() for name in children), 'DURABLE_STATE_SYMLINK')
                    for name in files:
                        m = (Path(directory)/name).lstat()
                        need(stat.S_ISREG(m.st_mode), 'DURABLE_STATE_FILE_TYPE')
                        total += m.st_size
                row[field] = total
            except FileNotFoundError:
                row[field] = None
        rows.append(row)
    return rows


def measure(lab, run, corpus, directory, evidence, spacing_ms, drain_seconds):
    # Establish the complete denominator before any phase can fail. Nulls mean
    # unavailable evidence, never rejection or a negative checkpoint observation.
    rows = corpus['entries'][1:]
    census = {row['tx_id_hex']:dict(initial_classification='UNAVAILABLE', initial_api_status=None,
        initial_checkpoint_height=None, initial_query_started_ns=None, initial_query_finished_ns=None) for row in rows}
    attempts = [dict(sample=row['sample'], tx_id_hex=row['tx_id_hex'], native_bytes=row['native_bytes'],
        offered=False, scheduled_ns=None, offered_ns=None, dispatch_ns=None, completed_ns=None,
        admitted=None, code=None, submission_state='NOT_OFFERED') for row in rows]
    pool = None; futures = []; collected = set(); sampler = None
    primary = None; secondary_errors = 0
    started = finished = census_finished = initial_height = initial_height_observed = None
    resource_started = resource_finished = native_started = native_finished = final_height = None
    observations = {}; observation_times = {}; blocks = None; storage_before = None; native_head = {}
    resource_shutdown_complete = False; resource_shutdown_attempt_finished = None
    final_metrics = None; last_counted_height = None

    def remember_error():
        nonlocal primary, secondary_errors
        if primary is None:
            primary = sys.exc_info()
        elif primary[1] is not sys.exc_info()[1]:
            secondary_errors += 1

    def snapshot():
        for attempt in attempts:
            attempt.update(census[attempt['tx_id_hex']])
        write(evidence/'attempts-running.json', attempts, replace=True)

    def collect(index, future):
        if index in collected:
            return
        collected.add(index)
        try:
            attempts[index].update(future.result())
            attempts[index]['submission_state'] = 'RESULT_AVAILABLE'
        except BaseException:
            attempts[index]['submission_state'] = 'RESULT_UNAVAILABLE'
            attempts[index]['failure_code'] = 'NATIVE_SUBMISSION_UNAVAILABLE'
            remember_error()

    try:
        snapshot()
        sampler = Sampler(lab, run, evidence/'samples.jsonl')
        startup_metrics = sampler.capture(endpoint='STARTUP')
        write(evidence/'startup-metrics.json', startup_metrics)
        need(startup_metrics['complete'], 'STARTUP_METRICS_INCOMPLETE')
        warmup = submit(run, corpus['entries'][0], directory, time.monotonic_ns())
        write(evidence/'warmup-submit.json', warmup)
        warmup_deadline = time.monotonic_ns()+120_000_000_000
        while not checkpointed(lab, run, [corpus['entries'][0]['tx_id_hex']], warmup_deadline):
            need(time.monotonic_ns() < warmup_deadline, 'WARMUP_CHECKPOINT_DEADLINE')
            time.sleep(.5)
        storage_before = durable_sizes(run)
        pre_offer_metrics = sampler.capture(endpoint='PRE_OFFER')
        write(evidence/'pre-offer-metrics.json', pre_offer_metrics)
        need(pre_offer_metrics['complete'], 'PRE_OFFER_METRICS_INCOMPLETE')
        resource_started = time.monotonic_ns()
        sampler.__enter__()
        started = time.monotonic_ns(); deadline = started+drain_seconds*1_000_000_000
        for index, attempt in enumerate(attempts):
            attempt['scheduled_ns'] = started+index*spacing_ms*1_000_000
        census.update(initial_census(lab, run, [row['tx_id_hex'] for row in rows], deadline, census))
        census_finished = time.monotonic_ns()
        write(evidence/'initial-census.json', census)
        snapshot()
        initial_height = int(rpc(run.manifest['validators'][0]['engine_rpc'], 'status')['sync_info']['latest_block_height'])
        initial_height_observed = time.monotonic_ns()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        for index, row in enumerate(rows):
            scheduled = attempts[index]['scheduled_ns']
            while time.monotonic_ns() < scheduled:
                time.sleep(min(.1, (scheduled-time.monotonic_ns())/1e9))
            need(time.monotonic_ns() < deadline, 'OFFERING_DEADLINE')
            at = time.monotonic_ns()
            attempts[index].update(offered=True, offered_ns=at, submission_state='SCHEDULED')
            future = pool.submit(submit, run, row, directory, at)
            futures.append((index, future))
            snapshot()
        for index, future in futures:
            collect(index, future)
            if primary is not None:
                raise primary[1].with_traceback(primary[2])
        while time.monotonic_ns() < deadline:
            current = checkpointed(lab, run, [r['tx_id_hex'] for r in rows if r['tx_id_hex'] not in observations], deadline)
            for tx, height in current.items():
                observations[tx] = height; observation_times[tx] = time.monotonic_ns()
            if len(observations) == len(rows):
                break
            time.sleep(.5)
        finished = time.monotonic_ns()
    except BaseException:
        remember_error()
    finally:
        # The rate interval ends before waiting for submissions/closing the sampler.
        if started is not None and finished is None:
            finished = time.monotonic_ns()
        if pool is not None:
            try:
                pool.shutdown(wait=True)
            except BaseException:
                remember_error()
        for index, future in futures:
            collect(index, future)
        if sampler is not None and resource_started is not None:
            try:
                sampler.__exit__(*(primary or (None, None, None)))
                resource_finished = time.monotonic_ns()
                resource_shutdown_complete = True
            except BaseException:
                remember_error()
            finally:
                resource_shutdown_attempt_finished = time.monotonic_ns()
            try:
                need(sampler.errors == 0, 'MANAGED_PROCESS_COUNTER_LOSS')
            except BaseException:
                remember_error()

    # Evidence collection has an independent clock/head range and may itself fail.
    if initial_height is not None:
        native_started = time.monotonic_ns()
        try:
            blocks, final_height = native_blocks(run, initial_height, native_head)
            write(evidence/'blocks.json', blocks)
        except BaseException:
            remember_error()
        finally:
            native_finished = time.monotonic_ns()
            final_height = native_head.get('native_final_height', final_height)
    # A periodic sampler can stop before the last counted checkpoint. Capture a
    # synchronous endpoint after native collection, while all processes are live.
    if sampler is not None:
        try:
            counted = [height for tx, height in observations.items() if initial_height is not None
                and window_outcome(census[tx], height, initial_height) == 'CHECKPOINTED']
            last_counted_height = max(counted, default=initial_height)
            final_metrics = sampler.capture(endpoint='FINAL', covers_height=last_counted_height)
            write(evidence/'final-metrics.json', final_metrics)
            need(final_metrics['complete'], 'FINAL_METRICS_INCOMPLETE')
        except BaseException:
            remember_error()
    for attempt in attempts:
        tx = attempt['tx_id_hex']; height = observations.get(tx)
        attempt.update(census[tx])
        attempt.update(checkpoint_height=height, checkpoint_observed_ns=observation_times.get(tx))
        if initial_height is None:
            outcome = 'INITIAL_STATE_UNKNOWN'
        else:
            outcome = window_outcome(census[tx], height, initial_height)
            if outcome == 'UNRESOLVED':
                outcome = 'CHECKPOINT_OBSERVATION_UNKNOWN'
        attempt['outcome'] = outcome
    completed = sum(row['outcome'] == 'CHECKPOINTED' for row in attempts)
    interval = None if started is None else finished-started
    result = dict(status='FAIL' if primary else 'COMPLETE', planned=len(rows),
        attempted=sum(row['offered'] for row in attempts), unoffered=sum(not row['offered'] for row in attempts),
        admitted=sum(row['admitted'] is True for row in attempts), rejected=sum(row['admitted'] is False for row in attempts),
        admission_unknown=sum(row['offered'] and row['admitted'] is None for row in attempts),
        submissions_unavailable=sum(row['submission_state'] == 'RESULT_UNAVAILABLE' for row in attempts),
        checkpointed=completed, unresolved=len(rows)-completed,
        checkpoint_observation_unknown=sum(row['outcome'] == 'CHECKPOINT_OBSERVATION_UNKNOWN' for row in attempts),
        eligible=sum(row['initial_classification'] == 'KNOWN_UNCHECKPOINTED' for row in attempts),
        preexisting_checkpointed=sum(row['initial_classification'] == 'PREEXISTING_CHECKPOINTED' for row in attempts),
        initial_unknown=sum(row['initial_classification'] == 'UNAVAILABLE' for row in attempts),
        outside_window_checkpointed=sum(row['outcome'] == 'CHECKPOINT_AT_OR_BEFORE_START_HEAD' for row in attempts),
        initial_native_height=initial_height, initial_native_height_observed_ns=initial_height_observed,
        census_started_ns=started, census_finished_ns=census_finished, started_ns=started,
        finished_ns=finished, interval_ns=interval,
        rate_checkpointed_per_second=completed*1e9/interval if interval and primary is None else None,
        spacing_ms=spacing_ms, drain_seconds=drain_seconds, native_driver_workers=4,
        cache_condition=CACHE_CONDITION, scope=MEASUREMENT_SCOPE,
        resource_sampler_errors=sampler.errors if sampler is not None else None,
        resource_sampling_started_ns=resource_started, resource_sampling_finished_ns=resource_finished,
        resource_sampling_shutdown_complete=resource_shutdown_complete,
        resource_sampling_shutdown_attempt_finished_ns=resource_shutdown_attempt_finished,
        resource_sample_clock_origin_ns=sampler.started_ns if sampler is not None and type(sampler.started_ns) is int else None,
        native_collection_started_ns=native_started, native_collection_finished_ns=native_finished,
        native_final_height=final_height, native_final_height_observed_ns=native_head.get('native_final_height_observed_ns'),
        native_collection_available=blocks is not None,
        final_metrics_available=final_metrics['complete'] if final_metrics is not None else None,
        final_metrics_started_ns=final_metrics['metrics_started_ns'] if final_metrics is not None else None,
        final_metrics_finished_ns=final_metrics['metrics_finished_ns'] if final_metrics is not None else None,
        last_counted_checkpoint_height=last_counted_height,
        native_transactions=sum(r['transactions'] for r in blocks if not r['initial_anchor']) if blocks is not None else None,
        native_encoded_bytes=sum(r['encoded_transaction_bytes'] for r in blocks if not r['initial_anchor']) if blocks is not None else None,
        evidence_secondary_errors=secondary_errors, window_semantics=WINDOW_SEMANTICS, rate_population=RATE_POPULATION,
        resource_population='sampling lifetime includes submission settlement; separate from receipt-rate interval',
        native_population=NATIVE_POPULATION, exact_engine_lock_queue_intervals=None, proof_of_saturation=False)
    # Each output is best effort on failure; a secondary error cannot replace the
    # exception that originally stopped measurement or its worker failure class.
    for name, value in [('attempts.json', attempts), ('initial-census-final.json', census)]:
        try:
            write(evidence/name, value)
        except BaseException:
            remember_error()
    try:
        write(evidence/'durable-sizes.json', dict(before=storage_before, after=durable_sizes(run),
            scope='non-atomic regular file length scan; active WAL/DB files may change during observation'))
    except BaseException:
        remember_error()
    result['status'] = 'FAIL' if primary else 'COMPLETE'
    if primary is not None:
        result['rate_checkpointed_per_second'] = None
    result['evidence_secondary_errors'] = secondary_errors
    try:
        write(evidence/'measurement.json', result)
    except BaseException:
        remember_error()
    if primary is not None:
        raise primary[1].with_traceback(primary[2])
    return result


def terminate(_number, _frame):
    global TERMINATED
    TERMINATED = True
    raise Refused('OWNED_RUN_TERMINATED')


def owned_command(argv, evidence, timeout):
    with (evidence/'prebuild.stdout').open('xb') as out, (evidence/'prebuild.stderr').open('xb') as err:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            env={**os.environ, 'RAYON_NUM_THREADS':'2', 'GOMAXPROCS':'1'}, start_new_session=True)
        try:
            sample = proc_sample(process.pid)
            write(evidence/'active-child.json', dict(pid=process.pid, start_ticks=sample['start_ticks'] if sample else None))
            return process.wait(timeout=timeout)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL); process.wait(timeout=5)


def fallback_cleanup(repository, run_path):
    """Recheck original identities; an exited worker never authorizes PID guesses."""
    active = run_path/'evidence/p1/active-child.json'
    if active.is_file():
        record = read(active); current = proc_sample(record['pid'])
        if current is not None and current['start_ticks'] == record.get('start_ticks'):
            image = (run_path/'evidence/p1/p1-native').stat()
            actual = Path(f"/proc/{record['pid']}/exe").stat()
            need((image.st_dev, image.st_ino) == (actual.st_dev, actual.st_ino)
                 and os.getpgid(record['pid']) == record['pid'], 'OWNED_CHILD_IDENTITY_MISMATCH')
            os.killpg(record['pid'], signal.SIGTERM)
            deadline = time.monotonic()+5
            while time.monotonic() < deadline and proc_sample(record['pid']) is not None:
                time.sleep(.1)
            still = proc_sample(record['pid'])
            if still is not None and still['start_ticks'] == record['start_ticks']:
                os.killpg(record['pid'], signal.SIGKILL)
    if (run_path/'manifest.json').is_file():
        lab = lab_module(repository)
        run = lab.Run(run_path)
        run.stop()
        need(not any(run.check_process(r) for r in run.processes()), 'OWNED_PROCESS_SURVIVOR')


def verify_after_measurement(lab, run, result):
    # The production250ms monitor can mark readiness false while committed CEC
    # and native engine heads settle. Wait outside every measurement interval;
    # all maintained replay/identity checks still run, with no trust-error retry.
    started = time.monotonic_ns(); deadline = started+30_000_000_000
    result.update(status='FAIL', status_polls=0, readiness_races=0,
        phase_started_ns=started, phase_finished_ns=None, phase_elapsed_ns=None,
        timeout_ns=30_000_000_000)
    try:
        while True:
            status = run.status(); result['status_polls'] += 1
            need(type(status.get('ready')) is bool and len(status.get('nodes', [])) == 9,
                'POST_MEASUREMENT_STATUS_SHAPE')
            for node in status['nodes']:
                need(node.get('processes') == {'node':True, 'engine':True}, 'POST_MEASUREMENT_PROCESS_EXIT')
                health = node.get('health')
                need(isinstance(health, dict) and type(health.get('ready')) is bool
                    and type(health.get('signing_halted')) is bool, 'POST_MEASUREMENT_HEALTH_UNAVAILABLE')
                need(not health['signing_halted'], 'POST_MEASUREMENT_SIGNING_HALT')
            if status['ready']:
                need(time.monotonic_ns() < deadline, 'POST_MEASUREMENT_READINESS_TIMEOUT')
                try:
                    verified = run.verify()
                except lab.LabError as error:
                    if str(error) != 'ALL_VALIDATORS_MUST_BE_READY':
                        raise
                    # verify itself rechecks readiness before creating evidence.
                    result['readiness_races'] += 1
                else:
                    result['status'] = 'PASS'
                    return verified
            need(time.monotonic_ns() < deadline, 'POST_MEASUREMENT_READINESS_TIMEOUT')
            time.sleep(.25)
    finally:
        finished = time.monotonic_ns()
        result.update(phase_finished_ns=finished, phase_elapsed_ns=finished-started)


def worker(args):
    os.umask(0o077)
    os.environ['CEC_P1_METRICS'] = '1'
    signal.signal(signal.SIGTERM, terminate); signal.signal(signal.SIGINT, terminate)
    repository = Path(args.repository); namespace_setup(repository)
    store, selected, extra, observed = preflight(repository, args.artifact_build, args.auxiliary_build)
    lab = lab_module(repository)
    run_path = inside(repository/'.local', Path(args.run_dir))
    need(not run_path.exists(), 'FRESH_RUN_REQUIRED')
    measured = 2 if args.kind == 'smoke' else args.measured_count
    prepared = 4 if args.kind == 'smoke' else measured
    plan = make_plan(prepared); validate_plan(plan)
    run_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    input_path = run_path.with_name(run_path.name+'-plan.json'); write(input_path, plan)
    result = dict(schema='cec-p1-native-result-v1', status='RUNNING', kind=args.kind, arm=args.arm,
        artifact_build=args.artifact_build, auxiliary_build=args.auxiliary_build,
        supervisor_sha256=sha(Path(__file__)), host_preflight=observed, resources=RESOURCES,
        limits=LIMITS, validators=9, quorum=7, configured_interval_ms=15000, measured_count=measured, prepared_measured_count=prepared, fault_entry_count=2 if args.kind == 'smoke' else 0, metrics_enabled=True,
        source_head=selected['provenance'].get('source_head'),
        metric_limitations=list(LIMITATIONS))
    if args.post_measurement_recheck_probe:
        result['post_measurement_recheck_probe'] = pending_recheck_probe()
    run = None; evidence = None
    try:
        initialization = argparse.Namespace(input=str(input_path), run_dir=str(run_path),
            artifact_store=STORE, artifact_build=args.artifact_build, engine_guard_candidate=Path(args.engine_guard_candidate),
            native_peer_proxies=False, engine=None, helper=None, node=None, wallet=None, generator=None)
        original_command = lab.command
        def bounded_command(argv, log, timeout, workers=2):
            return original_command(argv, log, preparation_timeout(prepared) if '__generate' in argv else timeout, workers)
        lab.command = bounded_command
        lab.initialize(initialization)
        run = lab.Run(run_path); check_native_settings(run)
        evidence = run.path/'evidence/p1'; private_directory(evidence, create=True)
        if args.post_measurement_recheck_probe:
            write(evidence/'post-measurement-recheck-probe.json', result['post_measurement_recheck_probe'])
        for role, filename in [('p1_corpus', 'p1-native'), ('p1_harness', 'p1-supervisor.py')]:
            row = extra['roles'][role]; store.materialize(row['sha256'], evidence/filename, row['bytes'])
        write(evidence/'auxiliary-build.json', dict(build_id=args.auxiliary_build, roles=extra['roles']))
        fault_image = run.path/'bin/p1-fault-node'
        fault_role = extra['roles']['p1_fault_node']
        store.materialize(fault_role['sha256'], fault_image, fault_role['bytes'])
        need(sha(fault_image) == fault_role['sha256'], 'FAULT_AUXILIARY_PIN')
        corpus_directory = evidence/'corpus'
        prebuild_plan = evidence/'prebuild-plan.json'
        write(prebuild_plan, dict(schema='cec-p1-corpus-plan-v1', run_directory=str(run.path),
            run_id=run.manifest['run_id'], manifest_sha256=run.manifest_hash,
            helper_sha256=extra['roles']['p1_corpus']['sha256'], output_directory=str(corpus_directory), measured_count=prepared,
            signer_count=9))
        started = time.monotonic_ns()
        code = owned_command([str(evidence/'p1-native'), '--plan', str(prebuild_plan)], evidence, preparation_timeout(prepared))
        result['preparation_elapsed_ns'] = time.monotonic_ns()-started
        result['preparation_exit_code'] = code
        need(code == 0, 'CORPUS_PREPARATION_FAILED')
        corpus = load_corpus(run, corpus_directory, prepared)
        run.start()
        if args.kind == 'smoke':
            result['fault_phases'] = []
            for phase, row in zip(('stage', 'commit'), corpus['entries'][1:3]):
                summary = dict(image_sha256=fault_role['sha256']); result['fault_phases'].append(summary)
                try:
                    fault_phase(lab, run, fault_image, row, corpus_directory, evidence, phase, summary)
                finally:
                    prior = sys.exc_info()
                    try:
                        write(evidence/('fault-'+phase+'-summary.json'), summary)
                    except BaseException:
                        if prior[0] is None:
                            raise
            corpus = {**corpus, 'entries':[corpus['entries'][0], *corpus['entries'][3:5]], 'measured_count':2}
            outcome = subprocess.run([sys.executable, run.binary('scenario'), '--run-dir', str(run.path), '--name', 'vertical'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900,
                env={**os.environ, 'CEC_LAB_REPOSITORY':str(repository), 'RAYON_NUM_THREADS':'2', 'GOMAXPROCS':'1'})
            # Scenario stdout is deliberately retained privately, never forwarded.
            (evidence/'vertical.stdout').write_bytes(outcome.stdout)
            (evidence/'vertical.stderr').write_bytes(outcome.stderr)
            result['vertical_exit_code'] = outcome.returncode
            need(outcome.returncode == 0, 'GENUINE_WITNESS_REGRESSION_FAILED')
            before = run.verify(); result['pre_restart_height'] = before['height']
            run.stop(); restarted = run.start(); need(restarted['ready'], 'PRESERVED_STATE_RESTART_FAILED')
            after = run.verify(); need(after['height'] >= before['height'], 'RESTART_REWIND')
            result['restart_replay'] = 'PASS'
            result['abci_socket_probe'] = {}
            try:
                abci_socket_probe(run, result['abci_socket_probe'])
            finally:
                prior = sys.exc_info()
                try:
                    write(evidence/'abci-socket-probe.json', result['abci_socket_probe'])
                except BaseException:
                    if prior[0] is None:
                        raise
        result['measurement'] = measure(lab, run, corpus, corpus_directory, evidence, args.spacing_ms, args.drain_seconds)
        result['post_measurement_verification'] = {}
        verification = verify_after_measurement(lab, run, result['post_measurement_verification'])
        result['verified_height'] = verification['height']
        if args.post_measurement_recheck_probe:
            retain_recheck_probe(lab, run, corpus, corpus_directory, evidence, verification,
                result['post_measurement_recheck_probe'])
        result['status'] = 'PASS' if result['measurement']['checkpointed'] == result['measurement']['planned'] else 'FAIL'
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError, lab.LabError) as error:
        result['status'] = 'FAIL'
        result['failure_code'] = str(error) if isinstance(error, Refused) else type(error).__name__
    finally:
        if run is not None:
            try:
                stopped = run.stop(); result['cleanup'] = stopped['status']
                tracked = [phase.get('tracked_fault_survivors') for phase in result.get('fault_phases', [])]
                result['owned_survivors'] = (sum(run.check_process(r) for r in run.processes())+sum(tracked)
                    if all(type(value) is int for value in tracked) else None)
                need(result['owned_survivors'] == 0, 'OWNED_PROCESS_SURVIVOR')
            except Exception:
                result['cleanup'] = 'FAIL'; result['status'] = 'FAIL'
        else:
            result['cleanup'] = 'NATIVE_NOT_STARTED'
        if evidence is not None:
            write(evidence/'result.json', result)
        elif run_path.exists():
            write(run_path/'P1-FAILED.json', result)
    print(json.dumps(dict(status=result['status'], cleanup=result['cleanup'], arm=args.arm, kind=args.kind)))
    return 0 if result['status'] == 'PASS' else 1


def export(run_path, destination):
    run_path = Path(run_path); destination = Path(destination)
    need(destination.is_absolute() and destination.is_relative_to(SUPPORT/'evidence/p1'), 'P1_SUPPORT_EXPORT_BOUNDARY')
    need(not destination.exists(), 'NEW_EXPORT_REQUIRED')
    result = read(run_path/'evidence/p1/result.json')
    need(result.get('cleanup') == 'STOPPED' and result.get('owned_survivors') == 0, 'STOPPED_EXPORT_REQUIRED')
    # Reconstruct every layer; no raw nested dictionary crosses the boundary.
    safe = safe_result(result)
    destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    private_directory(destination, create=True)
    write(destination/'result.json', safe)
    for name, sanitizer in [('attempts.json', lambda rows:[safe_attempt(row) for row in rows]),
            ('blocks.json', lambda rows:[safe_block(row) for row in rows]), ('measurement.json', safe_measurement),
            ('startup-metrics.json', safe_sample), ('pre-offer-metrics.json', safe_sample),
            ('final-metrics.json', safe_sample)]:
        source = run_path/'evidence/p1'/name
        if source.exists():
            write(destination/name, sanitizer(read(source)))
    storage = run_path/'evidence/p1/durable-sizes.json'
    if storage.exists():
        value = read(storage)
        write(destination/'durable-sizes.json', dict(
            before=[selected_numbers(row, ('operator_index','cec_database_bytes','native_data_bytes')) for row in value['before']] if value['before'] is not None else None,
            after=[selected_numbers(row, ('operator_index','cec_database_bytes','native_data_bytes')) for row in value['after']],
            scope='non-atomic regular file length scan; active WAL/DB files may change during observation'))
    source = run_path/'evidence/p1/samples.jsonl'
    if source.exists():
        with (destination/'samples.jsonl').open('xb') as output:
            for line in source.open('rb'):
                need(len(line) <= 1024*1024, 'SAMPLE_BOUND')
                output.write(encode(safe_sample(json.loads(line))))
    return dict(status='EXPORTED', arm=result['arm'], kind=result['kind'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('preflight', 'run'):
        p = commands.add_parser(name)
        p.add_argument('--repository', required=True)
        p.add_argument('--artifact-build', required=True)
        p.add_argument('--auxiliary-build', required=True)
        if name == 'run':
            p.add_argument('--run-dir', required=True)
            p.add_argument('--engine-guard-candidate', required=True)
            p.add_argument('--arm', choices=('reference', 'candidate'), required=True)
            p.add_argument('--kind', choices=('smoke', 'measured'), required=True)
            p.add_argument('--measured-count', type=int, default=1000)
            p.add_argument('--spacing-ms', type=int, default=1)
            p.add_argument('--drain-seconds', type=int, default=240)
            p.add_argument('--post-measurement-recheck-probe', action='store_true',
                help='measured-only external production CheckTx probe after sampling and strict replay')
            p.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    p = commands.add_parser('export'); p.add_argument('--run-dir', required=True); p.add_argument('--output', required=True)
    args = parser.parse_args(); os.umask(0o077)
    try:
        if args.command == 'export':
            print(json.dumps(export(args.run_dir, args.output))); return 0
        if args.command == 'preflight':
            _, _, _, observed = preflight(Path(args.repository), args.artifact_build, args.auxiliary_build)
            print(json.dumps(dict(status='PASS', host=observed))); return 0
        need(1 <= args.measured_count <= MAX_MEASURED and 1 <= args.spacing_ms <= 5000
             and 1 <= args.drain_seconds <= MAX_PHASE_SECONDS, 'FINITE_RUN_BOUND')
        need(not args.post_measurement_recheck_probe or args.kind == 'measured', 'RECHECK_MEASURED_KIND_REQUIRED')
        if args.worker:
            return worker(args)
        preflight(Path(args.repository), args.artifact_build, args.auxiliary_build)
        command = ['unshare', '--user', '--map-current-user', '--keep-caps', '--net', sys.executable,
                   str(Path(__file__).resolve()), *sys.argv[1:], '--worker']
        process = subprocess.Popen(command, start_new_session=True)
        code = None
        try:
            # Setup and receipt preparation are independent finite phases; no
            # measured window is extended by this supervisor's outer deadline.
            code = process.wait(timeout=2*preparation_timeout(args.measured_count)+args.drain_seconds+1800)
            return code
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
            if code != 0:
                # The maintained lab rechecks positively owned daemon identities.
                fallback_cleanup(Path(args.repository), Path(args.run_dir))
    except Exception as error:
        code = str(error) if isinstance(error, Refused) else type(error).__name__
        print(json.dumps(dict(status='FAIL', failure_code=code))); return 1


if __name__ == '__main__':
    raise SystemExit(main())
