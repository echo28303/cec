#!/usr/bin/env python3
"""Supervise a finite arrival experiment using the reviewed local lifecycle.

This is a separate experiment class. The reused resource codec retains its old
name; its measured scope remains the whole driver, including setup and warmup.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LIFECYCLE_SHA256 = 'f5fdff4c0acba775b8b5bd7af0fb022416b262d72a33b2778bb55910d0074345'


def lifecycle():
    path = ROOT / 'scripts/cec-bench-closed-loop.py'
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != LIFECYCLE_SHA256:
        raise ValueError('REVIEWED_LIFECYCLE_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_load_lifecycle', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_workload(common, workload):
    common.require(set(workload) == {'schema', 'actions'}
                   and workload['schema'] == 'cec-closed-loop-workload-v0'
                   and isinstance(workload['actions'], list)
                   and len(workload['actions']) == 13, 'FINITE_WORKLOAD_SHAPE')
    wallets = set()
    for index, action in enumerate(workload['actions']):
        common.require(isinstance(action, dict)
                       and set(action) == {'sample', 'sender', 'recipient', 'amount', 'depends_on'}
                       and action['sample'] == ('warmup' if index == 0 else 'measured')
                       and action['depends_on'] is None
                       and type(action['amount']) is int and 0 < action['amount'] <= 2**63-1,
                       'INDEPENDENT_WORKLOAD_REQUIRED')
        for role in ['sender', 'recipient']:
            name = action[role]
            common.require(isinstance(name, str)
                           and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name)
                           and name not in wallets, 'DISTINCT_PRIVATE_WALLETS_REQUIRED')
            wallets.add(name)


def main(common):
    signal.signal(signal.SIGTERM, common.request_termination)
    signal.signal(signal.SIGINT, common.request_termination)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', required=True, type=Path)
    parser.add_argument('--workload', required=True, type=Path)
    parser.add_argument('--driver', required=True, type=Path)
    parser.add_argument('--driver-sha256', required=True)
    parser.add_argument('--name', required=True)
    parser.add_argument('--kind', required=True, choices=['real_wallet', 'consensus_only'])
    args = parser.parse_args()
    os.umask(0o077)
    common.require(re.fullmatch('[a-z0-9][a-z0-9-]{0,63}', args.name), 'BENCHMARK_NAME')
    run_path = args.run_dir.resolve(strict=True)
    common.require(run_path == args.run_dir.absolute(), 'CANONICAL_RUN_REQUIRED')
    executable = args.driver.resolve(strict=True)
    private_root = (ROOT / '.local').resolve(strict=True)
    common.require(executable.is_relative_to(private_root)
                   and common.sha(executable) == args.driver_sha256, 'REVIEWED_DRIVER_IDENTITY')
    workload_path = args.workload.resolve(strict=True)
    common.require(workload_path.is_relative_to(private_root), 'PRIVATE_WORKLOAD_BOUNDARY')
    workload = common.read(workload_path, 65536)
    validate_workload(common, workload)
    lab = common.load_lab(run_path)
    run = lab.Run(run_path)
    common.require(len(run.manifest['validators']) == 4, 'N4_BENCHMARK_REQUIRED')
    resources = {**common.EXPECTED_RESOURCES, 'max_pending': 4}
    common.require(run.manifest['resources'] == resources, 'PREDECLARED_RESOURCE_SETTINGS_REQUIRED')
    common.require(run.manifest.get('guarded_engine') is not None, 'REVIEWED_NATIVE_GUARD_REQUIRED')
    common.require(not run.processes(), 'NEVER_STARTED_RUN_REQUIRED')
    common.require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= common.MIN_FREE,
                   'DISK_RESOURCE_STOP')
    directory = run.path / 'evidence' / ('finite-load-' + args.name)
    lab.new_directory(directory)
    schedule = {'schema': 'cec-finite-arrival-plan-v1', 'kind': args.kind, 'measured_actions': 12,
                'arrival_interval_ms': 250, 'drain_seconds': 120, 'retry_rounds': 2}
    result = {'schema': 'cec-load-supervisor-v1', 'status': 'RUNNING', 'kind': args.kind,
              'run_id': run.manifest['run_id'], 'mode': run.manifest['mode'],
              'manifest_sha256': run.manifest_hash, 'workload_sha256': common.sha(workload_path),
              'supervisor_sha256': common.sha(Path(__file__)), 'lifecycle_helper_sha256': LIFECYCLE_SHA256,
              'driver_sha256': common.sha(executable), 'validated_resource_settings': resources,
              'planned_actions': 13, 'warmup_actions': 1, 'measured_actions': 12,
              'resource_budget': {'planned_heavy_workers': 12, 'max_additional_rss_bytes': 32 * 1024**3,
                                  'min_free_bytes': common.MIN_FREE},
              'timing': 'Payment clocks use one Rust Instant; supervisor clocks have a separate origin.',
              'scope': 'Finite three-second scheduled burst plus bounded drain; PASS does not mean every action completed.',
              'resource_codec': 'Reused cec-closed-loop-resource-observations-v0, whole-driver scope unchanged.',
              'dedicated_cgroup_before': common.cgroup_snapshot()}
    lab.write_new(directory / 'result.json', lab.encoded(result))
    try:
        with run.lock():
            plan = common.prepare(lab, run, directory, workload, executable)
            schedule_path = plan.parent / 'load-schedule.json'
            lab.write_new(schedule_path, lab.encoded(schedule))
            result['schedule_sha256'] = common.sha(schedule_path)
            lab.atomic_json(directory / 'result.json', result)
        run.start()
        with run.lock():
            status = run.status()
            common.require(status['ready'], 'NETWORK_NOT_READY')
            common.require(all(n['health']['reserve_count'] == 0 and n['health']['backlog'] == 0
                               for n in status['nodes']), 'FRESH_LEDGER_REQUIRED')
            result['driver_exit_code'] = common.supervise(lab, run, directory, executable, plan)
        common.require(common.TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
        result['verified_replay'] = run.verify()
        trace = common.read(directory / 'driver/trace.json')
        events = common.read(directory / 'driver/load.json')
        common.require(trace['schema'] == 'cec-wallet-load-trace-v1'
                       and trace['run_id'] == events['run_id'] == run.manifest['run_id']
                       and events['kind'] == args.kind
                       and events['schedule_sha256'] == result['schedule_sha256'], 'DRIVER_TRACE_IDENTITY')
        result['driver_state'] = trace['state']
        result['all_measured_complete'] = events.get('all_measured_complete')
        result['status'] = ('PASS' if result['driver_exit_code'] == 0 and trace['state'] == 'PASS'
                            and events['state'] == 'OBSERVATION_COMPLETE' else 'FAIL')
    except (common.Failure, common.Termination, lab.LabError, OSError, ValueError, KeyError,
            TypeError, subprocess.SubprocessError) as error:
        result['status'] = 'FAIL'
        result['failure_code'] = str(error) if isinstance(error, (common.Failure, common.Termination)) else type(error).__name__
    finally:
        common.finalize_run(lab, run, directory, result)
    print(json.dumps({'status': result['status'], 'kind': args.kind, 'run_id': result['run_id'],
                      'all_measured_complete': result.get('all_measured_complete'),
                      'result': str(directory / 'result.json')}))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    try:
        common = lifecycle()
    except (OSError, ValueError, ImportError):
        print('CEC_LOAD_REVIEWED_LIFECYCLE_UNAVAILABLE', file=sys.stderr)
        raise SystemExit(1)
    try:
        raise SystemExit(main(common))
    except (common.Failure, common.Termination, OSError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError):
        print('CEC_LOAD_FAILED_PRIVATE_DETAILS_SUPPRESSED', file=sys.stderr)
        raise SystemExit(1)
