#!/usr/bin/env python3
"""Finite, source-denied B06-F1 fixture owner. Builds no binaries and retries no duty.

All private runtime/signing state is retained in one owner-only tmpfs allocation.
The exact original controller record is kept on disk; a failed run is never
silently recreated. Continuation requires the original selected phase to have a
maintained explicit reconciliation entry point.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time

CHECKOUT = Path(__file__).resolve().parents[1]
EXPECTED = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source')
ROOT = EXPECTED / '.local/dpos-b06-f1/financial-01'
SELECTOR = 'protected_setup::dpos_b06_f1_native::fresh_financial_setup'
AUDIT_SELECTOR = 'protected_setup::dpos_b06_f1_native::original_stopped_submit_audit'
AUDIT02_SELECTOR = 'protected_setup::dpos_b06_f1_native::original_stopped_submit_audit02'
SCHEMA = 'cec-dpos-b06-f1-artifacts-v1'
REQUIRED = {'wallet_test', 'normal_caller', 'signed_fixture', 'helper', 'archive',
            'provider', 'coordinator', 'envelope', 'seal', 'contact', 'verifier',
            'current_discovery', 'history', 'engine', 'engine_guard', 'node'}

# Reuse the maintained safe-file and individually selected ELF inventory. The
# existing launcher is loaded as a library; its historical run() is never used.
spec = importlib.util.spec_from_file_location('s01b_safe_launcher', CHECKOUT / 'scripts/wallet-w04-w05-s01b.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
need, sha, private_dir, pin, libraries = shared.need, shared.sha, shared.private_dir, shared.pin, shared.libraries


def write_new(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(json.dumps(value, separators=(',', ':')).encode('ascii') + b'\n')
        output.flush()
        os.fsync(output.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def completed_recovery_succeeded(stdout, exit_code, recovery_number, result):
    """Collect completed recovery metadata; this grants no runtime authority.

    The early recovery branch completes every Rust assertion without emitting
    the financial branch's stdout marker. Bind its result to this invocation,
    never accepting a retained result from an earlier continuation.
    """
    if (type(exit_code) is not int or exit_code != 0
            or b'1 passed; 0 failed; 0 ignored' not in stdout
            or type(recovery_number) is not int or recovery_number < 21
            or type(result) is not dict):
        return False
    exact = {'schema': 'cec-dpos-b06-f1-financial-result-v1',
             'recovery_only': recovery_number, 'scripted_inclusion_height': 12,
             'signed_successor': 13, 'node_submit_count': 1,
             'zero_fee': True, 'durable_node_receipt': True,
             'old_source_writer_revoked': True, 'source_actor_started': False,
             'source_quiescence_is_historical': True,
             'existing_fence_writer_reused': True,
             'actual_recovered_start': True, 'native_consensus': False}
    if recovery_number >= 23:
        exact.update({'selected_native_head': 14, 'duty_files': 54,
                      'empty_successor14_only': True, 'signing_driver_started': True})
    else:
        exact.update({'duty_files': 50, 'signing_driver_started': False})
    return (all(type(result.get(key)) is type(value) and result[key] == value
                for key, value in exact.items())
            and all(type(result.get(key)) is str and bool(result[key])
                    for key in ('plan', 'transaction')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--password-file', type=Path)
    parser.add_argument('--resume-pre-initialization', action='store_true', help='continue only the original failed HeadCreated/init-H1-H2 boundary; never recreate keys/history')
    parser.add_argument('--resume-pre-enrollment', action='store_true', help='continue only the original initialized/opKeys boundary after continuation01; never initialize again')
    parser.add_argument('--resume-pre-protection', action='store_true', help='continue only the original enrolled/partial-provider boundary after continuation02; never initialize or enroll again')
    parser.add_argument('--resume-first-protection', action='store_true', help='continue only the original retained first-protection intent after continuation03; no initialization, enrollment or worker reselection')
    parser.add_argument('--resume-guarded-bootstrap', action='store_true', help='reconcile only the original guarded first publication after continuation04; never replace/reset it')
    parser.add_argument('--resume-before-prepare', action='store_true', help='continue exact protected H3 original after first external open refused Busy; no protection, kit export or H3 replacement')
    parser.add_argument('--resume-before-worker-completion', action='store_true', help='continue exact prepared H5 original after worker Start refused; no Prepare, queue-expiry or H3/H4/H5 replacement')
    parser.add_argument('--resume-worker-rejoin', action='store_true', help='reconcile only failed original zero-sign request12 after continuation07; never replace intent or repeat finance')
    parser.add_argument('--resume-after-history-collector', action='store_true', help='continue exact signed H6 after failed public history collector; no repeated financial duty')
    parser.add_argument('--audit-original-submit', action='store_true', help='stopped original H8 wallet/all-four-writer DATA audit only; no actor, provider or financial continuation')
    parser.add_argument('--audit-original-submit02', action='store_true', help='additive stopped original audit using authenticated historical duty DATA; preserves audit01')
    parser.add_argument('--resume-original-submit', action='store_true', help='continue exact original09 Submit only after audit02; no repeated proof/protection/Prepare')
    parser.add_argument('--resume-before-original-submit11', action='store_true', help='continue exact unconsumed original09 after continuation10 readiness stop; preserve H9 and all original duties')
    parser.add_argument('--resume-effectful-tail12', action='store_true', help='observe accepted original09 receipt and continue only H12/H13 inclusion/recovery after continuation11; no financial resend')
    parser.add_argument('--resume-effectful-tail13', action='store_true', help='continue only the unchanged effectful original after tail12 writer-height refusal; no financial resend or marker reuse')
    parser.add_argument('--resume-effectful-tail14', action='store_true', help='reissue only original unanswered zero-sign H11 request22 after tail13 roster collector refusal; no financial resend')
    parser.add_argument('--resume-recovery15', action='store_true', help='finish only retained unattempted source Pause and SavedKit recovery after completed original inclusion/confirmation; no signing driver')
    parser.add_argument('--resume-recovery16', action='store_true', help='observe only the already-attempted original Pause and recover after actual paused policy; never redeliver Pause')
    parser.add_argument('--resume-recovery17', action='store_true', help='observe retained source quiescence and perform first B06 SavedKit restore into absent exact target; no Pause redelivery')
    parser.add_argument('--resume-recovery18', action='store_true', help='resume only original B06 protected-setup custody scaffold at its retained inode; no reset, new Pause, or financial dispatch')
    parser.add_argument('--resume-recovery19', action='store_true', help='continue exact authenticated created B06 RestoreScope after test-only eligibility refusal; no reset or new operation')
    parser.add_argument('--resume-recovery20', action='store_true', help='resume only original custody plus exact engine-genesis prearchive state after coordinator rebind refusal; no reset or financial dispatch')
    parser.add_argument('--resume-recovery21', action='store_true', help='resume exact fenced current writer and retained S23 history journal; never reopen revoked source actor or rebind/refence')
    parser.add_argument('--resume-recovery22', action='store_true', help='resume same fenced writer/history journal after original21 parent preflight refusal with separately reviewed successor coordinator; no source actor or financial dispatch')
    parser.add_argument('--resume-recovery23', action='store_true', help='finish exact completed original restore selection, then sign one offline H14 for recovered F13 Start; no source actor or financial dispatch')
    parser.add_argument('--resume-recovery24', action='store_true', help='same unconsumed completion/H14 path after original23 metadata-count refusal; preserve failed23 and all original duties')
    parser.add_argument('--runtime-state', type=Path, help='exact original retained tmpfs runtime from the unchanged controller marker')
    parser.add_argument('--check-only', action='store_true', help='validate pins and list both frozen test selectors in the source-denied namespace; no keys/services/fixture marker')
    parser.add_argument('--seconds', type=int, default=600)
    args = parser.parse_args()
    need(CHECKOUT == EXPECTED, 'exact reviewed topic checkout required')
    recovery24 = args.resume_recovery24
    need(not (args.resume_recovery23 and recovery24), 'one exact retained metadata continuation')
    recovery23 = args.resume_recovery23 or recovery24
    need(not (args.resume_recovery22 and recovery23), 'one exact completed restore selection continuation')
    recovery22 = args.resume_recovery22 or recovery23
    need(not (args.resume_recovery21 and recovery22), 'one exact successor coordinator continuation')
    recovery21 = args.resume_recovery21 or recovery22
    need(not (args.resume_recovery20 and recovery21), 'one exact fenced-writer continuation')
    recovery20 = args.resume_recovery20 or recovery21
    need(not (args.resume_recovery19 and recovery20), 'one exact prearchive continuation')
    recovery19 = args.resume_recovery19 or recovery20
    need(not (args.resume_recovery18 and recovery19), 'one authenticated RestoreScope continuation')
    recovery18 = args.resume_recovery18 or recovery19
    need(not (args.resume_recovery17 and recovery18), 'one exact restore destination continuation')
    recovery17 = args.resume_recovery17 or recovery18
    need(not (args.resume_recovery16 and recovery17), 'one first-restore recovery boundary')
    recovery16 = args.resume_recovery16 or recovery17
    need(not (args.resume_recovery15 and recovery16), 'one source Pause recovery boundary')
    recovery15 = args.resume_recovery15 or recovery16
    need(not (recovery15 and (args.resume_effectful_tail14 or args.resume_effectful_tail13 or args.resume_effectful_tail12)), 'one recovery boundary')
    tail14 = args.resume_effectful_tail14
    need(not (args.resume_effectful_tail13 and tail14), 'one H11 rejoin boundary')
    tail13 = args.resume_effectful_tail13 or tail14 or recovery15
    need(not (args.resume_effectful_tail12 and tail13), 'one effectful tail boundary')
    tail12 = args.resume_effectful_tail12 or tail13
    submit11 = args.resume_before_original_submit11
    need(sum((tail12, submit11, args.resume_original_submit)) <= 1, 'one original continuation boundary')
    need(not (args.resume_original_submit and submit11), 'select one original Submit continuation')
    submit_continuation = args.resume_original_submit or submit11 or tail12
    audit02_only = args.audit_original_submit02
    need(not (args.audit_original_submit and audit02_only), 'select one stopped audit')
    audit_only = args.audit_original_submit or audit02_only
    audit_number = '02' if audit02_only else '01'
    need(10 < args.seconds <= 120 if audit_only else 60 < args.seconds <= 600, 'audit at most120 seconds including10 cleanup; integration at most600 including60 cleanup')
    need(not audit_only or not args.check_only, 'audit selector is already stopped-state-only; check-only has no audit authority')
    selector = AUDIT02_SELECTOR if audit02_only else AUDIT_SELECTOR if audit_only else SELECTOR
    started = time.monotonic_ns()
    action_end = started + (args.seconds - (10 if audit_only else 60)) * 1_000_000_000
    cleanup_end = started + args.seconds * 1_000_000_000
    need(args.roles.is_absolute() and args.roles.resolve(strict=True) == args.roles, 'canonical selected roles required')
    raw = args.roles.read_bytes()
    need(len(raw) <= 262144, 'bounded selected roles required')
    selected = json.loads(raw)
    need(set(selected) == {'schema', 'roles', 'source_files_sha256'} and selected['schema'] == SCHEMA,
         'exact F1 roles schema required')
    need(REQUIRED <= set(selected['roles']), 'complete F1 workers and normal caller required')
    need(type(selected['source_files_sha256']) is dict and selected['source_files_sha256'], 'actual worker source provenance required')
    for name, digest in selected['source_files_sha256'].items():
        path = Path(name)
        need(not path.is_absolute() and '..' not in path.parts and sha(CHECKOUT / path) == digest, 'selected source provenance changed')
    files = {}
    for row in selected['roles'].values():
        need(set(row) == {'path', 'sha256_hex'}, 'exact immutable role pin required')
        path = Path(row['path'])
        need(path.name == row['sha256_hex'] and sha(path) == row['sha256_hex'], 'select immutable artifact objects')
        files[str(path)] = path
    password = args.password_file
    if not args.check_only:
        need(password is not None and password.is_absolute() and password.resolve(strict=True) == password, 'canonical retained private password file required')
        info = password.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 32,
             'private exact 32-byte password file required')
        private_dir(ROOT.parent)
    marker = ROOT.parent / 'financial-01-controller.json'
    need(sum((args.resume_pre_initialization, args.resume_pre_enrollment, args.resume_pre_protection, args.resume_first_protection, args.resume_guarded_bootstrap, args.resume_before_prepare, args.resume_before_worker_completion, args.resume_worker_rejoin, args.resume_after_history_collector, audit_only, submit_continuation)) <= 1, 'select one exact continuation boundary')
    after_collector = args.resume_after_history_collector
    worker_rejoin = args.resume_worker_rejoin
    before_worker = args.resume_before_worker_completion or worker_rejoin or after_collector or audit_only or submit_continuation
    before_prepare = args.resume_before_prepare
    guarded_bootstrap = args.resume_guarded_bootstrap
    first_protection = args.resume_first_protection or guarded_bootstrap or before_prepare or before_worker
    pre_enrollment, pre_protection = args.resume_pre_enrollment, args.resume_pre_protection or first_protection
    continuation = args.resume_pre_initialization or pre_enrollment or pre_protection
    need(continuation == (args.runtime_state is not None), 'exact original --runtime-state required for continuation')
    boundary = 'before-recovery24' if recovery24 else 'before-recovery23' if recovery23 else 'before-recovery22' if recovery22 else 'before-recovery21' if recovery21 else 'before-recovery20' if recovery20 else 'before-recovery19' if recovery19 else 'before-recovery18' if recovery18 else 'before-recovery17' if recovery17 else 'before-recovery16' if recovery16 else 'before-recovery15' if recovery15 else 'before-effectful-tail14' if tail14 else 'before-effectful-tail13' if tail13 else 'before-effectful-tail12' if tail12 else 'before-original-submit11' if submit11 else 'before-submit-continuation' if submit_continuation else 'original-submit-audit' if audit_only else 'after-history-collector' if after_collector else 'before-worker-rejoin' if worker_rejoin else 'before-worker-completion' if before_worker else 'before-prepare' if before_prepare else 'guarded-bootstrap' if guarded_bootstrap else 'first-protection' if first_protection else 'pre-protection' if pre_protection else 'pre-enrollment' if pre_enrollment else 'pre-initialization'
    number = '24' if recovery24 else '23' if recovery23 else '22' if recovery22 else '21' if recovery21 else '20' if recovery20 else '19' if recovery19 else '18' if recovery18 else '17' if recovery17 else '16' if recovery16 else '15' if recovery15 else '14' if tail14 else '13' if tail13 else '12' if tail12 else '11' if submit11 else '10' if submit_continuation else f'audit-{audit_number}' if audit_only else '09' if after_collector else '08' if worker_rejoin else '07' if before_worker else '06' if before_prepare else '05' if guarded_bootstrap else '04' if first_protection else '03' if pre_protection else '02' if pre_enrollment else '01'
    original = prior = verifier_record = None
    original_marker_sha = failure_exit_sha = prior_sha = prior_failure_sha = verifier_record_sha = None
    prefix = verifier_successor = setup_snapshot = None
    continuation_marker = ROOT.parent / (f'financial-01-original-submit-audit-{audit_number}-command.json' if audit_only else f'financial-01-continuation-{number}.json')
    if continuation:
        private_dir(ROOT.parent)
        original_raw = marker.read_bytes()
        need(len(original_raw) <= 16384, 'bounded original controller required')
        original = json.loads(original_raw)
        original_marker_sha = hashlib.sha256(original_raw).hexdigest()
        runtime_selected = args.runtime_state
        need(original['schema'] == 'cec-dpos-b06-f1-controller-v1' and original['root'] == str(ROOT)
             and original['runtime'] == str(runtime_selected) and runtime_selected.parent == Path('/dev/shm'), 'exact original controller/runtime required')
        private_dir(runtime_selected)
        info = runtime_selected.stat()
        need((info.st_dev, info.st_ino) == (original['runtime_dev'], original['runtime_ino'])
             and info.st_dev == Path('/dev/shm').stat().st_dev, 'original retained runtime identity changed')
        failure_raw = (runtime_selected / 'controller-captures/exit.json').read_bytes()
        failure_exit_sha = hashlib.sha256(failure_raw).hexdigest()
        need(json.loads(failure_raw)['exit_code'] != 0, 'genuine original failed invocation required')
        if pre_enrollment or pre_protection:
            verifier_path = ROOT.parent / 'financial-01-continuation-01.json'
            verifier_raw = verifier_path.read_bytes()
            need(len(verifier_raw) <= 32768, 'bounded original continuation01 required')
            verifier_record, verifier_record_sha = json.loads(verifier_raw), hashlib.sha256(verifier_raw).hexdigest()
            prior_path = ROOT.parent / ('financial-01-continuation-23.json' if recovery24 else 'financial-01-continuation-22.json' if recovery23 else 'financial-01-continuation-21.json' if recovery22 else 'financial-01-continuation-20.json' if recovery21 else 'financial-01-continuation-19.json' if recovery20 else 'financial-01-continuation-18.json' if recovery19 else 'financial-01-continuation-17.json' if recovery18 else 'financial-01-continuation-16.json' if recovery17 else 'financial-01-continuation-15.json' if recovery16 else 'financial-01-continuation-14.json' if recovery15 else 'financial-01-continuation-13.json' if tail14 else 'financial-01-continuation-12.json' if tail13 else 'financial-01-continuation-11.json' if tail12 else 'financial-01-continuation-10.json' if submit11 else 'financial-01-continuation-09.json' if audit_only or submit_continuation else 'financial-01-continuation-08.json' if after_collector else 'financial-01-continuation-07.json' if worker_rejoin else 'financial-01-continuation-06.json' if before_worker else 'financial-01-continuation-05.json' if before_prepare else 'financial-01-continuation-04.json' if guarded_bootstrap else 'financial-01-continuation-03.json' if first_protection else 'financial-01-continuation-02.json' if pre_protection else 'financial-01-continuation-01.json')
            prior_raw = prior_path.read_bytes()
            # Retained controller15 measures 548148 bytes; controller16 measures
            # 574331 bytes; controller17 is 578745 bytes; controller20 is
            # 587350 bytes. Recovery16 and its retained successors
            # read complete immutable metadata;
            # journal/file/operation limits stay fixed.
            need(len(prior_raw) <= (1024*1024 if recovery16 else 524288), 'bounded exact prior continuation required')
            prior, prior_sha = json.loads(prior_raw), hashlib.sha256(prior_raw).hexdigest()
            need(prior['schema'] == 'cec-dpos-b06-f1-continuation-controller-v1'
                 and prior['boundary'] == ('before-recovery23' if recovery24 else 'before-recovery22' if recovery23 else 'before-recovery21' if recovery22 else 'before-recovery20' if recovery21 else 'before-recovery19' if recovery20 else 'before-recovery18' if recovery19 else 'before-recovery17' if recovery18 else 'before-recovery16' if recovery17 else 'before-recovery15' if recovery16 else 'before-effectful-tail14' if recovery15 else 'before-effectful-tail13' if tail14 else 'before-effectful-tail12' if tail13 else 'before-original-submit11' if tail12 else 'before-submit-continuation' if submit11 else 'after-history-collector' if audit_only or submit_continuation else 'before-worker-rejoin' if after_collector else 'before-worker-completion' if worker_rejoin else 'before-prepare' if before_worker else 'guarded-bootstrap' if before_prepare else 'first-protection' if guarded_bootstrap else 'pre-protection' if first_protection else 'pre-enrollment' if pre_protection else 'pre-initialization')
                 and prior['original_controller_sha256'] == original_marker_sha and prior['root'] == str(ROOT)
                 and prior['runtime'] == str(runtime_selected)
                 and (prior['runtime_dev'], prior['runtime_ino']) == (info.st_dev, info.st_ino), 'exact prior controller identity required')
            need(verifier_record['boundary'] == 'pre-initialization' and verifier_record['original_controller_sha256'] == original_marker_sha,
                 'original verifier successor controller changed')
            if before_worker:
                chain = [json.loads((ROOT.parent / f'financial-01-continuation-{i:02}.json').read_bytes()) for i in range(1, 24 if recovery24 else 23 if recovery23 else 22 if recovery22 else 21 if recovery21 else 20 if recovery20 else 19 if recovery19 else 18 if recovery18 else 17 if recovery17 else 16 if recovery16 else 15 if recovery15 else 14 if tail14 else 13 if tail13 else 12 if tail12 else 11 if submit11 else 10 if audit_only or submit_continuation else 9 if after_collector else 8 if worker_rejoin else 7)]
                for i, row in enumerate(chain, 1):
                    need(row['schema'] == 'cec-dpos-b06-f1-continuation-controller-v1'
                         and row['boundary'] == ('pre-initialization','pre-enrollment','pre-protection','first-protection','guarded-bootstrap','before-prepare','before-worker-completion','before-worker-rejoin','after-history-collector','before-submit-continuation','before-original-submit11','before-effectful-tail12','before-effectful-tail13','before-effectful-tail14','before-recovery15','before-recovery16','before-recovery17','before-recovery18','before-recovery19','before-recovery20','before-recovery21','before-recovery22','before-recovery23')[i-1]
                         and row['root'] == str(ROOT), 'original controller boundary changed')
                    need(row['original_controller_sha256'] == original_marker_sha and row['runtime'] == str(runtime_selected)
                         and (row['runtime_dev'], row['runtime_ino']) == (info.st_dev, info.st_ino), 'original continuation identity changed')
                    need(row['original_failure_exit_sha256'] == failure_exit_sha, 'original failed invocation changed')
                    if i > 1:
                        need(row['prior_continuation_sha256'] == sha(ROOT.parent / f'financial-01-continuation-{i-1:02}.json')
                             and row['prior_continuation_failure_exit_sha256'] == sha(runtime_selected / f'controller-captures/continuation-{i-1:02}/exit.json'), 'original six-continuation chain changed')
                    need(json.loads((runtime_selected / f'controller-captures/continuation-{i:02}/exit.json').read_bytes())['exit_code'] != 0, 'retain each genuine failed attempt')
            elif before_prepare:
                previous4_path = ROOT.parent / 'financial-01-continuation-04.json'
                previous3_path = ROOT.parent / 'financial-01-continuation-03.json'
                previous2_path = ROOT.parent / 'financial-01-continuation-02.json'
                previous4, previous3, previous2 = (json.loads(path.read_bytes()) for path in (previous4_path,previous3_path,previous2_path))
                need(prior['prior_continuation_sha256'] == sha(previous4_path) and previous4['prior_continuation_sha256'] == sha(previous3_path)
                     and previous3['prior_continuation_sha256'] == sha(previous2_path) and previous2['prior_continuation_sha256'] == verifier_record_sha, 'original five-continuation chain changed')
                for newer, earlier in ((prior,'04'),(previous4,'03'),(previous3,'02'),(previous2,'01')):
                    need(newer['prior_continuation_failure_exit_sha256'] == sha(runtime_selected / f'controller-captures/continuation-{earlier}/exit.json'), 'original prior failure changed')
            elif guarded_bootstrap:
                previous3_path = ROOT.parent / 'financial-01-continuation-03.json'
                previous3 = json.loads(previous3_path.read_bytes())
                previous2_path = ROOT.parent / 'financial-01-continuation-02.json'
                previous2 = json.loads(previous2_path.read_bytes())
                need(prior['prior_continuation_sha256'] == sha(previous3_path) and previous3['prior_continuation_sha256'] == sha(previous2_path)
                     and previous2['prior_continuation_sha256'] == verifier_record_sha, 'original four-continuation chain changed')
                for newer, earlier in ((prior,'03'),(previous3,'02'),(previous2,'01')):
                    need(newer['prior_continuation_failure_exit_sha256'] == sha(runtime_selected / f'controller-captures/continuation-{earlier}/exit.json'), 'original prior failure changed')
            elif first_protection:
                previous2_path = ROOT.parent / 'financial-01-continuation-02.json'
                previous2 = json.loads(previous2_path.read_bytes())
                need(prior['prior_continuation_sha256'] == sha(previous2_path) and previous2['prior_continuation_sha256'] == verifier_record_sha, 'original three-continuation chain changed')
                need(prior['prior_continuation_failure_exit_sha256'] == sha(runtime_selected / 'controller-captures/continuation-02/exit.json')
                     and previous2['prior_continuation_failure_exit_sha256'] == sha(runtime_selected / 'controller-captures/continuation-01/exit.json'), 'original prior failures changed')
            elif pre_protection:
                need(prior['prior_continuation_sha256'] == verifier_record_sha, 'original two-continuation chain changed')
                need(prior['prior_continuation_failure_exit_sha256'] == sha(runtime_selected / 'controller-captures/continuation-01/exit.json'), 'original continuation01 failure changed')
            prior_failure_raw = (runtime_selected / ('controller-captures/continuation-23/exit.json' if recovery24 else 'controller-captures/continuation-22/exit.json' if recovery23 else 'controller-captures/continuation-21/exit.json' if recovery22 else 'controller-captures/continuation-20/exit.json' if recovery21 else 'controller-captures/continuation-19/exit.json' if recovery20 else 'controller-captures/continuation-18/exit.json' if recovery19 else 'controller-captures/continuation-17/exit.json' if recovery18 else 'controller-captures/continuation-16/exit.json' if recovery17 else 'controller-captures/continuation-15/exit.json' if recovery16 else 'controller-captures/continuation-14/exit.json' if recovery15 else 'controller-captures/continuation-13/exit.json' if tail14 else 'controller-captures/continuation-12/exit.json' if tail13 else 'controller-captures/continuation-11/exit.json' if tail12 else 'controller-captures/continuation-10/exit.json' if submit11 else 'controller-captures/continuation-09/exit.json' if audit_only or submit_continuation else 'controller-captures/continuation-08/exit.json' if after_collector else 'controller-captures/continuation-07/exit.json' if worker_rejoin else 'controller-captures/continuation-06/exit.json' if before_worker else 'controller-captures/continuation-05/exit.json' if before_prepare else 'controller-captures/continuation-04/exit.json' if guarded_bootstrap else 'controller-captures/continuation-03/exit.json' if first_protection else 'controller-captures/continuation-02/exit.json' if pre_protection else 'controller-captures/continuation-01/exit.json')).read_bytes()
            prior_failure_sha = hashlib.sha256(prior_failure_raw).hexdigest()
            need(json.loads(prior_failure_raw)['exit_code'] != 0, 'genuine exact prior failure required')
        decisions = runtime_selected / 'native/driver-decisions'
        expected = {f'{i:04}-{kind}.json' for i in range(25 if recovery15 else 22 if tail12 else 19 if submit11 else 17 if audit_only or submit_continuation else 14 if after_collector else 12 if before_worker else 9 if before_prepare else 7 if guarded_bootstrap else 6 if first_protection else 5 if pre_protection else 4 if pre_enrollment else 3) for kind in ('request','response')}
        if worker_rejoin:
            expected.add('0012-request.json')
        if tail14:
            expected.add('0022-request.json')
        need({p.name for p in decisions.iterdir()} == expected, 'complete exact original duties required; no unobserved duty')
        prefix = {}
        for name in sorted(expected):
            path = decisions / name
            meta = path.lstat()
            need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and stat.S_IMODE(meta.st_mode) == 0o600, 'original private decision required')
            value, seq = json.loads(path.read_bytes()), int(name[:4])
            op = ('init','block','block','resume_b06_f1_h2','resume_b06_f1_pre_enrollment_h2','resume_b06_f1_pre_protection_h2','resume_b06_f1_first_protection_h2','resume_b06_f1_guarded_bootstrap_h2','block','resume_b06_f1_before_prepare_h3','block','block','resume_b06_f1_before_worker_completion_h5','block','resume_b06_f1_after_history_collector_h6','block','block','resume_b06_f1_before_submit_continuation_h8','block','resume_b06_f1_before_submit_continuation_h9','block','block','resume_b06_f1_effectful_tail_h11','block','block')[seq]
            need(value['op'] == op and (seq == 0 or 3 <= seq <= 7 or seq in (9,12,14,17,19,22) or value['height'] == ({8:3,10:4,11:5,13:6,15:7,16:8,18:9,20:10,21:11,23:12,24:13}.get(seq,seq))), 'original duty sequence changed')
            if 3 <= seq <= 7:
                purpose = 'same-original-pre-initialization' if seq == 3 else 'same-original-pre-enrollment' if seq == 4 else 'same-original-pre-protection' if seq == 5 else 'same-retained-first-protection' if seq == 6 else 'same-retained-guarded-bootstrap'
                need(value['purpose'] == purpose if 'request' in name else value['height'] == 2 and value['new_signatures'] == 0, 'prior H2 resume must sign nothing')
            if seq == 9:
                need(value['purpose'] == 'same-protected-original-before-prepare' if 'request' in name else value['height'] == 3 and value['new_signatures'] == 0, 'original H3 join must sign nothing')
            if seq == 12:
                need(value['purpose'] == 'same-prepared-original-before-worker-completion' if 'request' in name else (after_collector or audit_only or submit_continuation) and value['height'] == 5 and value['new_signatures'] == 0, 'only original read-only zero-sign request12 can be reconciled')
            if seq == 14:
                need(value['purpose'] == 'same-original-after-history-collector' if 'request' in name else value['height'] == 6 and value['new_signatures'] == 0, 'H6 rejoin must be original zero-sign DATA')
            if seq == 17:
                need(value['purpose'] == 'same-original09-submit-continuation' if 'request' in name else value['height'] == 8 and value['new_signatures'] == 0, 'retained H8 rejoin must remain zero-sign DATA')
            if seq == 19:
                need(value['purpose'] == 'same-original09-after-unconsumed10' if 'request' in name else value['height'] == 9 and value['new_signatures'] == 0, 'retained H9 rejoin must remain zero-sign DATA')
            if seq == 22:
                need((tail14 or recovery15) and (value['purpose'] == 'same-accepted-original09-after-tail12-height-fix' if 'request' in name else recovery15 and value['height']==11 and value['new_signatures']==0), 'original H11 zero-sign duty must remain exact')
            prefix[name] = sha(path)
            if prior and name in prior['original_complete_decisions_sha256']:
                need(prefix[name] == prior['original_complete_decisions_sha256'][name], 'original private duties changed')
            if before_worker:
                for row in chain:
                    if name in row['original_complete_decisions_sha256']:
                        need(prefix[name] == row['original_complete_decisions_sha256'][name], 'earlier controller original duty changed')
        for name in (('o','o.control','native/public/blocks/block-14.json','native/independent-pin-14.json') if recovery15 else ('o','o.control','native/public/blocks/block-12.json','native/independent-pin-12.json') if tail12 else ('o','o.control','native/public/blocks/block-10.json','native/independent-pin-10.json') if submit11 else ('o','o.control','native/public/blocks/block-9.json','native/independent-pin-9.json') if audit_only or submit_continuation else ('o','o.control','native/public/blocks/block-7.json','native/independent-pin-7.json','native/public/blocks/manifest-6-continuation09.json') if after_collector else ('o','o.control','native/public/blocks/block-6.json','native/independent-pin-6.json') if before_worker else ('o','o.control','host-continuity','native/public/blocks/block-4.json') if before_prepare else ('o','o.control','vault/account/saved','native/public/blocks/block-3.json')):
            need(not os.path.lexists(runtime_selected / name), 'original pre-financial boundary changed')
        for name in ('services.plan','p','w','vault/account/identity-ready'):
            need(os.path.lexists(runtime_selected / name) == pre_protection, 'exact enrolled/provider boundary required')
        boundary_selection = runtime_selected / ('native/before-recovery24.json' if recovery24 else 'native/before-recovery23.json' if recovery23 else 'native/before-recovery22.json' if recovery22 else 'native/before-recovery21.json' if recovery21 else 'native/before-recovery20.json' if recovery20 else 'native/before-recovery19.json' if recovery19 else 'native/before-recovery18.json' if recovery18 else 'native/before-recovery17.json' if recovery17 else 'native/before-recovery16.json' if recovery16 else 'native/before-recovery15.json' if recovery15 else 'native/before-effectful-tail14.json' if tail14 else 'native/before-effectful-tail13.json' if tail13 else 'native/before-effectful-tail12.json' if tail12 else 'native/before-submit-continuation11.json' if submit11 else 'native/before-submit-continuation10.json' if submit_continuation else f'native/original-submit-audit-{audit_number}.json' if audit_only else 'native/after-history-collector-continuation09.json' if after_collector else 'native/before-worker-rejoin-continuation.json' if worker_rejoin else 'native/before-worker-completion-continuation.json' if before_worker else 'native/before-prepare-continuation.json' if before_prepare else 'native/guarded-bootstrap-continuation.json' if guarded_bootstrap else 'native/first-protection-continuation.json' if first_protection else 'native/pre-protection-continuation.json' if pre_protection else 'native/pre-enrollment-continuation.json' if pre_enrollment else 'native/pre-init-continuation.json')
        need(not os.path.lexists(boundary_selection), 'this exact continuation duty already exists')
        if prior and not tail13:
            previous = json.loads((runtime_selected / ('native/before-submit-continuation11.json' if tail12 else 'native/before-submit-continuation10.json' if submit11 else 'native/after-history-collector-continuation09.json' if audit_only or submit_continuation else 'native/before-worker-rejoin-continuation.json' if after_collector else 'native/before-worker-completion-continuation.json' if worker_rejoin else 'native/before-prepare-continuation.json' if before_worker else 'native/guarded-bootstrap-continuation.json' if before_prepare else 'native/first-protection-continuation.json' if guarded_bootstrap else 'native/pre-protection-continuation.json' if first_protection else 'native/pre-enrollment-continuation.json' if pre_protection else 'native/pre-init-continuation.json')).read_bytes())
            need(previous['controller_sha256'] == prior_sha, 'prior zero-sign H2 selection changed')
        permit_path = runtime_selected / 'native/pndr-local-authorization.json'
        permit = json.loads(permit_path.read_bytes())
        old_verifier_row = permit['pndr_binding']['workers']['verifier']
        old_verifier = {key:old_verifier_row[key] for key in ('path','sha256_hex')}
        verifier_successor = {'schema':'cec-dpos-b06-f1-pre-enroll-verifier-successor-v1',
            'reason':'current v7 archive grammar before enrollment','original_permit_sha256':sha(permit_path),
            'old':old_verifier,'new':selected['roles']['verifier']}
        need(verifier_successor['old'] != verifier_successor['new'], 'explicit v7 verifier successor required')
        if prior:
            current_path = runtime_selected / 'native/pndr-local-authorization-verifier-02.json'
            current = json.loads(current_path.read_bytes())
            receipt = json.loads((runtime_selected / 'native/verifier-successor-02-selection.json').read_bytes())
            need(receipt['controller_sha256'] == verifier_record_sha and receipt['successor_permit_sha256'] == sha(current_path)
                 and receipt['successor_history_trust_sha256'] == sha(runtime_selected / 'native/history-trust-verifier-02.json'), 'original verifier02 selection changed')
            need(verifier_successor == verifier_record['verifier_successor'], 'no new verifier selection allowed')
        else:
            current = permit
        for name, row in current['pndr_binding']['workers'].items():
            old = {key:row[key] for key in ('path','sha256_hex')}
            if name == 'verifier' and not prior:
                continue
            need(selected['roles'][name] == old, 'all seven current worker pins must remain unchanged')
        for name, field in (('helper','observer_sha256_hex'),('engine','engine_sha256_hex'),('engine_guard','guard_sha256_hex')):
            need(selected['roles'][name]['sha256_hex'] == permit['native_artifacts'][field], 'original native pin changed')
        if pre_protection:
            need(not os.path.lexists(runtime_selected / 'p/c.sock'), 'original coordinator listener must be absent')
            for namespace in ('sa','sb','ra','rb'):
                ns = runtime_selected / 'p' / namespace
                private_dir(ns); private_dir(ns/'db')
                for name in ('config','seed','catalog-readiness','db/CURRENT','db/IDENTITY'):
                    need((ns/name).is_file(), 'complete original provider namespace required; never reprovision')
            for name in ('service-a','service-b','domain-a','domain-b','session-a'):
                need((runtime_selected/name).is_file() and (runtime_selected/name).stat().st_size == 32, 'original service keys/session required')
            if first_protection:
                need((runtime_selected/'vault/account/protection-context').is_file()
                     and (runtime_selected/'vault/account/protection-context.authority-lock').is_file(), 'same retained first-protection context and lock required')
            if before_worker and not audit_only and not submit_continuation:
                saved = runtime_selected/'vault/account/saved'
                need({p.name for p in saved.iterdir()} == {'original-kit.cec','original-card.cec','normal-prepare-continuation06-observation.cec','normal-prepare-continuation06.cec','actor-dispatch-expired.cec'}, 'exact retained Prepare and queue-expiry results required')
                for name in ('native/worker-original-queued','native/financial-result.json','native/lost-reply-original-http-request'):
                    need(not os.path.lexists(runtime_selected/name), 'worker or submit boundary already crossed')
                need((runtime_selected/'host-continuity').is_dir(), 'surviving independent continuity required')
            if before_prepare:
                publication = (runtime_selected/'vault/account/keyring/pndr-publication-v1').read_bytes()
                enrolled = b'PNDR-NATIVE-ENROLLED-v1\n'
                # Eligibility shape only. The normal SDK authenticates the
                # complete retained epoch and both domain floors on reopen.
                need(publication.startswith(enrolled) and len(publication) == len(enrolled) + 184,
                     'original completed publication marker envelope required')
                need({path.name for path in (runtime_selected/'vault/account/saved').iterdir()} == {'original-kit.cec','original-card.cec'}
                     and not any((runtime_selected/'vault/account/runtime-client').iterdir()), 'exact original saved ready and zero retained financial requests required')
                need((runtime_selected/'native/normal-prepare-input.json').is_file()
                     and (runtime_selected/'runtime-captures/normal-prepare.stderr').read_bytes().count(b'value: Busy') == 1, 'original failed external open must be retained')
            if guarded_bootstrap:
                need((runtime_selected/'vault/account/keyring/pndr-publication-v1').read_bytes() == b'PNDR-NATIVE-GUARDED-v1\n', 'original guarded publication marker required')
                for name in ('vault/account/protection-context','vault/account/protection-context.authority-lock','vault/account/keyring/current-head'):
                    need(sha(runtime_selected/name) == prior['original_setup_snapshot'][name]['sha256_hex'], 'original guarded context/head changed')
            if submit_continuation and not tail12:
                for name in ('native/lost-reply-original-http-request','native/lost-reply-actual-http-response','native/lost-reply-actual-durable-receipt',f'native/normal-continue-submit-continuation{number}-input.json'):
                    need(not os.path.lexists(runtime_selected/name), 'no completed Submit frame or continuation10 duty may be overwritten')
            if submit11 or tail12:
                # Exact retained original tickets/results and signing keys remain
                # immutable. Fresh normal APIs still authenticate the archive and
                # complete writer histories before any one-shot continuation.
                for name, row in prior['original_setup_snapshot'].items():
                    if name.startswith(('vault/account/runtime-client/', 'vault/account/saved/')) or name.endswith('/cec-signing-key.bin'):
                        need(sha(runtime_selected/name) == row['sha256_hex'], 'original financial identity/result or signing key changed')
                if not tail12:
                    for sub in ('vault/account/runtime-client','vault/account/saved'):
                        need({str(p.relative_to(runtime_selected)) for p in (runtime_selected/sub).rglob('*') if p.is_file()} == {n for n in prior['original_setup_snapshot'] if n.startswith(sub+'/')}, 'unconsumed original client/results required')
                if submit11:
                    for name in ('normal-continue-submit-continuation10.cec','normal-continue-submit-continuation10-observation.cec'):
                        need(not os.path.lexists(runtime_selected/'vault/account/saved'/name), 'continuation10 output already exists; observe original instead')
                    need((runtime_selected/'native/normal-continue-submit-continuation10-input.json').is_file(), 'original stopped normal10 input must be preserved')
                if tail12:
                    for name in ('native/lost-reply-original-http-request','native/lost-reply-actual-http-response','native/lost-reply-actual-durable-receipt','native/handover11-plan.json','native/handover11-manifest.bin','native/handover11-completion.bin','native/handover11-result.json','vault/account/saved/normal-continue-submit-continuation11.cec','vault/account/saved/normal-continue-submit-continuation11-observation.cec'):
                        need((runtime_selected/name).is_file(), 'actual effectful original11 evidence required; never resubmit')
                    for sub, suffix in (('vault/account/runtime-client','.staking-submission-correction.json'), ('vault/account/saved','')):
                        old={n for n in prior['original_setup_snapshot'] if n.startswith(sub+'/')}
                        current={str(p.relative_to(runtime_selected)) for p in (runtime_selected/sub).rglob('*') if p.is_file()}
                        added=current-old
                        need(old <= current if recovery15 else old == current if tail13 else old <= current and (len(added)==1 and all(n.endswith(suffix) for n in added) if suffix else added=={sub+'/normal-continue-submit-continuation11.cec',sub+'/normal-continue-submit-continuation11-observation.cec'}), 'exact original effectful marker/results required')
                    if recovery15 and not recovery16:
                        saved_old={n for n in prior['original_setup_snapshot'] if n.startswith('vault/account/saved/')}
                        saved_current={str(p.relative_to(runtime_selected)) for p in (runtime_selected/'vault/account/saved').rglob('*') if p.is_file()}
                        need(saved_current-saved_old=={'vault/account/saved/original-confirm-request.cec','vault/account/saved/original-confirm-observed.cec'}, 'only original completed confirmation results may be new')
                        client_old={n for n in prior['original_setup_snapshot'] if n.startswith('vault/account/runtime-client/')}
                        client_current={str(p.relative_to(runtime_selected)) for p in (runtime_selected/'vault/account/runtime-client').rglob('*') if p.is_file()}
                        added=client_current-client_old
                        need(len(added)==7 and sum(n.endswith('.request.json') for n in added)==3 and sum(n.endswith('.receipt.json') for n in added)==2 and sum(n.endswith('.delivery.lock') for n in added)==2, 'exact original Confirm/lookup/Pause files required')
                        pending=[n for n in added if n.endswith('.request.json') and not (runtime_selected/n.replace('.request.json','.receipt.json')).exists() and not (runtime_selected/n.replace('.request.json','.delivery.lock')).exists()]
                        need(len(pending)==1, 'one exact unattempted original Pause request required')
                    if recovery16 and not recovery17:
                        pause_request=prior['source_pause_recovery']['request_file']
                        pause_receipt=pause_request.replace('.request.json','.receipt.json')
                        pause_delivery=pause_request.replace('.request.json','.delivery.lock')
                        for sub in ('vault/account/saved','vault/account/runtime-client'):
                            old={n for n in prior['original_setup_snapshot'] if n.startswith(sub+'/')}
                            current={str(p.relative_to(runtime_selected)) for p in (runtime_selected/sub).rglob('*') if p.is_file()}
                            need(current-old==({pause_receipt,pause_delivery} if sub.endswith('runtime-client') else set()), 'only original Pause attempt markers may be new')
                        need(sha(runtime_selected/pause_request)==prior['source_pause_recovery']['request_sha256'], 'original Pause request changed')
                    if recovery17:
                        pause_request=prior['source_pause_recovery']['request_file']
                        pause_receipt=prior['source_pause_recovery']['receipt_file']
                        pause_delivery=prior['source_pause_recovery']['delivery_file']
                        if recovery22:
                            expected_saved_delta=set()
                        elif recovery21:
                            expected_saved_delta={'vault/account/saved/source-quiesced-continuation20.cec'}
                        elif recovery20:
                            expected_saved_delta={'vault/account/saved/source-quiesced-continuation19.cec'}
                        elif recovery19:
                            expected_saved_delta=set()
                        else:
                            expected_saved_delta={'vault/account/saved/source-quiesced-continuation17.cec' if recovery18 else 'vault/account/saved/source-quiesced.cec'}
                        for sub in ('vault/account/saved','vault/account/runtime-client'):
                            old={n for n in prior['original_setup_snapshot'] if n.startswith(sub+'/')}
                            current={str(p.relative_to(runtime_selected)) for p in (runtime_selected/sub).rglob('*') if p.is_file()}
                            need(current-old==(expected_saved_delta if sub.endswith('saved') else set()), 'only the exact retained protected policy observations may exist')
                        for name,field in ((pause_request,'request_sha256'),(pause_receipt,'receipt_sha256'),(pause_delivery,'delivery_sha256')):
                            need(sha(runtime_selected/name)==prior['source_pause_recovery'][field], 'original Pause request/UNKNOWN/lock bytes changed')
                        private_dir(runtime_selected/'recovered')
                        if recovery18:
                            target=runtime_selected/'recovered/account'
                            private_dir(target)
                            target_meta=target.stat()
                            need({p.name for p in (runtime_selected/'recovered').iterdir()}=={'account'} and {p.name for p in target.iterdir()}==(({'custody-v1','engine-genesis.json','history-cache','owner','public-pages','public-pages.original-sources','reconstruction','same-pair-fence','writer-context','writer-context.authority-lock'} | ({'restore-complete'} if recovery23 else set())) if recovery21 else {'custody-v1','engine-genesis.json'} if recovery20 else {'custody-v1'}), 'only original protected-setup custody scaffold may resume')
                            if recovery20:
                                engine=target/'engine-genesis.json'; engine_meta=engine.lstat()
                                need(stat.S_ISREG(engine_meta.st_mode) and stat.S_IMODE(engine_meta.st_mode)==0o600 and engine_meta.st_size==17463
                                     and sha(engine)=='0291fb9b58429dd1a40dd2dcf6a4cddf142c09864945a79b430876f783b355c6'
                                     and sha(engine)==sha(runtime_selected/'native/engine-genesis.json'), 'original19 retained engine bytes changed')
                                need((runtime_selected/'p/restore-inputs').is_dir() if recovery21 else not os.path.lexists(runtime_selected/'p/restore-inputs'), 'exact original rebind phase required')
                            need((target_meta.st_dev,target_meta.st_ino)==(30,160296), 'original17 restore directory identity changed')
                            if recovery21:
                                writer_identity={}
                                for name in ('same-pair-fence','writer-context','writer-context.authority-lock'):
                                    path=target/name; meta=path.lstat()
                                    need(stat.S_ISREG(meta.st_mode) and not stat.S_ISLNK(meta.st_mode) and stat.S_IMODE(meta.st_mode)==0o600, 'original fenced writer records required')
                                    writer_identity[name]={'sha256':sha(path),'bytes':meta.st_size}
                                need(writer_identity['same-pair-fence']=={'sha256':'4a060e753dee6fc5f03368a9393227a866db503a7a4063992bc872b0b8517854','bytes':19739}
                                     and writer_identity['writer-context']=={'sha256':'b5ef9a01f42bfd6d578d27c4b4200abd14afbd267a4e24640ee57f5ca97a26d0','bytes':88}
                                     and writer_identity['writer-context.authority-lock']=={'sha256':hashlib.sha256(b'').hexdigest(),'bytes':0}, 'actual20 original FENCE/writer identity changed')
                                if recovery23:
                                    complete=target/'restore-complete'; meta=complete.lstat()
                                    need(stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_size==26
                                         and sha(complete)=='2a3d7e5f09ed8bbaddc74fee11e198165a152618c631ca5a9ad0d8921c94294b', 'exact original22 completed engine marker required')
                                    writer_identity['restore-complete']={'sha256':sha(complete),'bytes':meta.st_size}
                                    need(not os.path.lexists(target/'restored-owner-selection'), 'selection already completed; observe original instead')
                                    private_dir(target/'public-pages')
                                    need(((target/'public-pages').stat().st_dev,(target/'public-pages').stat().st_ino)==(30,161368), 'original public-pages directory identity changed')
                                else:
                                    need(not os.path.lexists(target/'restore-complete'), 'already completed restore must be observed separately')
                            marker=target/'custody-v1'; marker_meta=marker.lstat()
                            need(stat.S_ISREG(marker_meta.st_mode) and stat.S_IMODE(marker_meta.st_mode)==0o600 and marker_meta.st_size==51 and sha(marker)=='ecdea564385038f6eed70bed4f35ce126635958679a2e12a90f90a58031aa2ad', 'original custody marker bytes/mode changed')
                        else:
                            need(not any((runtime_selected/'recovered').iterdir()) and not os.path.lexists(runtime_selected/'recovered/account'), 'first exact recovery target must remain absent with empty private parent')
                    requests=sorted((runtime_selected/'native').glob('handover11-*-request.json'))
                    need(len(requests)==36 and all(p.name.startswith(f'handover11-{i:03}-') and p.with_name(p.name.replace('-request.json','-response.json')).is_file() for i,p in enumerate(requests)), 'all36 actual handover request/response pairs must be preserved')
            if audit_only or submit_continuation:
                for name in ('normal-submit-continuation09.cec','normal-submit-continuation09-observation.cec','normal-prove-continuation09-observation.cec','worker-expired-retained.cec'):
                    need((runtime_selected/'vault/account/saved'/name).is_file(), 'original completed proof and Submit observation must be retained')
                for i in range(4):
                    for name in (f'native/cec-certificates/db-{i}/CURRENT',f'native/cec-certificates/db-{i}/IDENTITY',f'native/cec-certificates/identity-{i}/cec-continuity.bin'):
                        need((runtime_selected/name).is_file(), 'all four original DBs and private signing histories required')
            snapshot_paths = list((runtime_selected/'p').rglob('*')) + list((runtime_selected/'w').rglob('*')) + list(runtime_selected.glob('provider-*'))
            snapshot_paths += [runtime_selected/name for name in ('services.plan','service-a','service-b','domain-a','domain-b','session-a','catalog-provider-enrollment','provider-setup-plan-p','provider-setup-inputs-p','vault/account/keyring/current-head','setup-expectation.json')]
            if first_protection:
                snapshot_paths += list((runtime_selected/'vault/account').rglob('*'))
                snapshot_paths += [runtime_selected/f'runtime-captures/{stem}.{kind}' for stem in (('coordinator-continuation03','history','coordinator-continuation04','history-h2-continuation04') if (guarded_bootstrap or before_prepare or before_worker) else ('coordinator-continuation03','history')) for kind in ('stdout','stderr')]
            if before_worker:
                snapshot_paths += list((runtime_selected/'native').rglob('*')) + list((runtime_selected/'host-continuity').rglob('*')) + list((runtime_selected/'runtime-captures').rglob('*'))
            if before_prepare:
                snapshot_paths += [runtime_selected/name for name in ('native/normal-prepare-input.json','native/independent-pin-3.json','runtime-captures/normal-prepare.stdout','runtime-captures/normal-prepare.stderr','runtime-captures/coordinator-continuation05.stdout','runtime-captures/coordinator-continuation05.stderr','runtime-captures/history-h2-continuation05.stdout','runtime-captures/history-h2-continuation05.stderr','runtime-captures/history-h3-continuation05.stdout','runtime-captures/history-h3-continuation05.stderr')]
            # Actual22 retained selected metadata:4202files/92501469bytes.
            # Only recovery23 and its exact24 continuation raise this metadata cap;
            # operation limits and the256MiB byte cap remain unchanged.
            setup_snapshot = {}
            total = 0
            for path in sorted(set(snapshot_paths)):
                meta = path.lstat()
                need(not stat.S_ISLNK(meta.st_mode), 'original setup snapshot contains a symlink')
                if stat.S_ISDIR(meta.st_mode):
                    continue
                need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and stat.S_IMODE(meta.st_mode) in ((0o400,0o444,0o600,0o644,0o664) if before_worker else (0o400,0o600)), 'private original setup snapshot file required')
                total += meta.st_size
                need(total <= 256*1024*1024 and len(setup_snapshot) < (8192 if recovery23 else 4096 if submit11 or tail12 else 2048), 'bounded exact original setup snapshot required')
                setup_snapshot[str(path.relative_to(runtime_selected))] = {'sha256_hex':sha(path),'bytes':meta.st_size,'mode':stat.S_IMODE(meta.st_mode)}
        if not args.check_only:
            need(not os.path.lexists(continuation_marker), 'exact continuation already consumed; reconcile original')
    elif not args.check_only:
        need(not os.path.lexists(marker) and not os.path.lexists(ROOT), 'fresh F1 context already exists; reconcile original')
    bwrap = Path('/usr/bin/bwrap')
    files[str(bwrap)] = bwrap
    ldd, bash = Path('/usr/bin/ldd').resolve(strict=True), Path('/bin/bash').resolve(strict=True)
    need(ldd.read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    files['/usr/bin/ldd'], files['/bin/bash'] = ldd, bash
    runtime_libraries = {}
    for path in files.values():
        if path != ldd:
            runtime_libraries.update(libraries(path))
    files.update(runtime_libraries)
    files['/inputs/f1-roles.json'] = args.roles
    if not args.check_only:
        files['/inputs/f1-password'] = password
    held = []
    retained_runtime = continuation and not args.check_only
    runtime = args.runtime_state if retained_runtime else Path(tempfile.mkdtemp(prefix='cec-b06-f1-', dir='/dev/shm'))
    private_dir(runtime)
    need(runtime.stat().st_dev == Path('/dev/shm').stat().st_dev, 'retained private tmpfs required')
    capture_parent = runtime / 'controller-captures'
    private_dir(capture_parent, create=not retained_runtime)
    captures = capture_parent / (f'original-submit-audit-{audit_number}' if audit_only else f'continuation-{number}') if retained_runtime else capture_parent
    if retained_runtime:
        private_dir(captures, create=True)
    identity = runtime.stat()
    continuation_record = None
    if retained_runtime:
        continuation_record = {'schema': 'cec-dpos-b06-f1-original-submit-audit-controller-v1' if audit_only else 'cec-dpos-b06-f1-continuation-controller-v1', 'boundary': boundary,
            'root': str(ROOT), 'runtime': str(runtime), 'runtime_dev': identity.st_dev, 'runtime_ino': identity.st_ino,
            'original_controller_sha256': original_marker_sha, 'original_failure_exit_sha256': failure_exit_sha,
            'original_roles_sha256': original['roles_sha256'], 'roles_sha256': hashlib.sha256(raw).hexdigest(),
            'original_limits': {'started_monotonic_ns': original['started_monotonic_ns'], 'action_deadline_ns': original['action_deadline_ns'], 'cleanup_deadline_ns': original['cleanup_deadline_ns']},
            'original_complete_decisions_sha256': {name:digest for name,digest in prefix.items() if (not worker_rejoin or name != '0012-request.json') and (not tail14 or name != '0022-request.json')}, 'verifier_successor':verifier_successor, 'started_monotonic_ns': started,
            'action_deadline_ns': action_end, 'cleanup_deadline_ns': cleanup_end, 'selector': selector}
        if prior:
            continuation_record.update({'prior_continuation_sha256':prior_sha, 'prior_continuation_failure_exit_sha256':prior_failure_sha,
                'prior_limits': {key:prior[key] for key in ('started_monotonic_ns','action_deadline_ns','cleanup_deadline_ns')}})
        if pre_protection:
            continuation_record.update({'verifier_controller_sha256':verifier_record_sha, 'original_setup_snapshot':setup_snapshot})
        if submit_continuation:
            audit_command=ROOT.parent/'financial-01-original-submit-audit-02-command.json'
            audit_result=runtime/'native/original-submit-audit-02.json'
            audit_exit=runtime/'controller-captures/original-submit-audit-02/exit.json'
            audit=json.loads(audit_result.read_bytes())
            need(json.loads(audit_exit.read_bytes())['exit_code']==0 and audit['schema']=='cec-dpos-b06-f1-original-submit-stopped-audit-v2'
                 and audit['controller_sha256']==sha(audit_command)
                 and audit['verdict']=='NO_DURABLE_ORIGINAL_EFFECT_IN_ALL_FOUR_AUTHENTICATED_WRITER_HISTORIES'
                 and audit['retry_authority'] is False and len(audit['writers'])==4, 'exact authenticated zero-duty audit02 required; DATA grants no retry authority')
            for row in audit['writers']:
                need(row['historical_duties']['status']=='authenticated_complete_private_history'
                     and all(v==0 or v is False for v in row['historical_duties']['counts'].values())
                     and row['reserve_count_after']==0 and row['pending_votes']==0 and not row['artifacts']
                     and not row['proposal_present'] and not row['checkpoint_artifact_present'], 'audit02 must have no durable duty')
            continuation_record['original_stopped_audit02']={'command_sha256':sha(audit_command),'result_sha256':sha(audit_result),'exit_sha256':sha(audit_exit)}
        if tail13 and not tail14 and not recovery15:
            original12_selection = runtime/'native/before-effectful-tail12.json'
            continuation_record['retained_tail12'] = {'command_sha256':prior_sha,
                'failure_exit_sha256':prior_failure_sha,
                'selection_sha256':sha(original12_selection) if original12_selection.is_file() else None}
            for name,row in prior['original_setup_snapshot'].items():
                if name.startswith('native/handover11-') or name.startswith('native/lost-reply-') or name.startswith('native/normal-continue-submit-continuation11-') or name.startswith('runtime-captures/normal-continue-submit-continuation11.'):
                    need(sha(runtime/name)==row['sha256_hex'], 'original effectful11 receipt/handover/caller evidence changed')
        if tail14:
            original13_selection = runtime/'native/before-effectful-tail13.json'
            selection13 = json.loads(original13_selection.read_bytes())
            need(selection13['controller_sha256']==prior_sha and selection13['purpose']=='same-accepted-original09-after-tail12-height-fix', 'exact original13 H11 zero-sign selection required')
            continuation_record['reconciled_zero_sign_h11_request'] = {'sequence':22,
                'sha256_hex':prefix['0022-request.json'], 'original_selection_sha256':sha(original13_selection),
                'previous_controller_sha256':prior_sha, 'previous_failure_exit_sha256':prior_failure_sha}
            for name,row in prior['original_setup_snapshot'].items():
                if name.startswith('native/handover11-') or name.startswith('native/lost-reply-') or name.startswith('native/normal-continue-submit-continuation11-') or name.startswith('runtime-captures/normal-continue-submit-continuation11.'):
                    need(sha(runtime/name)==row['sha256_hex'], 'original effectful11 receipt/handover/caller evidence changed')
        if recovery15 and not recovery16:
            previous_selection=runtime/'native/before-effectful-tail14.json'
            need(json.loads(previous_selection.read_bytes())['controller_sha256']==prior_sha, 'original effectful14 selection must be retained')
            continuation_record['source_pause_recovery']={'previous_selection_sha256':sha(previous_selection),
                'request_file':pending[0], 'request_sha256':sha(runtime/pending[0]), 'delivery_attempted':False}
            for name,row in prior['original_setup_snapshot'].items():
                if name.startswith('native/handover11-') or name.startswith('native/lost-reply-') or name.startswith('native/normal-continue-submit-continuation11-') or name.startswith('runtime-captures/normal-continue-submit-continuation11.'):
                    need(sha(runtime/name)==row['sha256_hex'], 'original effectful11 evidence changed')
        if recovery24:
            need(not os.path.lexists(runtime/'native/before-recovery23.json')
                 and not os.path.lexists(runtime/'native/completed-restore-h13-continuation23.json'), 'original23 stopped before native selection or producer intent; reconcile unexpected progress')
            continuation_record['retained_recovery23']={'command_sha256':prior_sha,'failure_exit_sha256':prior_failure_sha,'native_selection_present':False}
        if recovery16:
            previous_selection=runtime/('native/before-recovery22.json' if recovery23 else 'native/before-recovery21.json' if recovery22 else 'native/before-recovery20.json' if recovery21 else 'native/before-recovery19.json' if recovery20 else 'native/before-recovery17.json' if recovery18 else 'native/before-recovery16.json' if recovery17 else 'native/before-recovery15.json')
            need(json.loads(previous_selection.read_bytes())['controller_sha256']==(prior['prior_continuation_sha256'] if recovery24 or recovery19 and not recovery20 else prior_sha), 'original selected recovery boundary must be preserved')
            continuation_record['source_pause_recovery']={'previous_selection_sha256':sha(previous_selection),
                'request_file':pause_request, 'request_sha256':sha(runtime/pause_request), 'delivery_attempted':True,
                'receipt_file':pause_receipt, 'receipt_sha256':sha(runtime/pause_receipt),
                'delivery_file':pause_delivery, 'delivery_sha256':sha(runtime/pause_delivery)}
            if recovery17:
                policy_name='vault/account/saved/source-quiesced-continuation20.cec' if recovery21 else 'vault/account/saved/source-quiesced-continuation19.cec' if recovery20 else 'vault/account/saved/source-quiesced-continuation17.cec' if recovery18 else 'vault/account/saved/source-quiesced.cec'
                source_policy=runtime/policy_name
                continuation_record['retained_source_quiescence']={'path':policy_name,
                    'sha256':sha(source_policy),'authority':False}
                if recovery19 and not recovery20:
                    need(not os.path.lexists(runtime/'native/before-recovery18.json'), 'original18 stopped before native selection; unexpected progress must be reconciled')
                    continuation_record['retained_recovery18']={'command_sha256':prior_sha,'failure_exit_sha256':prior_failure_sha,'native_selection_present':False}
                if recovery18:
                    continuation_record['restore_scaffold']={'path':'recovered/account','device':target_meta.st_dev,'inode':target_meta.st_ino,
                        'custody_sha256':sha(marker),'resume_existing':True,'journal_present':False}
                    if recovery20:
                        continuation_record['restore_scaffold'].update({'engine_sha256':sha(engine),'engine_bytes':engine_meta.st_size,'prearchive':not recovery21})
                    if recovery21:
                        continuation_record['restore_scaffold'].update({'journal_present':True,'resume_writer':True,'engine_complete':recovery23,'identity_records':writer_identity})
            for name,row in prior['original_setup_snapshot'].items():
                if name.startswith('native/handover11-') or name.startswith('native/lost-reply-') or name.startswith('native/normal-continue-submit-continuation11-') or name.startswith('runtime-captures/normal-continue-submit-continuation11.'):
                    need(sha(runtime/name)==row['sha256_hex'], 'original effectful11 evidence changed')
        if audit02_only:
            previous_command = ROOT.parent/'financial-01-original-submit-audit-01-command.json'
            previous_exit = runtime/'controller-captures/original-submit-audit-01/exit.json'
            previous_result = runtime/'native/original-submit-audit-01.json'
            need(json.loads(previous_exit.read_bytes())['exit_code'] == 0, 'actual completed audit01 required')
            previous = json.loads(previous_result.read_bytes())
            need(previous['controller_sha256'] == sha(previous_command) and previous['verdict'] == 'OBSERVE_ONLY_DURABLE_OR_GUARDED_STATE' and previous['retry_authority'] is False, 'preserve original observe-only audit01')
            continuation_record['previous_stopped_audit'] = {'command_sha256':sha(previous_command),'result_sha256':sha(previous_result),'exit_sha256':sha(previous_exit)}
        if after_collector:
            manifest = runtime/'native/public/blocks/manifest-6.json'
            roster = runtime/'native/public/blocks/validators-7.json'
            continuation_record['history_collector_amendment'] = {'original_manifest_sha256':sha(manifest),
                'original_manifest_bytes':manifest.stat().st_size, 'validators7_sha256':sha(roster), 'validators7_bytes':roster.stat().st_size,
                'collector_source_sha256':sha(CHECKOUT/'crates/cec-wallet/src/dpos_b06_f1_native.rs')}
        if worker_rejoin:
            continuation_record['reconciled_zero_sign_request'] = {'sequence':12, 'sha256_hex':prefix['0012-request.json'],
                'original_selection_sha256':sha(runtime/'native/before-worker-completion-continuation.json'),
                'previous_controller_sha256':prior_sha, 'previous_failure_exit_sha256':prior_failure_sha}
        write_new(continuation_marker, continuation_record)
        files['/inputs/f1-continuation.json'] = continuation_marker
    process = None
    try:
        rows = []
        for destination, source in sorted(files.items()):
            fd = pin(source)
            held.append(fd)
            rows.append((destination, fd))
        command = [str(bwrap), '--unshare-all', '--die-with-parent', '--new-session',
                   '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
        directories = {str(parent) for destination, _ in rows for parent in Path(destination).parents if str(parent) != '/'}
        directories.update(str(parent) for parent in ROOT.parents if str(parent) != '/')
        directories.add(str(ROOT))
        for directory in sorted(directories, key=lambda value: (value.count('/'), value)):
            if directory not in ('/proc', '/dev', '/tmp'):
                command += ['--perms', '0700', '--dir', directory]
        for destination, fd in rows:
            command += ['--ro-bind-fd', str(fd), destination]
        command += ['--bind', str(runtime), str(ROOT), '--chdir', str(ROOT),
                    '--setenv', 'HOME', str(ROOT), '--setenv', 'TMPDIR', '/tmp',
                    '--setenv', 'LANG', 'C', '--setenv', 'LC_ALL', 'C',
                    '--setenv', 'RUST_TEST_THREADS', '1', '--setenv', 'RAYON_NUM_THREADS', '4',
                    '--setenv', 'CEC_B06_F1_ISOLATED', '1', '--setenv', 'CEC_S01B_ROLES', '/inputs/f1-roles.json',
                    '--setenv', 'CEC_B06_F1_ACTION_DEADLINE_NS', str(action_end),
                    '--setenv', 'CEC_B06_F1_CLEANUP_DEADLINE_NS', str(cleanup_end)]
        if retained_runtime:
            command += ['--setenv', 'CEC_B06_F1_RESUME_RECOVERY24' if recovery24 else 'CEC_B06_F1_RESUME_RECOVERY23' if recovery23 else 'CEC_B06_F1_RESUME_RECOVERY22' if recovery22 else 'CEC_B06_F1_RESUME_RECOVERY21' if recovery21 else 'CEC_B06_F1_RESUME_RECOVERY20' if recovery20 else 'CEC_B06_F1_RESUME_RECOVERY19' if recovery19 else 'CEC_B06_F1_RESUME_RECOVERY18' if recovery18 else 'CEC_B06_F1_RESUME_RECOVERY17' if recovery17 else 'CEC_B06_F1_RESUME_RECOVERY16' if recovery16 else 'CEC_B06_F1_RESUME_RECOVERY15' if recovery15 else 'CEC_B06_F1_RESUME_EFFECTFUL_TAIL14' if tail14 else 'CEC_B06_F1_RESUME_EFFECTFUL_TAIL13' if tail13 else 'CEC_B06_F1_RESUME_EFFECTFUL_TAIL12' if tail12 else 'CEC_B06_F1_RESUME_ORIGINAL_SUBMIT11' if submit11 else 'CEC_B06_F1_RESUME_ORIGINAL_SUBMIT' if submit_continuation else 'CEC_B06_F1_ORIGINAL_SUBMIT_AUDIT02' if audit02_only else 'CEC_B06_F1_ORIGINAL_SUBMIT_AUDIT' if audit_only else 'CEC_B06_F1_RESUME_AFTER_HISTORY_COLLECTOR' if after_collector else 'CEC_B06_F1_RESUME_WORKER_REJOIN' if worker_rejoin else 'CEC_B06_F1_RESUME_BEFORE_WORKER_COMPLETION' if before_worker else 'CEC_B06_F1_RESUME_BEFORE_PREPARE' if before_prepare else 'CEC_B06_F1_RESUME_GUARDED_BOOTSTRAP' if guarded_bootstrap else 'CEC_B06_F1_RESUME_FIRST_PROTECTION' if first_protection else 'CEC_B06_F1_RESUME_PRE_PROTECTION' if pre_protection else 'CEC_B06_F1_RESUME_PRE_ENROLLMENT' if pre_enrollment else 'CEC_B06_F1_RESUME_PRE_INITIALIZATION', '1',
                        '--setenv', 'CEC_B06_F1_CONTINUATION_SHA256', sha(continuation_marker)]
        if args.check_only:
            for role, selector in (('wallet_test', selector), ('normal_caller', 'selected_real_clock_financial_phase')):
                checked = subprocess.run(command + ['--', selected['roles'][role]['path'], '--list'],
                    env={}, stdin=subprocess.DEVNULL, capture_output=True, pass_fds=tuple(held),
                    timeout=max(0.001, (action_end-time.monotonic_ns())/1e9), check=True)
                need(len(checked.stdout)+len(checked.stderr) <= 4*1024*1024, 'bounded selector list required')
                need(checked.stdout.splitlines().count((selector+': test').encode('ascii')) == 1,
                     'frozen exact selector not found once in source-denied namespace')
            self_spawn = 'protected_setup::dpos_b06_f1_native::source_denied_service_self_spawn'
            checked = subprocess.run(command + ['--', selected['roles']['wallet_test']['path'], '--exact', self_spawn, '--ignored', '--nocapture', '--test-threads=1'],
                env={}, stdin=subprocess.DEVNULL, capture_output=True, pass_fds=tuple(held),
                timeout=min(8.0, max(0.001, (action_end-time.monotonic_ns())/1e9)), check=True)
            need(len(checked.stdout)+len(checked.stderr) <= 4*1024*1024
                 and b'1 passed; 0 failed; 0 ignored' in checked.stdout
                 and b'F1_SERVICE_SELF_SPAWN_PASS' in checked.stdout, 'bounded exact source-denied self-spawn regression failed')
            print('PASS F1 check-only: immutable pins, ELF libraries, both frozen selectors and source-denied self-spawn; zero fixture keys/services/financial markers')
            return
        if not retained_runtime:
            write_new(marker, {'schema': 'cec-dpos-b06-f1-controller-v1', 'root': str(ROOT),
                              'runtime': str(runtime), 'runtime_dev': identity.st_dev,
                              'runtime_ino': identity.st_ino, 'roles_sha256': hashlib.sha256(raw).hexdigest(),
                              'action_deadline_ns': action_end, 'cleanup_deadline_ns': cleanup_end,
                              'selector': selector, 'started_monotonic_ns': started})
        command += ['--', selected['roles']['wallet_test']['path'], '--exact', selector, '--ignored', '--nocapture', '--test-threads=1']
        process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, close_fds=True, pass_fds=tuple(held), start_new_session=True)
        mux = selectors.DefaultSelector()
        streams = {}
        counts = {'stdout': 0, 'stderr': 0}
        with (captures / 'stdout').open('xb') as out, (captures / 'stderr').open('xb') as err:
            outputs = {'stdout': out, 'stderr': err}
            for name in outputs:
                pipe = getattr(process, name)
                os.set_blocking(pipe.fileno(), False)
                mux.register(pipe, selectors.EVENT_READ, name)
                streams[name] = pipe
            action_stop_sent = False
            while mux.get_map():
                if time.monotonic_ns() >= action_end and not action_stop_sent:
                    # Begin stopping at the action boundary; keep the full
                    # cleanup reserve before the final process-group ceiling.
                    os.killpg(process.pid, signal.SIGTERM)
                    action_stop_sent = True
                if time.monotonic_ns() >= cleanup_end:
                    os.killpg(process.pid, signal.SIGKILL)
                    break
                for key, _ in mux.select(timeout=0.25):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        mux.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    counts[key.data] += len(chunk)
                    need(counts[key.data] <= 4 * 1024 * 1024, 'private diagnostic capture bound exceeded')
                    outputs[key.data].write(chunk)
            code = process.wait(timeout=max(0.001, (cleanup_end-time.monotonic_ns()) / 1e9))
            for output in outputs.values():
                output.flush()
                os.fsync(output.fileno())
        mux.close()
        # Raw actor/worker failure text stays private; no traceback/seed dump.
        result = (captures / 'stdout').read_bytes()
        write_new(captures / 'exit.json', {'exit_code': code, 'elapsed_ns': time.monotonic_ns()-started,
                                         'deadline_overrun': time.monotonic_ns() > cleanup_end})
        if recovery21:
            completed_raw = (runtime / 'native/financial-result.json').read_bytes()
            need(len(completed_raw) <= 65536, 'bounded completed recovery result required')
            completed = completed_recovery_succeeded(result, code, int(number), json.loads(completed_raw))
        else:
            completed = code == 0 and b'1 passed; 0 failed; 0 ignored' in result and (b'B06_F1_ORIGINAL_SUBMIT_AUDIT02_PASS' if audit02_only else b'B06_F1_ORIGINAL_SUBMIT_AUDIT_PASS' if audit_only else b'B06_F1_FINANCIAL_PASS') in result
        need(completed,
             f'F1 failed; original private runtime and captures retained at {runtime}')
        if audit_only:
            print(f'PASS stopped original wallet/all-four-writer API DATA audit; no send/retry authority; runtime retained at {runtime}')
            return
        print(f'PASS bounded F1 financial integration; continuation={retained_runtime}; native consensus NOT_RUN; original runtime retained at {runtime}')
    finally:
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        for fd in held:
            os.close(fd)
        if args.check_only:
            current=runtime.stat()
            need((current.st_dev,current.st_ino)==(identity.st_dev,identity.st_ino),'owned check-only scratch identity changed')
            shutil.rmtree(runtime)


if __name__ == '__main__':
    main()
