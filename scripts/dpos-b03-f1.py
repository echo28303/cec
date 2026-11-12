#!/usr/bin/env python3
"""Bounded B03 follow-ups; F3 continues the fixed retained F2 instance."""
from __future__ import annotations
import argparse
import base64
import hashlib
import calendar
import datetime
import re
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import socket
import time

CHECKOUT = Path(__file__).resolve().parents[1]
EXPECTED_CHECKOUT = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source')
_spec = importlib.util.spec_from_file_location('b03_b01', CHECKOUT / 'scripts/dpos-b01-native-lifecycle.py')
b01 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b01)
s11, s08, base = b01.s11, b01.s08, b01.base
need, read, save, put, digest, encoded = base.need, base.read, base.save, base.put, base.digest, base.encoded
TASK = 'B03-F1'
DRIVER = Path(__file__).resolve()
SELECTOR = 'b03_native_tests::followup_phase'
ROOT = CHECKOUT / '.local/dpos-b03-f1/native-01'
MARKER = CHECKOUT / '.local/dpos-b03-f1/native-use.json'
OUTPUT = None
OLD_ROOT = CHECKOUT / '.local/dpos-b03/native-01'
OLD_DRIVER_SHA256 = 'd4e7afd9d3e29e9bfd644725b75a35b862bf0520fcc7b8394e3a629ea93d1e69'
OLD_FAILURE = {
    'executed_source': '9ab432b1093fb9d77679beea8a677fb4b507f687',
    'profile': 'd5c81baca442ab3c7482c81aa3393f4da24a01f81c504180f5341944dccb1207',
    'build': 'c926c7d9b8243230f16e174ad8f5e391805dd9c3cf7891884af2f41ac048340e',
    'status': 'FAIL_REGISTRATION_CHECKTX_AND_NONZERO_NATIVE_SHUTDOWN',
}
_probe_spec = importlib.util.spec_from_file_location('b03_f1_existing_probe', CHECKOUT / 'scripts/dpos_b01_f1.py')
probe = importlib.util.module_from_spec(_probe_spec)
_probe_spec.loader.exec_module(probe)

F1_ROOT = CHECKOUT / '.local/dpos-b03-f1/native-01'
F1_FAILURE = {
    'executed_source': '015503f84bf3456d8b2098b7212454598c74d668',
    'profile': '144da3014a12d00bd66aca7c57909c9ec0a857a398de04a856da060e2997ff55',
    'build': '5a0bb8bd2e469221c106fcdedf3abfcde3b520f67d2717d939216988154d2f4c',
    'status': 'FAIL_FIRST_FINALIZE_SIGNED_CHECKPOINT_EVIDENCE_MISMATCH',
}
ACCEPTED_BASELINES = {
    'source': '17a222cbce2c804b281ada57ae95274cec840252',
    'support': 'a5c6669953d5cede494d1d512686d92760cc5e81',
}
# These are supported planning coordinates, never substituted for observations.
SCHEDULE = {'epoch_blocks': 5, 'block_interval_ms': 12000,
            'member_selection': 5, 'member_parent': 6, 'member_E': 7, 'member_follow': 8,
            'key_selection': 10, 'key_parent': 11, 'key_E': 12, 'key_follow': 13,
            'maximum_height': 128, 'native_seconds': 900, 'work_seconds': 780,
            'cleanup_seconds': 120, 'ordered_stop_seconds': 45, 'refusal_seconds': 45}


def select_f2():
    """Only the explicitly authorized F2 entry may select this fixed binding."""
    global TASK, DRIVER, SELECTOR, ROOT, MARKER
    need(TASK == 'B03-F1' and CHECKOUT == EXPECTED_CHECKOUT, 'F2_SINGLE_EXACT_TASK_SELECTION')
    TASK = 'B03-F2'
    DRIVER = CHECKOUT / 'scripts/dpos-b03-f2.py'
    SELECTOR = 'b03_native_tests::followup_f2_phase'
    ROOT = CHECKOUT / '.local/dpos-b03-f2/native-01'
    MARKER = ROOT.parent / 'native-use.json'


def select_f3():
    """A new execution permit over the original F2 instance, never a fresh case."""
    global TASK, DRIVER, SELECTOR, ROOT, MARKER, OUTPUT, ACCEPTED_BASELINES
    need(TASK == 'B03-F1' and CHECKOUT == EXPECTED_CHECKOUT, 'F3_SINGLE_EXACT_TASK_SELECTION')
    TASK = 'B03-F3'
    DRIVER = CHECKOUT / 'scripts/dpos-b03-f3.py'
    SELECTOR = 'b03_native_tests::retained_f3_phase'
    ROOT = CHECKOUT / '.local/dpos-b03-f2/native-01'
    OUTPUT = CHECKOUT / '.local/dpos-b03-f3/continuation-01'
    MARKER = OUTPUT.parent / 'native-use.json'
    ACCEPTED_BASELINES = {'source': 'd461539bc54eea3e5a27dbdc18b7792f418cf324',
                          'support': '7f541bd0414ed63ec32391dadb1a2cb4dec85f16'}


def select_f4():
    """Continue the admitted member from the same F2 H6 custody."""
    global TASK, DRIVER, SELECTOR, ROOT, MARKER, OUTPUT, ACCEPTED_BASELINES
    need(TASK == 'B03-F1' and CHECKOUT == EXPECTED_CHECKOUT, 'F4_SINGLE_EXACT_TASK_SELECTION')
    TASK = 'B03-F4'
    DRIVER = CHECKOUT / 'scripts/dpos-b03-f4.py'
    SELECTOR = 'b03_native_tests::retained_f4_phase'
    ROOT = CHECKOUT / '.local/dpos-b03-f2/native-01'
    OUTPUT = CHECKOUT / '.local/dpos-b03-f4/continuation-01'
    MARKER = OUTPUT.parent / 'native-use.json'
    ACCEPTED_BASELINES = {'source': '3843115a290ba01251cfb13c6cc1f220313ae56e',
                          'support': '3456040e1c9b0bbb88de331e0ce54a7cb3bf2f62'}


def select_f5():
    """Resume the exact installed F2 H8 cut under its distinct one-use permit."""
    global TASK, DRIVER, SELECTOR, ROOT, MARKER, OUTPUT, ACCEPTED_BASELINES
    need(TASK == 'B03-F1' and CHECKOUT == EXPECTED_CHECKOUT, 'F5_SINGLE_EXACT_TASK_SELECTION')
    TASK = 'B03-F5'
    DRIVER = CHECKOUT / 'scripts/dpos-b03-f5.py'
    SELECTOR = 'b03_native_tests::retained_f5_phase'
    ROOT = CHECKOUT / '.local/dpos-b03-f2/native-01'
    OUTPUT = CHECKOUT / '.local/dpos-b03-f5/continuation-01'
    MARKER = OUTPUT.parent / 'native-use.json'
    ACCEPTED_BASELINES = {'source':'f75910af7148229d38fd31f3055945c6bb8ecaed',
                          'support':'b69587f507b19b6ac8460ceea7183d834d7970cc'}


def evidence(root):
    return OUTPUT if TASK in ('B03-F3', 'B03-F4', 'B03-F5') else root


def executable(root, role):
    return evidence(root) / 'bin' / role


F3_PROFILE = '144da3014a12d00bd66aca7c57909c9ec0a857a398de04a856da060e2997ff55'
F3_INSPECTOR = '921abe903f79346b93ddc1716d3843e5fe3137f91f42c6cbfeed735687379390'


def retained_ready(root, build_id, review_path, build):
    """Join the reviewed selection to exact retained custody and offline duties."""
    need(TASK == 'B03-F3' and root == ROOT == CHECKOUT / '.local/dpos-b03-f2/native-01'
         and OUTPUT == CHECKOUT / '.local/dpos-b03-f3/continuation-01', 'F3_EXACT_RETAINED_INSTANCE_AND_OUTPUT')
    need(not MARKER.exists(), 'F3_SINGLE_USE_NO_RESUME')
    ready, prepared, review = read(OUTPUT / 'ready.json'), read(OUTPUT / 'prepared.json'), read(review_path)
    old = read(root / 'prepared.json')
    old_result = read(root / 'result.json')
    old_marker = read(root.parent / 'native-use.json')
    need(ready['status'] == 'PASS_RETAINED_H1_READY' and ready['root_identity'] == root_identity(root)
         and old_marker['new_root'] == root_identity(root), 'F3_RETAINED_ROOT_INODE')
    need(old['profile'] == ready['profile'] == prepared['profile'] == build['provenance']['profile'] == F3_PROFILE,
         'F3_UNCHANGED_AUTHENTICATED_PROFILE')
    need(old_result['all_reaped'] and old_result['within_900s'] and old_result['status'] == 'FAIL',
         'F3_RETAINED_F2_STOPPED_MILESTONE')
    for key, path in (('prepared_sha256', root/'prepared.json'), ('result_sha256', root/'result.json'),
                      ('f2_marker_sha256', root.parent/'native-use.json'),
                      ('genesis_sha256', root/'engine-genesis.json'), ('public_sha256', root/'public.json'),
                      ('network_sha256', root/'network.json'), ('reservation_sha256', root/'original.reserve'),
                      ('retained_readiness_sha256', OUTPUT/'retained-readiness.json')):
        need(ready[key] == digest(path), 'F3_EXACT_RETAINED_BINDING_'+key)
    need(ready['candidate_sha256'] == old['candidate_sha256'] == prepared['candidate_sha256'], 'F3_ORIGINAL_CANDIDATES')
    need(all(digest(root/f'{stem}.candidate') == value for stem,value in ready['candidate_sha256'].items()),
         'F3_UNCHANGED_CANDIDATE_BYTES')
    need(set(ready['entry_sha256']) == {'enroll', 'bond'} and
         all(digest(root/f'{stem}.entry') == value for stem,value in ready['entry_sha256'].items()),
         'F3_EXACT_RETAINED_DEPENDENT_ENTRIES')
    history = Path(ready['history'])
    capture = root/'captures/registered-observation-02'
    need(history == capture/'v0' and history.resolve() == history, 'F3_EXACT_ORIGINAL_CORRECTED_CAPTURE')
    manifest = read(capture/'capture.json')
    need(manifest['schema'] == 'cec-b03-f2-stopped-public-history-capture-v1'
         and manifest['capture_binary_sha256'] == F3_INSPECTOR and manifest['sources_unchanged'] is True
         and manifest['captured_height'] == 1 and ready['capture_sha256'] == digest(capture/'capture.json'),
         'F3_ORIGINAL_F2_CAPTURE_BINDING')
    need(set(ready['heads']) == {'0','1','2','3'} and len(manifest['slots']) == 4
         and {slot['index'] for slot in manifest['slots']} == {0,1,2,3}, 'F3_ALL_FOUR_ACTUAL_H1_HEADS')
    for slot in manifest['slots']:
        i = slot['index']
        need(i in range(4) and ready['heads'][str(i)] == {'height':1, 'state_hash':slot['app_hash_hex']}
             and slot['height'] == 1 and not slot['tip_post_state_authenticated'], 'F3_H1_WITHOUT_FABRICATED_H2')
        for row in slot['files']:
            path = capture/row['path']
            need(path.resolve().is_relative_to(capture) and path.stat().st_size == row['bytes']
                 and digest(path) == row['sha256'], 'F3_REUSED_CAPTURE_EXACT_FILE')
    need(review['build_id'] == prepared['build_id'] == build_id
         and review['schedule'] == SCHEDULE and prepared['ready_sha256'] == digest(OUTPUT/'ready.json')
         and prepared['review_sha256'] == digest(review_path), 'F3_REVIEWED_READY_SELECTION')
    need(review.get('focused_checks') == review.get('independent_review') == 'PASS', 'F3_CHECKS_AND_REVIEW_BEFORE_CLOCK')
    need(build['roles']['inspector']['sha256'] == F3_INSPECTOR, 'F3_CORRECTED_INSPECTOR_ROLE')
    for role in ('node', 'guard', 'helper', 'engine'):
        need(build['roles'][role] == read(root/'artifact-build.json')['build']['roles'][role], 'F3_REUSED_COMPATIBLE_ROLE_'+role)
    return ready


def track_failed_spawns(owned, result):
    original_spawn = owned.spawn
    def tracked_spawn(label, argv, *args, **kwargs):
        try:
            return original_spawn(label, argv, *args, **kwargs)
        except BaseException as error:
            result.setdefault('failed_spawns', []).append({
                'label': label, 'argv': [str(a) for a in argv], 'pid': None,
                'error': f'{type(error).__name__}: {error}', 'group_created': False})
            raise
    owned.spawn = tracked_spawn


def routine_key_schedule(request_height):
    """Inclusive routine snapshot for the retained initial=1/five-block profile."""
    need(type(request_height) is int and 7 <= request_height <= 124, 'F4_OBSERVED_ROTATION_REQUEST_HEIGHT')
    selection = ((request_height - 1) // 5 + 1) * 5
    schedule = {'request_height': request_height, 'selection': selection,
                'parent': selection + 1, 'E': selection + 2, 'follow': selection + 3}
    need(schedule['follow'] <= SCHEDULE['maximum_height'], 'F4_RETAINED_SIGNED_HORIZON')
    return schedule


def member_ready(root, build_id, review_path, build):
    """Bind actual stopped H6 admission/sealing to the one F4 service permit."""
    need(TASK == 'B03-F4' and root == ROOT == CHECKOUT/'.local/dpos-b03-f2/native-01'
         and OUTPUT == CHECKOUT/'.local/dpos-b03-f4/continuation-01', 'F4_EXACT_RETAINED_INSTANCE_AND_OUTPUT')
    need(not MARKER.exists(), 'F4_SINGLE_USE_NO_RESUME')
    ready, prepared, review = read(OUTPUT/'ready.json'), read(OUTPUT/'prepared.json'), read(review_path)
    old = read(root/'prepared.json')
    f3 = CHECKOUT/'.local/dpos-b03-f3/continuation-01'
    need(ready['status'] == 'PASS_RETAINED_H6_MEMBER_READY'
         and ready['root_identity'] == root_identity(root)
         and read(root.parent/'native-use.json')['new_root'] == root_identity(root)
         and read(f3.parent/'native-use.json')['instance'] == root_identity(root), 'F4_RETAINED_CUSTODY_IDENTITY')
    need(old['profile'] == ready['profile'] == prepared['profile'] == build['provenance']['profile'] == F3_PROFILE,
         'F4_UNCHANGED_AUTHENTICATED_PROFILE')
    for prior in (root/'result.json', f3/'result.json'):
        result = read(prior)
        need(result['all_reaped'] and result['within_900s'] and result['status'] == 'FAIL', 'F4_PRIOR_ATTEMPTS_STOPPED')
    bindings = {'prepared_sha256':root/'prepared.json', 'result_sha256':root/'result.json',
                'f2_marker_sha256':root.parent/'native-use.json', 'f3_marker_sha256':f3.parent/'native-use.json',
                'f3_result_sha256':f3/'result.json', 'genesis_sha256':root/'engine-genesis.json',
                'public_sha256':root/'public.json', 'network_sha256':root/'network.json',
                'reservation_sha256':root/'original.reserve', 'admission_sha256':root/'admission.public',
                'f3_anchor_sha256':f3/'anchor-6.json',
                'f3_writer_observation_sha256':f3/'stopped-anchored-writers-6.json'}
    for key,path in bindings.items():
        need(ready[key] == digest(path), 'F4_EXACT_RETAINED_BINDING_'+key)
    need(ready['candidate_sha256'] == old['candidate_sha256'] == prepared['candidate_sha256']
         and all(digest(root/f'{stem}.candidate') == value for stem,value in ready['candidate_sha256'].items()),
         'F4_ORIGINAL_CANDIDATES')
    need(set(ready['completed_entry_sha256']) == {'register','enroll','bond'}
         and all(digest(root/f'{stem}.entry') == value for stem,value in ready['completed_entry_sha256'].items()),
         'F4_COMPLETED_ENTRIES_RETAINED')
    capture = root/'captures/f3-member-E-minus-one'
    need(Path(ready['history']) == capture/'v0', 'F4_EXACT_H6_HISTORY')
    expected_histories = {str(i):str(capture/f'v{i}') for i in range(4)}
    expected_histories['4'] = str(capture/'v3')
    need(ready['histories'] == expected_histories, 'F4_COMPLETE_OWN_OR_TRANSFERRED_SLOT_HISTORY')
    manifest = read(capture/'capture.json')
    need(manifest['schema'] == 'cec-b03-f2-stopped-public-history-capture-v1'
         and manifest['capture_binary_sha256'] == F3_INSPECTOR and manifest['sources_unchanged'] is True
         and manifest['captured_height'] == 6 and ready['capture_sha256'] == digest(capture/'capture.json'),
         'F4_ORIGINAL_F2_H6_CAPTURE_BINDING')
    need(set(ready['heads']) == {'0','1','2','3','4'} and len(manifest['slots']) == 4
         and {slot['index'] for slot in manifest['slots']} == {0,1,2,3}, 'F4_ALL_FIVE_ACTUAL_H6_HEADS')
    for slot in manifest['slots']:
        need(ready['heads'][str(slot['index'])] == {'height':6,'state_hash':slot['app_hash_hex']}
             and slot['height'] == 6 and not slot['tip_post_state_authenticated'], 'F4_H6_WITHOUT_FABRICATED_H7')
        for row in slot['files']:
            path = capture/row['path']
            need(path.resolve().is_relative_to(capture) and path.stat().st_size == row['bytes']
                 and digest(path) == row['sha256'], 'F4_REUSED_CAPTURE_EXACT_FILE')
    need(ready['heads']['4'] == ready['heads']['3'], 'F4_ADMITTED_MEMBER_EXACT_H6_HEAD')
    receipts = ready['phase_receipts']
    need({'source-routing.json','join-pending.json','member-application.json','public-transfer-4.json',
          'capture-job-prepared-member.json'} <= set(receipts)
         and any(re.fullmatch(r'member-preparation-[0-9]+.json',name) for name in receipts), 'F4_REAL_PREPARATION_RECEIPTS')
    for name,expected in receipts.items():
        path = OUTPUT/name
        need(path.resolve().is_relative_to(OUTPUT) and digest(path) == expected, 'F4_EXACT_PREPARATION_RECEIPT_'+name)
        if name.startswith('member-preparation-'):
            result = read(path)
            need(result['status'] == 'PASS_RETAINED_MEMBER_PREPARATION' and result['all_reaped']
                 and result['service_spawn'] is False and result['admission_sha256'] == ready['admission_sha256'],
                 'F4_SUCCESSFUL_STOPPED_MEMBER_PREPARATION')
    member_capture = root/'captures/f4-prepared-member'
    need(ready['member_capture_sha256'] == digest(member_capture/'capture.json'), 'F4_NEW_MEMBER_CAPTURE_BINDING')
    member_job = read(OUTPUT/'capture-job-prepared-member.json')
    need(member_job['run'] == str(root) and member_job['schema'] == stopped_capture_schema(root)
         and member_job['output_directory'] == str(member_capture) and member_job['expected_height'] == 6
         and [slot['index'] for slot in member_job['slots']] == [4]
         and member_job['slots'][0]['expected_app_hash'] == ready['heads']['4']['state_hash']
         and member_job['capture_binary_sha256'] == F3_INSPECTOR, 'F4_ACTUAL_PREPARED_MEMBER_INSPECTOR_JOB')
    checked_capture(root, member_capture, member_job)
    pending = read(OUTPUT/'join-pending.json')
    need(pending['status'] == 'MISSING_OLD_REPORT_FINANCIALLY_CLOSED' and pending['height'] == 6
         and pending['reports'] == 3 and pending['target_acks'] == 0
         and pending['old_effective'] == 1 and pending['target_effective'] == 7, 'F4_SAME_PARTIAL_FINANCIAL_CUT')
    application = read(OUTPUT/'member-application.json')
    need(application['status'] == 'PASS_NON_SERVING_MEMBER_APPLICATION' and application['no_listener']
         and application['no_native_start'] and application['info_height'] == 6 and application['query_code'] == 0
         and application['admission_sha256'] == ready['admission_sha256']
         and set(application['heads']) == set(ready['heads']), 'F4_ORDINARY_MEMBER_APPLICATION_JOIN')
    for index,head in application['heads'].items():
        need({'height':head['height'],'state_hash':head['state_hash']} == ready['heads'][index]
             and head['financial_ready'] is False, 'F4_ACTUAL_PREPARED_WRITER_HEAD_'+index)
    transfer = read(OUTPUT/'public-transfer-4.json')
    need(transfer['source'] == 3 and transfer['target'] == 4 and transfer['height'] == 6
         and transfer['private_custody_unchanged'], 'F4_SELECTED_STOPPED_PUBLIC_TRANSFER')
    need({'blockstore.db','state.db'} <= set(transfer['public_databases']), 'F4_COMPLETE_PUBLIC_TRANSFER_DATABASES')
    for name,expected in transfer['public_databases'].items():
        need(name in ('blockstore.db','state.db','evidence.db')
             and public_tree(root/f'v3/engine/data/{name}') == expected
             and public_tree(root/f'v4/engine/data/{name}') == expected, 'F4_TRANSFERRED_PUBLIC_BYTES')
    need(review['build_id'] == prepared['build_id'] == build_id
         and review['schedule'] == SCHEDULE and prepared['ready_sha256'] == digest(OUTPUT/'ready.json')
         and prepared['review_sha256'] == digest(review_path), 'F4_REVIEWED_READY_SELECTION')
    need(review.get('focused_checks') == review.get('independent_review') == 'PASS', 'F4_CHECKS_AND_REVIEW_BEFORE_CLOCK')
    need(build['roles']['inspector']['sha256'] == F3_INSPECTOR, 'F4_CORRECTED_INSPECTOR_ROLE')
    for role in ('node','guard','helper','engine'):
        need(build['roles'][role] == read(root/'artifact-build.json')['build']['roles'][role], 'F4_REUSED_COMPATIBLE_ROLE_'+role)
    return ready


def prepare_member(root, build_id, build):
    """Perform the selected real H6 preparation; no listener or native start."""
    need(TASK == 'B03-F4' and root == ROOT == CHECKOUT/'.local/dpos-b03-f2/native-01'
         and OUTPUT == CHECKOUT/'.local/dpos-b03-f4/continuation-01' and not MARKER.exists(), 'F4_EXACT_STOPPED_PREPARATION')
    need(read(root.parent/'native-use.json')['new_root'] == root_identity(root), 'F4_RETAINED_PREPARATION_CUSTODY')
    verify_materialized(OUTPUT, build_id, build)
    history = root/'captures/f3-member-E-minus-one/v0'
    index = 1
    while (OUTPUT/f'preparation-{index:02d}').exists():
        index += 1
    logs = OUTPUT/f'preparation-{index:02d}'
    logs.mkdir(mode=0o700)
    owned = b01.Owned(logs, environment(root))
    result = {'status':'FAIL', 'history':str(history), 'root':root_identity(root), 'service_spawn':False}
    track_failed_spawns(owned, result)
    try:
        if not (OUTPUT/'source-routing.json').exists():
            phase(owned, root, 'verify-routing', 300, history)
        if not (OUTPUT/'join-pending.json').exists():
            phase(owned, root, 'prepare-member', 300, history)
        transfer_native(root, 3, 4, 6, reconcile=True)
        if not (OUTPUT/'member-application.json').exists():
            phase(owned, root, 'member-application', 300, history)
        owned.finite('bind-new-4', original(root, 'bind', 4), 45)
        application = read(OUTPUT/'member-application.json')
        need(application['status'] == 'PASS_NON_SERVING_MEMBER_APPLICATION' and application['no_listener']
             and application['no_native_start'] and application['info_height'] == 6 and application['query_code'] == 0,
             'F4_ACTUAL_NON_SERVING_MEMBER_APPLICATION')
        head = application['heads']['4']
        need(head['height'] == 6 and not head['financial_ready'], 'F4_PREPARED_MEMBER_H6_FINANCIALLY_CLOSED')
        capture, job_path = capture_paths(root, 'prepared-member')
        if capture.exists():
            job = read(job_path)
            need(job['run'] == str(root) and job['schema'] == stopped_capture_schema(root)
                 and job['output_directory'] == str(capture) and job['expected_height'] == 6
                 and [slot['index'] for slot in job['slots']] == [4]
                 and job['slots'][0]['expected_app_hash'] == head['state_hash']
                 and job['capture_binary_sha256'] == digest(executable(root,'inspector')), 'F4_EXACT_RETAINED_MEMBER_CAPTURE')
            checked_capture(root, capture, job)
        else:
            capture = capture_stopped(owned, root, 'prepared-member', [4], {4:head}, 6, 300)
        result.update(status='PASS_RETAINED_MEMBER_PREPARATION', commands=owned.records,
                      transfer_sha256=digest(OUTPUT/'public-transfer-4.json'),
                      admission_sha256=digest(root/'admission.public'), member_capture_sha256=digest(capture/'capture.json'),
                      capture_job_sha256=digest(job_path), logs=str(logs))
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        result['cleanup'] = b01.cleanup(owned)
        result['all_reaped'] = all(row['group_empty'] and not row['forced'] for row in result['cleanup'])
        if not result['all_reaped']:
            result['status'] = 'FAIL_CLEANUP'
        save(OUTPUT/f'member-preparation-{index:02d}.json', result)
    need(result['all_reaped'], 'F4_PREPARATION_GROUP_CLEANUP')


F5_MANIFEST_SHA256 = '33e8b03e1f8d39efb0fffe30b0c8b0518b3cb26cd112258bc61376af3e36f196'
F5_MANIFEST_ROOT = '51f21d5807e1316922c46bb5d1b5b9dd236f5f22e6ba85a012db3d6ac27482e4'
F5_PREFIX_TEST = 'a3bc13cc2b35e1992de3b751e5c4ed2d257f9e8f1ee1b9b131bae4f9dfb9b427'


def f5_role_binding(root, build, review=None):
    """Repaired roles have explicit compiled inputs; unchanged helpers stay pinned."""
    need(build['provenance']['profile'] == F3_PROFILE, 'F5_UNCHANGED_ROLE_PROFILE')
    origins = build['provenance']['role_origins']
    for role in ('node', 'test'):
        origin = origins[role]
        need(origin['sha256'] == build['roles'][role]['sha256']
             and origin['profile'] == F3_PROFILE, 'F5_REVIEWED_CORRECTED_ROLE_'+role)
        inputs = ['crates/cec-store/src/validation.rs']
        if role == 'test':
            inputs.append('crates/cec-abci/src/b03_native_tests.rs')
        for path in inputs:
            need(origin['input_source_sha256'].get(path) == digest(CHECKOUT/path),
                 'F5_COMPILED_CORRECTED_INPUT_'+role+'_'+path)
    need(build['roles']['test']['sha256'] != F5_PREFIX_TEST, 'F5_REFUSE_PREFIX_FINANCIAL_TEST')
    need(build['roles']['inspector']['sha256'] == F3_INSPECTOR, 'F5_CORRECTED_F2_INSPECTOR')
    original_roles = read(root/'artifact-build.json')['build']['roles']
    for role in ('guard', 'helper', 'engine'):
        need(build['roles'][role] == original_roles[role], 'F5_REUSED_COMPATIBLE_ROLE_'+role)
    if review is not None:
        need(review['roles'] == build['roles'] and review['role_origins'] == origins,
             'F5_REVIEWED_ACTUAL_ROLES_AND_ORIGINS')


def installed_ready(root, build_id, review_path, build):
    """Validate the completed stopped duty before consuming the live allowance."""
    need(TASK == 'B03-F5' and CHECKOUT == EXPECTED_CHECKOUT
         and root == ROOT == CHECKOUT/'.local/dpos-b03-f2/native-01'
         and OUTPUT == CHECKOUT/'.local/dpos-b03-f5/continuation-01', 'F5_EXACT_RETAINED_INSTANCE_AND_OUTPUT')
    need(not MARKER.exists(), 'F5_SINGLE_USE_NO_RESUME')
    ready, prepared, review = read(OUTPUT/'ready.json'), read(OUTPUT/'prepared.json'), read(review_path)
    need(ready['schema'] == 'cec-b03-f5-retained-ready-v1'
         and ready['status'] == 'PASS_RETAINED_H8_RELEASED_READY'
         and ready['root_identity'] == root_identity(root), 'F5_RETAINED_H8_READY_SCHEMA_IDENTITY')
    need(ready['profile'] == prepared['profile'] == read(root/'prepared.json')['profile'] == F3_PROFILE,
         'F5_UNCHANGED_AUTHENTICATED_PROFILE')
    f3 = CHECKOUT/'.local/dpos-b03-f3/continuation-01'
    f4 = CHECKOUT/'.local/dpos-b03-f4/continuation-01'
    bindings = {'prepared_sha256':root/'prepared.json', 'f2_result_sha256':root/'result.json',
                'f2_marker_sha256':root.parent/'native-use.json', 'f3_result_sha256':f3/'result.json',
                'f3_marker_sha256':f3.parent/'native-use.json', 'f4_result_sha256':f4/'result.json',
                'f4_marker_sha256':f4.parent/'native-use.json', 'genesis_sha256':root/'engine-genesis.json',
                'public_sha256':root/'public.json', 'network_sha256':root/'network.json',
                'reservation_sha256':root/'original.reserve', 'admission_sha256':root/'admission.public',
                'manifest_sha256':f4/'observed-all-old.manifest', 'first_cut_sha256':OUTPUT/'first-cut.json',
                'rotation_certification_sha256':OUTPUT/'rotation-certification.json',
                'handler_preflight_sha256':OUTPUT/'handler-preflight.json'}
    for key,path in bindings.items():
        need(ready[key] == digest(path), 'F5_EXACT_RETAINED_BINDING_'+key)
    identity = root_identity(root)
    need(read(root.parent/'native-use.json')['new_root'] == identity
         and all(read(prior.parent/'native-use.json')['instance'] == identity for prior in (f3,f4)),
         'F5_ALL_CONSUMED_PERMITS_SAME_INSTANCE')
    for prior in (root,f3,f4):
        result = read(prior/'result.json')
        need(result['status'] == 'FAIL' and result['all_reaped'] and result['within_900s'], 'F5_PRIOR_WINDOWS_STOPPED')
    need(read(root/'network.json')['run_id'] == ready['run_id'], 'F5_EXACT_RETAINED_RUN')
    candidates = read(root/'prepared.json')['candidate_sha256']
    need(ready['candidate_sha256'] == prepared['candidate_sha256'] == candidates
         and all(digest(root/f'{stem}.candidate') == value for stem,value in candidates.items()), 'F5_ORIGINAL_CANDIDATES')
    need(set(ready['completed_entry_sha256']) == {'register','enroll','bond','rotate'}
         and all(digest(root/f'{stem}.entry') == value for stem,value in ready['completed_entry_sha256'].items()),
         'F5_COMPLETED_AND_CERTIFIED_ENTRIES')
    capture = root/'captures/f4-rotate-under-effective-member'
    need(ready['history'] == str(capture/'v0')
         and ready['histories'] == {str(i):str(capture/f'v{i}') for i in range(5)}
         and ready['capture_sha256'] == digest(capture/'capture.json'), 'F5_EXACT_F4_H8_HISTORY')
    manifest = read(capture/'capture.json')
    need(manifest['schema'] == 'cec-b03-f2-stopped-public-history-capture-v1'
         and manifest['sources_unchanged'] is True and manifest['captured_height'] == 8
         and manifest['capture_binary_sha256'] == F3_INSPECTOR
         and {slot['index'] for slot in manifest['slots']} == set(range(5))
         and len(manifest['slots']) == 5, 'F5_EXACT_F2_CAPTURE_SCHEMA_AND_FIVE_HEADS')
    need(set(ready['heads']) == {str(i) for i in range(5)}, 'F5_COMPLETE_H8_HEADS')
    for slot in manifest['slots']:
        need(slot['height'] == 8 and ready['heads'][str(slot['index'])] == {'height':8,'state_hash':slot['app_hash_hex']},
             'F5_RETAINED_H8_CAPTURE_HEAD')
        for row in slot['files']:
            path = capture/row['path']
            need(path.resolve().is_relative_to(capture) and path.stat().st_size == row['bytes']
                 and digest(path) == row['sha256'], 'F5_UNCHANGED_REUSED_CAPTURE_FILE')
    # These are reviewed *current* complete custody files, after lawful offline
    # journal advancement, not the obsolete F4 sequence numbers.
    private = ready['private_history_sha256']
    required = {f'v{i}/{suffix}' for i in range(6) for suffix in
                ('guard/journal.bin','engine/config/priv_validator_key.json','engine/data/priv_validator_state.json')}
    need(required <= set(private), 'F5_ALL_ORIGINAL_PRIVATE_HISTORIES')
    for relative,value in private.items():
        path = root/relative
        need(path.resolve().is_relative_to(root) and not path.is_symlink() and digest(path) == value,
             'F5_CURRENT_PRIVATE_HISTORY_FLOOR')
    first = read(OUTPUT/'first-cut.json')
    need(first['status'] == 'PASS_EXACT_INSTALLED_CUT_RELEASED' and first['height'] == 8
         and first['manifest_sha256'] == ready['manifest_sha256'] == F5_MANIFEST_SHA256
         and first['manifest_root'] == F5_MANIFEST_ROOT
         and first['all_old_reports'] == 4 and first['all_target_acks'] == 5
         and all(first[key] is True for key in ('missing_v4_ack_refused','same_used_v4_reopened',
                  'exact_retry_no_duplicate_effects','all_financial_ready')), 'F5_REAL_INSTALLED_CUT_REOPEN_RELEASE')
    need({'first-cut.json','rotation-certification.json','handler-preflight.json','source-routing.json'} <= set(ready['phase_receipts']),
         'F5_COMPLETE_OFFLINE_RECEIPTS')
    for name,value in ready['phase_receipts'].items():
        path = OUTPUT/name
        need(path.resolve().is_relative_to(OUTPUT) and digest(path) == value, 'F5_EXACT_OFFLINE_RECEIPT')
    need(review['build_id'] == prepared['build_id'] == build_id and review['schedule'] == SCHEDULE
         and prepared['ready_sha256'] == digest(OUTPUT/'ready.json')
         and prepared['review_sha256'] == digest(review_path), 'F5_REVIEWED_READY_SELECTION')
    f5_role_binding(root, build, review)
    return ready


def prepare_installed_cut(root, build_id, build):
    """Finite stopped recovery; a failed durable duty is never silently retried."""
    need(TASK == 'B03-F5' and root == ROOT == CHECKOUT/'.local/dpos-b03-f2/native-01'
         and OUTPUT == CHECKOUT/'.local/dpos-b03-f5/continuation-01' and not MARKER.exists(), 'F5_EXACT_STOPPED_PREPARATION')
    verify_materialized(OUTPUT, build_id, build)
    f5_role_binding(root, build)
    history = root/'captures/f4-rotate-under-effective-member/v0'
    attempt = 1
    while (OUTPUT/f'installed-cut-preparation-{attempt:02d}').exists():
        attempt += 1
    logs = OUTPUT/f'installed-cut-preparation-{attempt:02d}'
    logs.mkdir(mode=0o700)
    for name in ('verify-routing','prepare-installed-cut','rotate','rotation-application'):
        phase_logs = logs/name
        phase_logs.mkdir(mode=0o700)
        owned = b01.Owned(phase_logs, environment(root))
        result = {'status':'FAIL','root':root_identity(root),'history':str(history), 'service_spawn':False, 'phase':name}
        track_failed_spawns(owned, result)
        deadline = time.monotonic()+300
        try:
            phase(owned, root, name, 255, history)
            result['status'] = 'PASS_STOPPED_PHASE'
        except BaseException as error:
            result['error'] = f'{type(error).__name__}: {error}'
            raise
        finally:
            result['cleanup'] = b01.cleanup(owned, deadline)
            result['all_reaped'] = all(row['group_empty'] and not row['forced'] for row in result['cleanup'])
            result['within_300s'] = time.monotonic() <= deadline
            result['commands'] = owned.records
            if not result['all_reaped'] or not result['within_300s']:
                result['status'] = 'FAIL_CLEANUP'
            save(phase_logs/'result.json', result)
        need(result['status'] == 'PASS_STOPPED_PHASE', 'F5_STOPPED_PHASE_FINITE_CLEANUP')


def consume_retained_allowance(root, prepared, build_id, started, materialized, ready, review_path):
    need(TASK in ('B03-F3', 'B03-F4', 'B03-F5') and CHECKOUT == EXPECTED_CHECKOUT
         and root == ROOT == CHECKOUT/'.local/dpos-b03-f2/native-01'
         and MARKER == CHECKOUT/f'.local/dpos-{TASK.lower()}/native-use.json', 'F3_EXCLUSIVE_PERMIT_TARGET')
    binding = {'schema':'cec-dpos-'+TASK.lower()+'-native-use-v1', 'task':TASK,
               'instance':root_identity(root), 'selection':root_identity(OUTPUT), 'build_id':build_id,
               'accepted_baselines':ACCEPTED_BASELINES, 'ready_sha256':digest(OUTPUT/'ready.json'),
               'review_sha256':digest(review_path), 'prepared_sha256':digest(OUTPUT/'prepared.json'),
               'f2_marker_sha256':digest(root.parent/'native-use.json'), 'f2_result_sha256':digest(root/'result.json'),
               'profile':ready['profile'], 'genesis_sha256':ready['genesis_sha256'],
               'candidate_sha256':ready['candidate_sha256'],
               'entry_sha256':ready['completed_entry_sha256'] if TASK in ('B03-F4', 'B03-F5') else ready['entry_sha256'],
               'materialized_roles':materialized, 'artifact_build_sha256':digest(OUTPUT/'artifact-build.json'),
               'started_monotonic':started, 'deadline_monotonic':started+900,
               'work_end_monotonic':started+780, 'partial_or_spawn_failure_consumes':True}
    if TASK == 'B03-F4':
        binding.update(f3_marker_sha256=ready['f3_marker_sha256'], f3_result_sha256=ready['f3_result_sha256'],
                       capture_sha256=ready['capture_sha256'], member_capture_sha256=ready['member_capture_sha256'],
                       phase_receipts=ready['phase_receipts'])
    if TASK == 'B03-F5':
        binding.update(f5_ready=ready, schedule=SCHEDULE)
    exclusive_record(MARKER, binding)
    return binding


def prior_cases():
    """Read and bind consumed cases; never open their writers or change records."""
    cases = {}
    for name, root, expected, marker in (
            ('B03', OLD_ROOT, OLD_FAILURE, OLD_ROOT / 'native-deadline.json'),
            ('B03-F1', F1_ROOT, F1_FAILURE, F1_ROOT.parent / 'native-use.json')):
        prepared, result = read(root / 'prepared.json'), read(root / 'result.json')
        need(prepared['source_revision'] == expected['executed_source']
             and prepared['profile'] == expected['profile'] and prepared['build_id'] == expected['build'],
             'F2_EXACT_PRIOR_FAILURE_BINDING_'+name)
        need(result['status'] == 'FAIL' and result['all_reaped'] and result['within_900s'],
             'F2_PRIOR_CASE_STOPPED_FAILURE_'+name)
        cases[name] = {'root': root_identity(root), 'failure': expected,
                       'marker': str(marker), 'marker_sha256': digest(marker),
                       'prepared_sha256': digest(root / 'prepared.json'),
                       'result_sha256': digest(root / 'result.json'),
                       'artifact_build_sha256': digest(root / 'artifact-build.json')}
    return cases


def root_identity(path):
    need(path.is_absolute() and path.resolve() == path and not path.is_symlink(), 'F1_CANONICAL_CASE_IDENTITY')
    stat = path.stat()
    need(path.is_dir() and stat.st_uid == os.geteuid(), 'F1_OWNED_CASE_DIRECTORY')
    return {'path': str(path), 'device': stat.st_dev, 'inode': stat.st_ino}


def exclusive_record(path, value):
    # O_EXCL happens before serialization. Even a partial write consumes F1.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        raw = encoded(value)
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def verify_materialized(root, build_id, selected):
    retained = read(root / 'artifact-build.json')
    need(retained['build_id'] == build_id and retained['build'] == selected
         and hashlib.sha256(encoded(selected)).hexdigest() == build_id, 'F1_REVIEWED_MATERIALIZATION_MANIFEST')
    rows = {}
    for role, expected in selected['roles'].items():
        path = root / 'bin' / role
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o500
             and info.st_size == expected['bytes'] and digest(path) == expected['sha256'], 'F1_ACTUAL_ROLE_BYTES_MODES_'+role)
        rows[role] = {'sha256': expected['sha256'], 'bytes': info.st_size, 'mode': stat.S_IMODE(info.st_mode)}
    return rows


def consume_allowance(root, prepared, build_id, started, materialized=None):
    need(CHECKOUT == EXPECTED_CHECKOUT, 'F1_SINGLE_WORKTREE_ALLOWANCE')
    need(root == ROOT and MARKER.parent == root.parent and root != OLD_ROOT, 'EXACT_TASK_ALLOWANCE_TARGET')
    need(digest(CHECKOUT / 'scripts/dpos-b03-authority-continuity.py') == OLD_DRIVER_SHA256, 'ORIGINAL_DRIVER_UNCHANGED')
    binding = {'schema': 'cec-dpos-'+TASK.lower()+'-native-use-v1', 'old_root': root_identity(OLD_ROOT),
               'new_root': root_identity(root), 'source_worktree': str(CHECKOUT),
               'source_revision': prepared['source_revision'], 'profile': prepared['profile'],
               'build_id': build_id, 'prepared_sha256': digest(root / 'prepared.json'),
               'candidate_sha256': prepared['candidate_sha256'], 'old_failure': OLD_FAILURE,
               'materialized_roles': materialized, 'artifact_build_sha256': digest(root / 'artifact-build.json') if materialized is not None else None,
               'started_monotonic': started, 'deadline_monotonic': started+900,
               'work_end_monotonic': started+780, 'partial_or_spawn_failure_consumes': True}
    if TASK == 'B03-F2':
        binding.update(accepted_baselines=ACCEPTED_BASELINES, prior_cases=prior_cases(),
                       task=TASK, schedule=prepared['schedule'],
                       handler_preflight_sha256=prepared['handler_preflight_sha256'],
                       review_sha256=prepared['review_sha256'],
                       shared_controller_sha256=digest(Path(__file__)))
    exclusive_record(MARKER, binding)
    return binding


def app_state(address, deadline):
    # Reuse the existing bounded v0.38 protobuf decoder. Info/query are actual
    # application responses; neither TCP accept nor a stale file is readiness.
    def exchange(sock, request, response_tag):
        sock.settimeout(min(2, max(.01, deadline-time.monotonic())))
        sock.sendall(bytes([len(request)]) + request)
        size, shift = 0, 0
        while True:
            part = sock.recv(1)
            need(bool(part) and shift < 28, 'F1_ABCI_FRAME')
            size |= (part[0] & 127) << shift
            shift += 7
            if part[0] < 128:
                break
        need(0 < size <= 65536, 'F1_ABCI_RESPONSE_SIZE')
        raw = b''
        while len(raw) < size:
            part = sock.recv(size-len(raw))
            need(bool(part), 'F1_ABCI_RESPONSE_EOF')
            raw += part
        envelope = probe.pb_fields(raw)
        need(set(envelope) == {response_tag}, 'F1_ABCI_RESPONSE_TYPE')
        return probe.pb_fields(envelope[response_tag])
    host, port = address.rsplit(':', 1)
    with socket.create_connection((host, int(port)), timeout=min(2, max(.01, deadline-time.monotonic()))) as sock:
        info = exchange(sock, b'\x1a\x00', 4)
        query = exchange(sock, b'\x32\x0c\x12\x0a/cec/state', 7)
    need(query.get(1, 0) == 0 and isinstance(query.get(7), bytes), 'F1_APPLICATION_QUERY_SUCCESS')
    state = json.loads(query[7])
    need(len(info.get(5, b'')) == 32 and info.get(4, 0) == query.get(9, 0) == state['height'] and info.get(5, b'').hex() == state['state_hash'], 'F1_ACTUAL_INFO_QUERY_HEAD')
    need(time.monotonic() < deadline, 'F1_APPLICATION_QUERY_DEADLINE')
    return state


class LiveActorsExited(RuntimeError):
    def __init__(self, actors):
        self.actors = actors
        super().__init__('F1_LIVE_ACTOR_EXIT '+', '.join(f"{row['label']}={row['exit_code']}" for row in actors))


def require_live_actors(actors):
    exited = []
    for label, process in actors:
        code = process.poll()
        if code is not None:
            exited.append({'label': label, 'exit_code': code})
    if exited:
        raise LiveActorsExited(exited)


def live_rpc(actors, node, request, deadline):
    require_live_actors(actors)
    try:
        return s11.bounded_rpc(node, request, deadline)
    except OSError:
        # A dead application is primary evidence; a lost RPC endpoint may be
        # merely its consequence. Attribute the failure once, never retry it.
        require_live_actors(actors)
        raise


def exact_refusal(code, stderr):
    expected = 'B03_INELIGIBLE_IDENTITY: authenticated effective native exclusion'
    if TASK == 'B03-F5':
        # The pinned CLI main prints safeError(err), then exits naturally with 1.
        expected = 'native guard failed closed: ' + expected
    need(code == 1 and stderr.rstrip('\r\n') == expected,
         'F1_EXACT_NATURAL_AUTHENTICATED_REFUSAL')


def _varint(value):
    need(isinstance(value, int) and value >= 0, 'F1_CANONICAL_UNSIGNED_VALUE')
    raw = bytearray()
    while value >= 128:
        raw.append((value & 127) | 128)
        value >>= 7
    raw.append(value)
    return bytes(raw)


def _bytes_field(field, raw):
    return _varint((field << 3) | 2)+_varint(len(raw))+raw


def canonical_precommit(certificate, signature, chain_id):
    # Exact pinned Comet canonical.proto/VoteSignBytes grammar: length-delimited
    # CanonicalVote with sfixed64 height/round and nanosecond Timestamp.
    need(certificate['signed_header']['header']['chain_id'] == chain_id, 'F1_CERTIFICATE_CHAIN')
    commit = certificate['signed_header']['commit']
    height, round_number = int(commit['height']), int(commit['round'])
    need(height > 0 and round_number >= 0 and int(signature['block_id_flag']) == 2, 'F1_REAL_PRECOMMIT')
    block = commit['block_id']
    block_hash, parts_hash = bytes.fromhex(block['hash']), bytes.fromhex(block['parts']['hash'])
    total = int(block['parts']['total'])
    need(len(block_hash) == len(parts_hash) == 32 and total > 0, 'F1_COMPLETE_NATIVE_BLOCK_ID')
    stamp = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z', signature['timestamp'])
    need(stamp is not None, 'F1_COMMIT_TIMESTAMP')
    seconds = calendar.timegm(datetime.datetime.strptime(stamp[1], '%Y-%m-%dT%H:%M:%S').timetuple())
    nanos = int((stamp[2] or '').ljust(9, '0') or '0')
    timestamp = (b'\x08'+_varint(seconds) if seconds else b'')+(b'\x10'+_varint(nanos) if nanos else b'')
    part_set = b'\x08'+_varint(total)+_bytes_field(2,parts_hash)
    block_id = _bytes_field(1,block_hash)+_bytes_field(2,part_set)
    raw = b'\x08\x02\x11'+height.to_bytes(8,'little',signed=True)
    if round_number:
        raw += b'\x19'+round_number.to_bytes(8,'little',signed=True)
    raw += _bytes_field(4,block_id)+_bytes_field(5,timestamp)+_bytes_field(6,chain_id.encode())
    return _varint(len(raw))+raw


def retained_precommit(rows, certificate, public_key, parent_height, chain_id):
    need(rows and rows[0]['kind'] == 'CREATE' and rows[0]['data']['public_key'] == public_key, 'F1_OWN_NATIVE_CUSTODY')
    commit = certificate['signed_header']['commit']
    address = hashlib.sha256(bytes.fromhex(public_key)).digest()[:20].hex()
    signatures = [s for s in commit['signatures'] if s['validator_address'].lower() == address and int(s['block_id_flag']) == 2]
    need(len(signatures) == 1, 'F1_EXACT_NATIVE_CONTRIBUTOR')
    signature = base64.b64decode(signatures[0]['signature'], validate=True)
    need(len(signature) == 64, 'F1_NATIVE_SIGNATURE_SIZE')
    sign_bytes = canonical_precommit(certificate, signatures[0], chain_id)
    indexed = {r['sequence']: r for r in rows}
    matches, heights = [], []
    for row in rows:
        if row['kind'] != 'COMMIT':
            continue
        state = json.loads(bytes.fromhex(row['data']['native_state_hex']))
        heights.append(int(state['height']))
        if int(state['height']) != int(commit['height']) or state['step'] != 3:
            continue
        if base64.b64decode(state['signature'], validate=True) != signature:
            continue
        need(state['round'] == int(commit['round']) and bytes.fromhex(state['signbytes']) == sign_bytes, 'F1_RETAINED_CANONICAL_VOTE_BYTES')
        prepare = indexed.get(row['data']['intent_sequence'])
        need(prepare is not None and prepare['kind'] == 'PREPARE' and prepare['sequence'] < row['sequence'], 'F1_DURABLE_NATIVE_INTENT')
        intent = prepare['data']
        need(intent['kind'] == 'vote', 'F1_PRECOMMIT_INTENT_KIND')
        request = probe.pb_fields(bytes.fromhex(intent['request_hex']))
        response = probe.pb_fields(bytes.fromhex(row['data']['response_hex']))
        for vote in (request,response):
            need(vote.get(1) == 2 and vote.get(2) == int(commit['height']) and vote.get(3,0) == int(commit['round'])
                 and vote.get(6) == bytes.fromhex(address), 'F1_RETAINED_VOTE_REQUEST_CONTEXT')
            block = probe.pb_fields(vote[4])
            parts = probe.pb_fields(block[2])
            need(block[1].hex() == commit['block_id']['hash'].lower() and parts[1] == int(commit['block_id']['parts']['total'])
                 and parts[2].hex() == commit['block_id']['parts']['hash'].lower(), 'F1_RETAINED_VOTE_BLOCK')
        need(response.get(8) == signature, 'F1_RETAINED_RESPONSE_SIGNATURE')
        authority = indexed.get(intent.get('authority_sequence'))
        need(authority is not None and authority['kind'] == 'OPERATIONAL_AUTHORITY' and authority['sequence'] < prepare['sequence']
             and authority['data']['key_hex'] == public_key and authority['data']['floor']['height'] == parent_height,
             'F1_RETAINED_JOINED_E_MINUS_ONE_AUTHORITY')
        matches.append({'intent_sequence': prepare['sequence'], 'commit_sequence': row['sequence'],
                        'authority_sequence': authority['sequence'], 'authority_request_identity': authority['data']['rotation_id_hex'],
                        'sign_bytes_sha256': hashlib.sha256(sign_bytes).hexdigest(), 'signature_sha256': hashlib.sha256(signature).hexdigest()})
    need(len(matches) == 1 and heights and min(heights) == parent_height+1, 'F1_FRESH_EXACT_RETAINED_PRECOMMIT')
    return {**matches[0], 'height': int(commit['height']), 'round': int(commit['round']), 'block_hash': commit['block_id']['hash'].lower(),
            'parent_height': parent_height, 'public_key_hex': public_key}


def checked_application(address, projection, config_hash, expected, deadline):
    state = app_state(address, deadline)
    if isinstance(projection, Path):
        projection = read(projection)  # after the actual response; stale pre-listen files grant nothing
    need(state['config_hash'] == config_hash, 'F1_APPLICATION_CONTEXT')
    need(projection['height'] == state['height'] and projection['app_hash_hex'] == state['state_hash'], 'F1_ACTUAL_APPLICATION_PROJECTION_JOIN')
    if expected is not None:
        need(state['height'] == expected['height'] and state['state_hash'] == expected['state_hash'], 'F1_EXPECTED_APPLICATION_FLOOR')
    return state



def environment(root):
    return {**os.environ, 'CEC_B03_ROOT': str(root), 'CEC_B03_TASK': TASK, 'CEC_B03_HELPER': str(executable(root, 'helper')),
            **({'CEC_B03_OUTPUT': str(OUTPUT)} if TASK in ('B03-F3', 'B03-F4', 'B03-F5') else {}),
            'GOMAXPROCS': '2', 'RAYON_NUM_THREADS': '2'}


def phase(owned, root, name, seconds=300, history=None):
    if TASK == 'B03-F3':
        need(name in ('continue-registered', 'anchor-6', 'anchor-11', 'join-transfer',
                      'rotate', 'key-transfer', 'complete', 'replay'), 'F3_FORBIDS_FRESH_PHASE_OR_REGISTRATION')
    if TASK == 'B03-F4':
        need(name in ('verify-routing', 'prepare-member', 'member-application', 'rotate', 'anchor-key',
                      'key-transfer', 'complete', 'replay'), 'F4_FORBIDS_COMPLETED_OR_FRESH_PHASE')
    if TASK == 'B03-F5':
        need(root == ROOT == CHECKOUT/'.local/dpos-b03-f2/native-01', 'F5_EXACT_PHASE_ROOT')
        need(name in ('verify-routing', 'prepare-installed-cut', 'rotate', 'rotation-application',
                      'anchor-key', 'key-transfer', 'complete', 'replay'), 'F5_FORBIDS_COMPLETED_OR_FRESH_PHASE')
    extra = {'CEC_B03_PHASE': name}
    if history is not None:
        need(history.resolve() == history and (history == root / 'history' or history.is_relative_to(root / 'captures')), 'F1_EXACT_CLOSED_HISTORY')
        extra['CEC_B03_HISTORY'] = str(history)
    owned.finite(name, [executable(root, 'test'), '--exact', SELECTOR, '--ignored', '--nocapture', '--test-threads=1'],
                 seconds, extra)


def preflight(selection):
    need(CHECKOUT == EXPECTED_CHECKOUT, 'F1_SINGLE_AUTHORIZED_WORKTREE')
    artifacts = base.module('b03_artifacts', CHECKOUT / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need({'node', 'test', 'engine', 'guard', 'helper', 'driver', 'inspector'} <= set(build['roles']), 'B03_ROLES')
    need(build['roles']['driver']['sha256'] == digest(DRIVER), 'REVIEWED_DRIVER')
    provenance = build['provenance']
    need(provenance['boundary'] == TASK, 'B03_SELECTION')
    if TASK in ('B03-F2', 'B03-F3', 'B03-F4', 'B03-F5'):
        need(build['roles'].get('shared_driver', {}).get('sha256') == digest(Path(__file__)), 'F2_REVIEWED_SHARED_DRIVER')
        s08.git('merge-base', '--is-ancestor', ACCEPTED_BASELINES['source'], 'HEAD')
        s08.git('-C', str(CHECKOUT.parent / 'dpos-support'), 'merge-base', '--is-ancestor', ACCEPTED_BASELINES['support'], 'HEAD')
        if TASK == 'B03-F2':
            prior_cases()
        for module in (b01, s11, s08, base, probe, artifacts, b01.reaper):
            path = Path(module.__file__).resolve().relative_to(CHECKOUT)
            need(provenance['input_source_sha256'].get(str(path)) == digest(CHECKOUT / path),
                 'F2_EXACT_IMPORTED_CONTROLLER_SOURCE_'+str(path))
        need(build['roles']['inspector']['sha256'] == (F3_INSPECTOR if TASK in ('B03-F3', 'B03-F4', 'B03-F5') else read(CHECKOUT / 'artifacts/engine-guard-b03-authority-continuity-lock.json')['test_binary_sha256']),
             'F2_PINNED_STOPPED_PUBLIC_INSPECTOR')
    need(provenance['source_revision'] == s08.git('rev-parse', 'HEAD'), 'CURRENT_SOURCE_REVISION')
    for path, expected in provenance['input_source_sha256'].items():
        need(digest(CHECKOUT / path) == expected, 'EXACT_REVIEWED_SOURCE_' + path)
    for role, filename in [('guard', 'engine-guard-b03-authority-continuity-lock.json'),
                           ('helper', 'abci-observer-b03-authority-continuity-lock.json')]:
        need(build['roles'][role]['sha256'] == read(CHECKOUT / 'artifacts' / filename)['binary_sha256'], 'PINNED_' + role)
    need(build['roles']['engine']['sha256'] == read(CHECKOUT / 'artifacts/abci-engine-lock.json')['engine']['binary_sha256'], 'PINNED_ENGINE')
    return store, build_id, build


def original(root, command, index):
    network, public = read(root / 'network.json'), read(root / 'public.json')
    return [executable(root, 'guard'), command, '--home', root / f'v{index}/engine',
            '--guard-dir', root / f'v{index}/guard', '--run-id', network['run_id'],
            '--cec-config-hash', public['config_hash_hex'], '--genesis-sha256', digest(root / 'engine-genesis.json')]


def ports(count):
    held = []
    try:
        for _ in range(count):
            s = socket.socket()
            s.bind(('127.0.0.1', 0))
            held.append(s)
        return [s.getsockname()[1] for s in held]
    finally:
        for s in held:
            s.close()


def prepare(root, store, build_id, build, review_path=None):
    need(TASK not in ('B03-F3', 'B03-F4', 'B03-F5'), 'F3_FORBIDS_FRESH_PREPARATION')
    need(root == ROOT and root.is_absolute() and root.parent.resolve() == root.parent and not root.exists() and not MARKER.exists(), 'ONE_FRESH_EXACT_F1_ROOT_AND_UNUSED_ALLOWANCE')
    need(digest(CHECKOUT / 'scripts/dpos-b03-authority-continuity.py') == OLD_DRIVER_SHA256, 'ORIGINAL_DRIVER_UNCHANGED')
    if TASK == 'B03-F2':
        need(review_path is not None, 'F2_REVIEW_BEFORE_LIVE_FIXTURE_BINDING')
        review_selection(read(review_path), build_id, build)
    root.mkdir(mode=0o700, parents=True)
    (root / 'bin').mkdir(mode=0o700)
    (root / 'history').mkdir(mode=0o700)
    (root / 'captures').mkdir(mode=0o700)
    binaries = {role: store.materialize(row['sha256'], root / 'bin' / role, row['bytes'])
                for role, row in build['roles'].items()}
    save(root / 'artifact-build.json', {'build_id': build_id, 'build': build})
    owned = b01.Owned(root, environment(root))
    try:
        numbers, nodes = ports(18), []
        for i in range(6):
            directory = root / f'v{i}'
            directory.mkdir(mode=0o700)
            home, guard = directory / 'engine', directory / 'guard'
            owned.finite(f'provision-{i}', [binaries['guard'], 'provision', '--home', home, '--guard-dir', guard], 60)
            identity = read(root / f'provision-{i}.stdout')
            protected = [home / 'config/priv_validator_key.json', home / 'data/priv_validator_state.json',
                         home / 'config/node_key.json', guard / 'journal.bin']
            before = [digest(p) for p in protected]
            owned.finite(f'engine-init-{i}', [binaries['engine'], 'init', '--home', home], 60)
            need(before == [digest(p) for p in protected], 'PRESERVE_FRESH_CUSTODY')
            key = read(home / 'config/genesis.json')['validators'][0]['pub_key']
            nodes.append({'index': i, 'rpc': f'http://127.0.0.1:{numbers[3*i+1]}', 'abci': f'127.0.0.1:{numbers[3*i]}',
                          'p2p': f'127.0.0.1:{numbers[3*i+2]}', 'node_id': identity['node_id'],
                          'public_key_hex': identity['public_key_hex'], 'pub_key': key})
        save(root / 'network.json', {'schema': 'cec-b03-f1-native-loopback-v1', 'run_id': os.urandom(16).hex(), 'nodes': nodes})
        phase(owned, root, 'init', 900)
        public = read(root / 'public.json')
        need(public['profile'] == build['provenance']['profile'], 'ACTUAL_CURRENT_PROFILE')
        powers = {p['consensus_hex']: p['power'] for p in public['powers']}
        need(len(powers) == 4 and all(p > 0 for p in powers.values()), 'GENUINE_FOUR_ORIGINS')
        genesis = read(root / 'v0/engine/config/genesis.json')
        genesis.update(chain_id=public['chain_id'], initial_height='1', app_hash=public['app_hash_hex'].upper(),
                       app_state=public['app_state'], genesis_time=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
        genesis['validators'] = [{'address': hashlib.sha256(bytes.fromhex(n['public_key_hex'])).digest()[:20].hex().upper(),
                                  'pub_key': n['pub_key'], 'power': str(powers[n['public_key_hex']]), 'name': f"v{n['index']}"} for n in nodes[:4]]
        genesis['consensus_params']['block'].update(max_bytes='2097152', max_gas='-1')
        genesis['consensus_params']['evidence'].update(max_age_duration=str(6 * 86400 * 10**9), max_age_num_blocks='4096', max_bytes='8192')
        genesis['consensus_params'].setdefault('version', {})['app'] = '0'
        genesis['consensus_params'].setdefault('abci', {})['vote_extensions_enable_height'] = '0'
        save(root / 'engine-genesis.json', genesis)
        lab = base.module('b03_lab', CHECKOUT / 'scripts/cec-lab')
        for n in nodes:
            i = n['index']
            directory = root / f'v{i}/engine/config'
            (directory / 'genesis.json').write_bytes(encoded(genesis))
            peers = ','.join(f"{p['node_id']}@{p['p2p']}" for p in nodes if p != n)
            s08.configure(lab, directory / 'config.toml', n, peers)
            if i < 4:
                owned.finite(f'genesis-pop-{i}', [binaries['guard'], 'genesis-pop', '--home', directory.parent,
                                                '--guard-dir', root / f'v{i}/guard', '--input', root / f'genesis-pop-request-{i}.json'], 60)
                want, got = read(root / f'genesis-pop-expected-{i}.json'), read(root / f'genesis-pop-{i}.stdout')
                need(all(got[k] == want[k] for k in ('public_key_hex', 'signature_hex')), 'ORIGINAL_NATIVE_POP')
                owned.finite(f'bind-{i}', original(root, 'bind', i), 60)
            else:
                stem = 'join' if i == 4 else 'successor'
                owned.finite(stem + '-pop', [binaries['guard'], 'continuity-pop', '--home', directory.parent,
                                           '--guard-dir', root / f'v{i}/guard', '--input', root / f'{stem}-pop-request.json'], 60)
                want, got = read(root / f'{stem}-pop-expected.json'), read(root / f'{stem}-pop.stdout')
                need(all(got[k] == want[k] for k in ('public_key_hex', 'signature_hex')), 'RETAINED_NATIVE_LIVE_POP')
        phase(owned, root, 'preflight')
        handler = read(root / 'preflight.json')
        need(handler['status'] == 'PASS' and handler['handler_check_tx'] == handler['handler_prepare_proposal'] == handler['handler_process_proposal'] == 'PASS'
             and handler['handler_state_unchanged'] is True and handler['handler_entry_sha256'] == digest(root / 'register.entry'), 'ACTUAL_PREPARED_HANDLER_PREFLIGHT')
        need(handler['epoch_blocks'] == 5 and handler['block_interval_ms'] == 12000, 'F1_AUTHENTICATED_TIMING')
        save(root / 'prepared.json', {'build_id': build_id, 'profile': public['profile'], 'controller_sha256': digest(DRIVER),
                                      'handler_preflight_sha256': digest(root / 'preflight.json'),
                                      'source_revision': build['provenance']['source_revision'],
                                      'candidate_sha256': {s: digest(root / f'{s}.candidate') for s in ('original', 'register', 'enroll', 'bond', 'rotate')},
                                      **({'schedule': SCHEDULE, 'review_sha256': digest(review_path)} if TASK == 'B03-F2' else {})})
    finally:
        save(root / 'preparation-cleanup.json', b01.cleanup(owned))


def stopped_capture_schema(root):
    if TASK in ('B03-F3', 'B03-F4', 'B03-F5'):
        need(root == ROOT == CHECKOUT / '.local/dpos-b03-f2/native-01', 'EXACT_TASK_STOPPED_CAPTURE_PAIR')
        return 'cec-b03-f2-stopped-public-history-job-v1'
    schemas = {'B03-F1': 'cec-b03-f1-stopped-public-history-job-v1',
               'B03-F2': 'cec-b03-f2-stopped-public-history-job-v1'}
    need(TASK in schemas and root == ROOT == CHECKOUT / f'.local/dpos-{TASK.lower()}/native-01',
         'EXACT_TASK_STOPPED_CAPTURE_PAIR')
    return schemas[TASK]


def capture_paths(root, label):
    # Task identity chooses new names; the inspector's storage identity stays F2.
    stopped_capture_schema(root)
    need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*', label) is not None, 'EXACT_STOPPED_CAPTURE_LABEL')
    prefix = TASK.lower().split('-')[-1]+'-' if TASK in ('B03-F3', 'B03-F4', 'B03-F5') else ''
    return root/'captures'/(prefix+label), evidence(root)/f'capture-job-{label}.json'


def checked_capture(root, output, job):
    captured = read(output/'capture.json')
    result_schema = job['schema'].replace('-job-v1', '-capture-v1')
    need(captured['schema'] == result_schema and captured['sources_unchanged'] is True
         and captured['captured_height'] == job['expected_height']
         and captured['run_id'] == job['run_id'] and captured['config_hash'] == job['config_hash']
         and captured['engine_genesis_sha256'] == job['engine_genesis_sha256']
         and captured['capture_binary_sha256'] == job['capture_binary_sha256'], 'EXACT_STOPPED_PUBLIC_CAPTURE_RESULT')
    need({s['index'] for s in captured['slots']} == {s['index'] for s in job['slots']}
         and len(captured['slots']) == len(job['slots']), 'EXACT_CAPTURED_SOURCE_SLOTS')
    requested = {s['index']:s for s in job['slots']}
    for slot in captured['slots']:
        need(slot['height'] == job['expected_height']
             and slot['app_hash_hex'] == requested[slot['index']]['expected_app_hash'], 'EXACT_CAPTURED_SOURCE_HEAD')
        for row in slot['files']:
            path = output/row['path']
            need(path.resolve().is_relative_to(output) and path.stat().st_size == row['bytes']
                 and digest(path) == row['sha256'], 'EXACT_CAPTURED_PUBLIC_FILE')
    return captured


def capture_stopped(owned, root, label, indices, heads, height, seconds):
    """One shared actual inspector invocation for the fixed instance/schema pair."""
    output, job_path = capture_paths(root, label)
    network, public = read(root/'network.json'), read(root/'public.json')
    nodes = network['nodes']
    job = {'schema': stopped_capture_schema(root), 'run':str(root), 'run_id':network['run_id'],
           'config_hash':public['config_hash_hex'], 'engine_genesis_sha256':digest(root/'engine-genesis.json'),
           'capture_binary_sha256':digest(executable(root,'inspector')), 'expected_height':height,
           'output_directory':str(output), 'slots':[
               {'index':i,'public_key_hex':nodes[i]['public_key_hex'],
                'native_config_sha256':digest(root/f'v{i}/engine/config/config.toml'),
                'expected_height':height,'expected_app_hash':heads[i]['state_hash']} for i in indices]}
    output.mkdir(mode=0o700)
    save(job_path,job)
    owned.finite('capture-'+label,[executable(root,'inspector'),'-test.v',
                 '-test.run=^TestB03F1StoppedPublicCaptureFromJob$','-test.timeout=290s'],
                 seconds,{'CEC_B03_F1_CAPTURE_JOB':str(job_path)})
    checked_capture(root, output, job)
    return output


def public_tree(directory):
    result = {}
    for p in sorted(directory.rglob('*')):
        need(not p.is_symlink(), 'PUBLIC_NATIVE_TREE_NO_SYMLINK')
        if p.is_file():
            result[str(p.relative_to(directory))] = {'sha256': digest(p), 'mode': p.stat().st_mode & 0o777}
    return result


def transfer_native(root, source, target, height, archive_old=False, reconcile=False):
    """Only stopped public native databases cross homes. Own custody is retained."""
    own = [root / f'v{target}/engine/config/priv_validator_key.json', root / f'v{target}/engine/data/priv_validator_state.json',
           root / f'v{target}/engine/config/node_key.json', root / f'v{target}/guard/journal.bin']
    custody = [digest(p) for p in own]
    rows = {}
    archive = root / f'v{target}/native-public-before-exclusion'
    if archive_old:
        archive.mkdir(mode=0o700)
    for name in ('blockstore.db', 'state.db', 'evidence.db'):
        src, dst = root / f'v{source}/engine/data' / name, root / f'v{target}/engine/data' / name
        if not src.exists():
            continue
        if archive_old and dst.exists():
            need(dst.is_dir() and not dst.is_symlink(), 'OWNED_ORIGINAL_PUBLIC_NATIVE_DATABASE')
            prior = public_tree(dst)
            dst.rename(archive / name)
            need(prior == public_tree(archive / name), 'ORIGINAL_PUBLIC_PREFIX_RETAINED')
        need(src.is_dir() and (not dst.exists() or reconcile), 'PRISTINE_PUBLIC_NATIVE_DESTINATION')
        before = public_tree(src)
        if not dst.exists():
            shutil.copytree(src, dst, symlinks=False)
        else:
            need(dst.is_dir() and not dst.is_symlink(), 'OWNED_EXACT_RECONCILED_PUBLIC_NATIVE_DATABASE')
        need(before == public_tree(src) == public_tree(dst), 'EXACT_STOPPED_PUBLIC_NATIVE_BYTES_MODES')
        rows[name] = before
    need('blockstore.db' in rows and 'state.db' in rows, 'COMPLETE_PUBLIC_NATIVE_CONTEXT')
    need(custody == [digest(p) for p in own], 'NO_PRIVATE_CUSTODY_TRANSFER')
    name = f'public-transfer-{target}-exclusion.json' if archive_old else f'public-transfer-{target}.json'
    record = evidence(root) / name if TASK in ('B03-F4', 'B03-F5') else root / name
    value = {'source': source, 'target': target, 'height': height,
             'public_databases': rows, 'private_custody_unchanged': True}
    if record.exists():
        need(read(record) == value, 'EXACT_RETAINED_PUBLIC_TRANSFER_RECEIPT')
    else:
        save(record, value)


def review_selection(review, build_id, build):
    need(review.get('build_id') == build_id and review.get('profile') == build['provenance']['profile']
         and review.get('source_revision') == build['provenance']['source_revision']
         and review.get('controller_sha256') == digest(DRIVER), 'F2_EXACT_REVIEWED_BUILD')
    need(review.get('focused_checks') == review.get('independent_review')
         == review.get('signed_offline_finalization') == 'PASS', 'F2_FINALIZATION_AND_REVIEW_BEFORE_BINDING')
    need(review.get('schedule') == SCHEDULE, 'F2_REVIEWED_SUPPORTED_SCHEDULE')


def committed_registration(root, nodes, indices, public, height, deadline):
    """A live ordinary Commit/Info/query milestone before dependent signing."""
    states = {}
    for i in indices:
        projection = root / f'v{i}/engine/config/cec-native-authority.json'
        state = checked_application(nodes[i]['abci'], projection, public['config_hash_hex'], None, deadline)
        need(state['height'] >= height > 0, 'F2_ACTUAL_COMMITTED_REGISTRATION_HEAD')
        states[i] = state
    save(root / 'first-committed-registration.json', {
        'status': 'PASS_ACTUAL_NATIVE_COMMIT_INFO_QUERY', 'registration_inclusion': height,
        'registration_entry_sha256': digest(root / 'register.entry'), 'application_states': states})


def run(root, build_id, review_path, selected_build):
    output = evidence(root)
    if TASK in ('B03-F3', 'B03-F4', 'B03-F5'):
        prepared = read(output / 'prepared.json')
        continuation = (installed_ready if TASK == 'B03-F5' else member_ready if TASK == 'B03-F4' else retained_ready)(root, build_id, review_path, selected_build)
    else:
        prepared = read(root / 'prepared.json')
        continuation = None
    review = read(review_path)
    need(all(review.get(k) == prepared[k] for k in ('build_id', 'profile', 'controller_sha256', 'source_revision')), 'EXACT_REVIEWED_SELECTION')
    need(review.get('focused_checks') == review.get('independent_review') == 'PASS', 'OFFLINE_CHECKS_REVIEW_FIRST')
    need(build_id == prepared['build_id'] and root == ROOT, 'EXACT_ROOT_SELECTION')
    if TASK == 'B03-F2':
        review_selection(review, build_id, selected_build)
        need(prepared['schedule'] == SCHEDULE and prepared['review_sha256'] == digest(review_path), 'F2_PREPARED_REVIEW_AND_SCHEDULE')
    if TASK in ('B03-F3', 'B03-F4', 'B03-F5'):
        need(not MARKER.exists(), 'F3_SINGLE_USE_NO_RESUME')
    else:
        need(not MARKER.exists() and not (root / 'native-deadline.json').exists() and not (root / 'result.json').exists(), 'F1_SINGLE_USE_NO_RESUME')
    if TASK not in ('B03-F3', 'B03-F4', 'B03-F5'):
        need(prepared['handler_preflight_sha256'] == digest(root / 'preflight.json'), 'F1_RETAINED_HANDLER_PREFLIGHT')
    need(all(digest(root / f'{s}.candidate') == h for s, h in prepared['candidate_sha256'].items()), 'ORIGINAL_CANDIDATES_RETAINED')
    actual_roles = verify_materialized(output, build_id, selected_build)
    owned = b01.Owned(output, environment(root))
    nodes, public = read(root / 'network.json')['nodes'], read(root / 'public.json')
    result = {'status': 'FAIL', 'native_budget_seconds': 900, 'work_seconds': 780, 'cleanup_reserve_seconds': 120, 'cuts': []}
    if TASK in ('B03-F3', 'B03-F4', 'B03-F5'):
        track_failed_spawns(owned, result)
    started = time.monotonic()
    deadline, work_end = started + 900, started + 780
    if TASK in ('B03-F3', 'B03-F4', 'B03-F5'):
        consume_retained_allowance(root, prepared, build_id, started, actual_roles, continuation, review_path)
    else:
        consume_allowance(root, prepared, build_id, started, actual_roles)
    save(output / 'native-deadline.json', {'root': str(root), 'build_id': build_id, 'started_monotonic': started,
                                       'deadline_monotonic': deadline, 'work_end_monotonic': work_end})
    apps, engines, active, generation = [], [], [], 0
    expected_heads = {i: {'height': 0, 'state_hash': public['app_hash_hex']} for i in range(6)}
    current_history = Path(continuation['history']) if continuation else root / 'history'
    history_slots = {int(i): Path(path) for i,path in continuation['histories'].items()} if TASK in ('B03-F4', 'B03-F5') else (
        {i: current_history.parent / f'v{i}' for i in range(4)} if continuation else {})
    contributions = [] if TASK == 'B03-F5' else [(7, 4, 6)] if TASK == 'B03-F4' else [(7, 4, 6), (12, 5, 11)]
    key_schedule = None
    if continuation:
        expected_heads.update({int(i): value for i,value in continuation['heads'].items()})
    def budget(seconds):
        now = time.monotonic()
        if TASK in ('B03-F2', 'B03-F3', 'B03-F4', 'B03-F5'):
            # Operation floors are observations, not a claim that a full tail
            # was measured. Reviewed tail pricing is retained before launch.
            result.setdefault('budget_observations', []).append({
                'elapsed_seconds': now-started, 'remaining_work_seconds': work_end-now,
                'remaining_absolute_seconds': deadline-now, 'operation_floor_seconds': seconds,
                'cleanup_reserve_seconds': 120, 'commands_started': len(owned.records)})
        need(work_end - now >= seconds, 'REMAINING_COMPLETION_AND_CLEANUP_BUDGET')
    def command(i):
        writer = min(i, 4)
        args = [executable(root, 'node'), '--dpos-authority-continuity', '--genesis', root / f'v{i}/engine/config/genesis.json',
                '--genesis-sha256', digest(root / 'engine-genesis.json'), '--config-hash', public['config_hash_hex'],
                '--native-helper', executable(root, 'helper'), '--profile', root / 'profile', '--store', root / f'v{writer}/writer/db',
                '--identity', root / f'v{writer}/writer/identity', '--listen', nodes[i]['abci'], '--engine-rpc', nodes[i]['rpc'],
                '--reopen-native-history', history_slots.get(i, current_history)]
        if i >= 4:
            args += ['--financial-admission', root / 'admission.public']
        return args
    def launch(indices, bind=None):
        nonlocal apps, engines, active, generation
        budget(80)
        generation += 1
        active = list(indices)
        apps = [(f'app-{generation}-{i}', owned.spawn(f'app-{generation}-{i}', command(i))) for i in active]
        def application_ready():
            for i in active:
                path = root / f'v{i}/engine/config/cec-native-authority.json'
                if not path.exists():
                    return False
                checked_application(nodes[i]['abci'], path, public['config_hash_hex'], expected_heads[i], work_end)
            return True
        s11.wait_until(work_end, [p for _, p in apps], application_ready, 'F1_ACTUAL_APPLICATION_READINESS')
        if bind is not None:
            owned.finite(f'bind-new-{bind}', original(root, 'bind', bind), min(45, work_end-time.monotonic()))
        engines = [(f'engine-create-{generation}-{i}', owned.spawn(f'engine-create-{generation}-{i}', original(root, 'start', i))) for i in active]
        def native_rpc_ready():
            return all('sync_info' in s11.bounded_rpc(nodes[i], '/status', work_end)[1] for i in active)
        s11.wait_until(work_end, [p for _,p in apps+engines], native_rpc_ready, 'ALL_NATIVE_RPC_READY')
    def tip():
        return min(int(live_rpc(apps+engines, nodes[i], '/status', work_end)[1]['sync_info']['latest_block_height']) for i in active)
    def wait(height):
        s11.wait_until(work_end, [p for _, p in apps + engines], lambda: tip() >= height, f'NATIVE_HEIGHT_{height}')
    def capture(height):
        for h in range(1, height+1):
            for kind in ('block', 'commit', 'validators'):
                path = root / f'history/{kind}-{h}.json'
                if not path.exists():
                    raw, _ = s11.bounded_rpc(nodes[active[0]], f'/{kind}?height={h}&per_page=100', work_end)
                    put(path, raw)
        path = root / f'history/validators-{height+1}.json'
        if not path.exists():
            raw, _ = s11.bounded_rpc(nodes[active[0]], f'/validators?height={height+1}&per_page=100', work_end)
            put(path, raw)
    def stop(label):
        nonlocal apps, engines, current_history
        budget(90)
        stop_started = time.monotonic()
        stop_deadline = min(work_end, stop_started+45)
        # A live sample is diagnostic only. Native Stop may finish another block.
        before = {i: read(root / f'v{i}/engine/config/cec-native-authority.json') for i in active}
        native = s11.stop_native(engines, apps, stop_deadline)
        actual = {i: checked_application(nodes[i]['abci'], root / f'v{i}/engine/config/cec-native-authority.json',
                                         public['config_hash_hex'], None, stop_deadline) for i in active}
        need(len({(v['height'],v['state_hash']) for v in actual.values()}) == 1, 'F1_ACTUAL_STOPPED_HEADS_MUST_AGREE')
        height = next(iter(actual.values()))['height']
        app_stops = s11.stop_apps(apps, stop_deadline)
        need(time.monotonic() <= stop_deadline, 'F1_ORDERED_NATIVE_APPLICATION_STOP_45_SECONDS')
        for i,value in actual.items():
            expected_heads[i] = {'height': value['height'], 'state_hash': value['state_hash']}
        row = {'label': label, 'height': height, 'before_stop': before, 'actual_stopped_heads': actual,
               'native': native, 'applications': app_stops, 'elapsed_seconds': time.monotonic()-stop_started}
        save(output / f'stopped-{label}.json', row)
        result['cuts'].append(row)
        apps, engines = [], []
        # The separate bounded exporter reads stopped public native DBs only.
        # No vanished live RPC endpoint is used for retained replay.
        capture_output = capture_stopped(owned, root, label, active, actual, height, min(300,work_end-time.monotonic()))
        current_history = capture_output / 'v0'
        history_slots.clear()
        history_slots.update({i: capture_output / f'v{i}' for i in active})
        need(current_history.is_dir() and current_history.resolve() == current_history, 'F1_CAPTURE_SOURCE_HISTORY')
        for key_height, index, parent in contributions:
            destination = output / f'retained-contribution-{key_height}.json'
            if index in active and height >= key_height and not destination.exists():
                journal = root / f'v{index}/guard/journal.bin'
                before_journal = digest(journal)
                rows, raw = s11.journal(journal)
                certificate = read(current_history / f'commit-{key_height}.json')['result']
                bound = retained_precommit(rows, certificate, nodes[index]['public_key_hex'], parent, public['chain_id'])
                need(before_journal == digest(journal) == hashlib.sha256(raw).hexdigest(), 'F1_STOPPED_NATIVE_JOURNAL_UNCHANGED')
                save(destination, {**bound, 'status': 'PASS_RETAINED_SIGNATURE_CERTIFICATE_JOIN',
                                   'journal_sha256': before_journal, 'capture_sha256': digest(capture_output / 'capture.json')})
        save(output / f'history-selection-{label}.json', {'history': str(current_history), 'capture_sha256': digest(capture_output / 'capture.json'),
                                                       'selected_slot': 0, 'actual_height': height})
        # This pointer selects an immutable capture; it grants no signing/restart.
        (output / 'current-history.json').write_bytes(encoded({'history': str(current_history), 'actual_height': height}))
        return height
    def finite_phase(name, minimum=80):
        budget(minimum)
        phase(owned, root, name, min(300, work_end-time.monotonic()), current_history)
    def submit(stems):
        if TASK in ('B03-F4', 'B03-F5'):
            need(stems in (['rotate'], ['original']), 'F4_FORBIDS_COMPLETED_SUBMISSION')
        budget(40)
        for stem in stems:
            raw, response = live_rpc(apps+engines, nodes[active[0]], '/broadcast_tx_sync?tx=0x'+(root/f'{stem}.entry').read_bytes().hex(), work_end)
            put(output / f'{stem}-submission.json', raw)
            need(int(response['code']) == 0, 'EXACT_GUARDED_ENTRY_ADMISSION_'+stem)
        pending = {stem: (root/f'{stem}.entry').read_bytes() for stem in stems}
        seen, scanned = {}, 0
        while pending:
            current = tip()
            for h in range(scanned+1,current+1):
                _, block = live_rpc(apps+engines, nodes[active[0]], f'/block?height={h}', work_end)
                entries = [base64.b64decode(tx,validate=True) for tx in block['block']['data'].get('txs') or []]
                for stem, entry in list(pending.items()):
                    if entry in entries:
                        need(entries.count(entry) == 1, 'EXACTLY_ONE_'+stem)
                        seen[stem] = h
                        del pending[stem]
                scanned = h
            need(time.monotonic() < work_end, 'EXACT_ENTRY_INCLUSION_BUDGET')
            if pending:
                time.sleep(.1)
        save(output / ('inclusion-'+'-'.join(stems)+'.json'), seen)
        return seen
    def old_key_refusal(height):
        budget(60)
        refusal_started = time.monotonic()
        refusal_end = min(work_end, refusal_started+45)
        protected = [root / 'v4/engine/config/priv_validator_key.json', root / 'v4/engine/data/priv_validator_state.json',
                     root / 'v4/engine/config/node_key.json', root / 'v4/guard/journal.bin', root / 'v4/engine/config/config.toml']
        before = [digest(p) for p in protected]
        transfer_native(root, 5, 4, height, archive_old=True)
        expected_heads[4] = expected_heads[5].copy()
        history_slots[4] = history_slots.get(5, current_history)
        app = owned.spawn('app-old-key-refusal', command(4))
        rejected = None
        try:
            def ready():
                path = root / 'v4/engine/config/cec-native-authority.json'
                if not path.exists():
                    return False
                checked_application(nodes[4]['abci'], path, public['config_hash_hex'], expected_heads[4], refusal_end)
                return True
            s11.wait_until(refusal_end, [app], ready, 'F1_CURRENT_AUTHENTICATED_OLD_KEY_APPLICATION')
            rejected = owned.spawn('engine-create-rejected-old-key-start', original(root, 'start', 4))
            code = rejected.wait(timeout=max(.01, refusal_end-time.monotonic()))
            error = (output / 'engine-create-rejected-old-key-start.stderr').read_text()
            exact_refusal(code, error)
            need(before == [digest(p) for p in protected], 'NO_OLD_KEY_PRIVATE_PREPARE_COMMIT_OR_RESET')
            save(output / 'old-key-refusal.json', {'status': 'PASS_AUTHENTICATED_EFFECTIVE_EXCLUSION', 'height': height,
                                               'exit_code': code, 'private_bytes_unchanged': True,
                                               'elapsed_seconds': time.monotonic()-refusal_started, 'budget_seconds': 45})
        finally:
            # A timed-out guard remains a native group. Outer cleanup reaps it
            # with its app alive, then stops apps; timeout can never pass refusal.
            if app.poll() is None and (rejected is None or rejected.poll() is not None):
                s11.stop_apps([('app-old-key-refusal', app)], refusal_end)
        need(time.monotonic() <= refusal_end, 'OLD_KEY_REFUSAL_TOTAL_45_SECONDS')
    def authenticate_contribution(height, index, parent):
        budget(15)
        _, response = s11.bounded_rpc(nodes[active[0]], f'/commit?height={height}', work_end)
        _, authority = s11.bounded_rpc(nodes[active[0]], f'/validators?height={height}&per_page=100', work_end)
        rows = authority['validators']
        need(int(authority['total']) == len(rows), 'COMPLETE_EFFECTIVE_NATIVE_SET')
        powers = {v['address'].lower(): int(v['voting_power']) for v in rows}
        address = hashlib.sha256(bytes.fromhex(nodes[index]['public_key_hex'])).digest()[:20].hex()
        signed = [v['validator_address'].lower() for v in response['signed_header']['commit']['signatures'] if int(v['block_id_flag']) == 2]
        need(address in signed and len(set(signed)) == len(signed), 'ACTUAL_ENROLLED_OR_SUCCESSOR_COMMIT_CONTRIBUTION')
        need(set(signed) <= set(powers) and 3*sum(powers[v] for v in signed) > 2*sum(powers.values()), 'EXACT_WEIGHTED_NATIVE_QUORUM')
        need(3*(sum(powers.values())-powers[address]) <= 2*sum(powers.values()), 'SELECTED_NEW_KEY_NECESSARY')
        label = dict((i, row[0]) for i,row in zip(active,engines))[index]
        records = s08.trace_records(output, label, 'CEC_OPERATIONAL_ENTRY_FIRST_SIGN')
        need(len(records) == 1 and int(records[0]['sign_height']) == height and int(records[0]['parent_height']) == parent, 'EXACT_FIRST_ELIGIBLE_SIGNATURE_FLOOR')
        save(output / f'contribution-{height}.json', {'height': height, 'public_key_hex': nodes[index]['public_key_hex'],
                                                  'power': powers[address], 'total': sum(powers.values()),
                                                  'necessary': True, 'first_sign': records[0], 'signed_addresses': signed})
    try:
        if continuation is None:
            launch(range(4))
            registered = submit(['register'])['register']
            wait(registered)
            if TASK == 'B03-F2':
                committed_registration(root, nodes, active, public, registered, work_end)
            first_stop = stop('registered-before-funding')
            need(first_stop <= 3, 'PRE_H5_FUNDING_HEADROOM')
            finite_phase('enroll')
        if TASK in ('B03-F4', 'B03-F5'):
            launch(range(5))
        else:
            launch(range(4))
            inclusion = submit(['enroll', 'bond'])
            need(max(inclusion.values()) <= 5, 'FIRST_H5_FUNDED_SELECTION')
            wait(6)
            need(stop('member-E-minus-one') == 6, 'EXACT_FIRST_JOIN_FLOOR')
            save(output / 'anchor-request-6.json', {'height': 6})
            finite_phase('anchor-6')
            finite_phase('join-transfer')
            transfer_native(root, 3, 4, 6)
            expected_heads[4] = expected_heads[3].copy()
            history_slots[4] = history_slots.get(3, current_history)
            launch(range(5), 4)
        if TASK != 'B03-F5':
            wait(8)
            authenticate_contribution(7, 4, 6)
            rotation_floor = stop('rotate-under-effective-member')
            if TASK != 'B03-F4':
                need(rotation_floor <= 9, 'SECOND_H10_ROTATION_HEADROOM')
            finite_phase('rotate')
            launch(range(5))
        inclusion = submit(['rotate'])
        if TASK in ('B03-F4', 'B03-F5'):
            key_schedule = routine_key_schedule(inclusion['rotate'])
            save(output / 'key-schedule.json', key_schedule)
            contributions.append((key_schedule['E'], 5, key_schedule['parent']))
        else:
            need(inclusion['rotate'] <= 10, 'SECOND_H10_KEY_SELECTION')
            key_schedule = {'request_height': inclusion['rotate'], 'selection': 10, 'parent': 11, 'E': 12, 'follow': 13}
        wait(key_schedule['parent'])
        need(stop('successor-E-minus-one') == key_schedule['parent'], 'EXACT_SUCCESSOR_JOIN_FLOOR')
        if TASK in ('B03-F4', 'B03-F5'):
            save(output / 'anchor-request-key.json', {'height': key_schedule['parent']})
            finite_phase('anchor-key')
        else:
            save(output / 'anchor-request-11.json', {'height': 11})
            finite_phase('anchor-11')
        finite_phase('key-transfer')
        transfer_native(root, 4, 5, key_schedule['parent'])
        expected_heads[5] = expected_heads[4].copy()
        history_slots[5] = history_slots.get(4, current_history)
        launch([0, 1, 2, 3, 5], 5)
        wait(key_schedule['follow'])
        authenticate_contribution(key_schedule['E'], 5, key_schedule['parent'])
        stop('successor-authenticated-before-original-completion')
        finite_phase('complete')
        launch([0, 1, 2, 3, 5])
        included = submit(['original'])['original']
        wait(included+1)
        final_height = included
        stopped_height = stop('final-named-checkpoint')
        old_key_refusal(stopped_height)
        save(output / 'selection.json', {'member_E': 7, 'key_E': key_schedule['E'], 'key_schedule': key_schedule, 'final_height': final_height,
                                       'original_inclusion': included, 'signed_follow': included+1})
        result.update(status='PASS_NATIVE_ACTIONS_PENDING_STOPPED_REPLAY', final_height=final_height,
                      first_member_key=nodes[4]['public_key_hex'], successor_key=nodes[5]['public_key_hex'])
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        if isinstance(error, LiveActorsExited):
            result['primary_failure'] = {'kind': 'LIVE_ACTOR_EXIT', 'actors': error.actors}
        raise
    finally:
        result['cleanup'] = b01.cleanup(owned, deadline)
        result['all_reaped'] = all(r['group_empty'] for r in result['cleanup'])
        result['elapsed_seconds'] = time.monotonic()-started
        result['within_900s'] = result['elapsed_seconds'] <= 900
        if not result['all_reaped'] or not result['within_900s'] or any(r['forced'] for r in result['cleanup']):
            result['status'] = 'FAIL_CLEANUP'
        result['commands'] = owned.records
        save(output / 'result.json', result)


def collect(root):
    output = evidence(root)
    result = read(output / 'result.json')
    need(result['all_reaped'] and result['within_900s'], 'ORIGINAL_CASE_STOPPED')
    owned = b01.Owned(output, environment(root))
    try:
        history = Path(read(output / 'current-history.json')['history'])
        phase(owned, root, 'replay', 300, history)
    finally:
        save(output / 'collection-cleanup.json', b01.cleanup(owned))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--phase', choices=(('prepare-installed-cut', 'continue-after-member-release', 'collect') if TASK == 'B03-F5' else (('prepare-member', 'continue-member', 'collect') if TASK == 'B03-F4' else
                                           (('continue-registered', 'collect') if TASK == 'B03-F3' else ('prepare', 'run', 'collect')))), required=True)
    parser.add_argument('--review', type=Path)
    args = parser.parse_args()
    store, build_id, build = preflight(args.artifact_build)
    need(args.root == ROOT, 'EXACT_AUTHORIZED_ROOT')
    if args.phase == 'prepare-installed-cut':
        prepare_installed_cut(args.root, build_id, build)
    elif args.phase == 'prepare-member':
        prepare_member(args.root, build_id, build)
    elif args.phase == 'prepare':
        prepare(args.root, store, build_id, build, args.review)
    elif args.phase in ('run', 'continue-registered', 'continue-member', 'continue-after-member-release'):
        need(args.review is not None, 'REVIEWED_SELECTION_REQUIRED')
        run(args.root, build_id, args.review, build)
    else:
        collect(args.root)


if __name__ == '__main__':
    main()
