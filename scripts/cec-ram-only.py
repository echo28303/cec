#!/usr/bin/env python3
"""Run a bounded local CEC command in a fresh, kernel-enforced zero-swap unit.

Only selected non-secret build settings are inherited. The inner guard verifies
the effective cgroup control before starting the command and records usage again
after it exits. No global swap, service-manager or host configuration is changed.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import uuid
import types

ROOT = Path(__file__).resolve().parents[1]
ENVIRONMENT = ('PATH', 'LANG', 'LC_ALL', 'CARGO_BUILD_JOBS', 'RAYON_NUM_THREADS',
    'PROPTEST_RNG_SEED', 'CEC_ARTIFACT_STORE', 'GOMAXPROCS', 'CEC_LEDGER_VECTOR_DIR', 'CEC_LAB_REPOSITORY')
CANONICAL_REPO = Path('/media/echo/WD4TB1/privacy_coin/cec')
PRIVACY_VIEW_SCHEMA = 'cec-a4-privacy-memo-source-view-binding-v1'
RECOVERY_VIEW_SCHEMA = 'cec-a4-recovery-source-view-binding-v1'
N02_VIEW_SCHEMA = 'cec-n02-readiness-source-view-binding-v1'
READINESS_VIEW_SCHEMA = 'cec-w05-w06-w09-readiness-source-view-binding-v1'
READINESS_VIEW_STATES = {
    'W05': 'APPROVED_BUILD_FOR_W05_SUCCESSOR_READINESS',
    'W06': 'APPROVED_BUILD_FOR_W06_SUCCESSOR_READINESS',
    'W09': 'APPROVED_BUILD_FOR_W09_SUCCESSOR_READINESS',
}
OWNER_BINDING_V2 = 'cec-owner-direct-measurement-operational-binding-v2'
FORMAL_VIEW_SCHEMA = 'cec-formal-qualification-source-view-binding-v1'
FORMAL_VIEW_FIELDS = frozenset(('schema', 'state', 'purpose', 'issuer', 'source_commit',
    'source_tree', 'source_count', 'source_sha256', 'source_map_sha256',
    'operational_source_archive', 'operational_source_view'))
OWNER_BINDING_FIELDS = frozenset(('schema', 'state', 'source_commit', 'source_tree',
    'source_sha256', 'changed_paths', 'current_operational_tests', 'requirements_promoted',
    'owner_authority', 'parent_campaign', 'historical_route', 'historical_adoption',
    'historical_qualification', 'failed_slot_01', 'original_typed_authorities',
    'compiled_base', 'operational_source_archive', 'publisher', 'operational_output',
    'operational_source_view'))


# This optional v2 extension authenticates host root-owned origins before the
# PrivateUsers service maps them to overflowuid. It grants no generic UID alias.
SYSTEM_TOOL_ORIGINS_SCHEMA = 'cec-source-view-system-tool-origins-v1'
SYSTEM_TOOLS = {
    'python': ('/usr/bin/python3.12', 'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f'),
    'unshare': ('/usr/bin/unshare', 'a23c8863860669003dc4660039fe642f5795c8c2195898ebc5d01afa1ac3d11c'),
    'ip': ('/usr/bin/ip', 'ea200fcc3a7bf723a8e0e2a21ceb3805324812fef36f6ba0552362a9a9e65f92'),
    'ethtool': ('/usr/sbin/ethtool', '745d414944b7e40a8d6fc611c595786ab1f6b09be3b5d31e8f2f0ad9bf2ac568'),
    'time': ('/usr/bin/time', '3b11dec50514a8473e9f6efa7a34d584d0657538c09988f61b72d38ad4991a10'),
}
SYSTEM_TOOL_IDENTITY_FIELDS = {'path', 'sha256', 'device', 'inode', 'mode',
                              'uid', 'nlink', 'bytes', 'mtime_ns', 'ctime_ns'}
HOST_UID_MAP = [[0, 0, 4294967295]]


def source_view_uid_map():
    raw = Path('/proc/self/uid_map').read_bytes()
    require(0 < len(raw) <= 4096, 'SOURCE_VIEW_UID_MAP_BOUND')
    rows = []
    for line in raw.decode('ascii').splitlines():
        require(re.fullmatch(r'\s*[0-9]{1,10}\s+[0-9]{1,10}\s+[0-9]{1,10}\s*', line)
                is not None, 'SOURCE_VIEW_UID_MAP_ENCODING')
        row = [int(item) for item in line.split()]
        require(all(0 <= item <= 4294967295 for item in row) and row[2] > 0,
                'SOURCE_VIEW_UID_MAP_RANGE')
        rows.append(row)
    return rows


def system_tool_identity(path, pin, info):
    return {'path': str(path), 'sha256': pin, 'device': info.st_dev,
            'inode': info.st_ino, 'mode': info.st_mode, 'uid': info.st_uid,
            'nlink': info.st_nlink, 'bytes': info.st_size,
            'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}


def system_tool_mapping(proof, *, inside):
    require(type(proof) is dict and set(proof) == {'schema', 'host_uid_map',
            'host_owner_uid', 'tools'} and proof['schema'] == SYSTEM_TOOL_ORIGINS_SCHEMA
            and type(proof['host_uid_map']) is list and len(proof['host_uid_map']) == 1
            and type(proof['host_uid_map'][0]) is list
            and all(type(item) is int for item in proof['host_uid_map'][0])
            and proof['host_uid_map'] == HOST_UID_MAP
            and type(proof['host_owner_uid']) is int
            and 0 < proof['host_owner_uid'] < 4294967295
            and proof['host_owner_uid'] == os.getuid() == os.geteuid(),
            'SOURCE_VIEW_TOOL_PROOF')
    # Only the measured owner-only identity map is admitted. Multiple ranges,
    # remapped owners, and mappings that expose host root fail closed.
    if inside:
        require(source_view_uid_map() == [[os.getuid(), os.getuid(), 1]],
                'SOURCE_VIEW_TOOL_UID_MAP')
        raw = Path('/proc/sys/kernel/overflowuid').read_bytes()
        require(re.fullmatch(rb'[0-9]{1,10}\n?', raw) is not None,
                'SOURCE_VIEW_TOOL_OVERFLOW_UID')
        uid = int(raw)
        require(0 < uid < 4294967295 and uid != os.getuid(),
                'SOURCE_VIEW_TOOL_OVERFLOW_UID')
        return uid
    require(source_view_uid_map() == HOST_UID_MAP, 'SOURCE_VIEW_TOOL_HOST_NAMESPACE')
    return 0


def validate_system_tool_identity(path, pin, info, proof, *, inside):
    uid = system_tool_mapping(proof, inside=inside)
    require(type(proof['tools']) is dict and set(proof['tools']) == set(SYSTEM_TOOLS),
            'SOURCE_VIEW_TOOL_CENSUS')
    names = [name for name, pair in SYSTEM_TOOLS.items() if pair == (str(path), pin)]
    require(len(names) == 1 and Path(path).is_absolute()
            and Path(path).resolve(strict=True) == Path(path), 'SOURCE_VIEW_TOOL_NAME')
    name = names[0]; record = proof['tools'][name]
    require(type(record) is dict and set(record) == SYSTEM_TOOL_IDENTITY_FIELDS
            and record['path'] == str(path) and record['sha256'] == pin
            and all(type(record[key]) is int and record[key] >= 0 for key in
                    SYSTEM_TOOL_IDENTITY_FIELDS - {'path', 'sha256'})
            and record['uid'] == 0 and record['mode'] == stat.S_IFREG | 0o755
            and 0 < record['bytes'] <= 16 * 1024**2
            and record['nlink'] in ((1, 2) if name == 'time' else (1,)),
            'SOURCE_VIEW_TOOL_ORIGIN')
    current = system_tool_identity(path, pin, info)
    require(info.st_uid == uid and {**current, 'uid': 0} == record,
            'SOURCE_VIEW_TOOL_IDENTITY')
    return True


def validate_system_tool_origins(proof, *, inside=False):
    system_tool_mapping(proof, inside=inside)
    for name, (origin, pin) in SYSTEM_TOOLS.items():
        path = Path(origin)
        require(path.resolve(strict=True) == path, 'SOURCE_VIEW_TOOL_NAME')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            validate_system_tool_identity(path, pin, before, proof, inside=inside)
            raw = bytearray()
            while len(raw) <= 16 * 1024**2:
                chunk = os.read(fd, min(65536, 16 * 1024**2 + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
            require(len(raw) == before.st_size and raw.startswith(b'\x7fELF')
                    and hashlib.sha256(raw).hexdigest() == pin,
                    'SOURCE_VIEW_TOOL_PIN')
            require(system_tool_identity(path, pin, before)
                    == system_tool_identity(path, pin, os.fstat(fd))
                    == system_tool_identity(path, pin, path.stat()),
                    'SOURCE_VIEW_TOOL_CHANGED')
        finally:
            os.close(fd)
    return proof


def collect_system_tool_origins():
    # Private binding creators call this only from the reviewed selected wrapper.
    require(source_view_uid_map() == HOST_UID_MAP, 'SOURCE_VIEW_TOOL_HOST_NAMESPACE')
    proof = {'schema': SYSTEM_TOOL_ORIGINS_SCHEMA, 'host_uid_map': HOST_UID_MAP,
             'host_owner_uid': os.getuid(), 'tools': {}}
    for name, (origin, pin) in SYSTEM_TOOLS.items():
        proof['tools'][name] = system_tool_identity(origin, pin, Path(origin).stat())
    return validate_system_tool_origins(proof)


def source_view_file(path, maximum, expected=None):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'SOURCE_VIEW_PATH')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1 and 0 <= before.st_size <= maximum,
                'SOURCE_VIEW_FILE')
        chunks, remaining = [], maximum + 1
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk); remaining -= len(chunk)
        raw = b''.join(chunks)
        def identity(v):
            return (v.st_dev, v.st_ino, v.st_mode, v.st_uid, v.st_nlink,
                    v.st_size, v.st_mtime_ns, v.st_ctime_ns)
        require(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd))
                == identity(path.stat()), 'SOURCE_VIEW_CHANGED')
        require(expected is None or (re.fullmatch('[0-9a-f]{64}', expected) is not None
                and hashlib.sha256(raw).hexdigest() == expected), 'SOURCE_VIEW_PIN')
        return raw
    finally:
        os.close(fd)


def source_view_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, 'SOURCE_VIEW_JSON_DUPLICATE')
            value[key] = item
        return value
    def constant(_value):
        raise ValueError('SOURCE_VIEW_JSON_NONFINITE')
    def floating(value):
        number = float(value)
        require(math.isfinite(number), 'SOURCE_VIEW_JSON_NONFINITE')
        return number
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant,
                          parse_float=floating)
    except RecursionError:
        raise ValueError('SOURCE_VIEW_JSON_DEPTH') from None


def source_census(sources, count):
    require(type(sources) is dict and type(count) is int
            and 1 <= count <= 1024 and count == len(sources), 'SOURCE_VIEW_EXACT_CENSUS')
    return count


def source_view_census(binding):
    # Owner-v2 predates source_count and has an exact closed 622-file schema.
    # New formal and typed deliveries carry their own explicit bounded count.
    count = 622 if binding['schema'] == OWNER_BINDING_V2 else binding['source_count']
    source_census(binding['source_sha256'], count)
    return count


def tracked_source_census(names, sources, count):
    source_census(sources, count)
    require(len(names) == count and len(set(names)) == count
            and set(names) == set(sources), 'SOURCE_VIEW_TRACKED_COMPLETE_SET')


def validate_formal_source_view_authority(binding, support):
    require(type(binding) is dict and set(binding) == FORMAL_VIEW_FIELDS
            and binding['schema'] == FORMAL_VIEW_SCHEMA
            and binding['state'] == 'REVIEWED_FORMAL_QUALIFICATION_SOURCE_ONLY'
            and binding['purpose'] == 'fixed-nineteen-stage-public-qualification',
            'SOURCE_VIEW_FORMAL_SCHEMA')
    sources = binding['source_sha256']
    source_census(sources, binding['source_count'])
    canonical = (json.dumps(sources, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    require(type(binding['source_map_sha256']) is str
            and re.fullmatch('[0-9a-f]{64}', binding['source_map_sha256']) is not None
            and hashlib.sha256(canonical).hexdigest() == binding['source_map_sha256'],
            'SOURCE_VIEW_FORMAL_MAP_PIN')
    issuer = binding['issuer']
    require(type(issuer) is dict and set(issuer) == {'path', 'sha256'}
            and type(issuer['path']) is str and type(issuer['sha256']) is str
            and re.fullmatch('[0-9a-f]{64}', issuer['sha256']) is not None
            and Path(issuer['path']).is_relative_to(support), 'SOURCE_VIEW_FORMAL_ISSUER_REF')
    review = source_view_json(source_view_file(Path(issuer['path']), 4 * 1024**2, issuer['sha256']))
    # Same current-source review contract used by the qualification route. The
    # issuer's two review statements must bind this exact current identity;
    # they do not assert that formal qualification or native execution passed.
    require(type(review) is dict and review.get('schema') == 'cec-current-source-review-v1'
            and review.get('scope') == 'SOURCE_QUALIFICATION_ONLY'
            and review.get('source_commit') == binding['source_commit']
            and review.get('source_tree') == binding['source_tree']
            and review.get('source_map_sha256') == binding['source_map_sha256']
            and all(type(review.get(key)) is str and review[key].startswith('PASS:')
                    for key in ('review_result', 'primary_review')),
            'SOURCE_VIEW_FORMAL_ISSUER_JOIN')
    view = binding['operational_source_view']
    require(type(view) is dict and 'system_tool_origins' in view,
            'SOURCE_VIEW_FORMAL_TOOL_PROOF_REQUIRED')


def validate_recovery_source_view_authority(binding, support):
    """Deliver an already approved recovery action; never promote a formal issuer."""
    require(type(binding) is dict and set(binding) == FORMAL_VIEW_FIELDS
            and binding['schema'] == RECOVERY_VIEW_SCHEMA
            and binding['state'] == 'REVIEWED_A4_SUCCESSOR_RECOVERY_SOURCE_DELIVERY'
            and binding['purpose'] == 'NET_TESTS_RECOVERY', 'RECOVERY_SOURCE_VIEW_SCHEMA')
    validate_approved_source_delivery(binding, support, 'APPROVED_BUILD_FOR_A4_SUCCESSOR_RECOVERY')


def validate_readiness_source_view_authority(binding, support):
    """Only the existing W05/W06/W09 bounded readiness approvals are admitted."""
    require(type(binding) is dict and set(binding) == FORMAL_VIEW_FIELDS
            and binding['schema'] == READINESS_VIEW_SCHEMA
            and binding['state'] == 'REVIEWED_W05_W06_W09_READINESS_SOURCE_DELIVERY'
            and type(binding['purpose']) is str and binding['purpose'] in READINESS_VIEW_STATES,
            'READINESS_SOURCE_VIEW_SCHEMA')
    validate_approved_source_delivery(binding, support, READINESS_VIEW_STATES[binding['purpose']])


def validate_n02_source_view_authority(binding, support):
    """The existing cumulative N02 cap is metadata; no new execution grant."""
    require(type(binding) is dict and set(binding) == FORMAL_VIEW_FIELDS
            and binding['schema'] == N02_VIEW_SCHEMA
            and binding['state'] == 'REVIEWED_N02_READINESS_SOURCE_DELIVERY'
            and binding['purpose'] == 'N02', 'N02_SOURCE_VIEW_SCHEMA')
    validate_approved_source_delivery(binding, support, 'APPROVED_BUILD_FOR_N02_SUCCESSOR_READINESS')


def validate_approved_source_delivery(binding, support, approved_state):
    """Shared exact artifact joins; callers select closed existing approval states."""
    sources = binding['source_sha256']
    canonical = (json.dumps(sources, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    source_census(sources, binding['source_count'])
    require(hashlib.sha256(canonical).hexdigest() == binding['source_map_sha256'],
            'RECOVERY_SOURCE_VIEW_MAP')
    def document(ref):
        require(type(ref) is dict and set(ref) in ({'path', 'sha256'}, {'path', 'sha256', 'bytes'})
                and type(ref['path']) is str and Path(ref['path']).is_relative_to(support)
                and type(ref['sha256']) is str and re.fullmatch('[0-9a-f]{64}', ref['sha256']),
                'RECOVERY_SOURCE_VIEW_REFERENCE')
        raw = source_view_file(Path(ref['path']), 4 * 1024**2, ref['sha256'])
        require('bytes' not in ref or type(ref['bytes']) is int and ref['bytes'] == len(raw),
                'RECOVERY_SOURCE_VIEW_REFERENCE_SIZE')
        return source_view_json(raw)
    adoption = document(binding['issuer'])
    require(adoption.get('state') == approved_state,
            'RECOVERY_SOURCE_VIEW_ADOPTION_PURPOSE')
    route = document(adoption['route'])
    require(Path(adoption['independent_artifact_review']['path']).parent
            == Path(binding['issuer']['path']).parent, 'RECOVERY_SOURCE_VIEW_REVIEW_PATH')
    review = document(adoption['independent_artifact_review'])
    checkout = Path(binding['operational_source_view']['source_checkout'])
    def module(relative, name):
        raw = source_view_file(checkout / relative, 512 * 1024, sources[relative])
        value = types.ModuleType(name)
        value.__file__ = str(checkout / relative)
        exec(compile(raw, value.__file__, 'exec'), value.__dict__)
        return value
    producer_relative = 'scripts/qualification/native-validation/build.py'
    publisher_relative = 'scripts/qualification/native-validation/publish.py'
    producer = adoption['producer']
    require(type(producer) is dict and set(producer) == {'path', 'sha256', 'bytes'}
            and type(producer['bytes']) is int and producer['bytes'] > 0
            and producer['path'] == str(CANONICAL_REPO / producer_relative)
            and producer['sha256'] == sources[producer_relative], 'RECOVERY_SOURCE_VIEW_PRODUCER')
    producer_raw = source_view_file(checkout / producer_relative, 512 * 1024, producer['sha256'])
    require(len(producer_raw) == producer['bytes'], 'RECOVERY_SOURCE_VIEW_PRODUCER_SIZE')
    publisher = module(publisher_relative, 'cec_recovery_view_publisher')
    publisher.B = module(producer_relative, 'cec_recovery_view_build')
    try:
        publisher.validate_adoption_scope(adoption, route, adoption['route'], producer)
        publisher.validate_independent_review(review, adoption, route, adoption['route'], producer)
    except publisher.Refused:
        require(False, 'RECOVERY_SOURCE_VIEW_ARTIFACT_REVIEW')
    delivery = {key: binding[key] for key in ('source_map_sha256',
                 'operational_source_archive', 'operational_source_view')}
    require(adoption.get('source_delivery') == review.get('source_delivery') == delivery,
            'RECOVERY_SOURCE_VIEW_REVIEW_DELIVERY')
    require(adoption['source_commit'] == binding['source_commit']
            and adoption['source_tree'] == binding['source_tree']
            and route['operational_source_sha256'] == sources
            and 'system_tool_origins' in binding['operational_source_view'],
            'RECOVERY_SOURCE_VIEW_SOURCE_JOIN')


def validate_source_view(reference, expected, *, inside=False):
    """A closed source-only view; state stays at its original canonical inode."""
    state = CANONICAL_REPO / '.local'
    require(ROOT == CANONICAL_REPO, 'SOURCE_VIEW_WRAPPER_LOCATION')
    support = CANONICAL_REPO.parent / 'cec-support' / 'evidence'
    require(type(reference) in (str, Path) or isinstance(reference, Path), 'SOURCE_VIEW_BINDING_PATH')
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected) is not None,
            'SOURCE_VIEW_BINDING_PIN')
    reference = Path(reference)
    require(reference.is_relative_to(state) or reference.is_relative_to(support),
            'SOURCE_VIEW_BINDING_SCOPE')
    binding = source_view_json(source_view_file(reference, 4 * 1024**2, expected))
    privacy = type(binding) is dict and binding.get('schema') == PRIVACY_VIEW_SCHEMA
    recovery = type(binding) is dict and binding.get('schema') == RECOVERY_VIEW_SCHEMA
    readiness = type(binding) is dict and binding.get('schema') == READINESS_VIEW_SCHEMA
    n02 = type(binding) is dict and binding.get('schema') == N02_VIEW_SCHEMA
    if privacy:
        require(set(binding) == FORMAL_VIEW_FIELDS
                and binding['state'] == 'REVIEWED_A4_PRIVACY_MEMO_SOURCE_DELIVERY'
                and binding['purpose'] == 'A4_PRIVACY_MEMO', 'PRIVACY_SOURCE_VIEW_SCHEMA')
    elif n02:
        require(set(binding) == FORMAL_VIEW_FIELDS
                and binding['state'] == 'REVIEWED_N02_READINESS_SOURCE_DELIVERY'
                and binding['purpose'] == 'N02', 'N02_SOURCE_VIEW_SCHEMA')
    elif readiness:
        require(set(binding) == FORMAL_VIEW_FIELDS
                and binding['state'] == 'REVIEWED_W05_W06_W09_READINESS_SOURCE_DELIVERY'
                and type(binding['purpose']) is str and binding['purpose'] in READINESS_VIEW_STATES,
                'READINESS_SOURCE_VIEW_SCHEMA')
    elif recovery:
        require(set(binding) == FORMAL_VIEW_FIELDS
                and binding['state'] == 'REVIEWED_A4_SUCCESSOR_RECOVERY_SOURCE_DELIVERY'
                and binding['purpose'] == 'NET_TESTS_RECOVERY', 'RECOVERY_SOURCE_VIEW_SCHEMA')
    elif type(binding) is dict and binding.get('schema') == FORMAL_VIEW_SCHEMA:
        validate_formal_source_view_authority(binding, support)
    else:
        require(type(binding) is dict and set(binding) == OWNER_BINDING_FIELDS
                and binding['schema'] == OWNER_BINDING_V2
                and binding['state'] == 'REVIEWED_OPERATIONAL_MEASUREMENT_ONLY'
                and binding['requirements_promoted'] == [], 'SOURCE_VIEW_BINDING_SCHEMA')
    view = binding['operational_source_view']
    require(type(view) is dict and set(view) == {'canonical_repo', 'state_directory',
            'source_checkout', 'source_checkout_identity', 'state_directory_identity'} |
            ({'system_tool_origins'} if 'system_tool_origins' in view else set()),
            'SOURCE_VIEW_FIELDS')
    if 'system_tool_origins' in view:
        validate_system_tool_origins(view['system_tool_origins'], inside=inside)
    require(view['canonical_repo'] == str(CANONICAL_REPO)
            and view['state_directory'] == str(state), 'SOURCE_VIEW_FIXED_PATHS')
    require(type(view['source_checkout']) is str, 'SOURCE_VIEW_CHECKOUT_PATH')
    checkout = Path(view['source_checkout'])
    owner_root = state / 'a4-a5-successor-20260930'
    require(checkout.is_absolute() and checkout.resolve(strict=True) == checkout
            and checkout.is_relative_to(owner_root) and checkout != owner_root,
            'SOURCE_VIEW_CHECKOUT_SCOPE')
    for directory, pin in ((checkout, view['source_checkout_identity']),
                           (state, view['state_directory_identity'])):
        info = directory.stat()
        require(type(pin) is dict and set(pin) == {'device', 'inode'}
                and all(type(pin[k]) is int and pin[k] >= 0 for k in pin)
                and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and info.st_mode & 0o077 == 0
                and (info.st_dev, info.st_ino) == (pin['device'], pin['inode']),
                'SOURCE_VIEW_DIRECTORY_IDENTITY')
    require(checkout.stat().st_mode & 0o222 == 0
            and (checkout / '.git').is_dir() and not (checkout / '.git').is_symlink()
            and (checkout / '.local').is_dir() and not (checkout / '.local').is_symlink(),
            'SOURCE_VIEW_STANDALONE_CHECKOUT')
    require(not (checkout / '.git/commondir').exists()
            and not (checkout / '.git/objects/info/alternates').exists(),
            'SOURCE_VIEW_NO_SHARED_GIT')
    if not inside:
        require(not any((checkout / '.local').iterdir()), 'SOURCE_VIEW_EMPTY_STATE_MOUNTPOINT')
    if inside:
        require((CANONICAL_REPO.stat().st_dev, CANONICAL_REPO.stat().st_ino)
                == (checkout.stat().st_dev, checkout.stat().st_ino),
                'SOURCE_VIEW_CANONICAL_INODE')
    require(type(binding['source_commit']) is str and type(binding['source_tree']) is str
            and re.fullmatch('[0-9a-f]{40}', binding['source_commit']) is not None
            and re.fullmatch('[0-9a-f]{40}', binding['source_tree']) is not None,
            'SOURCE_VIEW_COMMIT_SHAPE')
    sources = binding['source_sha256']
    count = source_view_census(binding)
    total = 0
    for name, pin in sources.items():
        require(type(name) is str and not name.startswith(('/', '.local/', '.git/'))
                and all(part not in ('', '.', '..') for part in name.split('/')),
                'SOURCE_VIEW_SOURCE_NAME')
        require(type(pin) is str and re.fullmatch('[0-9a-f]{64}', pin) is not None,
                'SOURCE_VIEW_SOURCE_PIN')
        source = checkout / name
        # Preserve Git's executable bit while removing all write/other access.
        require(source.stat().st_mode & 0o777 in (0o400, 0o500), 'SOURCE_VIEW_IMMUTABLE_SOURCE')
        parent = source.parent
        while parent != checkout:
            info = parent.stat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                    and info.st_mode & 0o777 == 0o500, 'SOURCE_VIEW_IMMUTABLE_PARENT')
            parent = parent.parent
        total += len(source_view_file(source, 8 * 1024**2, pin))
        require(total <= 64 * 1024**2, 'SOURCE_VIEW_TOTAL_BOUND')
    git_env = {'PATH': os.defpath, 'LANG': 'C.UTF-8', 'GIT_OPTIONAL_LOCKS': '0'}
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=checkout,
                                       env=git_env, timeout=15)
    require(git('rev-parse', 'HEAD').decode().strip() == binding['source_commit']
            and git('rev-parse', 'HEAD^{tree}').decode().strip() == binding['source_tree'],
            'SOURCE_VIEW_COMMIT_TREE')
    common = Path(git('rev-parse', '--git-common-dir').decode().strip())
    common = common if common.is_absolute() else checkout / common
    require(common.resolve(strict=True) == checkout / '.git', 'SOURCE_VIEW_STANDALONE_GIT')
    names = git('ls-files', '-z').decode().rstrip('\0').split('\0')
    tracked_source_census(names, sources, count)
    require(not git('diff', '--name-only', 'HEAD', '--').strip(),
            'SOURCE_VIEW_CLEAN_TRACKED_SOURCE')
    archive = binding['operational_source_archive']
    require(type(archive) is dict and set(archive) in ({'path', 'sha256'},
            {'path', 'sha256', 'bytes'})
            and type(archive['path']) is str and type(archive['sha256']) is str
            and re.fullmatch('[0-9a-f]{64}', archive['sha256']) is not None
            and ('bytes' not in archive or type(archive['bytes']) is int)
            and Path(archive['path']).is_relative_to(state),
            'SOURCE_VIEW_ARCHIVE_SCOPE')
    raw_archive = source_view_file(Path(archive['path']), 64 * 1024**2, archive['sha256'])
    require(('bytes' not in archive or archive['bytes'] == len(raw_archive))
            and hashlib.sha256(git('archive', '--format=tar', binding['source_commit'])).hexdigest()
                == archive['sha256'], 'SOURCE_VIEW_COMMITTED_ARCHIVE')
    require(hashlib.sha256(source_view_file(Path(__file__).resolve(), 512 * 1024)).hexdigest()
            == sources['scripts/cec-ram-only.py'], 'SOURCE_VIEW_WRAPPER_SELF_PIN')
    if privacy:
        validate_approved_source_delivery(binding, support, 'APPROVED_BUILD_FOR_A4_PRIVACY_MEMO_NATIVE')
    elif recovery:
        validate_recovery_source_view_authority(binding, support)
    elif readiness:
        validate_readiness_source_view_authority(binding, support)
    elif n02:
        validate_n02_source_view_authority(binding, support)
    return binding


def source_view_properties(binding):
    view = binding['operational_source_view']
    return ['--property=PrivateUsers=yes', '--property=PrivateMounts=yes',
            '--property=BindReadOnlyPaths=' + view['source_checkout'] + ':' + view['canonical_repo'],
            '--property=BindPaths=' + view['state_directory'] + ':' + view['state_directory']]


def require(ok, code):
    if not ok:
        raise ValueError(code)


def zero_swap_snapshot(cgroup=None, *, cgroups=Path('/sys/fs/cgroup')):
    if cgroup is None:
        raw = Path('/proc/self/cgroup').read_text().strip()
        require(raw.startswith('0::/') and '\n' not in raw, 'UNIFIED_CGROUP_REQUIRED')
        cgroup = raw[3:]
    require(cgroup.startswith('/') and '..' not in Path(cgroup).parts,
            'CGROUP_PATH_INVALID')
    base = (cgroups / cgroup.lstrip('/')).resolve(strict=True)
    require(base.is_relative_to(cgroups.resolve(strict=True)), 'CGROUP_PATH_INVALID')
    maximum = (base / 'memory.swap.max').read_text().strip()
    current = (base / 'memory.swap.current').read_text().strip()
    require(maximum == '0', 'CEC_SWAP_MUST_BE_DISABLED')
    require(current == '0', 'CEC_SWAP_USAGE_MUST_BE_ZERO')
    events = {}
    for line in (base / 'memory.swap.events').read_text().splitlines():
        key, number = line.split()
        require(key in ('high', 'max', 'fail') and key not in events
                and re.fullmatch(r'0|[1-9][0-9]{0,19}', number), 'SWAP_EVENTS_ENCODING')
        events[key] = int(number)
        require(events[key] <= (1 << 64) - 1, 'SWAP_EVENTS_RANGE')
    require(set(events) == {'high', 'max', 'fail'}, 'SWAP_EVENTS_FIELDS')
    peak_path = base / 'memory.swap.peak'
    peak = peak_path.read_text().strip() if peak_path.exists() else None
    require(peak is None or peak == '0', 'CEC_SWAP_PEAK_MUST_BE_ZERO')
    return {'max_bytes': 0, 'current_bytes': 0,
        'peak_bytes': None if peak is None else 0, 'events': events}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--label', required=True)
    parser.add_argument('--timeout', type=int, required=True)
    parser.add_argument('--memory-gib', type=int, default=32)
    parser.add_argument('--cpus', default='2-3')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--source-view-binding', type=Path)
    parser.add_argument('--source-view-binding-sha256')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require((args.source_view_binding is None) == (args.source_view_binding_sha256 is None),
            'SOURCE_VIEW_REFERENCE_PAIR')
    binding = (validate_source_view(args.source_view_binding, args.source_view_binding_sha256,
                                   inside=args.inside)
               if args.source_view_binding is not None else None)
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', args.label) is not None, 'CEC_UNIT_LABEL')
    require(command and 1 <= args.timeout <= 7200 and 1 <= args.memory_gib <= 64,
            'CEC_COMMAND_BOUNDS')
    require(re.fullmatch(r'[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*', args.cpus),
            'CEC_CPU_ENCODING')
    cpus = set()
    for part in args.cpus.split(','):
        ends = [int(item) for item in part.split('-')]
        require(len(ends) == 1 or ends[0] <= ends[1], 'CEC_CPU_RANGE')
        require(max(ends) < 4096, 'CEC_CPU_RANGE')
        cpus.update(range(ends[0], ends[-1] + 1))
    require(0 < len(cpus) <= 12 and cpus <= os.sched_getaffinity(0), 'CEC_CPU_BUDGET')
    memory = args.memory_gib * 1024**3
    physical = os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE')
    require(memory <= physical - 16 * 1024**3, 'CEC_HOST_RAM_HEADROOM')
    meminfo = Path('/proc/meminfo').read_text()
    require(len(meminfo) <= 16384, 'CEC_MEMINFO_BOUND')
    available = re.findall(r'^MemAvailable:\s+([0-9]+) kB$', meminfo, re.MULTILINE)
    require(len(available) == 1 and memory + 16 * 1024**3 <= int(available[0]) * 1024,
            'CEC_AVAILABLE_RAM_HEADROOM')
    if args.inside:
        group = Path('/proc/self/cgroup').read_text().strip()
        require(group.endswith('/cec-ram-' + args.label + '.service'), 'CEC_RAM_UNIT_IDENTITY')
        before = zero_swap_snapshot()
        base = Path('/sys/fs/cgroup') / group[3:].lstrip('/')
        require((base / 'memory.max').read_text().strip() == str(memory), 'CEC_RAM_LIMIT')
        require(os.sched_getaffinity(0) == cpus, 'CEC_CPU_AFFINITY')
        os.umask(0o077)
        print(json.dumps({'schema': 'cec-zero-swap-command-v1', 'stage': 'before',
            'unit': 'cec-ram-' + args.label + '.service', 'memory_max_bytes': memory,
            'cpus': sorted(cpus), 'swap': before}), flush=True)
        result = subprocess.run(command, cwd=ROOT, check=False)
        after = zero_swap_snapshot()
        print(json.dumps({'schema': 'cec-zero-swap-command-v1', 'stage': 'after',
            'exit_code': result.returncode, 'swap': after}), flush=True)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    require(not os.environ.get('INVOCATION_ID'), 'DO_NOT_NEST_CEC_SERVICE')
    resolved = shutil.which(command[0])
    require(resolved is not None, 'CEC_EXECUTABLE_NOT_FOUND')
    command[0] = resolved
    label = args.label + '-' + uuid.uuid4().hex[:8]
    require(len(label) <= 48, 'CEC_UNIT_LABEL_LENGTH')
    argv = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '--quiet',
        '--unit=cec-ram-' + label + '.service', '--working-directory=' + str(ROOT),
        '--property=MemoryAccounting=yes', '--property=MemoryMax=' + str(memory),
        '--property=MemorySwapMax=0', '--property=TasksMax=256',
        '--property=CPUQuota=' + str(len(cpus) * 100) + '%',
        '--property=CPUAffinity=' + ' '.join(str(cpu) for cpu in sorted(cpus)),
        '--property=RuntimeMaxSec=' + str(args.timeout), '--property=TimeoutStopSec=10',
        '--property=KillMode=control-group']
    argv.extend('--setenv=' + name for name in ENVIRONMENT if name in os.environ)
    if binding is not None:
        argv += source_view_properties(binding)
    source_view_argv = (['--source-view-binding', str(args.source_view_binding),
                        '--source-view-binding-sha256', args.source_view_binding_sha256]
                       if binding is not None else [])
    argv += [sys.executable, '-B', str(Path(__file__).resolve()), '--inside', '--label', label,
        '--timeout', str(args.timeout), '--memory-gib', str(args.memory_gib),
        '--cpus', args.cpus, *source_view_argv, '--', *command]
    return subprocess.run(argv, cwd=ROOT, check=False).returncode


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, IndexError, TypeError, KeyError, RecursionError,
            subprocess.SubprocessError):
        print('CEC_RAM_ONLY_GUARD_FAILED', file=sys.stderr)
        raise SystemExit(1)
