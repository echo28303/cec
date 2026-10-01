#!/usr/bin/env python3
"""Hash-pinned, create-only preparation; never initializes or launches a network.

The caller authenticates the plan and reviewed freeze producer. Exit0 means only
PREPARED_NATIVE_NOT_RUN. A failed placement is retained and must not be reused.
No key/DB paths or arbitrary commands/endpoints are accepted in the plan.
"""
from __future__ import annotations
import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tomllib
import types

ROOT = Path(__file__).resolve().parents[1]
_PROJECT_PARENTS = [parent for parent in (ROOT.parent, ROOT.parents[1])
                    if (parent / 'CEC-v0-Specification-Pack').is_dir()
                    and (parent / 'cec-support').is_dir()
                    and (parent / 'IMPLEMENTATION_PROMPT.md').is_file()]
if len(_PROJECT_PARENTS) != 1:
    raise ValueError('CEC_PROJECT_PARENT')
SUPPORT = _PROJECT_PARENTS[0] / 'cec-support'
TOOLS = {
    'python': ('/usr/bin/python3.12', 'e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f'),
    'unshare': ('/usr/bin/unshare', 'a23c8863860669003dc4660039fe642f5795c8c2195898ebc5d01afa1ac3d11c'),
    'ip': ('/usr/bin/ip', 'ea200fcc3a7bf723a8e0e2a21ceb3805324812fef36f6ba0552362a9a9e65f92'),
    'ethtool': ('/usr/sbin/ethtool', '745d414944b7e40a8d6fc611c595786ab1f6b09be3b5d31e8f2f0ad9bf2ac568'),
    'time': ('/usr/bin/time', '3b11dec50514a8473e9f6efa7a34d584d0657538c09988f61b72d38ad4991a10'),
}
LIMITS = {'live_pairs_per_forwarder': 64, 'pending_bytes_per_direction': 65536,
          'accept_attempts_per_forwarder': 4096, 'forwarded_bytes_per_forwarder': 1024**3}
LOCAL = {'checkpoint_interval_ms': 15000, 'proof_workers': 2, 'verification_workers': 1,
         'node_proof_threads': 1, 'collector_workers': 1, 'max_pending': 4,
         'max_per_peer': 4, 'request_timeout_ms': 2000, 'engine_workers': 1}
W08_LOCAL = {**LOCAL, 'collector_workers': 3}
ZERO = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
        'events': {'high': 0, 'max': 0, 'fail': 0}}
REFS = {'initializer', 'initializer_plan', 'freeze_command', 'freeze_producer',
        'build_freeze', 'driver_freeze', 'network_freeze', 'workload'}
POSITIVE_PLAN_SCHEMA = 'cec-namespace-benchmark-positive-preparation-plan-v1'
POSITIVE_EXECUTION = 'n02-positive'
POSITIVE_REFS = REFS | {'n02_helper_sidecar', 'n02_proof_sidecar'}
W08_PLAN_SCHEMA = 'cec-namespace-w08-preparation-plan-v1'
W08_REFS = REFS | {'w08_node_build'}
VALIDATION_PLAN_SCHEMA = 'cec-namespace-native-validation-preparation-plan-v1'
VALIDATION_W08_PLAN_SCHEMA = 'cec-namespace-native-validation-w08-preparation-plan-v1'
READINESS_PLAN_SCHEMA = 'cec-namespace-w05-readiness-preparation-plan-v1'
READINESS_STATE = 'APPROVED_BUILD_FOR_W05_SUCCESSOR_READINESS'
READINESS_SCOPE = {'workload_id': 'W05', 'workload_schema': 'cec-w05-readiness-workload-v1',
    'modes': ['bft-control', 'cec'], 'kind': 'consensus_only',
    'maximum_initializations': 4, 'performance_population': False}
W09_PLAN_SCHEMA = 'cec-namespace-w09-readiness-preparation-plan-v1'
W09_REFS = REFS | {'w09_authority'}
W09_READINESS_STATE = 'APPROVED_BUILD_FOR_W09_SUCCESSOR_READINESS'
W09_READINESS_SCOPE = {'workload_id':'W09', 'workload_schema':'cec-a5-w09-readiness-workload-v1',
    'modes':['bft-control','cec'], 'kind':'real_wallet',
    'maximum_initializations':4, 'performance_population':False}
A5_MEASURED_PLAN_SCHEMA = 'cec-namespace-a5-measured-preparation-plan-v1'
A5_CASES = {'W01', 'W02', 'W03-W04', 'W05', 'W06', 'W07', 'W08', 'W09'}
A5_MEASURED_STATE = 'APPROVED_BUILD_FOR_A5_MEASURED_SUCCESSOR'
A5_MEASURED_SCOPE = {
    'workloads': ['W01', 'W02', 'W03-W04', 'W05', 'W06', 'W07', 'W08', 'W09'],
    'modes': ['bft-control', 'cec'],
    'kinds': ['real_wallet', 'consensus_only'],
    'real_wallet_only': ['W02', 'W03-W04'],
    'maximum_initializations': 56, 'microbench_runs': 4,
    'performance_population': True, 'execution_requires_new_goal': True}
W06_PLAN_SCHEMA = 'cec-namespace-w06-readiness-preparation-plan-v1'
W06_REFS = REFS | {'w06_authority'}
W06_READINESS_STATE = 'APPROVED_BUILD_FOR_W06_SUCCESSOR_READINESS'
W06_READINESS_SCOPE = {'workload_id': 'W06',
    'workload_schema': 'cec-a5-w06-readiness-workload-v2',
    'purpose': 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
    'modes': ['bft-control', 'cec'], 'kind': 'consensus_only',
    'maximum_initializations': 4, 'performance_population': False}
PRIVACY_PLAN_SCHEMA = 'cec-namespace-a4-privacy-memo-preparation-plan-v1'
PRIVACY_REFS = REFS | {'privacy_authority','privacy_declaration','privacy_source_delivery'}
PRIVACY_STATE = 'APPROVED_BUILD_FOR_A4_PRIVACY_MEMO_NATIVE'
PRIVACY_SCOPE = {'workload_id':'A4_PRIVACY_MEMO','declaration_schema':'cec-a4-privacy-memo-native-v1','modes':['cec'],'kind':'real_wallet','maximum_initializations':1,'actual_payments':1,'case':'a4-privacy-memo-01','performance_population':False,'test_images':[{'role':'privacy_wallet_lib_test','source':'crates/cec-wallet/src/private_output_tests.rs'}]}
PRIVACY_CONTROLLER = 'crates/cec-lab/tests/a4_successor_privacy_native.py'
PRIVACY_HELPER_ROLE = 'privacy_wallet_lib_test'

RECOVERY_PLAN_SCHEMA = 'cec-namespace-a4-recovery-preparation-plan-v1'
RECOVERY_REFS = REFS | {'recovery_authority', 'recovery_declaration'}
RECOVERY_STATE = 'APPROVED_BUILD_FOR_A4_SUCCESSOR_RECOVERY'
RECOVERY_SCOPE = {'workload_id': 'NET_TESTS_RECOVERY',
    'declaration_schema': 'cec-a4-successor-recovery-native-v1',
    'modes': ['cec'], 'kind': 'real_wallet', 'maximum_initializations': 4,
    'performance_population': False,
    'test_images': [{'role': 'a4_successor_wallet_recovery',
        'source': 'crates/cec-lab/examples/a4_successor_wallet_recovery.rs'}]}
N02_READINESS_STATE = 'APPROVED_BUILD_FOR_N02_SUCCESSOR_READINESS'
N02_READINESS_SCOPE = {'workload_id': 'N02',
    'workload_schema': 'cec-ironwood-n02-positive-namespace-benchmark-v1',
    'modes': ['cec'], 'kind': 'real_wallet', 'maximum_initializations': 6,
    'performance_population': False,
    'test_images': [
        {'role': 'n02_test_only_malformed_pressure',
         'source': 'crates/cec-node/examples/n02_malformed_pressure.rs',
         'sidecar_schema': 'cec-n02-helper-runtime-image-v1'},
        {'role': 'n02_test_only_invalid_proof_generator',
         'source': 'crates/cec-crypto/examples/a4_malformed_proof.rs',
         'sidecar_schema': 'cec-a4-malformed-proof-runtime-image-v1'}]}
VALIDATION_REFS = {'freeze_route', 'freeze_adoption', 'guard_candidate'}
VALIDATION_PUBLISHER = 'scripts/qualification/native-validation/publish.py'
POSITIVE_BENCHMARK_SCHEMA = 'cec-ironwood-n02-positive-namespace-benchmark-v1'
POSITIVE_AUTHORITY_SCHEMA = 'cec-ironwood-n02-positive-source-authority-v1'
POSITIVE_CONFIG_SCHEMA = 'cec-ironwood-n02-positive-config-v1'
POSITIVE_HELPER_SCHEMA = 'cec-n02-helper-runtime-image-v1'
POSITIVE_HELPER_ROLE = 'n02_test_only_malformed_pressure'
POSITIVE_PROOF_SCHEMA = 'cec-a4-malformed-proof-runtime-image-v1'
POSITIVE_PROOF_ROLE = 'n02_test_only_invalid_proof_generator'
POSITIVE_SOURCE_COUNT = 27
# Qualified supplemental ELF images are fixed, local inputs.  The per-image
# limit admits the current 83,468,200-byte helper and 55,967,592-byte proof
# generator while retaining a finite bound.  The aggregate also covers their
# sidecars, compile receipts, freezes, and the remaining authenticated inputs.
POSITIVE_SUPPLEMENTAL_IMAGE_MAX = 128 * 1024**2
READ_INPUT_TOTAL_MAX = 128 * 1024**2
POSITIVE_READ_INPUT_TOTAL_MAX = 384 * 1024**2
# Recovery copies one authenticated helper bounded at 512 MiB in addition to
# the existing 128 MiB ceiling for all metadata, receipts, tools, and freezes.
RECOVERY_READ_INPUT_TOTAL_MAX = 640 * 1024**2
RECOVERY_CONTROLLER = 'crates/cec-lab/tests/a4_successor_recovery_native.py'
RECOVERY_HELPER_ROLE = 'a4_successor_wallet_recovery'
W06_CONTROLLER = 'crates/cec-lab/tests/a5_malformed_native.py'


class Refused(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fields(v, keys):
    need(type(v) is dict and set(v) == set(keys), 'FIELDS')


def digest(s):
    need(type(s) is str and re.fullmatch('[a-f0-9]{64}', s), 'DIGEST')
    return s


def parsed(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, 'DUPLICATE_JSON')
            out[key] = value
        return out
    def invalid(_):
        raise Refused('JSON_NUMBER')
    def finite(text):
        value = float(text)
        need(math.isfinite(value), 'JSON_NUMBER')
        return value
    return json.loads(raw, object_pairs_hook=pairs, parse_float=finite, parse_constant=invalid)


def encoded(v):
    return (json.dumps(v, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def path(value):
    need(type(value) is str and value.isascii() and 1 < len(value) <= 4096
         and value.startswith('/') and len(value.split('/')) <= 64
         and all(p not in ('', '.', '..') for p in value.split('/')[1:]), 'PATH')
    return Path(value)


def under(value, root, direct=False):
    p = path(value)
    need(p.parent == root if direct else p != root and p.is_relative_to(root), 'PATH_SCOPE')
    return p


def open_path(p, directory=False):
    p = path(str(p))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for i, name in enumerate(p.parts[1:]):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            if directory or i != len(p.parts) - 2:
                flags |= os.O_DIRECTORY
            nxt = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def identity(m):
    return (m.st_dev, m.st_ino, m.st_mode, m.st_uid, m.st_nlink, m.st_size,
            m.st_mtime_ns, m.st_ctime_ns)


ARTIFACT_HELPER_SHA256 = 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e'
CANONICAL_ARTIFACT_STORE = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store')


class Reads:
    """Hold public inputs; recheck exact bytes and named inode before publication."""
    def __init__(self):
        self.rows = []
        self.image_rows = []
        self.artifacts = None
        self.system_tool_validator = None
        self.total = 0
        self.maximum_total = READ_INPUT_TOTAL_MAX

    def allow_positive_inputs(self):
        need(self.total <= self.maximum_total == READ_INPUT_TOTAL_MAX,
             'TOTAL_INPUT_BOUND')
        self.maximum_total = POSITIVE_READ_INPUT_TOTAL_MAX

    def allow_recovery_inputs(self):
        need(self.total <= self.maximum_total == READ_INPUT_TOTAL_MAX,
             'TOTAL_INPUT_BOUND')
        self.maximum_total = RECOVERY_READ_INPUT_TOTAL_MAX

    def read(self, p, maximum=4*1024**2, wanted=None, private=False, system_tool=False):
        fd = open_path(p)
        try:
            m = os.fstat(fd)
            # Some installed system tools have a root-owned hard-link alias.
            # Only the exact named, pinned tool source may have that shape;
            # retained run files and copies always remain single-link files.
            mapped_root = (system_tool and not private
                           and self.system_tool_validator is not None
                           and self.system_tool_validator(p, wanted, m))
            root_alias = (mapped_root and m.st_nlink == 2) or (system_tool and not private and m.st_uid == 0
                          and not m.st_mode & 0o022 and m.st_nlink == 2
                          and any(p == Path(origin) and wanted == pin for origin, pin in TOOLS.values()))
            need(stat.S_ISREG(m.st_mode) and (m.st_uid in (0, os.getuid()) or mapped_root) and (m.st_nlink == 1 or root_alias)
                 and (not private or m.st_uid == os.getuid() and not m.st_mode & 0o077)
                 and 0 < m.st_size <= maximum, 'FILE_IDENTITY_BOUND')
            chunks = []
            read_bytes = 0
            while read_bytes <= maximum:
                b = os.read(fd, min(65536, maximum + 1-read_bytes))
                if not b:
                    break
                chunks.append(b)
                read_bytes += len(b)
            raw = b''.join(chunks)
            need(len(raw) == m.st_size and identity(m) == identity(os.fstat(fd)), 'FILE_CHANGED')
            need(wanted is None or sha(raw) == digest(wanted), 'INPUT_PIN')
            self.total += len(raw)
            need(self.total <= self.maximum_total and len(self.rows) < 4096,
                 'TOTAL_INPUT_BOUND')
            self.rows.append((p, fd, identity(m), sha(raw)))
            return raw
        except BaseException:
            os.close(fd)
            raise

    def bind_artifacts(self, source_pin):
        need(source_pin == ARTIFACT_HELPER_SHA256, 'ARTIFACT_HELPER_SOURCE_PIN')
        source = ROOT / 'scripts/cec_artifacts.py'
        raw = self.read(source, 1024**2, digest(source_pin))
        module = types.ModuleType('cec_preparer_artifacts')
        module.__file__ = str(source)
        exec(compile(raw, str(source), 'exec'), module.__dict__)
        self.artifacts = module.Store(root=CANONICAL_ARTIFACT_STORE, create=False)

    def image_pin(self, fd, size, expected):
        os.lseek(fd, 0, os.SEEK_SET)
        hashed = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = os.read(fd, min(1024**2, remaining))
            need(bool(chunk), 'ARTIFACT_IMAGE_TRUNCATED')
            hashed.update(chunk)
            remaining -= len(chunk)
        need(hashed.hexdigest() == expected, 'ARTIFACT_IMAGE_PIN')
        os.lseek(fd, 0, os.SEEK_SET)

    def image(self, target, expected, size=None, *, maximum=2*1024**3, elf=False, hold=True):
        """Only exact read-only canonical objects can have multiple links."""
        need(self.artifacts is not None, 'ARTIFACT_STORE_UNBOUND')
        expected = digest(expected)
        fd = open_path(target)
        try:
            info = os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                 and stat.S_IMODE(info.st_mode) == 0o500 and 0 < info.st_size <= maximum
                 and (size is None or type(size) is int and size == info.st_size), 'ARTIFACT_IMAGE_METADATA')
            obj = self.artifacts.verify(expected, info.st_size)
            need(os.path.samestat(info, obj.stat(follow_symlinks=False))
                 and identity(info) == identity(os.fstat(fd)), 'ARTIFACT_IMAGE_BINDING')
            named = open_path(target)
            try:
                need(identity(info) == identity(os.fstat(named)), 'ARTIFACT_IMAGE_CHANGED')
            finally:
                os.close(named)
            self.image_pin(fd, info.st_size, expected)
            need(identity(info) == identity(os.fstat(fd)), 'ARTIFACT_IMAGE_CHANGED')
            need(not elf or os.read(fd, 4) == b'\x7fELF', 'ARTIFACT_IMAGE_ELF')
            if hold:
                self.image_rows.append((target, fd, identity(info), expected))
            else:
                os.close(fd)
        except BaseException:
            os.close(fd)
            raise

    def run_images(self, run, manifest, build, artifact_binding):
        """Verify the initializer's exact retained executable bundle."""
        binary_names = {'node':'cec-node', 'wallet':'cec-wallet', 'generator':'cec-lab',
            'engine':'cometbft', 'helper':'cec-engine-observer', 'engine_guard':'cec-engine-guard',
            'driver':'cec-lab-driver.py', 'scenario':'cec-scenarios.py', 'artifact_helper':'cec_artifacts.py'}
        need(set(manifest['binaries']) == set(binary_names), 'BINARY_ROLES')
        for role, name in binary_names.items():
            need(manifest['binaries'][role]['file'] == 'bin/'+name, 'BINARY_PATH')
        # The initializer retains a scenario image as well as the seven
        # measured network images. Bind it to the reviewed source, without
        # adding another executable role to the network-freeze schema.
        scenario_sha = digest(build['source_files']['scripts/cec-scenarios.py'])
        need(manifest['binaries']['scenario']['sha256'] == scenario_sha, 'SCENARIO_SOURCE_PIN')
        need(manifest['binaries']['artifact_helper']['sha256'] == ARTIFACT_HELPER_SHA256
             == build['source_files']['scripts/cec_artifacts.py'], 'ARTIFACT_HELPER_RUN_PIN')
        fields(artifact_binding, {'schema', 'store', 'build_id', 'roles'})
        need(artifact_binding['schema'] == 'cec-run-artifact-build-v1'
             and artifact_binding['store'] == str(CANONICAL_ARTIFACT_STORE)
             and set(artifact_binding['roles']) == set(binary_names), 'ARTIFACT_RUN_BINDING')
        selected_id, selected_build = self.artifacts.select(digest(artifact_binding['build_id']))
        need(selected_id == artifact_binding['build_id']
             and selected_build['roles'] == artifact_binding['roles'], 'ARTIFACT_BUILD_PIN')
        for role, name in binary_names.items():
            row = artifact_binding['roles'][role]
            fields(row, {'sha256', 'bytes'})
            need(row['sha256'] == manifest['binaries'][role]['sha256'], 'ARTIFACT_ROLE_PIN')
            self.image(run/'bin'/name, row['sha256'], row['bytes'])

    def recheck(self):
        for target, fd, original, expected in self.image_rows:
            named = open_path(target)
            try:
                need(identity(os.fstat(named)) == original == identity(os.fstat(fd)), 'ARTIFACT_IMAGE_CHANGED')
                self.image_pin(fd, original[5], expected)
                obj = self.artifacts.verify(expected, original[5])
                need(os.path.samestat(os.fstat(fd), obj.stat(follow_symlinks=False))
                     and identity(os.fstat(fd)) == original, 'ARTIFACT_IMAGE_CHANGED')
            finally:
                os.close(named)
        for p, fd, original, expected in self.rows:
            named = open_path(p)
            try:
                need(identity(os.fstat(named)) == original == identity(os.fstat(fd)), 'INPUT_CHANGED')
            finally:
                os.close(named)
            os.lseek(fd, 0, os.SEEK_SET)
            h = hashlib.sha256()
            for _ in range(original[5] // 65536 + 1):
                h.update(os.read(fd, 65536))
            need(h.hexdigest() == expected and identity(os.fstat(fd)) == original, 'INPUT_CHANGED')

    def close(self):
        for _, fd, _, _ in self.rows + self.image_rows:
            os.close(fd)


def zero_swap():
    group = Path('/proc/self/cgroup').read_text().strip()
    need(group.startswith('0::/') and '\n' not in group and 'cec-' in group, 'CEC_CGROUP')
    base = Path('/sys/fs/cgroup') / group[4:]
    need(all((base/k).read_text().strip() == '0' for k in
             ('memory.swap.max', 'memory.swap.current', 'memory.swap.peak')), 'ZERO_SWAP')



OWNER_MEASURED_PLAN_SCHEMA = 'cec-namespace-owner-measured-preparation-plan-v1'
OWNER_MEASUREMENT_CHANGED_PATHS = frozenset({
    'scripts/ironwood-concurrent-namespace.py', 'scripts/cec-namespace-benchmark-prepare.py',
    'crates/cec-lab/tests/a5_malformed_native.py', 'crates/cec-lab/tests/a5_conflict_native.py'})
OWNER_SOURCE_VIEW_CHANGED_PATHS = OWNER_MEASUREMENT_CHANGED_PATHS | frozenset({
    'scripts/cec-ram-only.py', 'scripts/cec-n02-positive-inputs.py',
    'crates/cec-lab/tests/ironwood_n02_native.py',
    'crates/cec-lab/tests/test_n02_positive_inputs.py',
    'crates/cec-lab/tests/test_positive_coordinator_integration.py',
    'scripts/cec-bench-concurrent.py', 'scripts/cec-concurrent-export.py',
    'crates/cec-lab/tests/ironwood_n02_positive_adapter.py'})
OWNER_BINDING_V2 = 'cec-owner-direct-measurement-operational-binding-v2'


def source_view_wrapper(binding, reference):
    """Load the wrapper helper from the selected census, never an unpinned import."""
    checkout = Path(binding['operational_source_view']['source_checkout'])
    selected = checkout / 'scripts/cec-ram-only.py'
    reader = Reads()
    try:
        raw = reader.read(selected, 512 * 1024,
                          digest(binding['source_sha256']['scripts/cec-ram-only.py']))
        reader.recheck()
    finally:
        reader.close()
    module = types.ModuleType('cec_owner_source_view_wrapper')
    # Source bytes come from the explicit selected checkout. Canonical filename
    # keeps helper self-pinning tied to the exact wrapper the service executes.
    module.__file__ = str(ROOT / 'scripts/cec-ram-only.py')
    exec(compile(raw, module.__file__, 'exec'), module.__dict__)
    inside = ((ROOT.stat().st_dev, ROOT.stat().st_ino)
              == (checkout.stat().st_dev, checkout.stat().st_ino))
    reviewed = module.validate_source_view(reference['path'], reference['sha256'], inside=inside)
    need(reviewed == binding, 'OWNER_SOURCE_VIEW_WRAPPER_JOIN')
    return module


def owner_source_view(p):
    if not is_owner_measured(p):
        return None
    reference = p['references']['freeze_adoption']
    binding = parsed(ReadsBound(reference))
    if binding.get('schema') != OWNER_BINDING_V2:
        return None
    reviewed = owner_measurement_binding(reference, binding['source_sha256'], p['source_commit'])
    module = source_view_wrapper(binding, reference)
    need(reviewed['operational_source_view'] == binding['operational_source_view'],
         'OWNER_SOURCE_VIEW_JOIN')
    return module, binding, reference


def readiness_source_view(p, reference):
    purpose = {READINESS_PLAN_SCHEMA: 'W05', W06_PLAN_SCHEMA: 'W06', W09_PLAN_SCHEMA: 'W09', POSITIVE_PLAN_SCHEMA: 'N02'}.get(p.get('schema'))
    need(purpose is not None, 'READINESS_SOURCE_DELIVERY_SCOPE')
    binding = parsed(ReadsBound(reference))
    expected_schema = ('cec-n02-readiness-source-view-binding-v1' if purpose == 'N02'
                       else 'cec-w05-w06-w09-readiness-source-view-binding-v1')
    need(binding.get('schema') == expected_schema
         and binding.get('purpose') == purpose, 'READINESS_SOURCE_DELIVERY_PURPOSE')
    need(binding.get('issuer') == p['references']['freeze_adoption']
         and binding.get('source_commit') == p['source_commit']
         and binding.get('source_sha256', {}).get('scripts/cec-namespace-benchmark-prepare.py') == p['self_sha256']
         and binding['source_sha256'].get('scripts/ironwood-concurrent-namespace.py') == p['controller_sha256'],
         'READINESS_SOURCE_DELIVERY_PLAN_JOIN')
    adoption = parsed(ReadsBound(binding['issuer']))
    need(adoption.get('route') == p['references']['freeze_route'], 'READINESS_SOURCE_DELIVERY_ROUTE_JOIN')
    module = source_view_wrapper(binding, reference)
    return module, binding, reference


def preparation_source_view(p):
    """Recovery delivery is explicit and joined to the existing native adoption."""
    readiness_reference = p.get('references', {}).get('readiness_source_delivery')
    if readiness_reference is not None:
        need('recovery_source_delivery' not in p['references'], 'READINESS_SOURCE_DELIVERY_SCOPE')
        return readiness_source_view(p, readiness_reference)
    privacy_reference = p.get('references', {}).get('privacy_source_delivery')
    if privacy_reference is not None:
        need(is_privacy(p), 'PRIVACY_SOURCE_DELIVERY_SCOPE')
        binding = parsed(ReadsBound(privacy_reference))
        need(binding.get('schema') == 'cec-a4-privacy-memo-source-view-binding-v1'
             and binding.get('purpose') == 'A4_PRIVACY_MEMO'
             and binding.get('issuer') == p['references']['freeze_adoption']
             and binding.get('source_commit') == p['source_commit']
             and binding.get('source_sha256', {}).get('scripts/cec-namespace-benchmark-prepare.py') == p['self_sha256']
             and binding['source_sha256'].get('scripts/ironwood-concurrent-namespace.py') == p['controller_sha256'],
             'PRIVACY_SOURCE_DELIVERY_PLAN_JOIN')
        adoption = parsed(ReadsBound(binding['issuer']))
        need(adoption.get('route') == p['references']['freeze_route'], 'PRIVACY_SOURCE_DELIVERY_ROUTE_JOIN')
        return source_view_wrapper(binding, privacy_reference), binding, privacy_reference
    reference = p.get('references', {}).get('recovery_source_delivery')
    if reference is None:
        return owner_source_view(p)
    need(is_recovery(p), 'RECOVERY_SOURCE_DELIVERY_SCOPE')
    binding = parsed(ReadsBound(reference))
    need(binding.get('schema') == 'cec-a4-recovery-source-view-binding-v1'
         and binding.get('purpose') == 'NET_TESTS_RECOVERY', 'RECOVERY_SOURCE_DELIVERY_PURPOSE')
    need(binding.get('issuer') == p['references']['freeze_adoption']
         and binding.get('source_commit') == p['source_commit']
         and binding.get('source_sha256', {}).get('scripts/cec-namespace-benchmark-prepare.py') == p['self_sha256']
         and binding['source_sha256'].get('scripts/ironwood-concurrent-namespace.py') == p['controller_sha256'],
         'RECOVERY_SOURCE_DELIVERY_PLAN_JOIN')
    adoption = parsed(ReadsBound(binding['issuer']))
    need(adoption.get('route') == p['references']['freeze_route'], 'RECOVERY_SOURCE_DELIVERY_ROUTE_JOIN')
    module = source_view_wrapper(binding, reference)
    return module, binding, reference


def owner_wrapper(p, label, timeout, memory, cpus):
    argv = wrapper(label, timeout, memory, cpus)
    view = preparation_source_view(p)
    if view is not None:
        _, _, reference = view
        argv[-1:-1] = ['--source-view-binding', reference['path'],
                       '--source-view-binding-sha256', reference['sha256']]
    return argv


def preparation_argv(p, plan_path, plan_sha256, *, label):
    """Private binders use this closed shape for v1 or v2 preparation services."""
    return owner_wrapper(p, label, 600, 4, '0-3') + [
        '/usr/bin/python3', '-I', '-B', str(ROOT / 'scripts/cec-namespace-benchmark-prepare.py'),
        '--plan', str(plan_path), '--plan-sha256', digest(plan_sha256)]


def owner_measurement_binding(reference, fullmap, source_commit):
    """Authenticate current operational code without promoting historical tests."""
    import subprocess
    import io
    import tarfile
    def pinned(ref, maximum=4*1024**2):
        need(type(ref) is dict and set(ref) in ({'path','sha256'}, {'path','sha256','bytes'}),
             'OWNER_REFERENCE_FIELDS')
        target = path(ref['path'])
        need(target.is_relative_to(SUPPORT/'evidence') or target.is_relative_to(ROOT/'.local'),
             'OWNER_REFERENCE_SCOPE')
        reader = Reads()
        try:
            raw = reader.read(target, maximum, digest(ref['sha256']),
                              private=target.is_relative_to(ROOT/'.local'))
            if 'bytes' in ref:
                need(type(ref['bytes']) is int and len(raw) == ref['bytes'], 'OWNER_REFERENCE_SIZE')
            reader.recheck()
            return raw
        finally:
            reader.close()
    def record(ref, expected=None):
        if expected is not None:
            need(ref.get('sha256') == expected, 'OWNER_HISTORICAL_PIN')
        return parsed(pinned(ref))
    value = record(reference)
    source_view = value.get('schema') == OWNER_BINDING_V2
    keys = {'schema','state','source_commit','source_tree','source_sha256','changed_paths',
        'current_operational_tests','requirements_promoted','owner_authority','parent_campaign',
        'historical_route','historical_adoption','historical_qualification','failed_slot_01',
        'original_typed_authorities','compiled_base','operational_source_archive','publisher',
        'operational_output'}
    fields(value, keys | ({'operational_source_view'} if source_view else set()))
    need(value['schema'] in ('cec-owner-direct-measurement-operational-binding-v1', OWNER_BINDING_V2)
         and value['state'] == 'REVIEWED_OPERATIONAL_MEASUREMENT_ONLY'
         and value['current_operational_tests'] in ('NOT_RUN_OWNER_STOP_TESTING', 'NOT_RUN_AT_BINDING_CREATION')
         and value['requirements_promoted'] == []
         and value['source_commit'] == source_commit and value['source_sha256'] == fullmap,
         'OWNER_OPERATIONAL_SCOPE')
    if source_view:
        source_view_wrapper(value, reference)
    source_root = Path(value['operational_source_view']['source_checkout']) if source_view else ROOT
    git_environment = {**os.environ, 'GIT_OPTIONAL_LOCKS': '0'} if source_view else None
    authority = record(value['owner_authority'],
        '79b6a1491f7ff8f3d2beff5b4827aec336f8351f4024a6d671e03ca8faaafed9')
    need(value['owner_authority']['path'] == str(ROOT/'.local/a4-a5-successor-20260930/OWNER-DIRECT-MEASUREMENT-08.json')
         and authority['state'] == 'OWNER_AUTHORIZED_EXECUTE_FIXED_MEASURED_POPULATION',
         'OWNER_EXECUTION_AUTHORITY')
    campaign = record(value['parent_campaign'],
        '5b4b9e6199c1fb2c53266324e2d3a80521f7cee1db0e01d1bcf8571620094e63')
    need(value['parent_campaign']['path'] == str(SUPPORT/'evidence/a5-measured-successor-plan-20260930/FULL-DOC12-CAMPAIGN.json')
         and len(campaign['slots']) == 56 and [s['ordinal'] for s in campaign['slots']] == list(range(1,57))
         and sum(s['measured_actions'] for s in campaign['slots']) == 1176
         and sum(s['warmup_actions'] for s in campaign['slots']) == 56
         and sum(s['whole_timeout_seconds'] for s in campaign['slots']) == 67200
         and all(s['performance_replacement_retries'] == 0 for s in campaign['slots']),
         'OWNER_FIXED_POPULATION')
    route = record(value['historical_route'],
        '3a08eeb041c1a9a02417f405b9e5c08d79998925c19461f43bf7b2b4238c77a9')
    adoption = record(value['historical_adoption'],
        'c35c5a2ccbce0c984b659cbeeaee23acd858246cf860c065ac56eb30aaf08cd0')
    qualification = record(value['historical_qualification'],
        '0e6d03e37bb44cc2938e8a95486cea94579e076cc776eaf151b6b5719a4f0732')
    old_commit = '60ed45c625d4d3dca4519d04fcf4aa29d752e06f'
    need(route['source_commit'] == adoption['source_commit'] == qualification['source_commit'] == old_commit
         and adoption['route'] == value['historical_route']
         and adoption['qualification'] == value['historical_qualification']
         and qualification['route_sha256'] == value['historical_route']['sha256']
         and len(qualification['stage_records']) == 19, 'OWNER_HISTORICAL_QUALIFICATION')
    for receipt in qualification['stage_records'].values():
        closed_record = record(receipt)
        need(closed_record.get('state') == 'TERMINAL' and closed_record.get('exit_code') == 0
             and closed_record.get('timed_out') is False and closed_record.get('cwd') == str(ROOT),
             'OWNER_HISTORICAL_RECEIPT')
    original = route['source_sha256']
    need(type(fullmap) is dict and len(fullmap) == len(original) == 622 and set(fullmap) == set(original),
         'OWNER_FULL_SOURCE_CENSUS')
    changed = sorted(name for name in original if original[name] != fullmap[name])
    allowed_changes = OWNER_SOURCE_VIEW_CHANGED_PATHS if source_view else OWNER_MEASUREMENT_CHANGED_PATHS
    need(changed == value['changed_paths'] == sorted(allowed_changes),
         'OWNER_CHANGED_PATH_SCOPE')
    source_bytes = 0
    for name, pin in fullmap.items():
        need(type(name) is str and not name.startswith('/') and all(p not in ('','.','..') for p in name.split('/'))
             and not name.startswith(('.local/','.git/')), 'OWNER_SOURCE_NAME')
        # The caller retains its full source census through publication. Avoid
        # retaining a second census: verify each named file, recheck its exact
        # bytes/inode, and close before authenticating the next source input.
        reader = Reads()
        try:
            raw_source = reader.read(source_root/name, 8*1024**2, digest(pin))
            source_bytes += len(raw_source)
            need(source_bytes <= READ_INPUT_TOTAL_MAX, 'TOTAL_INPUT_BOUND')
            reader.recheck()
        finally:
            reader.close()
    need(subprocess.check_output(['git','rev-parse','HEAD'], cwd=source_root, text=True, env=git_environment).strip() == source_commit
         and subprocess.check_output(['git','rev-parse','HEAD^{tree}'], cwd=source_root, text=True, env=git_environment).strip() == value['source_tree'],
         'OWNER_CURRENT_COMMIT_TREE')
    failed = record(value['failed_slot_01'],
        '4d527b68f6f8509cba32167a0db8cde8f051d031bf4040d143db5e9eb931e56c')
    need(failed['slot_ordinal'] == 1 and failed['state'] == 'FAIL'
         and failed['failure_included_in_fixed_population'] is True
         and failed['replacement_retries'] == 0 and failed['run_state_retained'] is True,
         'OWNER_FAILED_SLOT_RETAINED')
    fields(value['original_typed_authorities'], {'w06','w09'})
    for label, pin in (('w06','d7a24939c08be8c442b3b0ac36bee02d085995e9b972335b046fe299f4033cca'),
                       ('w09','44062bf94f8a1c3a1c4303d674da84435af46220f73df4a5637a400ddda25da6')):
        old = record(value['original_typed_authorities'][label], pin)
        need(old['source_commit'] == old_commit and old['source_sha256'] == original,
             'OWNER_TYPED_HISTORICAL_SOURCE')
    fields(value['compiled_base'], {'w07','w08'})
    for label, refs in value['compiled_base'].items():
        expected = {'build_freeze','driver_freeze','sequential_driver_freeze','network_freeze'}
        fields(refs, expected | ({'w08_node_build'} if label == 'w08' else set()))
        for kind, ref in refs.items():
            old = record(ref)
            oldmap = old['source_files'] if kind == 'build_freeze' else old['source_sha256']
            need(oldmap == original, 'OWNER_COMPILED_BASE_SOURCE')
            if kind == 'build_freeze':
                need(old['source_commit'] == old_commit, 'OWNER_COMPILED_COMMIT')
                pinned({'path':old['source_archive'],'sha256':old['source_archive_sha256']}, 64*1024**2)
            elif kind in ('driver_freeze','sequential_driver_freeze'):
                need(old['git_head'] == old_commit, 'OWNER_COMPILED_COMMIT')
    names = subprocess.check_output(['git','ls-files','-z'], cwd=source_root, env=git_environment).decode().rstrip('\0').split('\0')
    need(len(names) == 622 and set(names) == set(fullmap)
         and subprocess.run(['git','diff','--quiet','HEAD','--'], cwd=source_root, check=False, env=git_environment).returncode == 0,
         'OWNER_CLEAN_TRACKED_SOURCE')
    archive = pinned(value['operational_source_archive'], 64*1024**2)
    need(sha(subprocess.check_output(['git','archive','--format=tar',source_commit], cwd=source_root, env=git_environment))
         == value['operational_source_archive']['sha256'], 'OWNER_COMMITTED_OPERATIONAL_ARCHIVE')
    archived = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:') as tar:
        total = 0
        for member in tar.getmembers():
            if member.isdir():
                continue
            need(member.isfile() and member.name in fullmap and member.name not in archived
                 and 0 <= member.size <= 16*1024**2, 'OWNER_ARCHIVE_MEMBER')
            total += member.size
            need(total <= 64*1024**2, 'OWNER_ARCHIVE_BOUND')
            archived[member.name] = sha(tar.extractfile(member).read())
    need(archived == fullmap, 'OWNER_OPERATIONAL_ARCHIVE')
    publisher = path(value['publisher']['path'])
    need(publisher.is_relative_to(SUPPORT/'evidence') and publisher.suffix == '.py', 'OWNER_PUBLISHER_SCOPE')
    pinned(value['publisher'], 1024**2)
    under(value['operational_output'], SUPPORT/'evidence')
    return {**value, 'historical_source_sha256': original}


def ReadsBound(reference):
    reader = Reads()
    try:
        raw = reader.read(path(reference['path']), 4*1024**2, digest(reference['sha256']))
        reader.recheck()
        return raw
    finally:
        reader.close()


def is_owner_measured(p):
    return p.get('schema') == OWNER_MEASURED_PLAN_SCHEMA


def plan_shape(p):
    common = {'schema', 'execution', 'kind', 'mode', 'run', 'run_id', 'manifest_sha256',
              'source_commit', 'controller_sha256', 'self_sha256', 'name', 'destination',
              'prepared_output', 'initializer_label', 'initializer_cpus', 'freeze_label',
              'freeze_timeout', 'freeze_cpus', 'references'}
    positive = p.get('schema') == POSITIVE_PLAN_SCHEMA
    selected_w08 = is_w08(p)
    validation = is_validation(p)
    fields(p, common | ({'n02'} if positive else set())
           | ({'case'} if is_a5_measured(p) else set())
           | ({'freeze_output'} if validation else set()))
    if positive:
        need(p['execution'] == POSITIVE_EXECUTION and p['kind'] == 'real_wallet', 'EXECUTION_KIND')
        need(p['mode'] == 'cec', 'MODE')
        positive_config(p['n02'])
        need(p['n02']['resources'] == {'cpus': list(range(12)),
             'memory_max_bytes': 32*1024**3, 'memory_swap_max_bytes': 0},
             'POSITIVE_SERVICE_RESOURCES')
    else:
        need(p['schema'] in ('cec-namespace-benchmark-preparation-plan-v1', W08_PLAN_SCHEMA,
                            VALIDATION_PLAN_SCHEMA, VALIDATION_W08_PLAN_SCHEMA,
                            READINESS_PLAN_SCHEMA, W09_PLAN_SCHEMA,
                            W06_PLAN_SCHEMA, A5_MEASURED_PLAN_SCHEMA, OWNER_MEASURED_PLAN_SCHEMA,
                            RECOVERY_PLAN_SCHEMA, PRIVACY_PLAN_SCHEMA), 'PLAN_SCHEMA')
        need(p['execution'] in ('concurrent', 'sequential') and p['kind'] in ('real_wallet', 'consensus_only')
             and (p['execution'] != 'sequential' or p['kind'] == 'real_wallet'), 'EXECUTION_KIND')
        need(p['mode'] in ('cec', 'bft-control'), 'MODE')
        need(not selected_w08 or p['execution'] == 'concurrent', 'W08_CONCURRENT_REQUIRED')
        if is_a5_measured(p):
            need(p.get('case') in A5_CASES
                 and (p['case'] not in A5_MEASURED_SCOPE['real_wallet_only']
                      or p['kind'] == 'real_wallet')
                 and (p['execution'] == 'sequential')
                     == (p['case'] in A5_MEASURED_SCOPE['real_wallet_only']),
                 'A5_MEASURED_CASE_SCOPE')
    for k in ('manifest_sha256', 'controller_sha256', 'self_sha256'):
        digest(p[k])
    need(type(p['run_id']) is str and re.fullmatch('[a-f0-9]{32}', p['run_id']), 'RUN_ID')
    need(type(p['source_commit']) is str and re.fullmatch('[a-f0-9]{40}', p['source_commit']), 'COMMIT')
    for k in ('name', 'initializer_label', 'freeze_label'):
        need(type(p[k]) is str and re.fullmatch('[a-z0-9][a-z0-9-]{0,38}', p[k]), 'LABEL')
    need(p['initializer_cpus'] in ('0-3', '4-7') and p['freeze_cpus'] in ('0-3', '20-23')
         and type(p['freeze_timeout']) is int and 1 <= p['freeze_timeout'] <= 600, 'COMMAND_BUDGET')
    run = under(p['run'], ROOT / '.local/runs', True)
    dest = under(p['destination'], ROOT / '.local', True)
    out = under(p['prepared_output'], SUPPORT / 'evidence')
    need(dest != run.parent and dest.name not in ('runs', 'bin') and out.suffix == '.json', 'OUTPUT_SCOPE')
    selected_refs = (POSITIVE_REFS if positive else W08_REFS if selected_w08 else
                     W09_REFS if is_w09(p) else W06_REFS if is_w06(p) else
                     PRIVACY_REFS if is_privacy(p) else RECOVERY_REFS if is_recovery(p) else REFS)
    if validation:
        if is_readiness(p):
            need(p['execution'] == 'concurrent' and p['kind'] == 'consensus_only'
                 and p['mode'] in READINESS_SCOPE['modes'], 'READINESS_PILOT_SCOPE')
        elif is_w09_readiness(p):
            need(p['execution'] == 'concurrent' and p['kind'] == W09_READINESS_SCOPE['kind']
                 and p['mode'] in W09_READINESS_SCOPE['modes'], 'W09_READINESS_SCOPE')
        elif is_a5_measured(p):
            need(p['execution'] == 'concurrent' and p['kind'] in A5_MEASURED_SCOPE['kinds']
                 and p['mode'] in A5_MEASURED_SCOPE['modes']
                 or p['case'] in A5_MEASURED_SCOPE['real_wallet_only']
                 and p['execution'] == 'sequential' and p['kind'] == 'real_wallet'
                 and p['mode'] in A5_MEASURED_SCOPE['modes'], 'A5_MEASURED_SCOPE')
        elif is_w06_readiness(p):
            need(p['execution'] == 'concurrent' and p['kind'] == W06_READINESS_SCOPE['kind']
                 and p['mode'] in W06_READINESS_SCOPE['modes'], 'W06_READINESS_SCOPE')
        elif is_privacy(p):
            need(p['name'] == 'a4-privacy-memo-01' and p['execution'] == 'concurrent'
                 and p['kind'] == 'real_wallet' and p['mode'] == 'cec', 'PRIVACY_FIXED_CASE_SCOPE')
        elif is_recovery(p):
            need(p['execution'] == 'concurrent' and p['kind'] == RECOVERY_SCOPE['kind']
                 and p['mode'] == 'cec', 'RECOVERY_SCOPE')
        elif is_n02_readiness(p):
            need(positive and p['execution'] == POSITIVE_EXECUTION
                 and p['kind'] == 'real_wallet' and p['mode'] == 'cec',
                 'N02_READINESS_SCOPE')
        else:
            need(p['execution'] == 'concurrent' and p['kind'] == 'real_wallet' and p['mode'] == 'cec',
                 'VALIDATION_SMOKE_SCOPE')
        under(p['freeze_output'], SUPPORT / 'evidence')
        selected_refs = selected_refs | VALIDATION_REFS
    if is_recovery(p) and 'recovery_source_delivery' in p['references']:
        selected_refs = selected_refs | {'recovery_source_delivery'}
    if (is_readiness(p) or is_w06_readiness(p) or is_w09_readiness(p) or is_n02_readiness(p)) and 'readiness_source_delivery' in p['references']:
        selected_refs = selected_refs | {'readiness_source_delivery'}
    fields(p['references'], selected_refs)
    for key, v in p['references'].items():
        fields(v, {'path', 'sha256'})
        if is_owner_measured(p) and key == 'freeze_producer':
            under(v['path'], SUPPORT / 'evidence')
        elif validation and key == 'freeze_producer':
            need(v['path'] == str(ROOT / VALIDATION_PUBLISHER), 'VALIDATION_PUBLISHER_PATH')
        elif is_privacy(p) and key in ('workload', 'privacy_declaration'):
            under(v['path'], run / 'evidence')
        elif is_recovery(p) and key in ('workload', 'recovery_declaration'):
            under(v['path'], run / 'evidence')
        else:
            under(v['path'], SUPPORT / 'evidence')
        digest(v['sha256'])
    need(Path(p['references']['freeze_producer']['path']).suffix == '.py', 'FREEZE_PRODUCER_PATH')
    need(len({v['path'] for v in p['references'].values()}) == len(selected_refs)
         and p['prepared_output'] not in {v['path'] for v in p['references'].values()}, 'REFERENCE_ALIAS')
    return run, dest, out


def is_validation(p):
    return p.get('schema') in (VALIDATION_PLAN_SCHEMA, VALIDATION_W08_PLAN_SCHEMA,
                               READINESS_PLAN_SCHEMA, POSITIVE_PLAN_SCHEMA, W09_PLAN_SCHEMA,
                               W06_PLAN_SCHEMA, A5_MEASURED_PLAN_SCHEMA, OWNER_MEASURED_PLAN_SCHEMA,
                               RECOVERY_PLAN_SCHEMA, PRIVACY_PLAN_SCHEMA)


def is_readiness(p):
    return p.get('schema') == READINESS_PLAN_SCHEMA


def is_w09_readiness(p):
    return p.get('schema') == W09_PLAN_SCHEMA


def is_w09_measured(p):
    return is_a5_measured(p) and p.get('case') == 'W09'


def is_w09(p):
    return is_w09_readiness(p) or is_w09_measured(p)


def is_w06_readiness(p):
    return p.get('schema') == W06_PLAN_SCHEMA


def is_w06_measured(p):
    return is_a5_measured(p) and p.get('case') == 'W06'


def is_w06(p):
    return is_w06_readiness(p) or is_w06_measured(p)


def w06_purpose(p):
    need(is_w06(p), 'W06_PLAN_PURPOSE')
    return 'measured' if is_w06_measured(p) else 'readiness'


def is_a5_measured(p):
    return p.get('schema') in (A5_MEASURED_PLAN_SCHEMA, OWNER_MEASURED_PLAN_SCHEMA)


def is_privacy(p):
    return p.get('schema') == PRIVACY_PLAN_SCHEMA

def is_recovery(p):
    return p.get('schema') == RECOVERY_PLAN_SCHEMA


def is_n02_readiness(p):
    return p.get('schema') == POSITIVE_PLAN_SCHEMA


def is_w08(p):
    return (p.get('schema') in (W08_PLAN_SCHEMA, VALIDATION_W08_PLAN_SCHEMA)
            or is_a5_measured(p) and p.get('case') == 'W08')


def validate_initializer_plan(p, init_plan):
    need(init_plan['mode'] == p['mode'] and init_plan['validator_count'] == 4
         and init_plan['local'] == (W08_LOCAL if is_w08(p) else LOCAL)
         and (not is_w08(p) or type(init_plan['local']['collector_workers']) is int),
         'INITIALIZER_PLAN_JOIN')


def validate_n02_preinitialization_workload(value):
    """Repeat the standalone builder's exact public workload check."""
    need(type(value) is dict and type(value.get('actions')) is list,
         'N02_PREINITIALIZATION_WORKLOAD_SCHEMA')
    if value.get('schema') == 'cec-closed-loop-workload-v0':
        fields(value, {'schema', 'actions'})
    elif value.get('schema') == 'cec-closed-loop-workload-v1':
        fields(value, {'schema', 'actions', 'drain_seconds'})
        need(type(value['drain_seconds']) is int
             and not isinstance(value['drain_seconds'], bool)
             and 1 <= value['drain_seconds'] <= 120,
             'N02_PREINITIALIZATION_WORKLOAD_SCHEMA')
    else:
        raise Refused('N02_PREINITIALIZATION_WORKLOAD_SCHEMA')
    actions = value['actions']
    need(len(actions) == 3, 'N02_PREINITIALIZATION_EXACT_PAYMENT_RESPEND')
    for index, action in enumerate(actions):
        fields(action, {'sample', 'sender', 'recipient', 'amount', 'depends_on'})
        need(type(action['amount']) is int and not isinstance(action['amount'], bool)
             and 0 < action['amount'] <= 2**63 - 1,
             'N02_PREINITIALIZATION_AMOUNT')
        for role in ('sender', 'recipient'):
            need(type(action[role]) is str
                 and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', action[role]),
                 'N02_PREINITIALIZATION_WALLET')
        need(action['sender'] != action['recipient'],
             'N02_PREINITIALIZATION_SELF_PAYMENT')
        prior = action['depends_on']
        need(prior is None or type(prior) is int and not isinstance(prior, bool)
             and 0 <= prior < index, 'N02_PREINITIALIZATION_DEPENDENCY')
    need([action['sample'] for action in actions]
         == ['warmup', 'measured', 'measured']
         and [action['depends_on'] for action in actions] == [None, None, 1]
         and actions[2]['sender'] == actions[1]['recipient'],
         'N02_PREINITIALIZATION_EXACT_PAYMENT_RESPEND')
    return {'planned_actions': 3, 'warmup_actions': 1, 'measured_actions': 2,
            'dependencies': [None, None, 1]}


def freeze_argv(p):
    """Closed command shape: new tracked publisher arguments are never arbitrary argv."""
    command = owner_wrapper(p, p['freeze_label'], p['freeze_timeout'], 4, p['freeze_cpus']) + [
        'python3', '-I', '-B', p['references']['freeze_producer']['path']]
    if is_owner_measured(p):
        refs = p['references']
        command += ['--binding', refs['freeze_adoption']['path'],
                    '--binding-sha256', refs['freeze_adoption']['sha256'], '--output', p['freeze_output']]
    elif is_validation(p):
        refs = p['references']
        command += ['--checkout', str(ROOT), '--support', str(SUPPORT),
                    '--route', refs['freeze_route']['path'], '--route-sha256', refs['freeze_route']['sha256'],
                    '--adoption', refs['freeze_adoption']['path'], '--adoption-sha256', refs['freeze_adoption']['sha256'],
                    '--output', p['freeze_output']]
    return command


def validation_publication(p, build, driver, network, refs):
    if is_owner_measured(p):
        binding = owner_measurement_binding(p['references']['freeze_adoption'], build['source_files'], p['source_commit'])
        need(p['references']['freeze_route'] == {k:binding['historical_route'][k] for k in ('path','sha256')}
             and p['references']['freeze_producer'] == {k:binding['publisher'][k] for k in ('path','sha256')}
             and p['freeze_output'] == binding['operational_output'], 'OWNER_PUBLICATION_JOIN')
        route = parsed(refs['freeze_route'])
        need(p['references']['guard_candidate'] == route['guard_candidate']
             and network['guard_candidate_sha256'] == route['guard_candidate']['sha256'], 'OWNER_GUARD_JOIN')
        case = 'w08' if is_w08(p) else 'w07'
        directory = Path(p['freeze_output']) / case
        originals = binding['compiled_base'][case]
        old_build = parsed(ReadsBound(originals['build_freeze']))
        old_network = parsed(ReadsBound(originals['network_freeze']))
        old_driver = parsed(ReadsBound(originals['sequential_driver_freeze']
            if p['execution'] == 'sequential' else originals['driver_freeze']))
        need(all(build.get(key) == old_build.get(key) for key in
                 ('source_archive','source_archive_sha256','compiled_source_archive','binary_files',
                  'public_files','native_input_sha256','driver_sha256','release_record',
                  'release_record_sha256','qualification','cargo_artifacts'))
             and all(network.get(key) == old_network.get(key) for key in
                 ('binaries','profile','build_evidence_sha256','guard_candidate_sha256'))
             and all(driver.get(key) == old_driver.get(key) for key in
                 ('binaries','profile','cargo','build_resources','required_evidence_sha256'))
             and driver['compiler']['origin_binding'] == old_driver['compiler']['origin_binding']
             and driver['compiler']['tools'] == old_driver['compiler']['tools']
             and driver['results']['pure_tests'] == old_driver['results']['pure_tests']
             and driver['results']['python_tests'].get('current_operational_tests') == binding['current_operational_tests'],
             'OWNER_UNCHANGED_COMPILED_ORIGINS')
        if is_w08(p):
            node = parsed(refs['w08_node_build'])
            old_node = parsed(ReadsBound(originals['w08_node_build']))
            need(all(node.get(key) == old_node.get(key) for key in
                ('binary','profile','test_entry','runtime_context_schema','gate_context_schema',
                 'contract_sha256','cargo_artifact','original_image','cargo_record','build_evidence_sha256')),
                 'OWNER_UNCHANGED_W08_COMPILED_ORIGIN')
        need(all(Path(p['references'][name]['path']).parent == directory for name in
                 ('build_freeze','driver_freeze','network_freeze')), 'OWNER_OUTPUT_JOIN')
        if is_w08(p):
            need(Path(p['references']['w08_node_build']['path']).parent == directory, 'OWNER_W08_OUTPUT_JOIN')
        return
    if not is_validation(p):
        return
    selected = build['source_files']
    need(selected.get(VALIDATION_PUBLISHER) == p['references']['freeze_producer']['sha256'],
         'VALIDATION_PUBLISHER_SOURCE')
    route, adoption = parsed(refs['freeze_route']), parsed(refs['freeze_adoption'])
    need(route.get('source_commit') == adoption.get('source_commit') == p['source_commit']
         and adoption.get('route') == p['references']['freeze_route'], 'VALIDATION_SOURCE_ROUTE')
    need(route.get('guard_candidate') == p['references']['guard_candidate']
         and network.get('guard_candidate_sha256') == p['references']['guard_candidate']['sha256'],
         'VALIDATION_GUARD_JOIN')
    readiness = is_readiness(p)
    n02_readiness = is_n02_readiness(p)
    expected_state = (READINESS_STATE if readiness else
                      N02_READINESS_STATE if n02_readiness else
                      W09_READINESS_STATE if is_w09_readiness(p) else
                      W06_READINESS_STATE if is_w06_readiness(p) else
                      PRIVACY_STATE if is_privacy(p) else RECOVERY_STATE if is_recovery(p) else
                      A5_MEASURED_STATE if is_a5_measured(p) else
                      'APPROVED_BUILD_FOR_TWO_FRESH_SMOKES')
    expected_scope = (READINESS_SCOPE if readiness else
                      N02_READINESS_SCOPE if n02_readiness else
                      W09_READINESS_SCOPE if is_w09_readiness(p) else
                      W06_READINESS_SCOPE if is_w06_readiness(p) else
                      PRIVACY_SCOPE if is_privacy(p) else RECOVERY_SCOPE if is_recovery(p) else
                      A5_MEASURED_SCOPE if is_a5_measured(p) else None)
    scope_key = ('privacy_scope' if is_privacy(p) else 'recovery_scope' if is_recovery(p) else
                 'campaign_scope' if is_a5_measured(p) else
                 'readiness_scope' if expected_scope is not None else None)
    need(adoption.get('schema') == 'cec-current-source-artifact-adoption-v1'
         and adoption.get('state') == expected_state
         and adoption.get('native') == 'NOT_RUN' and adoption.get('requirements_promoted') == [],
         'VALIDATION_ARTIFACT_ADOPTION')
    scope_keys = {'readiness_scope', 'recovery_scope', 'privacy_scope', 'campaign_scope'}
    need(not is_n02_readiness(p) or type(adoption.get('readiness_scope', {}).get('maximum_initializations')) is int, 'VALIDATION_READINESS_ADOPTION_SCOPE')
    need((adoption.get(scope_key) == expected_scope
          and not (scope_keys - {scope_key}) & set(adoption)
          if scope_key is not None else not scope_keys & set(adoption)),
         'VALIDATION_READINESS_ADOPTION_SCOPE')
    if expected_scope is not None:
        scope = adoption[scope_key]
        need(type(scope['maximum_initializations']) is int
             and scope['performance_population'] is is_a5_measured(p),
             'VALIDATION_READINESS_ADOPTION_SCOPE')
    if readiness:
        workload = parsed(refs['workload'])
        need(workload.get('schema') == READINESS_SCOPE['workload_schema'], 'READINESS_WORKLOAD_SELECTION')
    if is_w09_readiness(p):
        workload = parsed(refs['workload'])
        need(workload.get('schema') == W09_READINESS_SCOPE['workload_schema']
             and workload.get('purpose') == 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
             'W09_READINESS_WORKLOAD_SELECTION')
    if is_w09_measured(p):
        workload = parsed(refs['workload'])
        need(workload.get('schema') == 'cec-a5-w09-measured-workload-v1'
             and workload.get('purpose') == 'A5_MEASURED_POPULATION',
             'W09_MEASURED_WORKLOAD_SELECTION')
    if is_w06_readiness(p):
        workload = parsed(refs['workload'])
        need(workload.get('schema') == W06_READINESS_SCOPE['workload_schema']
             and workload.get('purpose') == W06_READINESS_SCOPE['purpose'],
             'W06_READINESS_WORKLOAD_SELECTION')
    if is_w06_measured(p):
        workload = parsed(refs['workload'])
        need(workload.get('schema') == 'cec-a5-w06-measured-workload-v1'
             and workload.get('purpose') ==
                 'FUTURE_MEASURED_POPULATION_NOT_AUTHORIZED_IN_THIS_GOAL',
             'W06_MEASURED_WORKLOAD_SELECTION')
    if is_privacy(p):
        declaration = parsed(refs['privacy_declaration'])
        need(declaration.get('schema') == PRIVACY_SCOPE['declaration_schema']
             and declaration.get('case') == 'a4-privacy-memo-01', 'PRIVACY_DECLARATION_SELECTION')
    if is_recovery(p):
        declaration = parsed(refs['recovery_declaration'])
        need(declaration.get('schema') == RECOVERY_SCOPE['declaration_schema'],
             'RECOVERY_DECLARATION_SELECTION')
    if n02_readiness:
        need(p['n02']['schema'] == POSITIVE_CONFIG_SCHEMA
             and expected_scope['workload_schema'] == POSITIVE_BENCHMARK_SCHEMA,
             'N02_READINESS_WORKLOAD_SELECTION')
    case = 'w08' if is_w08(p) else 'w07'
    directory = Path(p['freeze_output']) / case
    need(all(Path(p['references'][name]['path']).parent == directory for name in
             ('build_freeze', 'driver_freeze', 'network_freeze')), 'VALIDATION_OUTPUT_JOIN')
    if is_w08(p):
        need(Path(p['references']['w08_node_build']['path']).parent == directory, 'VALIDATION_W08_OUTPUT_JOIN')


def integer(v, low, high):
    return type(v) is int and low <= v <= high


def positive_config(value):
    fields(value, {'schema', 'output_name', 'limits', 'resources'})
    need(value['schema'] == POSITIVE_CONFIG_SCHEMA
         and type(value['output_name']) is str
         and re.fullmatch('native-n02-positive-[a-z0-9][a-z0-9-]{0,31}', value['output_name']),
         'POSITIVE_CONFIG')
    limits = value['limits']
    fields(limits, {'max_frame', 'max_inflight', 'max_per_peer', 'request_timeout_ms',
                    'overall_deadline_ms', 'drain_timeout_ms', 'hold_ms'})
    need(integer(limits['max_frame'], 83, 16*1024**2)
         and integer(limits['max_inflight'], 1, 2**31-1)
         and integer(limits['max_per_peer'], 1, limits['max_inflight'])
         and integer(limits['request_timeout_ms'], 100, 120000)
         and integer(limits['drain_timeout_ms'], 1, 10000)
         and integer(limits['hold_ms'], limits['request_timeout_ms'], 120000)
         and integer(limits['overall_deadline_ms'],
                     limits['request_timeout_ms']*(10 + 64 + 16 + 1)
                     + limits['drain_timeout_ms'], 300000)
         and min(4, limits['max_per_peer'])*limits['max_frame'] <= 32*1024**2,
         'POSITIVE_LIMITS')
    resources = value['resources']
    fields(resources, {'cpus', 'memory_max_bytes', 'memory_swap_max_bytes'})
    cpus = resources['cpus']
    need(type(cpus) is list and 1 <= len(cpus) <= 12
         and all(integer(cpu, 0, 4095) for cpu in cpus) and cpus == sorted(set(cpus))
         and integer(resources['memory_max_bytes'], 1024**3, 32*1024**3)
         and resources['memory_swap_max_bytes'] == 0
         and type(resources['memory_swap_max_bytes']) is int, 'POSITIVE_RESOURCES')
    return value


def closed(raw, log, cpus, memory):
    v = parsed(raw)
    need(v.get('state') == 'TERMINAL' and type(v.get('exit_code')) is int and v['exit_code'] == 0
         and v.get('timed_out') is False and v.get('cwd') == str(ROOT)
         and sha(log) == v.get('log_sha256'), 'COMMAND_NOT_PASS')
    rows = []
    for line in log.splitlines():
        try:
            item = parsed(line)
        except (ValueError, Refused):
            continue
        if type(item) is dict and item.get('schema') == 'cec-zero-swap-command-v1':
            rows.append(item)
    wanted = list(range(int(cpus.split('-')[0]), int(cpus.split('-')[1])+1))
    need(len(rows) == 2 and [r['stage'] for r in rows] == ['before', 'after']
         and type(rows[1]['exit_code']) is int and rows[1]['exit_code'] == 0
         and all(encoded(r['swap']) == encoded(ZERO) for r in rows)
         and all(type(c) is int for c in rows[0]['cpus']) and rows[0]['cpus'] == wanted and rows[0]['memory_max_bytes'] == memory*1024**3,
         'ZERO_SWAP_COMMAND')
    need(re.fullmatch('cec-ram-[a-z0-9-]+\\.service', rows[0]['unit']), 'COMMAND_UNIT')
    # These records are historical command evidence, never process-control authority.
    return v


def wrapper(label, timeout, memory, cpus):
    return ['python3', '-B', 'scripts/cec-ram-only.py', '--label', label, '--timeout', str(timeout),
            '--memory-gib', str(memory), '--cpus', cpus, '--']


def initializer_argv(p, network):
    images = {k: v['path'] for k, v in network['binaries'].items()}
    argv = owner_wrapper(p, p['initializer_label'], 600, 32, p['initializer_cpus'])
    argv += ['env', 'CEC_LAB_REPOSITORY='+str(ROOT), 'RAYON_NUM_THREADS=2', 'GOMAXPROCS=1', 'CEC_ARTIFACT_STORE='+str(CANONICAL_ARTIFACT_STORE),
             images['generator'], 'init', '--run-dir', p['run'], '--input', p['references']['initializer_plan']['path']]
    for option, role in [('generator', 'generator'), ('node', 'node'), ('wallet', 'wallet'),
                         ('engine', 'engine'), ('helper', 'helper')]:
        argv += ['--'+option, images[role]]
    guard = (p['references']['guard_candidate']['path'] if is_validation(p)
             else str(SUPPORT/'evidence/p6-native-storage/candidate-01/candidate-lock.json'))
    return argv + ['--engine-guard-candidate', guard]


def image_layout(p, build, driver, network):
    names = {'node':'cec-node', 'wallet':'cec-wallet', 'generator':'cec-lab',
             'engine':'engine', 'helper':'helper', 'engine_guard':'engine_guard', 'driver':'cec-lab-driver.py'}
    need(type(network.get('binaries')) is dict and set(network['binaries']) == set(names), 'NETWORK_IMAGES')
    root = path(network['binaries']['generator']['path']).parent.parent
    under(str(root), ROOT/'.local')
    need(not root.is_relative_to(ROOT/'.local/runs')
         and root.name not in ('runs', 'bin'), 'BUILD_DIRECTORY')
    for role, leaf in names.items():
        row = network['binaries'][role]
        fields(row, {'path', 'sha256'}); digest(row['sha256'])
        need(row['path'] == str(root/'bin'/leaf), 'NETWORK_IMAGE_PATH')
    name = 'end_to_end' if p['execution'] in ('sequential', POSITIVE_EXECUTION) else 'concurrent_load'
    need(type(driver.get('binaries')) is dict and set(driver['binaries']) == {'driver','test_harness'}, 'DRIVER_IMAGES')
    for role, leaf in [('driver',name),('test_harness',name+'_tests')]:
        row = driver['binaries'][role]
        fields(row, {'path','sha256','bytes'}); digest(row['sha256'])
        need(row['path'] == str(root/'bin'/leaf) and type(row['bytes']) is int and 4 <= row['bytes'] <= 1024**3,
             'DRIVER_IMAGE_PATH')
    need(build['source_archive'] == str(root/'source.tar'), 'SOURCE_ARCHIVE_PATH')
    digest(build['source_archive_sha256'])
    return root


def source_join(p, build, driver, network, reads):
    need(build.get('source_commit') == driver.get('git_head') == p['source_commit'], 'SOURCE_COMMIT_JOIN')
    maps = [build['source_files'], driver['source_sha256'], network['source_sha256']]
    need(maps[0] == maps[1] == maps[2] and 1 <= len(maps[0]) <= 1024, 'FULL_SOURCE_JOIN')
    need(maps[0].get('scripts/ironwood-concurrent-namespace.py') == p['controller_sha256']
         and maps[0].get('scripts/cec-namespace-benchmark-prepare.py') == p['self_sha256'], 'PREPARER_SOURCE_JOIN')
    for name, pin in maps[0].items():
        need(type(name) is str and not name.startswith('/') and all(x not in ('', '.', '..') for x in name.split('/'))
             and not name.startswith('.local/'), 'SOURCE_PATH')
        reads.read(ROOT/name, 8*1024**2, pin)
    need(type(network['profile']) is dict and set(network['profile']) ==
         {'Cargo.lock', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json', 'artifacts/verification-key.bin'}, 'PROFILE_FIELDS')
    for name, pin in network['profile'].items():
        need(maps[0].get(name) == driver['profile'].get(name) == pin, 'PROFILE_JOIN')


def reference(value):
    fields(value, {'path', 'sha256'})
    path(value['path']); digest(value['sha256'])
    return value


def positive_authority(p, build, driver, network, reads, runtime):
    """Construct only the externally authenticated positive source projection."""
    need(callable(getattr(runtime, 'positive_source_paths', None)), 'POSITIVE_RUNTIME_INTERFACE')
    selected_paths = runtime.positive_source_paths()
    need(type(selected_paths) is set and len(selected_paths) == POSITIVE_SOURCE_COUNT
         and all(type(name) is str and not name.startswith('/')
                 and all(part not in ('', '.', '..') for part in name.split('/'))
                 for name in selected_paths), 'POSITIVE_SOURCE_PATHS')
    full = build['source_files']
    need(full == driver['source_sha256'] == network['source_sha256'], 'POSITIVE_FULL_SOURCE_JOIN')
    selected = {name: digest(full.get(name)) for name in selected_paths}
    sidecar_ref = reference(p['references']['n02_helper_sidecar'])
    sidecar = parsed(reads.read(path(sidecar_ref['path']), 8*1024**2, sidecar_ref['sha256']))
    fields(sidecar, {'schema', 'state', 'source_commit', 'helper_source_sha256', 'binary',
                     'build_freeze', 'network_freeze', 'compile_source_commit',
                     'compile_helper_source_sha256', 'compile_evidence'})
    helper_source = 'crates/cec-node/examples/n02_malformed_pressure.rs'
    need(sidecar['schema'] == POSITIVE_HELPER_SCHEMA
         and sidecar['state'] == 'REVIEWED_LOCAL_BUILD'
         and sidecar['source_commit'] == p['source_commit']
         and type(sidecar['compile_source_commit']) is str
         and re.fullmatch('[a-f0-9]{40}', sidecar['compile_source_commit'])
         and sidecar['helper_source_sha256'] == selected.get(helper_source)
         and sidecar['compile_helper_source_sha256'] == selected.get(helper_source),
         'POSITIVE_HELPER_SOURCE')
    need(sidecar['build_freeze'] == p['references']['build_freeze']
         and sidecar['network_freeze'] == p['references']['network_freeze'],
         'POSITIVE_HELPER_FREEZES')
    compile_ref = reference(sidecar['compile_evidence'])
    reads.read(under(compile_ref['path'], SUPPORT/'evidence'), 8*1024**2, compile_ref['sha256'])
    binary = sidecar['binary']; fields(binary, {'path', 'sha256'})
    helper_path = path(binary['path'])
    need(helper_path == Path(p['run'])/'bin/n02_malformed_pressure', 'POSITIVE_HELPER_PATH')
    reads.image(helper_path, digest(binary['sha256']), maximum=POSITIVE_SUPPLEMENTAL_IMAGE_MAX, elf=True)
    observer = network.get('binaries', {}).get('helper')
    need(type(observer) is dict and set(observer) == {'path', 'sha256'}
         and observer['sha256'] != binary['sha256'], 'POSITIVE_OBSERVER_DISTINCT')
    proof_sidecar_ref = reference(p['references']['n02_proof_sidecar'])
    proof_sidecar = parsed(reads.read(path(proof_sidecar_ref['path']), 8*1024**2,
                                      proof_sidecar_ref['sha256']))
    fields(proof_sidecar, {'schema', 'state', 'source_commit', 'proof_source_sha256',
                           'binary', 'build_freeze', 'network_freeze',
                           'compile_source_commit', 'compile_proof_source_sha256',
                           'compile_evidence'})
    proof_source = 'crates/cec-crypto/examples/a4_malformed_proof.rs'
    need(proof_sidecar['schema'] == POSITIVE_PROOF_SCHEMA
         and proof_sidecar['state'] == 'REVIEWED_LOCAL_BUILD'
         and proof_sidecar['source_commit'] == p['source_commit']
         and type(proof_sidecar['compile_source_commit']) is str
         and re.fullmatch('[a-f0-9]{40}', proof_sidecar['compile_source_commit'])
         and proof_sidecar['proof_source_sha256'] == selected.get(proof_source)
         and proof_sidecar['compile_proof_source_sha256'] == selected.get(proof_source),
         'POSITIVE_PROOF_SOURCE')
    need(proof_sidecar['build_freeze'] == p['references']['build_freeze']
         and proof_sidecar['network_freeze'] == p['references']['network_freeze'],
         'POSITIVE_PROOF_FREEZES')
    proof_compile_ref = reference(proof_sidecar['compile_evidence'])
    reads.read(under(proof_compile_ref['path'], SUPPORT/'evidence'), 8*1024**2,
               proof_compile_ref['sha256'])
    proof_binary = proof_sidecar['binary']; fields(proof_binary, {'path', 'sha256'})
    proof_path = path(proof_binary['path'])
    need(proof_path == Path(p['run'])/'bin/a4_malformed_proof'
         and proof_path != helper_path, 'POSITIVE_PROOF_PATH')
    reads.image(proof_path, digest(proof_binary['sha256']), maximum=POSITIVE_SUPPLEMENTAL_IMAGE_MAX, elf=True)
    archive = {'path': build['source_archive'], 'sha256': build['source_archive_sha256']}
    return {'schema':POSITIVE_AUTHORITY_SCHEMA, 'source_commit':p['source_commit'],
            'build':p['references']['build_freeze'], 'source_archive':archive,
            'network':p['references']['network_freeze'], 'driver':p['references']['driver_freeze'],
            'source_sha256':selected, 'helper_image':{'role':POSITIVE_HELPER_ROLE,
            **binary, 'sidecar':sidecar_ref, 'observer':observer},
            'proof_generator_image': {'role': POSITIVE_PROOF_ROLE, **proof_binary,
                                      'sidecar': proof_sidecar_ref}}


def positive_invalid_proof(p, authority, generated, descriptor, manifest, reads):
    """Create and pin one test-only invalid-proof fixture before benchmark encoding."""
    need(type(authority) is dict and set(authority) == {'schema', 'source_commit',
         'build', 'source_archive', 'network', 'driver', 'source_sha256',
         'helper_image', 'proof_generator_image'}, 'POSITIVE_PROOF_AUTHORITY_INPUT')
    fee_text = descriptor.get('fixed_fee_atomic')
    need(type(fee_text) is str and re.fullmatch('[1-9][0-9]{0,18}', fee_text),
         'POSITIVE_PROOF_FEE')
    fee = int(fee_text)
    need(fee <= 2**63 - 1
         and generated.get('config_hash_hex') == manifest.get('config_hash_hex')
         and generated.get('profile_id_hex') == manifest.get('profile_id_hex')
         and all(type(generated.get(name)) is str
                 and re.fullmatch('[a-f0-9]{64}', generated[name])
                 for name in ('network_id_hex', 'config_hash_hex', 'profile_id_hex',
                              'genesis_root_hex')), 'POSITIVE_PROOF_CONTEXT')
    directory = Path(p['run']) / 'evidence/native-n02'
    need(not os.path.lexists(directory), 'POSITIVE_PROOF_OUTPUT_EXISTS')
    mkdir(directory)
    payment = directory / 'invalid-proof.bin'
    report = directory / 'invalid-proof.json'
    generator = path(authority['proof_generator_image']['path'])
    argv = [str(generator), '--network-id-hex', generated['network_id_hex'],
            '--config-hash-hex', generated['config_hash_hex'],
            '--profile-id-hex', generated['profile_id_hex'],
            '--accepted-root-hex', generated['genesis_root_hex'],
            '--fee-atomic', fee_text, '--output', str(payment), '--report', str(report)]
    try:
        completed = subprocess.run(argv, cwd=ROOT, env={'LANG': 'C.UTF-8',
            'RUST_BACKTRACE': '0'}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=120, check=False, start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        raise Refused('POSITIVE_PROOF_GENERATOR_EXEC') from None
    need(completed.returncode == 0 and completed.stdout == b'A4_MALFORMED_PROOF_PASS\n'
         and completed.stderr == b'', 'POSITIVE_PROOF_GENERATOR_RESULT')
    need(stat.S_IMODE(directory.stat().st_mode) == 0o700
         and all(stat.S_IMODE(item.lstat().st_mode) == 0o600
                 for item in (payment, report)), 'POSITIVE_PROOF_OUTPUT_MODE')
    payment_raw = reads.read(payment, 9257, private=True)
    report_raw = reads.read(report, 65536, private=True)
    proof_sha = sha(payment_raw)
    proof_report_sha = sha(report_raw)
    proof_report = parsed(report_raw)
    fields(proof_report, {'schema', 'status', 'classification', 'payment_bytes',
        'payment_sha256', 'network_id_hex', 'config_hash_hex', 'profile_id_hex',
        'accepted_root_hex', 'fee_atomic', 'private_material_persisted'})
    need(len(payment_raw) == 9257
         and proof_report == {'schema': 'cec-a4-malformed-proof-v1', 'status': 'PASS',
             'classification': 'INVALID_PROOF', 'payment_bytes': 9257,
             'payment_sha256': proof_sha,
             'network_id_hex': generated['network_id_hex'],
             'config_hash_hex': generated['config_hash_hex'],
             'profile_id_hex': generated['profile_id_hex'],
             'accepted_root_hex': generated['genesis_root_hex'],
             'fee_atomic': fee, 'private_material_persisted': False},
         'POSITIVE_PROOF_GENERATOR_BINDING')
    return {**authority, 'invalid_proof': {
        'payment': {'path': str(payment), 'sha256': proof_sha},
        'report': {'path': str(report), 'sha256': proof_report_sha},
        'accepted_root_hex': generated['genesis_root_hex'], 'fee_atomic': fee}}


def positive_benchmark(sequential, config, authority):
    fields(sequential, {'schema', 'execution', 'name', 'kind', 'run_id', 'manifest_sha256',
                        'workload', 'workload_sha256', 'driver', 'driver_sha256',
                        'driver_freeze', 'driver_freeze_sha256', 'network_freeze',
                        'network_freeze_sha256', 'cgroup_io_mode', 'time_image'})
    need(sequential['schema'] == 'cec-ironwood-sequential-namespace-benchmark-v1'
         and sequential['execution'] == 'sequential' and sequential['kind'] == 'real_wallet',
         'POSITIVE_SEQUENTIAL')
    positive_config(config)
    need(type(authority) is dict and authority.get('schema') == POSITIVE_AUTHORITY_SCHEMA,
         'POSITIVE_AUTHORITY')
    return {'schema':POSITIVE_BENCHMARK_SCHEMA, 'sequential':sequential,
            'n02':config, 'source_authority':authority}


def measured_benchmark_binding(p, plan_path, pin):
    """Bind a future measured benchmark to its authenticated preparation plan."""
    need(is_a5_measured(p), 'A5_MEASURED_BENCHMARK_SCOPE')
    selected = under(str(plan_path), SUPPORT / 'evidence')
    return {
        'workload_id': p['case'],
        'source_commit': p['source_commit'],
        'purpose': 'A5_MEASURED_POPULATION',
        'performance_population': True,
        'measured_preparation_plan': {'path': str(selected), 'sha256': digest(pin)},
    }


def pristine(run, contract):
    for leaf in ('INIT-FAILED.json', 'LOCAL-APP-TEST.json', 'last-start.json', 'last-stop.json',
                 'namespace-routes.json', 'native-peer-proxies.json', 'evidence/'+contract.directory_name):
        need(not os.path.lexists(run/leaf), 'FRESH_RUN_REQUIRED')


@contextlib.contextmanager
def lease(run):
    fd = open_path(run/'operation.lock')
    try:
        m = os.fstat(fd)
        need(stat.S_ISREG(m.st_mode) and m.st_uid == os.getuid() and m.st_nlink == 1
             and not m.st_mode & 0o077 and m.st_size == 0, 'LEASE_IDENTITY')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        def check():
            other = open_path(run/'operation.lock')
            try:
                need(identity(os.fstat(other)) == identity(m) == identity(os.fstat(fd)), 'LEASE_CHANGED')
            finally:
                os.close(other)
        check()
        yield check
        check()
    finally:
        os.close(fd)


def create(p, raw, mode=0o600):
    parent = open_path(p.parent, True)
    try:
        m = os.fstat(parent)
        need(m.st_uid == os.getuid() and not m.st_mode & 0o022, 'OUTPUT_PARENT')
        fd = os.open(p.name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, mode, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as f:
                f.write(raw); f.flush(); os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(parent)
    finally:
        os.close(parent)


def mkdir(p):
    parent = open_path(p.parent, True)
    try:
        m = os.fstat(parent)
        need(m.st_uid == os.getuid() and not m.st_mode & 0o022, 'OUTPUT_PARENT')
        os.mkdir(p.name, 0o700, dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)


def runtime_deadline_profile(p):
    schema = p.get('schema')
    if schema == POSITIVE_PLAN_SCHEMA:
        need(p.get('execution') == POSITIVE_EXECUTION, 'DEADLINE_PROFILE_SCOPE')
        return 'n02-positive'
    if is_w09(p):
        return 'w09'
    if is_privacy(p):
        return 'privacy-memo'
    if is_recovery(p):
        return 'recovery'
    if is_w06_readiness(p):
        return 'w06-readiness'
    if is_w06_measured(p):
        return 'w06-measured'
    need(schema in ('cec-namespace-benchmark-preparation-plan-v1', W08_PLAN_SCHEMA,
         VALIDATION_PLAN_SCHEMA, VALIDATION_W08_PLAN_SCHEMA, READINESS_PLAN_SCHEMA,
         A5_MEASURED_PLAN_SCHEMA, OWNER_MEASURED_PLAN_SCHEMA)
         and (schema not in (A5_MEASURED_PLAN_SCHEMA, OWNER_MEASURED_PLAN_SCHEMA) or p.get('case') in A5_CASES),
         'DEADLINE_PROFILE_SCOPE')
    return 'ordinary'


def runtime_max_seconds(p):
    return {'ordinary':1250, 'n02-positive':900, 'w09':900,
            'recovery':600, 'privacy-memo':600, 'w06-readiness':600, 'w06-measured':1250}[runtime_deadline_profile(p)]


def command(p, dest, input_raw, bench_raw):
    unit = 'cec-bench-concurrent-'+p['name']+'.service'
    view = preparation_source_view(p)
    view_properties = view[0].source_view_properties(view[1]) if view is not None else []
    argv = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '--quiet', '--unit='+unit,
            '--working-directory='+str(ROOT), '--property=CPUAccounting=yes', '--property=MemoryAccounting=yes',
            '--property=IOAccounting=yes', '--property=MemoryMax=34359738368', '--property=MemorySwapMax=0',
            '--property=TasksMax=256', '--property=CPUQuota=1200%', '--property=CPUAffinity=0 1 2 3 4 5 6 7 8 9 10 11',
            '--property=RuntimeMaxSec='+str(runtime_max_seconds(p)),
            '--property=TimeoutStopSec=45', '--property=KillMode=control-group',
            '--property=SendSIGKILL=yes', '--setenv=CEC_LAB_REPOSITORY='+str(ROOT),
            '--setenv=RAYON_NUM_THREADS=2', '--setenv=GOMAXPROCS=1',
            '--setenv=CEC_ARTIFACT_STORE='+str(CANONICAL_ARTIFACT_STORE),
            *view_properties,
            str(dest/'bin/python'), '-I', '-B', str(ROOT/'scripts/ironwood-concurrent-namespace.py'),
            *(['--n02-positive'] if p['execution'] == POSITIVE_EXECUTION else []),
            '--input', str(dest/'input.json'), '--input-sha256', sha(input_raw), '--source-sha256', p['controller_sha256'],
            '--benchmark', str(dest/'benchmark.json'), '--benchmark-sha256', sha(bench_raw)]
    return unit, argv


def load_runtime(reads, p):
    controller = ROOT/'scripts/ironwood-concurrent-namespace.py'
    code = reads.read(controller, 512*1024, p['controller_sha256'])
    K = types.ModuleType('cec_benchmark_preparation_controller'); K.__file__ = str(controller)
    exec(compile(code, str(controller), 'exec'), K.__dict__)
    contract = K.bootstrap()
    K.S.load_modules(ROOT/'scripts')
    return K, contract


def execute(plan_path, pin):
    os.umask(0o077)
    zero_swap()
    reads = Reads()
    try:
        selected_plan = under(str(plan_path), SUPPORT/'evidence')
        raw_plan = reads.read(selected_plan, 65536, digest(pin))
        p = parsed(raw_plan); run, dest, output = plan_shape(p)
        view = preparation_source_view(p)
        if view is not None and 'system_tool_origins' in view[1]['operational_source_view']:
            helper, binding, _reference = view
            proof = binding['operational_source_view']['system_tool_origins']
            checkout = Path(binding['operational_source_view']['source_checkout'])
            inside = ((ROOT.stat().st_dev, ROOT.stat().st_ino)
                      == (checkout.stat().st_dev, checkout.stat().st_ino))
            reads.system_tool_validator = lambda path, pin, info: helper.validate_system_tool_identity(
                path, pin, info, proof, inside=inside)
        if p['schema'] == POSITIVE_PLAN_SCHEMA:
            reads.allow_positive_inputs()
        elif p['schema'] in (RECOVERY_PLAN_SCHEMA, PRIVACY_PLAN_SCHEMA):
            reads.allow_recovery_inputs()
            if is_privacy(p): reads.maximum_total = 2*1024**3 + READ_INPUT_TOTAL_MAX
        need(not os.path.lexists(dest) and not os.path.lexists(output), 'FRESH_OUTPUT_REQUIRED')
        reads.read(Path(__file__).resolve(), 512*1024, p['self_sha256'])
        refs = {k: reads.read(path(v['path']), 4*1024**2, v['sha256'],
                              private=(is_recovery(p) and k in ('workload', 'recovery_declaration')
                                  or is_privacy(p) and k in ('workload', 'privacy_declaration')))
                for k, v in p['references'].items()}
        build, driver, network, workload, init_plan = [parsed(refs[k]) for k in
            ('build_freeze', 'driver_freeze', 'network_freeze', 'workload', 'initializer_plan')]
        image_layout(p, build, driver, network)
        source_join(p, build, driver, network, reads)
        reads.bind_artifacts(build['source_files'].get('scripts/cec_artifacts.py'))
        validation_publication(p, build, driver, network, refs)
        reads.read(Path(build['source_archive']), 64*1024**2, build['source_archive_sha256'], True)
        for label, cpus, mem in [('initializer', p['initializer_cpus'], 32), ('freeze_command', p['freeze_cpus'], 4)]:
            rp = Path(p['references'][label]['path'])
            log = reads.read(rp.with_suffix('.log'), 16*1024**2)
            value = closed(refs[label], log, cpus, mem)
            expected = initializer_argv(p, network) if label == 'initializer' else freeze_argv(p)
            need(value['command'] == expected, 'EXACT_COMMAND_JOIN')
        # The authenticated plan's producer pin is the external review authority;
        # exact argv, successful command/log/swap and output/source joins are checked
        # here. This is not proof that arbitrary exit0 Python performed a review.
        K, contract = load_runtime(reads, p)
        S, B, V = K.S, K.B, K.V
        w09 = K.successor_module(K.W09_CONTROLLER, build['source_files']) if is_w09(p) else None
        w06 = K.successor_module(W06_CONTROLLER, build['source_files']) if is_w06(p) else None
        recovery = K.successor_module(RECOVERY_CONTROLLER, build['source_files']) if is_recovery(p) else None
        privacy = K.successor_module(PRIVACY_CONTROLLER, build['source_files']) if is_privacy(p) else None
        if w09 is not None:
            B.validate_driver_build(driver); schedule = w09.validate_workload(workload)
        elif w06 is not None:
            B.validate_driver_build(driver)
            w06.workload(workload, allow_measured=is_w06_measured(p))
            schedule = {'schema': 'cec-concurrent-load-plan-v3'}
        elif privacy is not None:
            B.validate_driver_build(driver); schedule = B.validate_workload(workload)
        elif recovery is not None:
            B.validate_driver_build(driver); schedule = B.validate_workload(workload)
        elif p['execution'] in ('sequential', POSITIVE_EXECUTION):
            if p['execution'] == POSITIVE_EXECUTION:
                validate_n02_preinitialization_workload(workload)
            V.validate_driver_build(driver, B); schedule = V.validate_workload(workload)
        else:
            B.validate_driver_build(driver); schedule = B.validate_workload(workload)
        selected_w08 = is_w08(p)
        need(selected_w08 == (schedule['schema'] == 'cec-concurrent-load-plan-v4'), 'W08_EXPLICIT_WORKLOAD_SELECTION')
        if selected_w08:
            need(schedule['schema'] == 'cec-concurrent-load-plan-v4', 'W08_EXPLICIT_WORKLOAD_SELECTION')
            B.validate_w08_node_build(parsed(refs['w08_node_build']), driver, network)
        validate_initializer_plan(p, init_plan)
        S.private_dir(run)
        with lease(run) as lease_check:
            pristine(run, contract)
            def read_json(name, expected=None, maximum=4*1024**2):
                return parsed(reads.read(run/name, maximum, expected, True))
            manifest = read_json('manifest.json', p['manifest_sha256'])
            sentinel_raw = reads.read(run/'RUN-SENTINEL.json', 65536, private=True)
            need(manifest['run_id'] == p['run_id'] and manifest['mode'] == p['mode']
                 and manifest['canonical_path'] == str(run), 'RUN_JOIN')
            need(read_json('processes.json') == {'run_id':p['run_id'], 'manifest_sha256':p['manifest_sha256'], 'processes':[]}, 'PRISTINE_PROCESS_CENSUS')
            def immutable(name, maximum=4*1024**2):
                return read_json(name, manifest['immutable_files_sha256'][name], maximum)
            generated, request, descriptor = [immutable(n) for n in ('generated-public.json', 'generation-request.json', 'network-descriptor.json')]
            need(request['plan'] == init_plan, 'INITIALIZER_PLAN_JOIN')
            if selected_w08:
                collectors = manifest.get('resources', {}).get('collector_workers')
                need(type(collectors) is int and collectors == W08_LOCAL['collector_workers'],
                     'W08_MANIFEST_COLLECTOR_WORKERS')
            configs, settings = {}, {}
            need([r['operator_id'] for r in manifest['validators']] == ['v000','v001','v002','v003'], 'N4_ROSTER')
            for row in manifest['validators']:
                role = row['operator_id']; name = f'validators/{role}/node.json'
                need(row['node_config'] == name, 'NODE_PATH')
                configs[role] = immutable(name, 1024**2)
                if selected_w08:
                    collectors = configs[role].get('collector_workers')
                    need(type(collectors) is int and collectors == W08_LOCAL['collector_workers'],
                         'W08_NODE_COLLECTOR_WORKERS')
                name = f'validators/{role}/comet-home/config/config.toml'
                settings[role] = tomllib.loads(reads.read(run/name, 1024**2, manifest['immutable_files_sha256'][name], True).decode())
            roster = S.derive_roster(manifest, generated, request, descriptor, configs, settings)
            profile_raw = reads.read(run/'logs/profile-identity.log', 4096, private=True); profile = parsed(profile_raw)
            need(manifest['commands'][0]['log_sha256'] == sha(profile_raw) and manifest['commands'][0]['exit_code'] == 0, 'PROFILE_COMMAND')
            # Existing frozen driver loaders verify images, guard, full source and
            # profile bindings without executing a driver or reading key material.
            args = types.SimpleNamespace(driver_freeze=Path(p['references']['driver_freeze']['path']),
                driver_freeze_sha256=p['references']['driver_freeze']['sha256'], network_freeze=Path(p['references']['network_freeze']['path']),
                network_freeze_sha256=p['references']['network_freeze']['sha256'], driver=Path(driver['binaries']['driver']['path']),
                driver_sha256=driver['binaries']['driver']['sha256'])
            reads.run_images(run, manifest, build, immutable('artifact-build.json'))
            run_view = types.SimpleNamespace(path=run, manifest=manifest,
                binary=lambda role: str(run/manifest['binaries'][role]['file']))
            qualified_freezes = None
            if p['execution'] in ('sequential', POSITIVE_EXECUTION):
                V.load_freezes(args, run_view, B)
            else:
                loaded_freezes = B.load_freezes(args, run_view,
                    'cec-concurrent-load-plan-v1' if w09 is not None else schedule['schema'])
                if any(module is not None for module in (w09, w06, recovery)):
                    need(type(loaded_freezes) is tuple and len(loaded_freezes) == 2,
                         'SUCCESSOR_FREEZE_BINDING')
                    _, qualified_freezes = loaded_freezes
                if w09 is not None:
                    authority_value = parsed(refs['w09_authority'])
                    if is_owner_measured(p):
                        w09.owner_measured_authority(authority_value,
                            {'input': {'build_freeze': p['references']['build_freeze']}}, qualified_freezes, B,
                            binding_reference=p['references']['freeze_adoption'])
                    else:
                        w09.authority(authority_value, {'input': {'build_freeze': p['references']['build_freeze']}},
                                      qualified_freezes, B, w09.workload_purpose(workload))
                    need(authority_value['source_commit'] == p['source_commit'] == manifest['code_commit'],
                         'W09_AUTHORITY_RUN_SOURCE_JOIN')
                if w06 is not None:
                    authority_value = parsed(refs['w06_authority'])
                    if is_owner_measured(p):
                        w06.validate_owner_measured_authority(authority_value,
                            {'input': {'build_freeze': p['references']['build_freeze']}}, qualified_freezes, B,
                            run_view, binding_reference=p['references']['freeze_adoption'])
                    else:
                        w06.validate_authority(authority_value,
                            {'input': {'build_freeze': p['references']['build_freeze']}},
                            qualified_freezes, B, run_view, purpose=w06_purpose(p))
                    need(authority_value['source_commit'] == p['source_commit'] == manifest['code_commit'],
                         'W06_AUTHORITY_RUN_SOURCE_JOIN')
                if privacy is not None:
                    declaration = privacy.shape(parsed(refs['privacy_declaration']))
                    authority_value = parsed(refs['privacy_authority'])
                    need(declaration['authority'] == p['references']['privacy_authority']
                         and declaration['run_id'] == p['run_id']
                         and declaration['manifest_sha256'] == p['manifest_sha256']
                         and declaration['wallet_binary_sha256'] == manifest['binaries']['wallet']['sha256'],
                         'PRIVACY_DECLARATION_RUN_BINDING')
                    for key in ('sender_config', 'recipient_config'):
                        reference = declaration[key]; config_path = under(reference['path'], run)
                        need(manifest['immutable_files_sha256'].get(str(config_path.relative_to(run))) == reference['sha256'],
                             'PRIVACY_CONFIG_IMMUTABLE_BINDING')
                        reads.read(config_path, 65536, reference['sha256'], private=True)
                    request = declaration['payment_request']
                    request_path = under(request['path'], run / 'evidence/privacy-memo-inputs', True)
                    request_value = parsed(reads.read(request_path, 65536, request['sha256'], private=True))
                    need(type(request_value) is dict and set(request_value) == {'address','amount'}
                         and type(request_value['address']) is str and request_value['amount'] == 40,
                         'PRIVACY_FIXED_REQUEST')
                    paths = privacy.validate_authority(authority_value,
                        {'input': {'build_freeze': p['references']['build_freeze']}}, qualified_freezes, B)
                    need(authority_value['source_commit'] == p['source_commit'] == manifest['code_commit'],
                         'PRIVACY_AUTHORITY_RUN_SOURCE_JOIN')
                    role = authority_value['roles'][PRIVACY_HELPER_ROLE]
                    reads.image(paths[PRIVACY_HELPER_ROLE], role['sha256'], hold=False)
                    reads.artifacts.materialize(role['sha256'], run/'bin'/PRIVACY_HELPER_ROLE)
                    reads.image(run/'bin'/PRIVACY_HELPER_ROLE, role['sha256'])
                    privacy.validate_authority(authority_value,
                        {'input': {'build_freeze': p['references']['build_freeze']}}, qualified_freezes, B, run_view)
                if recovery is not None:
                    declaration = recovery.shape(parsed(refs['recovery_declaration']))
                    authority_value = parsed(refs['recovery_authority'])
                    need(declaration['authority'] == p['references']['recovery_authority']
                         and declaration['run_id'] == p['run_id']
                         and declaration['manifest_sha256'] == p['manifest_sha256']
                         and declaration['wallet_binary_sha256']
                             == manifest['binaries']['wallet']['sha256'],
                         'RECOVERY_DECLARATION_RUN_BINDING')
                    for key in ('sender_config', 'recipient_config'):
                        reference = declaration[key]
                        config_path = path(reference['path'])
                        try:
                            relative = str(config_path.relative_to(run))
                        except ValueError:
                            raise Refused('RECOVERY_CONFIG_SCOPE') from None
                        need(manifest['immutable_files_sha256'].get(relative)
                             == reference['sha256'], 'RECOVERY_CONFIG_IMMUTABLE_BINDING')
                        reads.read(config_path, 65536, reference['sha256'], private=True)
                    payment = declaration['payment_request']
                    payment_path = under(payment['path'], run / 'evidence')
                    payment_raw = reads.read(payment_path, 65536, payment['sha256'], private=True)
                    payment_value = parsed(payment_raw)
                    need(type(payment_value) is dict and set(payment_value) == {'address', 'amount'}
                         and type(payment_value['address']) is str
                         and 1 <= len(payment_value['address']) <= 2048
                         and payment_value['amount'] == 40,
                         'RECOVERY_PAYMENT_REQUEST')
                    need(authority_value.get('source_commit') == p['source_commit']
                         == manifest['code_commit'], 'RECOVERY_AUTHORITY_RUN_SOURCE_JOIN')
                    helper_paths = recovery.validate_authority(authority_value,
                        {'input': {'build_freeze': p['references']['build_freeze']}},
                        qualified_freezes, B)
                    helper_record = authority_value['roles'][RECOVERY_HELPER_ROLE]
                    reads.image(helper_paths[RECOVERY_HELPER_ROLE], helper_record['sha256'], hold=False)
                    helper_target = run / 'bin' / RECOVERY_HELPER_ROLE
                    reads.artifacts.materialize(helper_record['sha256'], helper_target)
                    reads.image(helper_target, helper_record['sha256'])
                    recovery.validate_authority(authority_value,
                        {'input': {'build_freeze': p['references']['build_freeze']}},
                        qualified_freezes, B, run_view)
                    need(authority_value['source_commit'] == p['source_commit']
                         == manifest['code_commit'], 'RECOVERY_AUTHORITY_RUN_SOURCE_JOIN')
            context = {'run_id':p['run_id'], 'manifest_sha256':p['manifest_sha256'],
                'generated_public_sha256':manifest['immutable_files_sha256']['generated-public.json'],
                'config_sha256':manifest['config_hash_hex'], 'engine_genesis_sha256':manifest['engine_genesis_sha256'], 'mode':p['mode']}
            routes_raw = S.encoded(S.mod('routing').build_route_plan(context, roster, LIMITS))
            tools = {}
            tool_raw = {}
            for name, (origin, expected) in TOOLS.items():
                b = reads.read(Path(origin), 16*1024**2, expected, system_tool=True)
                need(b.startswith(b'\x7fELF'), 'TOOL_ELF')
                tool_raw[name] = b; tools[name] = {'path':str(dest/'bin'/name), 'sha256':expected, 'bytes':len(b)}
            value = {'schema':contract.input_schema, 'run':str(run), **{k:context[k] for k in
                ('run_id','manifest_sha256','generated_public_sha256','engine_genesis_sha256','mode')},
                'sentinel_sha256':sha(sentinel_raw), 'config_hash_hex':manifest['config_hash_hex'],
                'profile_identity':profile, 'binary_sha256':{k:r['sha256'] for k,r in manifest['binaries'].items()},
                'route_plan':str(run/'namespace-routes.json'), 'route_plan_sha256':sha(routes_raw),
                'build_freeze':p['references']['build_freeze'], 'tool_images':{k:v for k,v in tools.items() if k!='time'},
                'source_sha256':{**S.PINS, **contract.extra_sources, S.SELF.name:K.BASE_SHA}, 'cpus':list(range(12))}
            S.input_shape(value, contract); S.qualified_build(value, manifest)
            S.route_join(value, manifest, generated, request, descriptor, configs, settings, parsed(routes_raw))
            bench = {'schema':'cec-ironwood-namespace-benchmark-v1', 'name':p['name'], 'kind':p['kind'],
                'run_id':p['run_id'], 'manifest_sha256':p['manifest_sha256'], 'workload':str(dest/'workload.json'),
                'workload_sha256':p['references']['workload']['sha256'], 'driver':driver['binaries']['driver']['path'],
                'driver_sha256':driver['binaries']['driver']['sha256'], 'driver_freeze':str(args.driver_freeze),
                'driver_freeze_sha256':args.driver_freeze_sha256, 'network_freeze':str(args.network_freeze),
                'network_freeze_sha256':args.network_freeze_sha256, 'cgroup_io_mode':'unavailable', 'time_image':tools['time']}
            if workload.get('schema') == 'cec-w07-workload-v1':
                need(p['execution'] == 'concurrent', 'W07_CONCURRENT_REQUIRED')
                bench.update(schema=K.W07_SCHEMA, workload_id='W07')
            if w09 is not None:
                bench.update(schema=K.W09_SCHEMA, workload_id='W09',
                             w09_authority=p['references']['w09_authority'])
            if w06 is not None:
                bench.update(schema=K.W06_SCHEMA, workload_id='W06',
                             w06_authority=p['references']['w06_authority'])
            if privacy is not None:
                bench.update(schema=K.PRIVACY_SCHEMA, workload_id='A4_PRIVACY_MEMO', a4_privacy=declaration)
            if recovery is not None:
                bench.update(schema=K.RECOVERY_SCHEMA, workload_id='NET_TESTS_RECOVERY',
                             a4_recovery=declaration)
            if selected_w08:
                bench.update(schema=K.W08_SCHEMA, workload_id='W08', w08_node_build=p['references']['w08_node_build'])
            if is_a5_measured(p):
                # validation_publication above has already authenticated the
                # measured adoption and its performance-population scope.
                bench.update(measured_benchmark_binding(p, selected_plan, pin))
            if p['execution'] in ('sequential', POSITIVE_EXECUTION):
                bench.update(schema='cec-ironwood-sequential-namespace-benchmark-v1', execution='sequential')
            if p['execution'] == POSITIVE_EXECUTION:
                authority = positive_authority(p, build, driver, network, reads, K)
                authority = positive_invalid_proof(
                    p, authority, generated, descriptor, manifest, reads)
                bench = positive_benchmark(bench, p['n02'], authority)
            input_raw, bench_raw = S.encoded(value), S.encoded(bench)
            if p['execution'] == POSITIVE_EXECUTION:
                K.positive_benchmark(bench_raw, {'input':value})
            else:
                K.benchmark(bench_raw, {'input':value})
            public_profile = S.mod('lab').profile_artifact_hashes(ROOT/'artifacts', ROOT/'Cargo.lock')
            S.profile_shape(profile, public_profile, S.PINS['cec-lab'])
            for name in S.PROFILE_FILES:
                reads.read(run/'profile'/name, 8*1024**2, public_profile[name], True)
            sentinel = parsed(sentinel_raw)
            need(sentinel.get('schema') == 'cec-lab-run-v0' and sentinel.get('run_id') == p['run_id']
                 and sentinel.get('canonical_path') == str(run) and manifest['sentinel_sha256'] == sha(sentinel_raw), 'SENTINEL_JOIN')
            reads.recheck(); lease_check(); pristine(run, contract); zero_swap()
            mkdir(dest); mkdir(dest/'bin')
            destination_fd = open_path(dest, True)
            destination_identity = os.fstat(destination_fd)
            os.close(destination_fd)
            for name, b in tool_raw.items():
                create(dest/'bin'/name, b, 0o500)
            create(dest/'workload.json', refs['workload'])
            create(run/'namespace-routes.json', routes_raw)
            S.joined_public_run(value)
            create(dest/'input.json', input_raw); create(dest/'benchmark.json', bench_raw)
            selected_contract = K.deadline_contract(contract, bench, sha(bench_raw),
                positive=p['execution'] == POSITIVE_EXECUTION)
            need(selected_contract.deadline_profile == runtime_deadline_profile(p)
                 and selected_contract.service_seconds == runtime_max_seconds(p),
                 'PREPARER_COORDINATOR_DEADLINE_JOIN')
            for name, b in tool_raw.items():
                reads.read(dest/'bin'/name, 16*1024**2, sha(b), True)
            for path_, b in [(dest/'workload.json', refs['workload']), (run/'namespace-routes.json', routes_raw),
                             (dest/'input.json', input_raw), (dest/'benchmark.json', bench_raw)]:
                reads.read(path_, 4*1024**2, sha(b), True)
            destination_fd = open_path(dest, True)
            try:
                need(os.path.samestat(os.fstat(destination_fd), destination_identity), 'DESTINATION_CHANGED')
            finally:
                os.close(destination_fd)
            reads.recheck(); lease_check(); zero_swap()
            unit, argv = command(p, dest, input_raw, bench_raw)
            result = {'schema':'cec-namespace-benchmark-preparation-result-v1', 'status':'PREPARED_NATIVE_NOT_RUN',
                'plan_sha256':pin, 'run_id':p['run_id'], 'mode':p['mode'], 'execution':p['execution'], 'kind':p['kind'],
                'input':str(dest/'input.json'), 'input_sha256':sha(input_raw), 'benchmark':str(dest/'benchmark.json'),
                'benchmark_sha256':sha(bench_raw), 'controller_sha256':p['controller_sha256'],
                'initializer_command_sha256':p['references']['initializer']['sha256'], 'references':p['references'],
                'unit':unit, 'argv':argv, 'stop_argv':['systemctl','--user','stop',unit],
                'stop_scope':'Only after exact MainPID/cgroup and this run owner identity are positively joined.',
                'scope':'Preparation only; no native execution, measurement, acceptance or privacy evidence.'}
            create(output, encoded(result)); reads.recheck(); lease_check()
            return {'status':result['status'], 'run_id':p['run_id'], 'prepared_sha256':sha(encoded(result))}
    finally:
        reads.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', required=True, type=Path)
    parser.add_argument('--plan-sha256', required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(execute(args.plan, args.plan_sha256)))
    except Exception:
        # No path, private payload, foreign exception or argv interpolation.
        print('NAMESPACE_BENCHMARK_PREPARATION_REFUSED', file=__import__('sys').stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
